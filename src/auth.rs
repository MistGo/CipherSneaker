//! Vault settings, envelope keys, two-factor authentication, recovery codes
//! and mouse-entropy collection.
//!
//! # Key model
//!
//! CryptoSneaker does not use the password directly as the file-encryption key.
//! Instead:
//!
//! 1. A random 256-bit [`MasterKey`] is generated when the vault is created.
//! 2. The password is stretched with Argon2id into a password key, which is
//!    optionally mixed with 64 bytes from a key file using HKDF-SHA256.
//! 3. The master key is stored in the vault settings wrapped (encrypted) with
//!    XChaCha20-Poly1305 under that password-derived key. A second, independent
//!    wrap is made under a key derived from a 24-character recovery code.
//! 4. The TOTP shared secret is stored wrapped under a subkey derived from the
//!    master key.
//!
//! Changing the password only rewrites the password wrap; files never need to
//! be re-encrypted. The recovery code can recover the master key, set a new
//! password, and enroll a fresh authenticator.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

use crate::crypto::{
    derive_password_key, derive_subkey, fill_random, open, seal, CryptoError, KdfParams, MasterKey,
    SecretKey, AEAD_NONCE_LEN, AEAD_TAG_LEN, KEY_LEN, SALT_LEN,
};

/// Default file name of the vault settings inside the vault directory.
pub const VAULT_CONFIG_FILE: &str = ".vault-config.json";

/// Current vault settings format version.
pub const CONFIG_VERSION: u32 = 1;

/// Required length of an optional key file (`master.key`), in bytes.
pub const KEYFILE_LEN: usize = 64;

/// Number of Base32 characters in a recovery code (120 bits of entropy).
pub const RECOVERY_CODE_CHARS: usize = 24;

/// Number of random bytes encoded into a recovery code.
pub const RECOVERY_CODE_BYTES: usize = 15;

/// TOTP shared-secret length in bytes (160 bits, RFC 4226 recommendation).
pub const TOTP_SECRET_LEN: usize = 20;

/// Number of digits in a TOTP code.
pub const TOTP_CODE_DIGITS: usize = 6;

/// TOTP time step in seconds.
pub const TOTP_STEP_SECONDS: u64 = 30;

/// Accepted TOTP clock skew in steps (plus or minus one step).
pub const TOTP_SKEW_STEPS: u16 = 1;

/// TOTP issuer shown by authenticator applications.
pub const TOTP_ISSUER: &str = "CryptoSneaker";

/// TOTP account name shown by authenticator applications.
pub const TOTP_ACCOUNT: &str = "vault";

/// Minimum master-password length for a new password: 12 characters for
/// valid UTF-8 input, or 12 bytes for arbitrary binary input.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Number of pointer events required before the setup entropy collector can
/// produce a seed.
pub const ENTROPY_EVENTS_REQUIRED: usize = 512;

/// Number of columns in the pointer-entropy coverage grid.
pub const ENTROPY_ZONE_COLUMNS: usize = 4;

/// Number of rows in the pointer-entropy coverage grid.
pub const ENTROPY_ZONE_ROWS: usize = 3;

/// Number of grid zones that must be visited (out of 12).
pub const ENTROPY_ZONES_REQUIRED: usize = 11;

/// Number of direction reversals required while moving the pointer.
pub const ENTROPY_DIRECTION_CHANGES_REQUIRED: usize = 36;

const ENTROPY_MIN_STEP: f32 = 0.004;

/// Maximum accepted vault settings file size (bytes).
const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

const AAD_WRAP_MASTER_PASSWORD: &[u8] = b"cryptosneaker/v1/config/wrap-master-key/password";
const AAD_WRAP_MASTER_RECOVERY: &[u8] = b"cryptosneaker/v1/config/wrap-master-key/recovery";
const AAD_TOTP_SECRET: &[u8] = b"cryptosneaker/v1/config/totp-secret";

const INFO_PASSWORD_KEK: &[u8] = b"cryptosneaker/v1/config/password-kek";
const INFO_RECOVERY_KEK: &[u8] = b"cryptosneaker/v1/config/recovery-kek";
const INFO_TOTP_KEY: &[u8] = b"cryptosneaker/v1/config/totp-key";
const INFO_SETUP_KDF_SALT: &[u8] = b"cryptosneaker/v1/config/kdf-salt";
const INFO_ENTROPY_SEED: &[u8] = b"cryptosneaker/v1/setup/entropy-seed";

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const QR_QUIET_ZONE_MODULES: usize = 4;

/// Errors produced by authentication, vault settings and entropy operations.
///
/// No variant carries plaintext key material or passwords.
#[derive(Debug)]
pub enum AuthError {
    /// Filesystem I/O error.
    Io(io::Error),
    /// Cryptographic primitive failure.
    Crypto(CryptoError),
    /// Vault settings could not be serialized.
    ConfigEncodingFailed,
    /// Vault settings are malformed or fail a structural check.
    CorruptConfig(&'static str),
    /// Vault settings use a format version this build does not support.
    UnsupportedConfigVersion(u32),
    /// A new password is shorter than [`MIN_PASSWORD_LEN`].
    WeakPassword,
    /// The settings require a key file, but none was supplied.
    KeyfileRequired,
    /// The key file is not a valid 64-byte regular file.
    InvalidKeyfile(&'static str),
    /// The password and/or key file did not unwrap the master key.
    InvalidPasswordOrKeyfile,
    /// The TOTP code is malformed, expired, or does not match.
    InvalidTotpCode,
    /// The recovery code is malformed or does not match.
    InvalidRecoveryCode,
    /// AEAD authentication failed while opening internal settings data.
    AuthenticationFailed,
    /// The entropy collector has not received enough pointer events yet.
    NotEnoughEntropy {
        /// Events collected so far.
        collected: usize,
        /// Events required.
        required: usize,
    },
    /// Enough raw events were collected, but the pointer movement did not
    /// cover enough zones or change direction often enough.
    EntropyNotDiverse,
    /// TOTP configuration was rejected by the TOTP library.
    TotpSetupFailed,
    /// The `otpauth://` URI could not be encoded as a QR code.
    QrEncodingFailed,
    /// Setup was saved before the first TOTP code was confirmed.
    SetupNotConfirmed,
    /// A unique temporary file for atomic settings replacement could not be
    /// created.
    TempFileCreationFailed,
    /// The system clock is earlier than the Unix epoch.
    ClockBeforeUnixEpoch,
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Crypto(error) => write!(formatter, "cryptographic error: {error}"),
            Self::ConfigEncodingFailed => formatter.write_str("failed to encode vault settings"),
            Self::CorruptConfig(reason) => write!(formatter, "invalid vault settings: {reason}"),
            Self::UnsupportedConfigVersion(version) => {
                write!(formatter, "unsupported vault settings version: {version}")
            }
            Self::WeakPassword => write!(
                formatter,
                "new password must contain at least {MIN_PASSWORD_LEN} characters"
            ),
            Self::KeyfileRequired => formatter.write_str("the key file is required to unlock"),
            Self::InvalidKeyfile(reason) => write!(formatter, "invalid key file: {reason}"),
            Self::InvalidPasswordOrKeyfile => formatter.write_str("invalid password or key file"),
            Self::InvalidTotpCode => formatter.write_str("invalid or expired TOTP code"),
            Self::InvalidRecoveryCode => formatter.write_str("invalid recovery code"),
            Self::AuthenticationFailed => formatter.write_str("settings authentication failed"),
            Self::NotEnoughEntropy {
                collected,
                required,
            } => write!(
                formatter,
                "not enough entropy collected: {collected} of {required} events"
            ),
            Self::EntropyNotDiverse => formatter.write_str(
                "entropy movement is not diverse enough: cover more of the box and change direction",
            ),
            Self::TotpSetupFailed => formatter.write_str("could not configure TOTP"),
            Self::QrEncodingFailed => formatter.write_str("could not build the TOTP QR code"),
            Self::SetupNotConfirmed => {
                formatter.write_str("confirm a TOTP code before saving the vault")
            }
            Self::TempFileCreationFailed => {
                formatter.write_str("could not create a temporary settings file")
            }
            Self::ClockBeforeUnixEpoch => {
                formatter.write_str("system clock is earlier than the Unix epoch")
            }
        }
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for AuthError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CryptoError> for AuthError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedBox {
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfData {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryData {
    salt: String,
    wrapped_master_key: SealedBox,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultConfigData {
    version: u32,
    kdf: KdfData,
    keyfile_enabled: bool,
    wrapped_master_key: SealedBox,
    recovery: RecoveryData,
    totp: SealedBox,
}

/// A 64-byte key file (`master.key`) that can be stored on a separate USB
/// drive. Its memory is wiped on drop and its `Debug` output is redacted.
pub struct Keyfile(Zeroizing<[u8; KEYFILE_LEN]>);

impl Keyfile {
    /// Generates a fresh random key file from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Crypto`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, AuthError> {
        let mut bytes = Zeroizing::new([0u8; KEYFILE_LEN]);
        fill_random(&mut bytes[..])?;
        Ok(Self(bytes))
    }

    /// Wraps caller-provided bytes. The caller remains responsible for
    /// wiping the source array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEYFILE_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Reads a key file from disk. The file must be a regular file of exactly
    /// [`KEYFILE_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidKeyfile`] for non-regular files or files of
    /// the wrong size, and [`AuthError::Io`] for read failures.
    pub fn read_from_file(path: &Path) -> Result<Self, AuthError> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(AuthError::InvalidKeyfile("key file is not a regular file"));
        }
        if metadata.len() != KEYFILE_LEN as u64 {
            return Err(AuthError::InvalidKeyfile(
                "key file must be exactly 64 bytes",
            ));
        }

        let mut file = File::open(path)?;
        let mut bytes = Zeroizing::new([0u8; KEYFILE_LEN]);
        file.read_exact(&mut bytes[..]).map_err(|error| {
            if error.kind() == ErrorKind::UnexpectedEof {
                AuthError::InvalidKeyfile("key file changed while reading")
            } else {
                AuthError::Io(error)
            }
        })?;
        Ok(Self(bytes))
    }

    /// Writes the key to a new file. Existing files are never overwritten.
    ///
    /// On a write error, a partially created file is removed on a best-effort
    /// basis.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Io`] if the file already exists or cannot be
    /// written.
    pub fn write_new_file(&self, path: &Path) -> Result<(), AuthError> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;

        let write_result = (|| -> io::Result<()> {
            file.write_all(&self.0[..])?;
            file.flush()?;
            file.sync_all()
        })();
        drop(file);

        if let Err(error) = write_result {
            let _ = fs::remove_file(path);
            return Err(AuthError::Io(error));
        }
        Ok(())
    }

    /// Exposes the raw 64 key-file bytes.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; KEYFILE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Keyfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Keyfile([REDACTED])")
    }
}

/// A 24-character Base32 recovery code (120 bits of entropy).
///
/// The canonical form has no separators. [`RecoveryCode::grouped`] returns a
/// readable copy grouped in blocks of four for display.
pub struct RecoveryCode(Zeroizing<String>);

impl RecoveryCode {
    /// Generates a fresh recovery code from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Crypto`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, AuthError> {
        let mut bytes = Zeroizing::new([0u8; RECOVERY_CODE_BYTES]);
        fill_random(&mut bytes[..])?;
        Ok(Self(Zeroizing::new(encode_base32(&bytes[..]))))
    }

    /// Parses user input, ignoring case, spaces, tabs and hyphens.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidRecoveryCode`] when the normalized input is
    /// not 24 characters from the RFC 4648 Base32 alphabet (`A-Z`, `2-7`).
    pub fn parse(input: &str) -> Result<Self, AuthError> {
        let normalized: String = input
            .chars()
            .filter(|character| !character.is_ascii_whitespace() && *character != '-')
            .map(|character| character.to_ascii_uppercase())
            .collect();

        if normalized.len() != RECOVERY_CODE_CHARS
            || !normalized
                .bytes()
                .all(|byte| BASE32_ALPHABET.contains(&byte))
        {
            return Err(AuthError::InvalidRecoveryCode);
        }

        Ok(Self(Zeroizing::new(normalized)))
    }

    /// Canonical 24-character form without separators.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Human-friendly form grouped in blocks of four: `XXXX-XXXX-...`.
    #[must_use]
    pub fn grouped(&self) -> String {
        let mut grouped = String::with_capacity(RECOVERY_CODE_CHARS + 5);
        for (index, character) in self.0.chars().enumerate() {
            if index > 0 && index % 4 == 0 {
                grouped.push('-');
            }
            grouped.push(character);
        }
        grouped
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode([REDACTED])")
    }
}

fn encode_base32(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(RECOVERY_CODE_CHARS);
    let mut accumulator = 0u128;
    let mut available_bits = 0u32;

    for &byte in bytes {
        accumulator = (accumulator << 8) | u128::from(byte);
        available_bits += 8;
        while available_bits >= 5 {
            available_bits -= 5;
            let index = ((accumulator >> available_bits) & 0x1f) as usize;
            output.push(char::from(BASE32_ALPHABET[index]));
        }
        accumulator &= (1u128 << available_bits) - 1;
    }

    if available_bits > 0 {
        let index = ((accumulator << (5 - available_bits)) & 0x1f) as usize;
        output.push(char::from(BASE32_ALPHABET[index]));
    }
    output
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn decode_hex(input: &str) -> Result<Vec<u8>, AuthError> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(AuthError::CorruptConfig("odd-length hex field"));
    }

    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = nibble(pair[0]).ok_or(AuthError::CorruptConfig("invalid hex field"))?;
        let low = nibble(pair[1]).ok_or(AuthError::CorruptConfig("invalid hex field"))?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn decode_hex_exact<const N: usize>(input: &str) -> Result<[u8; N], AuthError> {
    let bytes = decode_hex(input)?;
    if bytes.len() != N {
        return Err(AuthError::CorruptConfig(
            "hex field has an unexpected length",
        ));
    }
    let mut output = [0u8; N];
    output.copy_from_slice(&bytes);
    Ok(output)
}

fn random_array<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut output = [0u8; N];
    fill_random(&mut output)?;
    Ok(output)
}

fn validate_sealed(
    sealed: &SealedBox,
    plaintext_len: usize,
    error: &'static str,
) -> Result<(), AuthError> {
    decode_hex_exact::<AEAD_NONCE_LEN>(&sealed.nonce)
        .map_err(|_| AuthError::CorruptConfig(error))?;
    let ciphertext = decode_hex(&sealed.ciphertext).map_err(|_| AuthError::CorruptConfig(error))?;
    if ciphertext.len() != plaintext_len + AEAD_TAG_LEN {
        return Err(AuthError::CorruptConfig(error));
    }
    Ok(())
}

impl VaultConfigData {
    fn validate(&self) -> Result<(), AuthError> {
        if self.version != CONFIG_VERSION {
            return Err(AuthError::UnsupportedConfigVersion(self.version));
        }
        KdfParams::new(
            self.kdf.memory_kib,
            self.kdf.iterations,
            self.kdf.parallelism,
        )
        .map_err(|_| AuthError::CorruptConfig("invalid Argon2id parameters"))?;
        decode_hex_exact::<SALT_LEN>(&self.kdf.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid Argon2id salt"))?;
        validate_sealed(
            &self.wrapped_master_key,
            KEY_LEN,
            "invalid wrapped master key",
        )?;
        decode_hex_exact::<SALT_LEN>(&self.recovery.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid recovery salt"))?;
        validate_sealed(
            &self.recovery.wrapped_master_key,
            KEY_LEN,
            "invalid recovery key wrap",
        )?;
        validate_sealed(&self.totp, TOTP_SECRET_LEN, "invalid TOTP secret box")?;
        Ok(())
    }
}

fn new_sealed(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Result<SealedBox, AuthError> {
    let nonce = random_array::<AEAD_NONCE_LEN>()?;
    let ciphertext = seal(key, &nonce, plaintext, aad)?;
    Ok(SealedBox {
        nonce: encode_hex(&nonce),
        ciphertext: encode_hex(&ciphertext),
    })
}

fn open_sealed(
    sealed: &SealedBox,
    key: &SecretKey,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let nonce = decode_hex_exact::<AEAD_NONCE_LEN>(&sealed.nonce)
        .map_err(|_| AuthError::CorruptConfig("invalid sealed nonce"))?;
    let ciphertext = decode_hex(&sealed.ciphertext)
        .map_err(|_| AuthError::CorruptConfig("invalid sealed ciphertext"))?;
    open(key, &nonce, &ciphertext, aad).map_err(|error| match error {
        CryptoError::AuthenticationFailed => AuthError::AuthenticationFailed,
        other => AuthError::Crypto(other),
    })
}

fn seal_master_key(
    wrapping_key: &SecretKey,
    master_key: &MasterKey,
    aad: &[u8],
) -> Result<SealedBox, AuthError> {
    new_sealed(wrapping_key, &master_key.expose_secret()[..], aad)
}

fn unwrap_master_key(
    sealed: &SealedBox,
    wrapping_key: &SecretKey,
    aad: &[u8],
) -> Result<MasterKey, AuthError> {
    let plaintext = open_sealed(sealed, wrapping_key, aad)?;
    if plaintext.len() != KEY_LEN {
        return Err(AuthError::CorruptConfig(
            "wrapped master key has an invalid length",
        ));
    }
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    bytes.copy_from_slice(&plaintext);
    Ok(MasterKey::from_secret(SecretKey::from_zeroizing(bytes)))
}

fn derive_password_kek(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
    keyfile: Option<&Keyfile>,
) -> Result<SecretKey, AuthError> {
    let password_key = derive_password_key(password, salt, params)?;
    let keyfile_salt = keyfile.map(|file| &file.expose_secret()[..]);
    let kek = derive_subkey(&password_key, keyfile_salt, INFO_PASSWORD_KEK)?;
    Ok(kek)
}

fn derive_recovery_kek(code: &str, salt: &[u8; SALT_LEN]) -> Result<SecretKey, AuthError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt.as_slice()), code.as_bytes());
    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(INFO_RECOVERY_KEK, &mut output[..])
        .map_err(|_| AuthError::Crypto(CryptoError::HkdfExpandFailed))?;
    Ok(SecretKey::from_zeroizing(output))
}

fn build_totp(secret: &[u8]) -> Result<Totp, AuthError> {
    if secret.len() != TOTP_SECRET_LEN {
        return Err(AuthError::CorruptConfig("invalid TOTP secret length"));
    }
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_CODE_DIGITS as u8)
        .with_skew(TOTP_SKEW_STEPS)
        .with_step_duration(TOTP_STEP_SECONDS)
        .with_secret(secret.to_vec())
        .with_account_name(TOTP_ACCOUNT)
        .with_issuer(Some(TOTP_ISSUER))
        .build()
        .map_err(|_| AuthError::TotpSetupFailed)
}

fn normalize_totp_code(code: &str) -> Option<String> {
    let cleaned: String = code
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '-')
        .collect();
    if cleaned.len() == TOTP_CODE_DIGITS && cleaned.bytes().all(|byte| byte.is_ascii_digit()) {
        Some(cleaned)
    } else {
        None
    }
}

fn validate_new_password(password: &[u8]) -> Result<(), AuthError> {
    let length =
        std::str::from_utf8(password).map_or_else(|_| password.len(), |text| text.chars().count());
    if length < MIN_PASSWORD_LEN {
        return Err(AuthError::WeakPassword);
    }
    Ok(())
}

/// Current Unix timestamp in seconds (UTC).
///
/// # Errors
///
/// Returns [`AuthError::ClockBeforeUnixEpoch`] if the system clock is set
/// before 1970-01-01.
pub fn current_unix_time() -> Result<u64, AuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AuthError::ClockBeforeUnixEpoch)
}

/// Square QR code matrix (dark modules = `1`), including a four-module quiet
/// zone. The buffers are zeroized on drop and the module data is not printed
/// by `Debug`.
pub struct QrMatrix {
    width: usize,
    modules: Zeroizing<Vec<u8>>,
}

impl QrMatrix {
    /// Number of modules along one side, including the quiet zone.
    #[must_use]
    pub fn width(&self) -> usize {
        self.width
    }

    /// Returns `true` if the module at `(x, y)` is dark. Out-of-range
    /// coordinates return `false`.
    #[must_use]
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        if x >= self.width || y >= self.width {
            return false;
        }
        self.modules
            .get(y * self.width + x)
            .is_some_and(|module| *module != 0)
    }

    /// Row-major module data (`1` = dark, `0` = light), length
    /// `width * width`.
    #[must_use]
    pub fn modules(&self) -> &[u8] {
        &self.modules
    }
}

impl fmt::Debug for QrMatrix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QrMatrix")
            .field("width", &self.width)
            .finish_non_exhaustive()
    }
}

fn build_qr_matrix(data: &str) -> Result<QrMatrix, AuthError> {
    let code = QrCode::new(data.as_bytes()).map_err(|_| AuthError::QrEncodingFailed)?;
    let code_width = code.width();
    let width = code_width + QR_QUIET_ZONE_MODULES * 2;
    let mut modules = Zeroizing::new(vec![0u8; width * width]);

    for y in 0..code_width {
        for x in 0..code_width {
            if code[(x, y)] == Color::Dark {
                modules[(y + QR_QUIET_ZONE_MODULES) * width + (x + QR_QUIET_ZONE_MODULES)] = 1;
            }
        }
    }

    Ok(QrMatrix { width, modules })
}

/// Secrets shown once during TOTP enrollment: the Base32 secret, the
/// `otpauth://` URI and its QR matrix. Strings are wiped on drop.
pub struct TotpProvisioning {
    secret_base32: Zeroizing<String>,
    otpauth_uri: Zeroizing<String>,
    qr: QrMatrix,
}

impl TotpProvisioning {
    /// Base32-encoded shared secret for manual entry.
    #[must_use]
    pub fn secret_base32(&self) -> &str {
        &self.secret_base32
    }

    /// `otpauth://totp/...` provisioning URI.
    #[must_use]
    pub fn otpauth_uri(&self) -> &str {
        &self.otpauth_uri
    }

    /// QR code matrix encoding [`TotpProvisioning::otpauth_uri`].
    #[must_use]
    pub fn qr(&self) -> &QrMatrix {
        &self.qr
    }
}

impl fmt::Debug for TotpProvisioning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpProvisioning")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("qr_width", &self.qr.width())
            .finish()
    }
}

fn build_provisioning(totp: &Totp) -> Result<TotpProvisioning, AuthError> {
    let uri = totp.to_url().map_err(|_| AuthError::TotpSetupFailed)?;
    let secret_base32 = totp.secret().to_base32();
    let qr = build_qr_matrix(&uri)?;
    Ok(TotpProvisioning {
        secret_base32: Zeroizing::new(secret_base32),
        otpauth_uri: Zeroizing::new(uri),
        qr,
    })
}

fn generate_totp_material(
    master_key: &MasterKey,
) -> Result<(Totp, SealedBox, TotpProvisioning), AuthError> {
    let mut secret = Zeroizing::new([0u8; TOTP_SECRET_LEN]);
    fill_random(&mut secret[..])?;

    let totp = build_totp(&secret[..])?;
    let provisioning = build_provisioning(&totp)?;
    let totp_key = master_key.derive_subkey(None, INFO_TOTP_KEY)?;
    let sealed = new_sealed(&totp_key, &secret[..], AAD_TOTP_SECRET)?;
    Ok((totp, sealed, provisioning))
}

/// A master key unlocked from the vault settings. The key is wiped on drop.
pub struct UnlockedVault {
    master_key: MasterKey,
}

impl UnlockedVault {
    fn new(master_key: MasterKey) -> Self {
        Self { master_key }
    }

    /// Borrows the unlocked master key.
    #[must_use]
    pub fn master_key(&self) -> &MasterKey {
        &self.master_key
    }

    /// Consumes the value and returns the master key.
    #[must_use]
    pub fn into_master_key(self) -> MasterKey {
        self.master_key
    }
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UnlockedVault([REDACTED])")
    }
}

/// Loaded vault settings. All secrets inside are encrypted ("wrapped").
pub struct VaultConfig {
    data: VaultConfigData,
}

impl VaultConfig {
    fn from_data(data: VaultConfigData) -> Result<Self, AuthError> {
        data.validate()?;
        Ok(Self { data })
    }

    /// Full path of the vault settings file inside `directory`.
    #[must_use]
    pub fn path_in_dir(directory: &Path) -> PathBuf {
        directory.join(VAULT_CONFIG_FILE)
    }

    /// Returns `true` when a vault settings file exists in `directory`.
    #[must_use]
    pub fn exists_in_dir(directory: &Path) -> bool {
        Self::path_in_dir(directory).is_file()
    }

    /// Loads and structurally validates vault settings from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Io`] for read failures and
    /// [`AuthError::CorruptConfig`] / [`AuthError::UnsupportedConfigVersion`]
    /// for malformed or unsupported files.
    pub fn load(path: &Path) -> Result<Self, AuthError> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(AuthError::CorruptConfig(
                "vault settings path is not a regular file",
            ));
        }
        if metadata.len() > MAX_CONFIG_FILE_BYTES {
            return Err(AuthError::CorruptConfig("vault settings file is too large"));
        }

        let bytes = fs::read(path)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| AuthError::CorruptConfig("vault settings are not valid UTF-8"))?;
        let data: VaultConfigData = serde_json::from_str(text)
            .map_err(|_| AuthError::CorruptConfig("vault settings are not valid JSON"))?;
        Self::from_data(data)
    }

    /// Loads vault settings from `directory/.vault-config.json`.
    ///
    /// # Errors
    ///
    /// See [`VaultConfig::load`].
    pub fn load_from_dir(directory: &Path) -> Result<Self, AuthError> {
        Self::load(&Self::path_in_dir(directory))
    }

    /// Atomically writes the settings to `path`: a temporary file in the same
    /// directory is written, flushed and synced, then renamed over `path`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Io`], [`AuthError::ConfigEncodingFailed`] or
    /// [`AuthError::TempFileCreationFailed`].
    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        let serialized =
            serde_json::to_vec(&self.data).map_err(|_| AuthError::ConfigEncodingFailed)?;
        if serialized.len() as u64 > MAX_CONFIG_FILE_BYTES {
            return Err(AuthError::ConfigEncodingFailed);
        }

        let (temp_path, mut temp_file) = create_config_temp_file(path)?;
        let write_result = (|| -> io::Result<()> {
            temp_file.write_all(&serialized)?;
            temp_file.flush()?;
            temp_file.sync_all()
        })();
        drop(temp_file);

        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(AuthError::Io(error));
        }

        if let Err(error) = fs::rename(&temp_path, path) {
            let _ = fs::remove_file(&temp_path);
            return Err(AuthError::Io(error));
        }
        Ok(())
    }

    /// Saves the settings to `directory/.vault-config.json`.
    ///
    /// # Errors
    ///
    /// See [`VaultConfig::save`].
    pub fn save_to_dir(&self, directory: &Path) -> Result<(), AuthError> {
        self.save(&Self::path_in_dir(directory))
    }

    /// Settings format version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.data.version
    }

    /// Validated Argon2id parameters stored in the settings.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::CorruptConfig`] if the parameters are invalid.
    pub fn kdf_params(&self) -> Result<KdfParams, AuthError> {
        KdfParams::new(
            self.data.kdf.memory_kib,
            self.data.kdf.iterations,
            self.data.kdf.parallelism,
        )
        .map_err(|_| AuthError::CorruptConfig("invalid Argon2id parameters"))
    }

    /// Returns `true` when unlocking requires the 64-byte key file.
    #[must_use]
    pub fn keyfile_enabled(&self) -> bool {
        self.data.keyfile_enabled
    }

    fn password_salt(&self) -> Result<[u8; SALT_LEN], AuthError> {
        decode_hex_exact::<SALT_LEN>(&self.data.kdf.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid Argon2id salt"))
    }

    fn recovery_salt(&self) -> Result<[u8; SALT_LEN], AuthError> {
        decode_hex_exact::<SALT_LEN>(&self.data.recovery.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid recovery salt"))
    }

    fn unwrap_master_with_password(
        &self,
        password: &[u8],
        keyfile: Option<&Keyfile>,
    ) -> Result<MasterKey, AuthError> {
        if self.data.keyfile_enabled && keyfile.is_none() {
            return Err(AuthError::KeyfileRequired);
        }

        let effective_keyfile = if self.data.keyfile_enabled {
            keyfile
        } else {
            None
        };
        let salt = self.password_salt()?;
        let params = self.kdf_params()?;
        let kek = derive_password_kek(password, &salt, params, effective_keyfile)?;

        match unwrap_master_key(
            &self.data.wrapped_master_key,
            &kek,
            AAD_WRAP_MASTER_PASSWORD,
        ) {
            Err(AuthError::AuthenticationFailed) => Err(AuthError::InvalidPasswordOrKeyfile),
            other => other,
        }
    }

    fn totp_for_master(&self, master_key: &MasterKey) -> Result<Totp, AuthError> {
        let totp_key = master_key.derive_subkey(None, INFO_TOTP_KEY)?;
        let secret =
            open_sealed(&self.data.totp, &totp_key, AAD_TOTP_SECRET).map_err(
                |error| match error {
                    AuthError::AuthenticationFailed => {
                        AuthError::CorruptConfig("TOTP secret failed authentication")
                    }
                    other => other,
                },
            )?;
        build_totp(&secret[..])
    }

    /// Unlocks the vault with the master password, optional key file and a
    /// TOTP code checked against the current system time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::KeyfileRequired`],
    /// [`AuthError::InvalidPasswordOrKeyfile`], [`AuthError::InvalidTotpCode`],
    /// [`AuthError::ClockBeforeUnixEpoch`] or configuration errors.
    pub fn unlock(
        &self,
        password: &[u8],
        keyfile: Option<&Keyfile>,
        totp_code: &str,
    ) -> Result<UnlockedVault, AuthError> {
        self.unlock_with_time(password, keyfile, totp_code, current_unix_time()?)
    }

    /// Like [`VaultConfig::unlock`], but verifies the TOTP code against the
    /// supplied Unix timestamp in seconds. Intended for deterministic tests.
    ///
    /// # Errors
    ///
    /// See [`VaultConfig::unlock`].
    pub fn unlock_with_time(
        &self,
        password: &[u8],
        keyfile: Option<&Keyfile>,
        totp_code: &str,
        unix_time: u64,
    ) -> Result<UnlockedVault, AuthError> {
        let master_key = self.unwrap_master_with_password(password, keyfile)?;
        let totp = self.totp_for_master(&master_key)?;
        let normalized = normalize_totp_code(totp_code).ok_or(AuthError::InvalidTotpCode)?;
        if totp.check(&normalized, unix_time).is_none() {
            return Err(AuthError::InvalidTotpCode);
        }
        Ok(UnlockedVault::new(master_key))
    }

    /// Recovers the master key using a 24-character recovery code, bypassing
    /// the password, key file and TOTP.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidRecoveryCode`] for a malformed or incorrect
    /// code, or configuration errors.
    pub fn recover_master_key(&self, recovery_code: &str) -> Result<MasterKey, AuthError> {
        let code = RecoveryCode::parse(recovery_code)?;
        let salt = self.recovery_salt()?;
        let kek = derive_recovery_kek(code.as_str(), &salt)?;

        match unwrap_master_key(
            &self.data.recovery.wrapped_master_key,
            &kek,
            AAD_WRAP_MASTER_RECOVERY,
        ) {
            Err(AuthError::AuthenticationFailed) => Err(AuthError::InvalidRecoveryCode),
            other => other,
        }
    }

    /// Changes the master password (and optionally the key file) without
    /// touching encrypted files, TOTP enrollment or the existing recovery
    /// code. A fresh Argon2id salt is generated.
    ///
    /// The current credentials must be supplied; this method does not verify
    /// a TOTP code.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::WeakPassword`],
    /// [`AuthError::InvalidPasswordOrKeyfile`], [`AuthError::KeyfileRequired`]
    /// or configuration/crypto errors.
    pub fn change_password(
        &self,
        current_password: &[u8],
        current_keyfile: Option<&Keyfile>,
        new_password: &[u8],
        new_keyfile: Option<&Keyfile>,
    ) -> Result<Self, AuthError> {
        validate_new_password(new_password)?;
        let master_key = self.unwrap_master_with_password(current_password, current_keyfile)?;
        let params = self.kdf_params()?;
        let new_salt = random_array::<SALT_LEN>()?;
        let kek = derive_password_kek(new_password, &new_salt, params, new_keyfile)?;
        let wrapped_master_key = seal_master_key(&kek, &master_key, AAD_WRAP_MASTER_PASSWORD)?;

        let mut data = self.data.clone();
        data.kdf = KdfData {
            memory_kib: params.memory_kib(),
            iterations: params.iterations(),
            parallelism: params.parallelism(),
            salt: encode_hex(&new_salt),
        };
        data.keyfile_enabled = new_keyfile.is_some();
        data.wrapped_master_key = wrapped_master_key;
        Self::from_data(data)
    }
}

impl fmt::Debug for VaultConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultConfig")
            .field("version", &self.data.version)
            .field("keyfile_enabled", &self.data.keyfile_enabled)
            .finish_non_exhaustive()
    }
}

fn create_config_temp_file(path: &Path) -> Result<(PathBuf, File), AuthError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    const HEX: &[u8; 16] = b"0123456789abcdef";
    for _ in 0..16 {
        let mut random = [0u8; 8];
        fill_random(&mut random)?;
        let mut name = String::from(".cryptosneaker-config-");
        for byte in random {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        name.push_str(".tmp");

        let temp_path = parent.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(AuthError::Io(error)),
        }
    }
    Err(AuthError::TempFileCreationFailed)
}

fn build_setup_from_master(
    master_key: MasterKey,
    password: &[u8],
    keyfile: Option<&Keyfile>,
    params: KdfParams,
    kdf_salt: [u8; SALT_LEN],
) -> Result<VaultSetup, AuthError> {
    validate_new_password(password)?;

    let kek = derive_password_kek(password, &kdf_salt, params, keyfile)?;
    let wrapped_master_key = seal_master_key(&kek, &master_key, AAD_WRAP_MASTER_PASSWORD)?;

    let recovery_code = RecoveryCode::generate()?;
    let recovery_salt = random_array::<SALT_LEN>()?;
    let recovery_kek = derive_recovery_kek(recovery_code.as_str(), &recovery_salt)?;
    let wrapped_recovery = seal_master_key(&recovery_kek, &master_key, AAD_WRAP_MASTER_RECOVERY)?;

    let (totp, totp_sealed, provisioning) = generate_totp_material(&master_key)?;

    let data = VaultConfigData {
        version: CONFIG_VERSION,
        kdf: KdfData {
            memory_kib: params.memory_kib(),
            iterations: params.iterations(),
            parallelism: params.parallelism(),
            salt: encode_hex(&kdf_salt),
        },
        keyfile_enabled: keyfile.is_some(),
        wrapped_master_key,
        recovery: RecoveryData {
            salt: encode_hex(&recovery_salt),
            wrapped_master_key: wrapped_recovery,
        },
        totp: totp_sealed,
    };
    let config = VaultConfig::from_data(data)?;

    Ok(VaultSetup {
        config,
        totp,
        provisioning,
        recovery_code,
        confirmed: false,
    })
}

/// An in-progress vault setup. It holds the TOTP secret and recovery code in
/// memory until the user confirms the first TOTP code and the settings are
/// saved. The master key is dropped (and wiped) as soon as the setup is
/// prepared, because confirmation only needs the freshly generated TOTP
/// enrollment.
pub struct VaultSetup {
    config: VaultConfig,
    totp: Totp,
    provisioning: TotpProvisioning,
    recovery_code: RecoveryCode,
    confirmed: bool,
}

impl VaultSetup {
    /// Starts a new vault: generates a random master key, wraps it under the
    /// password (+ optional key file) and under a new recovery code, and
    /// creates a fresh TOTP secret.
    ///
    /// `entropy_seed` is the output of [`EntropyCollector::derive_seed`]. It
    /// is mixed with a random value to derive the Argon2id salt.
    ///
    /// The settings are not written to disk until [`VaultSetup::confirm_totp`]
    /// succeeds and [`VaultSetup::save`] is called.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::WeakPassword`] or crypto/configuration errors.
    pub fn new(
        password: &[u8],
        params: KdfParams,
        keyfile: Option<&Keyfile>,
        entropy_seed: &SecretKey,
    ) -> Result<Self, AuthError> {
        validate_new_password(password)?;

        let os_random = random_array::<SALT_LEN>()?;
        let mixed_salt = derive_subkey(entropy_seed, Some(&os_random), INFO_SETUP_KDF_SALT)?;
        let mut kdf_salt = [0u8; SALT_LEN];
        kdf_salt.copy_from_slice(&mixed_salt.expose_secret()[..SALT_LEN]);

        let master_key = MasterKey::generate()?;
        build_setup_from_master(master_key, password, keyfile, params, kdf_salt)
    }

    /// Verifies a TOTP code against a supplied Unix timestamp, marking the
    /// setup as confirmed on success.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidTotpCode`] for a malformed or wrong code.
    pub fn confirm_totp(&mut self, code: &str, unix_time: u64) -> Result<(), AuthError> {
        let normalized = normalize_totp_code(code).ok_or(AuthError::InvalidTotpCode)?;
        if self.totp.check(&normalized, unix_time).is_some() {
            self.confirmed = true;
            Ok(())
        } else {
            Err(AuthError::InvalidTotpCode)
        }
    }

    /// Verifies a TOTP code against the current system time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidTotpCode`] or
    /// [`AuthError::ClockBeforeUnixEpoch`].
    pub fn confirm_totp_now(&mut self, code: &str) -> Result<(), AuthError> {
        self.confirm_totp(code, current_unix_time()?)
    }

    /// Returns `true` once a TOTP code has been confirmed.
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// The generated settings (not yet saved unless [`VaultSetup::save`] was
    /// called).
    #[must_use]
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// TOTP enrollment data to show in the setup wizard.
    #[must_use]
    pub fn provisioning(&self) -> &TotpProvisioning {
        &self.provisioning
    }

    /// The new 24-character recovery code to show once to the user.
    #[must_use]
    pub fn recovery_code(&self) -> &RecoveryCode {
        &self.recovery_code
    }

    /// Saves the settings after the first TOTP code has been confirmed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SetupNotConfirmed`] if no code was confirmed, or
    /// errors from [`VaultConfig::save`].
    pub fn save(self, path: &Path) -> Result<(), AuthError> {
        if !self.confirmed {
            return Err(AuthError::SetupNotConfirmed);
        }
        self.config.save(path)
    }

    /// Saves the settings into `directory/.vault-config.json` after TOTP
    /// confirmation.
    ///
    /// # Errors
    ///
    /// See [`VaultSetup::save`].
    pub fn save_to_dir(self, directory: &Path) -> Result<(), AuthError> {
        if !self.confirmed {
            return Err(AuthError::SetupNotConfirmed);
        }
        self.config.save_to_dir(directory)
    }

    /// Starts a recovery reset: the recovery code unwraps the existing master
    /// key, then a new password wrap, a new TOTP secret and a new recovery
    /// code are generated. Existing `.vault` files stay readable because the
    /// master key itself does not change.
    ///
    /// The returned setup must be confirmed with the new TOTP code and saved
    /// over the old settings. Until then the old settings remain in force.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::WeakPassword`],
    /// [`AuthError::InvalidRecoveryCode`] or configuration/crypto errors.
    pub fn reset_with_recovery(
        config: &VaultConfig,
        recovery_code: &str,
        new_password: &[u8],
        new_keyfile: Option<&Keyfile>,
    ) -> Result<Self, AuthError> {
        validate_new_password(new_password)?;
        let master_key = config.recover_master_key(recovery_code)?;
        let params = config.kdf_params()?;
        let kdf_salt = random_array::<SALT_LEN>()?;
        build_setup_from_master(master_key, new_password, new_keyfile, params, kdf_salt)
    }
}

impl fmt::Debug for VaultSetup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultSetup")
            .field("confirmed", &self.confirmed)
            .field("config", &self.config)
            .field("provisioning", &self.provisioning)
            .field("recovery_code", &self.recovery_code)
            .finish_non_exhaustive()
    }
}

/// Collects pointer movements for the setup wizard and mixes them with the OS
/// CSPRNG.
///
/// Coordinates passed to [`EntropyCollector::add_event`] are normalized to
/// `0.0..=1.0` relative to the collection canvas. Each movement event
/// contributes its coordinates and a 128-bit nanosecond timestamp to SHA-256.
/// Completion requires three conditions at once:
///
/// * at least [`ENTROPY_EVENTS_REQUIRED`] movement events;
/// * visits to at least [`ENTROPY_ZONES_REQUIRED`] of the 12 equal grid zones
///   ([`ENTROPY_ZONE_COLUMNS`] × [`ENTROPY_ZONE_ROWS`]);
/// * at least [`ENTROPY_DIRECTION_CHANGES_REQUIRED`] direction reversals
///   (successive movement vectors with a negative dot product).
///
/// Progress is a weighted score: 50% events, 30% zone coverage, 20% direction
/// reversals. Wiggling the mouse in one corner therefore stalls well below
/// 100%.
pub struct EntropyCollector {
    hasher: Sha256,
    events: usize,
    visited_zones: u16,
    direction_changes: usize,
    last_point: Option<(f32, f32)>,
    last_direction: Option<(f32, f32)>,
}

impl Default for EntropyCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl EntropyCollector {
    /// Creates an empty collector.
    #[must_use]
    pub fn new() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"cryptosneaker/v1/setup/pointer-entropy");
        Self {
            hasher,
            events: 0,
            visited_zones: 0,
            direction_changes: 0,
            last_point: None,
            last_direction: None,
        }
    }

    /// Adds one pointer event with normalized canvas coordinates in
    /// `0.0..=1.0` and a monotonic nanosecond timestamp.
    pub fn add_event(&mut self, x: f32, y: f32, timestamp_nanos: u128) {
        self.hasher.update(x.to_bits().to_le_bytes());
        self.hasher.update(y.to_bits().to_le_bytes());
        self.hasher.update(timestamp_nanos.to_le_bytes());

        if !x.is_finite() || !y.is_finite() {
            return;
        }

        if let Some((last_x, last_y)) = self.last_point {
            let dx = x - last_x;
            let dy = y - last_y;
            if dx * dx + dy * dy < ENTROPY_MIN_STEP * ENTROPY_MIN_STEP {
                return;
            }
            if let Some((last_dx, last_dy)) = self.last_direction {
                if last_dx * dx + last_dy * dy < 0.0 {
                    self.direction_changes = self.direction_changes.saturating_add(1);
                }
            }
            self.last_direction = Some((dx, dy));
        }

        let column = ((x.clamp(0.0, 0.999_999) * ENTROPY_ZONE_COLUMNS as f32) as usize)
            .min(ENTROPY_ZONE_COLUMNS - 1);
        let row = ((y.clamp(0.0, 0.999_999) * ENTROPY_ZONE_ROWS as f32) as usize)
            .min(ENTROPY_ZONE_ROWS - 1);
        let zone = row * ENTROPY_ZONE_COLUMNS + column;
        self.visited_zones |= 1u16 << zone;

        self.last_point = Some((x, y));
        self.events = self.events.saturating_add(1);
    }

    /// Number of movement events counted so far.
    #[must_use]
    pub fn events(&self) -> usize {
        self.events
    }

    /// Number of grid zones visited so far.
    #[must_use]
    pub fn zones_visited(&self) -> usize {
        self.visited_zones.count_ones() as usize
    }

    /// Number of direction reversals detected so far.
    #[must_use]
    pub fn direction_changes(&self) -> usize {
        self.direction_changes
    }

    /// Number of events required before a seed can be derived.
    #[must_use]
    pub const fn required_events(&self) -> usize {
        ENTROPY_EVENTS_REQUIRED
    }

    /// Number of grid zones required.
    #[must_use]
    pub const fn required_zones(&self) -> usize {
        ENTROPY_ZONES_REQUIRED
    }

    /// Number of direction reversals required.
    #[must_use]
    pub const fn required_direction_changes(&self) -> usize {
        ENTROPY_DIRECTION_CHANGES_REQUIRED
    }

    /// Weighted completion fraction in `0.0..=1.0` (events, zones, turns).
    #[must_use]
    pub fn progress(&self) -> f32 {
        if self.is_ready() {
            return 1.0;
        }
        let events_score = (self.events as f32 / ENTROPY_EVENTS_REQUIRED as f32).min(1.0);
        let zones_score = (self.zones_visited() as f32 / ENTROPY_ZONES_REQUIRED as f32).min(1.0);
        let turns_score =
            (self.direction_changes as f32 / ENTROPY_DIRECTION_CHANGES_REQUIRED as f32).min(1.0);
        (0.5 * events_score + 0.3 * zones_score + 0.2 * turns_score).min(0.999)
    }

    /// Completion percentage in `0..=100`.
    #[must_use]
    pub fn progress_percent(&self) -> u32 {
        (self.progress() * 100.0).round() as u32
    }

    /// Returns `true` once events, zone coverage and direction changes all
    /// meet their minimums.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.events >= ENTROPY_EVENTS_REQUIRED
            && self.zones_visited() >= ENTROPY_ZONES_REQUIRED
            && self.direction_changes >= ENTROPY_DIRECTION_CHANGES_REQUIRED
    }

    /// Finalizes the collected events and mixes them with the OS CSPRNG into a
    /// 256-bit setup seed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::NotEnoughEntropy`] if fewer than
    /// [`ENTROPY_EVENTS_REQUIRED`] movement events were collected,
    /// [`AuthError::EntropyNotDiverse`] if the movement did not cover enough
    /// zones or change direction often enough, or a crypto error if the OS
    /// CSPRNG or HKDF fails.
    pub fn derive_seed(self) -> Result<SecretKey, AuthError> {
        if self.events < ENTROPY_EVENTS_REQUIRED {
            return Err(AuthError::NotEnoughEntropy {
                collected: self.events,
                required: ENTROPY_EVENTS_REQUIRED,
            });
        }
        if !self.is_ready() {
            return Err(AuthError::EntropyNotDiverse);
        }

        let user_digest: [u8; 32] = self.hasher.finalize().into();
        let os_random = Zeroizing::new(random_array::<32>()?);
        mix_entropy(&user_digest, self.events, &os_random)
    }
}

fn mix_entropy(
    user_digest: &[u8; 32],
    event_count: usize,
    os_random: &[u8; 32],
) -> Result<SecretKey, AuthError> {
    let mut input = Zeroizing::new([0u8; 32 + 8]);
    input[..32].copy_from_slice(user_digest);
    input[32..].copy_from_slice(&(event_count as u64).to_be_bytes());

    let hkdf = Hkdf::<Sha256>::new(Some(os_random.as_slice()), &input[..]);
    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(INFO_ENTROPY_SEED, &mut output[..])
        .map_err(|_| AuthError::Crypto(CryptoError::HkdfExpandFailed))?;
    Ok(SecretKey::from_zeroizing(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_encoding_matches_rfc_4648_bit_patterns() {
        assert_eq!(encode_base32(&[0u8; 15]), "A".repeat(24));
        assert_eq!(encode_base32(&[0xffu8; 15]), "7".repeat(24));

        // 0x00 0x01 -> 00000 00000 00001 00 -> "AAAQ" (unpadded)
        assert_eq!(encode_base32(&[0x00, 0x01]), "AAAQ");
        // 0x01 0x00 -> 00000 00100 00000 00 -> "AEAA" (unpadded)
        assert_eq!(encode_base32(&[0x01, 0x00]), "AEAA");
    }

    #[test]
    fn recovery_code_parses_grouped_lowercase_input() {
        let code = RecoveryCode::generate().unwrap();
        assert_eq!(code.as_str().len(), RECOVERY_CODE_CHARS);
        assert_eq!(code.grouped().len(), RECOVERY_CODE_CHARS + 5);

        let typed = format!("  {}  ", code.grouped().to_ascii_lowercase());
        let parsed = RecoveryCode::parse(&typed).unwrap();
        assert_eq!(parsed.as_str(), code.as_str());
        assert_eq!(format!("{code:?}"), "RecoveryCode([REDACTED])");

        for invalid in [
            "",
            "short",
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAA0",
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA",
        ] {
            assert!(matches!(
                RecoveryCode::parse(invalid),
                Err(AuthError::InvalidRecoveryCode)
            ));
        }
    }

    #[test]
    fn hex_helpers_roundtrip_and_reject_invalid_input() {
        let bytes = [0x00u8, 0x0f, 0x10, 0xff, 0xa5];
        let encoded = encode_hex(&bytes);
        assert_eq!(encoded, "000f10ffa5");
        assert_eq!(decode_hex(&encoded).unwrap(), bytes);
        assert!(matches!(decode_hex("0"), Err(AuthError::CorruptConfig(_))));
        assert!(matches!(decode_hex("zz"), Err(AuthError::CorruptConfig(_))));
        assert!(matches!(
            decode_hex_exact::<4>(&encoded),
            Err(AuthError::CorruptConfig(_))
        ));
    }

    #[test]
    fn entropy_mixing_is_deterministic_and_domain_separated() {
        let user = [0x11u8; 32];
        let os_random = [0x22u8; 32];
        let first = mix_entropy(&user, 256, &os_random).unwrap();
        let second = mix_entropy(&user, 256, &os_random).unwrap();
        assert_eq!(first.expose_secret(), second.expose_secret());

        let other_os = mix_entropy(&user, 256, &[0x23u8; 32]).unwrap();
        assert_ne!(first.expose_secret(), other_os.expose_secret());

        let other_events = mix_entropy(&user, 257, &os_random).unwrap();
        assert_ne!(first.expose_secret(), other_events.expose_secret());

        let other_user = mix_entropy(&[0x12u8; 32], 256, &os_random).unwrap();
        assert_ne!(first.expose_secret(), other_user.expose_secret());
    }

    #[test]
    fn totp_code_normalization_accepts_spaces_and_hyphens() {
        assert_eq!(normalize_totp_code("123456").as_deref(), Some("123456"));
        assert_eq!(normalize_totp_code(" 123-456 ").as_deref(), Some("123456"));
        assert_eq!(normalize_totp_code("12345"), None);
        assert_eq!(normalize_totp_code("12345a"), None);
        assert_eq!(normalize_totp_code("1234567"), None);
    }
}
