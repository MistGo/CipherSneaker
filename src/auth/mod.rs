//! Vault settings, envelope keys, optional two-factor authentication, recovery
//! codes and failed-attempt throttling.
//!
//! # Key model
//!
//! CipherSneaker does not use the password directly as the file-encryption key.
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

mod config;
mod password;
mod throttle;
mod totp;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{fill_random, CryptoError, MasterKey};

pub use config::{TotpEnrollment, VaultConfig, VaultSetup};
pub use password::{Keyfile, RecoveryCode};
pub use throttle::{attempt_delay_secs, AttemptState};
pub use totp::{QrMatrix, TotpProvisioning};

/// Default file name of the vault settings inside the vault directory.
pub const VAULT_CONFIG_FILE: &str = ".vault-config.json";

/// Default file name of the runtime attempt state inside the vault directory.
pub const VAULT_STATE_FILE: &str = ".vault-state.json";

/// Maximum accepted attempt state file size (bytes).
const MAX_STATE_FILE_BYTES: u64 = 4 * 1024;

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
pub const TOTP_ISSUER: &str = "CipherSneaker";

/// TOTP account name shown by authenticator applications.
pub const TOTP_ACCOUNT: &str = "vault";

/// Minimum master-password length for a new password: 12 characters for
/// valid UTF-8 input, or 12 bytes for arbitrary binary input.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Maximum accepted vault settings file size (bytes).
const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

const AAD_WRAP_MASTER_PASSWORD: &[u8] = b"ciphersneaker/v1/config/wrap-master-key/password";
const AAD_WRAP_MASTER_RECOVERY: &[u8] = b"ciphersneaker/v1/config/wrap-master-key/recovery";
const AAD_TOTP_SECRET: &[u8] = b"ciphersneaker/v1/config/totp-secret";

/// Failed unlock/recovery attempts that are allowed without any delay.
pub const FREE_FAILED_ATTEMPTS: u32 = 4;
/// Maximum delay between attempts, in seconds.
pub const MAX_ATTEMPT_DELAY_SECS: u64 = 3_600;

const INFO_PASSWORD_KEK: &[u8] = b"ciphersneaker/v1/config/password-kek";
const INFO_RECOVERY_KEK: &[u8] = b"ciphersneaker/v1/config/recovery-kek";
const INFO_TOTP_KEY: &[u8] = b"ciphersneaker/v1/config/totp-key";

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
    /// TOTP two-factor authentication is disabled for this vault.
    TotpDisabled,
    /// TOTP two-factor authentication is already enabled for this vault.
    TotpAlreadyEnabled,
    /// The recovery code is malformed or does not match.
    InvalidRecoveryCode,
    /// Too many failed attempts: the vault is temporarily locked.
    TooManyAttempts {
        /// Seconds left until the next attempt is allowed.
        retry_after_secs: u64,
    },
    /// AEAD authentication failed while opening internal settings data.
    AuthenticationFailed,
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
            Self::TotpDisabled => formatter.write_str("TOTP two-factor authentication is disabled"),
            Self::TotpAlreadyEnabled => {
                formatter.write_str("TOTP two-factor authentication is already enabled")
            }
            Self::InvalidRecoveryCode => formatter.write_str("invalid recovery code"),
            Self::TooManyAttempts { retry_after_secs } => write!(
                formatter,
                "too many failed attempts; try again in {retry_after_secs} seconds"
            ),
            Self::AuthenticationFailed => formatter.write_str("settings authentication failed"),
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

fn create_atomic_temp_file(path: &Path, prefix: &str) -> Result<(PathBuf, File), AuthError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    const HEX: &[u8; 16] = b"0123456789abcdef";
    for _ in 0..16 {
        let mut random = [0u8; 8];
        fill_random(&mut random)?;
        let mut name = prefix.to_owned();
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

fn atomic_write(path: &Path, bytes: &[u8], temp_prefix: &str) -> Result<(), AuthError> {
    let (temp_path, mut temp_file) = create_atomic_temp_file(path, temp_prefix)?;
    let write_result = (|| -> io::Result<()> {
        temp_file.write_all(bytes)?;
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
