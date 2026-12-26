//! Cryptographic building blocks for CipherSneaker.
//!
//! Established RustCrypto primitives are used throughout this module:
//!
//! * Argon2id (RFC 9106) for password stretching;
//! * HKDF-SHA256 (RFC 5869) for domain-separated key derivation;
//! * XChaCha20-Poly1305, AES-256-GCM and Kuznyechik-MGM for authenticated encryption of
//!   per-file headers, blocks and footers;
//! * XChaCha20-Poly1305 for small secrets and non-file-container ciphertexts.
//!
//! Key buffers are wiped on drop. On Windows they are preferably pinned with
//! `VirtualLock` so the key is not written to the pagefile; if Windows rejects
//! the lock (for example because of the working-set quota), a zeroizing
//! fallback is used.

#![forbid(unsafe_code)]

use std::fmt;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use kuznyechik::Kuznyechik;
use mgm::aead::{
    generic_array::GenericArray as MgmArray, AeadInPlace as MgmAeadInPlace, NewAead as MgmNewAead,
};
use mgm::Mgm;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::protected::{ProtectedBuffer, ProtectedError};

/// Length of every symmetric key produced by this module, in bytes.
pub const KEY_LEN: usize = 32;

/// Length of Argon2 and per-file HKDF salts, in bytes.
pub const SALT_LEN: usize = 16;

/// Length of an XChaCha20-Poly1305 nonce, in bytes.
pub const AEAD_NONCE_LEN: usize = 24;

/// Length of an AES-256-GCM nonce, in bytes.
pub const AES_GCM_NONCE_LEN: usize = 12;

/// Length of a Kuznyechik-MGM nonce, in bytes.
pub const KUZNYECHIK_MGM_NONCE_LEN: usize = 16;

/// Length of a Poly1305 authentication tag, in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Default Argon2id memory cost: 64 MiB (RFC 9106, second recommended option).
pub const DEFAULT_KDF_MEMORY_KIB: u32 = 64 * 1024;

/// Default Argon2id time cost (iterations).
pub const DEFAULT_KDF_ITERATIONS: u32 = 3;

/// Default Argon2id parallelism (lanes).
pub const DEFAULT_KDF_PARALLELISM: u32 = 4;

/// Upper bound for the Argon2id memory cost accepted from a configuration:
/// 1 GiB. Prevents a tampered configuration from exhausting all system RAM.
pub const MAX_KDF_MEMORY_KIB: u32 = 1024 * 1024;

/// Upper bound for Argon2id iterations accepted from a configuration.
pub const MAX_KDF_ITERATIONS: u32 = 16;

/// Upper bound for Argon2id parallelism accepted from a configuration.
pub const MAX_KDF_PARALLELISM: u32 = 16;

/// HKDF `info` label for the per-file encrypted-header key.
pub const HKDF_INFO_FILE_HEADER_KEY: &[u8] = b"ciphersneaker/v1/file/header-key";

/// HKDF `info` label for the per-file block body key.
pub const HKDF_INFO_FILE_BODY_KEY: &[u8] = b"ciphersneaker/v1/file/block-key";

/// HKDF `info` label for the per-file footer key.
pub const HKDF_INFO_FILE_FOOTER_KEY: &[u8] = b"ciphersneaker/v1/file/footer-key";

/// Errors produced by cryptographic primitives.
///
/// Variants deliberately contain no secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The operating system CSPRNG failed.
    RandomFailure(String),
    /// KDF parameters violate the supported safety bounds.
    InvalidKdfParams(&'static str),
    /// Argon2id rejected the input or failed internally.
    KdfFailed,
    /// HKDF-Expand failed (invalid output length).
    HkdfExpandFailed,
    /// Memory allocation failed while preparing a cryptographic buffer.
    AllocationFailed,
    /// AEAD encryption failed.
    EncryptionFailed,
    /// AEAD authentication failed: wrong key, wrong nonce, wrong AAD or
    /// modified ciphertext.
    AuthenticationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomFailure(reason) => {
                write!(formatter, "OS random number generator failed: {reason}")
            }
            Self::InvalidKdfParams(reason) => write!(formatter, "invalid KDF parameters: {reason}"),
            Self::KdfFailed => formatter.write_str("Argon2id key derivation failed"),
            Self::HkdfExpandFailed => formatter.write_str("HKDF key expansion failed"),
            Self::AllocationFailed => {
                formatter.write_str("memory allocation failed for a cryptographic buffer")
            }
            Self::EncryptionFailed => formatter.write_str("AEAD encryption failed"),
            Self::AuthenticationFailed => formatter.write_str("AEAD authentication failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<ProtectedError> for CryptoError {
    fn from(_: ProtectedError) -> Self {
        Self::AllocationFailed
    }
}

/// Validated Argon2id parameters.
///
/// Use [`KdfParams::default`] for production. The constructor exists so that
/// parameters loaded from a configuration file are checked before being
/// passed to Argon2, and so tests can use a deliberately cheap profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl KdfParams {
    /// RFC 9106 second recommended option: 64 MiB, 3 passes, 4 lanes.
    pub const RECOMMENDED: Self = Self {
        memory_kib: DEFAULT_KDF_MEMORY_KIB,
        iterations: DEFAULT_KDF_ITERATIONS,
        parallelism: DEFAULT_KDF_PARALLELISM,
    };

    /// Creates validated Argon2id parameters.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKdfParams`] when parallelism is outside
    /// `1..=16`, memory is outside `8 * parallelism ..= 1 GiB`, or iterations
    /// are outside `1..=16`.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, CryptoError> {
        if !(1..=MAX_KDF_PARALLELISM).contains(&parallelism) {
            return Err(CryptoError::InvalidKdfParams(
                "parallelism must be in 1..=16",
            ));
        }
        let minimum_memory = parallelism * 8;
        if memory_kib < minimum_memory || memory_kib > MAX_KDF_MEMORY_KIB {
            return Err(CryptoError::InvalidKdfParams(
                "memory cost must be between 8 * parallelism KiB and 1 GiB",
            ));
        }
        if !(1..=MAX_KDF_ITERATIONS).contains(&iterations) {
            return Err(CryptoError::InvalidKdfParams(
                "iterations must be in 1..=16",
            ));
        }
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    /// Number of passes.
    #[must_use]
    pub const fn iterations(self) -> u32 {
        self.iterations
    }

    /// Number of lanes.
    #[must_use]
    pub const fn parallelism(self) -> u32 {
        self.parallelism
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::RECOMMENDED
    }
}

enum SecretStorage {
    #[cfg(windows)]
    Locked(crate::win_security::LockedBuffer),
    Zeroizing(Zeroizing<[u8; KEY_LEN]>),
}

/// A 256-bit symmetric key whose memory is wiped on drop and whose `Debug`
/// output is redacted. On Windows the key is pinned with `VirtualLock` when
/// the process working-set quota permits it.
pub struct SecretKey(SecretStorage);

impl SecretKey {
    /// Generates a fresh key from the operating system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::RandomFailure`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        fill_random(&mut bytes[..])?;
        Ok(Self::from_zeroizing(bytes))
    }

    /// Wraps an existing zeroizing key buffer without copying it.
    #[must_use]
    pub fn from_zeroizing(bytes: Zeroizing<[u8; KEY_LEN]>) -> Self {
        #[cfg(windows)]
        if let Ok(mut locked) = crate::win_security::LockedBuffer::new(KEY_LEN) {
            locked.as_mut_slice().copy_from_slice(&bytes[..]);
            return Self(SecretStorage::Locked(locked));
        }
        Self(SecretStorage::Zeroizing(bytes))
    }

    /// Copies caller-provided bytes into a zeroizing key.
    ///
    /// Prefer [`SecretKey::generate`] or [`SecretKey::from_zeroizing`]; the
    /// caller remains responsible for wiping the source array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self::from_zeroizing(Zeroizing::new(bytes))
    }

    /// Exposes the raw key bytes.
    ///
    /// Callers must not copy, format or persist the returned slice.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; KEY_LEN] {
        match &self.0 {
            #[cfg(windows)]
            SecretStorage::Locked(buffer) => buffer
                .as_array()
                .expect("SecretKey's locked buffer is always KEY_LEN bytes"),
            SecretStorage::Zeroizing(bytes) => bytes,
        }
    }

    /// Returns whether the key bytes are currently pinned against paging.
    ///
    /// This is always `false` on non-Windows targets and may be `false` on
    /// Windows when the system refuses `VirtualLock`; the fallback is still
    /// zeroized on drop.
    #[must_use]
    pub fn is_memory_locked(&self) -> bool {
        #[cfg(windows)]
        {
            matches!(&self.0, SecretStorage::Locked(_))
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretKey([REDACTED])")
    }
}

/// The vault master key.
///
/// Under the envelope scheme this key is generated randomly during vault
/// setup and later unwrapped with the password-derived key. Per-file keys are
/// derived from it with HKDF-SHA256.
pub struct MasterKey(SecretKey);

impl MasterKey {
    /// Generates a fresh random master key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::RandomFailure`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(SecretKey::generate()?))
    }

    /// Wraps an already unwrapped key.
    #[must_use]
    pub fn from_secret(secret: SecretKey) -> Self {
        Self(secret)
    }

    /// Copies caller-provided bytes into a master key.
    ///
    /// Prefer [`MasterKey::generate`] or [`MasterKey::from_secret`]; the
    /// caller remains responsible for wiping the source array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(SecretKey::from_bytes(bytes))
    }

    /// Exposes the raw master key bytes.
    ///
    /// Callers must not copy, format or persist the returned slice.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; KEY_LEN] {
        self.0.expose_secret()
    }

    /// Returns whether the master key is currently pinned against paging.
    #[must_use]
    pub fn is_memory_locked(&self) -> bool {
        self.0.is_memory_locked()
    }

    /// Derives a domain-separated subkey from the master key with HKDF-SHA256.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::HkdfExpandFailed`] if HKDF expansion fails.
    pub fn derive_subkey(
        &self,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretKey, CryptoError> {
        derive_subkey(&self.0, salt, info)
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MasterKey([REDACTED])")
    }
}

/// Independent keys for one `.vault` file, derived from the master key and
/// the random per-file salt.
pub struct FileKeys {
    header_key: SecretKey,
    body_key: SecretKey,
    footer_key: SecretKey,
}

impl FileKeys {
    /// Key used to encrypt the JSON header with the file's AEAD suite.
    #[must_use]
    pub fn header_key(&self) -> &SecretKey {
        &self.header_key
    }

    /// Key used to encrypt independent body blocks with the file's AEAD suite.
    #[must_use]
    pub fn body_key(&self) -> &SecretKey {
        &self.body_key
    }

    /// Key used to encrypt the block offset footer with the file's AEAD suite.
    #[must_use]
    pub fn footer_key(&self) -> &SecretKey {
        &self.footer_key
    }
}

impl fmt::Debug for FileKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileKeys([REDACTED])")
    }
}

/// Fills `destination` with bytes from the operating system CSPRNG
/// (`BCryptGenRandom` on Windows via `OsRng`).
///
/// # Errors
///
/// Returns [`CryptoError::RandomFailure`] if the OS CSPRNG fails.
pub fn fill_random(destination: &mut [u8]) -> Result<(), CryptoError> {
    OsRng
        .try_fill_bytes(destination)
        .map_err(|error| CryptoError::RandomFailure(error.to_string()))
}

/// Derives a 256-bit key from a password with Argon2id (RFC 9106).
///
/// Under the envelope scheme the result is a key-encryption key (KEK) for
/// the wrapped vault master key; it is never used directly as the vault
/// master key.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidKdfParams`] or [`CryptoError::KdfFailed`] if
/// Argon2id rejects the parameters or input.
pub fn derive_password_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<SecretKey, CryptoError> {
    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::InvalidKdfParams("parameters rejected by Argon2"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);

    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, &mut output[..])
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(SecretKey::from_zeroizing(output))
}

/// Derives a 256-bit subkey with HKDF-SHA256 (RFC 5869).
///
/// Use a unique `info` label for every purpose. `salt` is optional as
/// permitted by RFC 5869, but callers should normally provide one.
///
/// # Errors
///
/// Returns [`CryptoError::HkdfExpandFailed`] if HKDF fails to expand the key.
pub fn derive_subkey(
    input_key: &SecretKey,
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<SecretKey, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(salt, input_key.expose_secret());
    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(info, &mut output[..])
        .map_err(|_| CryptoError::HkdfExpandFailed)?;
    Ok(SecretKey::from_zeroizing(output))
}

/// Derives a per-file subkey whose HKDF `info` is bound to the cipher suite.
fn derive_suite_key(
    hkdf: &Hkdf<Sha256>,
    label: &[u8],
    suite_id: u16,
) -> Result<SecretKey, CryptoError> {
    let mut info = Vec::with_capacity(label.len() + 2);
    info.extend_from_slice(label);
    info.extend_from_slice(&suite_id.to_be_bytes());
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(&info, &mut key[..])
        .map_err(|_| CryptoError::HkdfExpandFailed)?;
    Ok(SecretKey::from_zeroizing(key))
}

/// Derives the independent header, block and footer keys of one `.vault` file
/// with HKDF-SHA256.
///
/// The per-file salt is the HKDF salt. Distinct `info` labels separate the
/// header, block and footer keys, and the cipher suite identifier is appended
/// to every label so keys can never be reused across suites.
///
/// # Errors
///
/// Returns [`CryptoError::HkdfExpandFailed`] if HKDF expansion fails.
pub fn derive_file_keys(
    master_key: &MasterKey,
    file_salt: &[u8; SALT_LEN],
    suite_id: u16,
) -> Result<FileKeys, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(file_salt.as_slice()), master_key.expose_secret());
    Ok(FileKeys {
        header_key: derive_suite_key(&hkdf, HKDF_INFO_FILE_HEADER_KEY, suite_id)?,
        body_key: derive_suite_key(&hkdf, HKDF_INFO_FILE_BODY_KEY, suite_id)?,
        footer_key: derive_suite_key(&hkdf, HKDF_INFO_FILE_FOOTER_KEY, suite_id)?,
    })
}

/// Encrypts and authenticates `plaintext` with XChaCha20-Poly1305.
///
/// The returned vector is `ciphertext || 16-byte Poly1305 tag`. Plaintext
/// staging memory uses [`ProtectedBuffer`] and is wiped before returning.
///
/// # Errors
///
/// Returns [`CryptoError::AllocationFailed`] or [`CryptoError::EncryptionFailed`].
pub fn seal(
    key: &SecretKey,
    nonce: &[u8; AEAD_NONCE_LEN],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let capacity = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or(CryptoError::AllocationFailed)?;

    let mut buffer = ProtectedBuffer::try_zeroed(plaintext.len())?;
    buffer.copy_from_slice(plaintext);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.expose_secret()));
    cipher
        .encrypt_in_place(XNonce::from_slice(nonce), associated_data, &mut buffer)
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(capacity)
        .map_err(|_| CryptoError::AllocationFailed)?;
    ciphertext.extend_from_slice(&buffer);
    Ok(ciphertext)
}

/// Decrypts and authenticates an XChaCha20-Poly1305 ciphertext.
///
/// On success the plaintext is returned inside [`ProtectedBuffer`]. On failure the
/// staging buffer is wiped while unwinding.
///
/// # Errors
///
/// Returns [`CryptoError::AllocationFailed`] or
/// [`CryptoError::AuthenticationFailed`] for a short ciphertext, a wrong key
/// or nonce, modified associated data, or a modified ciphertext/tag.
pub fn open(
    key: &SecretKey,
    nonce: &[u8; AEAD_NONCE_LEN],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<ProtectedBuffer, CryptoError> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }

    let mut buffer = ProtectedBuffer::try_zeroed(ciphertext.len())?;
    buffer.copy_from_slice(ciphertext);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.expose_secret()));
    cipher
        .decrypt_in_place(XNonce::from_slice(nonce), associated_data, &mut buffer)
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(buffer)
}

/// Encrypts and authenticates `plaintext` with AES-256-GCM.
///
/// The returned vector is `ciphertext || 16-byte GCM tag`. Nonces must never
/// repeat under the same key; per-file keys make the counter-derived nonces in
/// the `.vault` format unique. Plaintext staging uses [`ProtectedBuffer`] and
/// is wiped before returning.
///
/// # Errors
///
/// Returns [`CryptoError::AllocationFailed`] or [`CryptoError::EncryptionFailed`].
pub fn seal_aes256_gcm(
    key: &SecretKey,
    nonce: &[u8; AES_GCM_NONCE_LEN],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let capacity = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or(CryptoError::AllocationFailed)?;
    let mut buffer = ProtectedBuffer::try_zeroed(plaintext.len())?;
    buffer.copy_from_slice(plaintext);

    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(key.expose_secret()));
    cipher
        .encrypt_in_place(AesNonce::from_slice(nonce), associated_data, &mut buffer)
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(capacity)
        .map_err(|_| CryptoError::AllocationFailed)?;
    ciphertext.extend_from_slice(&buffer);
    Ok(ciphertext)
}

/// Decrypts and authenticates an AES-256-GCM ciphertext.
///
/// On success the plaintext is returned inside [`ProtectedBuffer`]. On failure
/// the staging buffer is wiped while unwinding.
///
/// # Errors
///
/// Returns [`CryptoError::AllocationFailed`] or
/// [`CryptoError::AuthenticationFailed`] for a short ciphertext, a wrong key
/// or nonce, modified associated data, or a modified ciphertext/tag.
pub fn open_aes256_gcm(
    key: &SecretKey,
    nonce: &[u8; AES_GCM_NONCE_LEN],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<ProtectedBuffer, CryptoError> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut buffer = ProtectedBuffer::try_zeroed(ciphertext.len())?;
    buffer.copy_from_slice(ciphertext);

    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(key.expose_secret()));
    cipher
        .decrypt_in_place(AesNonce::from_slice(nonce), associated_data, &mut buffer)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(buffer)
}

/// Encrypts and authenticates data with Kuznyechik in MGM mode.
///
/// MGM uses a 128-bit Kuznyechik block and emits a 128-bit authentication tag.
/// The first nonce bit must be zero as required by the MGM construction.
///
/// # Errors
///
/// Returns [`CryptoError::AllocationFailed`] or [`CryptoError::EncryptionFailed`].
pub fn seal_kuznyechik_mgm(
    key: &SecretKey,
    nonce: &[u8; KUZNYECHIK_MGM_NONCE_LEN],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let capacity = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or(CryptoError::AllocationFailed)?;
    let mut buffer = ProtectedBuffer::try_zeroed(plaintext.len())?;
    buffer.copy_from_slice(plaintext);

    let cipher = Mgm::<Kuznyechik>::new(MgmArray::from_slice(key.expose_secret()));
    let tag = MgmAeadInPlace::encrypt_in_place_detached(
        &cipher,
        MgmArray::from_slice(nonce),
        associated_data,
        &mut buffer,
    )
    .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(capacity)
        .map_err(|_| CryptoError::AllocationFailed)?;
    ciphertext.extend_from_slice(&buffer);
    ciphertext.extend_from_slice(&tag);
    Ok(ciphertext)
}

/// Decrypts and authenticates data with Kuznyechik in MGM mode.
///
/// # Errors
///
/// Returns [`CryptoError::AllocationFailed`] or
/// [`CryptoError::AuthenticationFailed`] for a short ciphertext, a wrong key
/// or nonce, modified associated data, or a modified ciphertext/tag.
pub fn open_kuznyechik_mgm(
    key: &SecretKey,
    nonce: &[u8; KUZNYECHIK_MGM_NONCE_LEN],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<ProtectedBuffer, CryptoError> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let plaintext_len = ciphertext.len() - AEAD_TAG_LEN;
    let mut buffer = ProtectedBuffer::try_zeroed(plaintext_len)?;
    buffer.copy_from_slice(&ciphertext[..plaintext_len]);
    let tag = MgmArray::clone_from_slice(&ciphertext[plaintext_len..]);

    let cipher = Mgm::<Kuznyechik>::new(MgmArray::from_slice(key.expose_secret()));
    MgmAeadInPlace::decrypt_in_place_detached(
        &cipher,
        MgmArray::from_slice(nonce),
        associated_data,
        &mut buffer,
        &tag,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(buffer)
}
