//! Block-based `.vault` container: authenticated header, independently
//! authenticated 64 KiB blocks, encrypted offset footer, random range reads,
//! atomic file encryption and best-effort secure deletion.
//!
//! # Wire format (pre-release block format, format version 1)
//!
//! All integers are big-endian.
//!
//! ```text
//! prefix (70 bytes) | encrypted header | block 0 | block 1 | ... | encrypted footer | footer length (4)
//! ```
//!
//! | Offset | Size | Field |
//! |---:|---:|---|
//! | 0 | 8 | Magic `VAULT\0\x01\0` |
//! | 8 | 16 | Random per-file salt for HKDF-SHA256 |
//! | 24 | 24 | XChaCha20-Poly1305 nonce for the encrypted header |
//! | 48 | 16 | Random prefix for per-block and footer nonces |
//! | 64 | 2 | Cipher suite identifier (`u16`; suite 1 = XChaCha20-Poly1305) |
//! | 66 | 4 | `u32` length of the encrypted header (ciphertext + tag) |
//! | 70 | `N` | Encrypted JSON metadata header |
//! | ... | ... | Blocks (see below) |
//! | ... | `F` | Encrypted footer (block offset table) |
//! | ... | 4 | `u32` footer length `F` |
//!
//! Keys: `header_key`, `body_key` and `footer_key` are separate HKDF-SHA256
//! subkeys derived from the vault master key and the random file salt.
//!
//! * Header AAD: the complete 70-byte prefix. The cipher suite identifier is
//!   part of the prefix and of every HKDF key label.
//! * Block nonce: the 16-byte block nonce prefix followed by the 8-byte block
//!   index. Each block is a 20-byte record header followed by the AEAD
//!   ciphertext (with 16-byte tag):
//!   `[u64 index][u8 flags][3 reserved zero bytes][u32 stored_len][u32 plaintext_len]`.
//!   Block AAD: the 70-byte prefix, the encrypted header and the 20-byte record
//!   header. `flags` is 0 for raw and 1 for Zstandard-compressed data; a block
//!   is compressed only when it becomes smaller. Blocks hold up to 64 KiB of
//!   plaintext; every block except the last is exactly 64 KiB.
//! * Footer nonce: the 16-byte block nonce prefix followed by `u64::MAX`.
//!   Footer plaintext: `[u64 block_count][u64 body_end][u64 offset]*`. Footer AAD: the
//!   68-byte prefix, the encrypted header, the ASCII domain `CSFTR001` and the
//!   `u32` footer length.
//!
//! The authenticated metadata stores the exact original size. The number of
//! blocks and every block's plaintext length are derived from it, so
//! truncation, reordering, appended data and cross-file splicing fail
//! authentication or structural checks.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Cursor, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    self, CryptoError, FileKeys, MasterKey, AEAD_NONCE_LEN, AEAD_TAG_LEN, SALT_LEN,
};

/// Magic bytes of the block-based format version 1.
pub const MAGIC: [u8; 8] = *b"VAULT\x00\x01\x00";

/// Random per-file HKDF salt length.
pub const FILE_SALT_LEN: usize = SALT_LEN;
/// Header AEAD nonce length.
pub const HEADER_NONCE_LEN: usize = AEAD_NONCE_LEN;
/// Length of the random prefix used for block and footer nonces.
pub const BLOCK_NONCE_PREFIX_LEN: usize = 16;
/// Length of the cipher suite identifier field.
pub const SUITE_ID_LEN: usize = 2;
/// Length of the encrypted header length field.
pub const HEADER_LENGTH_LEN: usize = 4;
/// Fixed prefix length before the encrypted header.
pub const FIXED_PREFIX_LEN: usize = 70;
/// Maximum accepted encrypted header length (1 MiB).
pub const MAX_ENCRYPTED_HEADER_LEN: usize = 1024 * 1024;

/// Plaintext size of a full block in bytes.
pub const BLOCK_PLAIN_SIZE: usize = 64 * 1024;
/// Record header length in bytes.
pub const BLOCK_RECORD_HEADER_LEN: usize = 20;
/// Maximum stored ciphertext length of one block, including the AEAD tag.
pub const MAX_BLOCK_STORED_LEN: usize = BLOCK_PLAIN_SIZE + AEAD_TAG_LEN;
/// Footer length field size in bytes.
pub const FOOTER_LENGTH_LEN: usize = 4;
/// Fixed part of the footer plaintext before the offset table:
/// `block_count (8) + body_end (8) + sha256 (32) + options (8)`.
pub const FOOTER_FIXED_PLAINTEXT_LEN: usize = 56;
/// Footer option bit: compression was enabled for the file.
pub const FOOTER_OPTION_COMPRESS: u64 = 0x01;
/// Maximum number of blocks supported by the format.
pub const MAX_BLOCKS: u64 = 1 << 24;
/// Maximum plaintext size supported by the format (1 TiB).
pub const MAX_VAULT_PLAINTEXT_SIZE: u64 = MAX_BLOCKS * BLOCK_PLAIN_SIZE as u64;

/// Maximum original file name length in UTF-16 code units (Windows limit).
pub const MAX_ORIGINAL_NAME_UTF16_UNITS: usize = 255;
/// Maximum virtual relative path length in UTF-16 code units.
pub const MAX_RELATIVE_PATH_UTF16_UNITS: usize = 4096;
/// Maximum MIME type length in bytes.
pub const MAX_MIME_TYPE_BYTES: usize = 255;
/// MIME type used for directory marker entries.
pub const DIRECTORY_MIME_TYPE: &str = "inode/directory";
/// File extension of encrypted containers.
pub const VAULT_EXTENSION: &str = "vault";

const BLOCK_FLAG_COMPRESSED: u8 = 0x01;
const FOOTER_DOMAIN: &[u8; 8] = b"CSFTR001";
const ZERO_BLOCK_LEN: usize = 64 * 1024;

const OFFSET_MAGIC: usize = 0;
const OFFSET_FILE_SALT: usize = OFFSET_MAGIC + MAGIC.len();
const OFFSET_HEADER_NONCE: usize = OFFSET_FILE_SALT + FILE_SALT_LEN;
const OFFSET_BLOCK_NONCE_PREFIX: usize = OFFSET_HEADER_NONCE + HEADER_NONCE_LEN;
const OFFSET_SUITE_ID: usize = OFFSET_BLOCK_NONCE_PREFIX + BLOCK_NONCE_PREFIX_LEN;
const OFFSET_HEADER_LENGTH: usize = OFFSET_SUITE_ID + SUITE_ID_LEN;

const _: () = assert!(OFFSET_HEADER_LENGTH + HEADER_LENGTH_LEN == FIXED_PREFIX_LEN);
const _: () = assert!(FIXED_PREFIX_LEN == 70);

/// Cipher suite identifier stored in the authenticated prefix of every file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum CipherSuite {
    /// Suite 1: XChaCha20-Poly1305 (default).
    #[default]
    XChaCha20Poly1305 = 1,
}

impl CipherSuite {
    /// Numeric identifier stored in the prefix and bound into HKDF labels.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Parses a suite identifier from a container prefix.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::UnsupportedCipherSuite`] for unknown identifiers.
    pub fn from_id(id: u16) -> Result<Self, VaultError> {
        match id {
            1 => Ok(Self::XChaCha20Poly1305),
            other => Err(VaultError::UnsupportedCipherSuite(other)),
        }
    }
}

/// Options for encrypting a new `.vault` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptOptions {
    /// Cipher suite used for this file.
    pub suite: CipherSuite,
    /// When `true`, each block is compressed with Zstandard only if that makes
    /// it strictly smaller. When `false`, every block is stored raw.
    pub compress: bool,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            suite: CipherSuite::default(),
            compress: true,
        }
    }
}

/// Statistics returned after encrypting a `.vault` container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptReport {
    /// Cipher suite used for the file.
    pub suite: CipherSuite,
    /// Whether block compression was enabled for this encryption.
    pub compression_enabled: bool,
    /// Total number of blocks.
    pub blocks: u64,
    /// Number of blocks stored compressed.
    pub compressed_blocks: u64,
    /// Number of blocks stored raw.
    pub raw_blocks: u64,
    /// Total plaintext bytes.
    pub plaintext_bytes: u64,
    /// Sum of block payload lengths after encryption (ciphertext + tags),
    /// before adding record headers.
    pub stored_block_bytes: u64,
    /// Baseline size if every block were stored raw (plaintext + tags).
    pub raw_block_bytes: u64,
    /// Bytes saved by compression (`0` when compression is disabled).
    pub saved_bytes: u64,
}

impl EncryptReport {
    /// `Some(true)` when compression was enabled and saved at least one byte,
    /// `Some(false)` when compression was enabled but nothing shrank, or
    /// `None` when compression was disabled for this operation.
    #[must_use]
    pub const fn compression_recommended(&self) -> Option<bool> {
        if self.compression_enabled {
            Some(self.saved_bytes > 0)
        } else {
            None
        }
    }

    /// Whole-percent of block payload bytes saved by compression.
    #[must_use]
    pub fn saved_percent(&self) -> u64 {
        if self.raw_block_bytes == 0 || !self.compression_enabled {
            return 0;
        }
        self.saved_bytes
            .saturating_mul(100)
            .checked_div(self.raw_block_bytes)
            .unwrap_or(0)
    }
}

/// Decrypted metadata of a `.vault` file.
///
/// Field order matches the JSON stored inside the encrypted header. The
/// strings are zeroized on drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultMetadata {
    /// Original file name (a single Windows-safe path component).
    pub original_name: String,
    /// Original plaintext size in bytes.
    pub original_size: u64,
    /// Creation time as Unix seconds (UTC).
    pub created_at: u64,
    /// Original MIME type (printable ASCII, `type/subtype` essence).
    pub mime_type: String,
    /// Virtual path inside the vault tree with `/` separators. `None` means
    /// the file lives at the vault root and its path is `original_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
    /// `true` for a directory marker entry (zero plaintext, MIME
    /// [`DIRECTORY_MIME_TYPE`]).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_directory: bool,
    /// Optional expiry time as Unix seconds (UTC). At `now >= expires_at` the
    /// entry is expired: decryption and export are denied and the application
    /// deletes the container on a best-effort basis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl VaultMetadata {
    /// Creates and validates metadata.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidOriginalName`],
    /// [`VaultError::InvalidMimeType`] or [`VaultError::FileTooLarge`] if a
    /// field violates the format constraints.
    pub fn new(
        original_name: impl Into<String>,
        original_size: u64,
        created_at: u64,
        mime_type: impl Into<String>,
    ) -> Result<Self, VaultError> {
        let metadata = Self {
            original_name: original_name.into(),
            original_size,
            created_at,
            mime_type: mime_type.into(),
            relative_path: None,
            is_directory: false,
            expires_at: None,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    /// Sets the expiry timestamp (Unix seconds, UTC). At `now >= expires_at`
    /// decryption and export are rejected.
    ///
    /// # Errors
    ///
    /// Returns validation errors from [`VaultMetadata::validate`].
    pub fn with_expires_at(mut self, expires_at: u64) -> Result<Self, VaultError> {
        self.expires_at = Some(expires_at);
        self.validate()?;
        Ok(self)
    }

    /// Returns `true` when an expiry is set and `unix_time >= expires_at`.
    #[must_use]
    pub fn is_expired(&self, unix_time: u64) -> bool {
        self.expires_at
            .is_some_and(|expires_at| unix_time >= expires_at)
    }

    /// Sets the virtual relative path (for example `docs/report.pdf`) and
    /// validates it. The last path component must equal `original_name`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidRelativePath`] for unsafe paths.
    pub fn with_relative_path(
        mut self,
        relative_path: impl Into<String>,
    ) -> Result<Self, VaultError> {
        self.relative_path = Some(relative_path.into());
        self.validate()?;
        Ok(self)
    }

    /// Creates a directory marker entry at `relative_path` (for example
    /// `docs/empty`). Its leaf is stored as `original_name`; size is zero and
    /// MIME type is [`DIRECTORY_MIME_TYPE`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidRelativePath`] for unsafe paths.
    pub fn directory(relative_path: &str, created_at: u64) -> Result<Self, VaultError> {
        validate_relative_path(relative_path, None)?;
        let original_name = relative_path
            .rsplit('/')
            .next()
            .ok_or(VaultError::InvalidRelativePath("path is empty"))?
            .to_owned();
        let metadata = Self {
            original_name,
            original_size: 0,
            created_at,
            mime_type: DIRECTORY_MIME_TYPE.to_owned(),
            relative_path: Some(relative_path.to_owned()),
            is_directory: true,
            expires_at: None,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    /// Virtual path of this entry inside the vault tree.
    #[must_use]
    pub fn relative_path_str(&self) -> &str {
        self.relative_path.as_deref().unwrap_or(&self.original_name)
    }

    /// Validates every field against the container constraints.
    ///
    /// # Errors
    ///
    /// See [`VaultMetadata::new`].
    pub fn validate(&self) -> Result<(), VaultError> {
        validate_original_name(&self.original_name)?;
        validate_mime_type(&self.mime_type)?;
        if self.original_size > MAX_VAULT_PLAINTEXT_SIZE {
            return Err(VaultError::FileTooLarge(self.original_size));
        }
        if self.is_directory {
            if self.original_size != 0 {
                return Err(VaultError::InvalidRelativePath(
                    "directory markers must have size zero",
                ));
            }
            if self.mime_type != DIRECTORY_MIME_TYPE {
                return Err(VaultError::InvalidMimeType(
                    "directory markers must use inode/directory",
                ));
            }
        } else if self.mime_type == DIRECTORY_MIME_TYPE {
            return Err(VaultError::InvalidMimeType(
                "inode/directory is reserved for directory markers",
            ));
        }
        if let Some(relative_path) = &self.relative_path {
            validate_relative_path(relative_path, Some(&self.original_name))?;
        }
        Ok(())
    }
}

impl Drop for VaultMetadata {
    fn drop(&mut self) {
        self.original_name.zeroize();
        self.mime_type.zeroize();
        if let Some(relative_path) = &mut self.relative_path {
            relative_path.zeroize();
        }
    }
}

/// Errors returned by vault format operations.
#[derive(Debug)]
pub enum VaultError {
    /// Underlying filesystem or stream I/O error.
    Io(io::Error),
    /// Cryptographic primitive error (CSPRNG, HKDF, AEAD setup, allocation).
    Crypto(CryptoError),
    /// The container does not start with [`MAGIC`].
    InvalidMagic,
    /// The prefix names a cipher suite this build does not support.
    UnsupportedCipherSuite(u16),
    /// The encrypted header length field is smaller than a Poly1305 tag or
    /// larger than [`MAX_ENCRYPTED_HEADER_LEN`].
    InvalidHeaderLength(usize),
    /// The encrypted header exceeds the format limit.
    HeaderTooLarge(usize),
    /// The authenticated header could not be serialized as JSON.
    HeaderEncodingFailed,
    /// The authenticated header is not valid JSON or lacks required fields.
    InvalidHeaderEncoding,
    /// The original file name is not a safe Windows path component.
    InvalidOriginalName(&'static str),
    /// The virtual relative path is not a safe `/`-separated Windows path.
    InvalidRelativePath(&'static str),
    /// The MIME type fails format validation.
    InvalidMimeType(&'static str),
    /// The original size exceeds the maximum supported by the container.
    FileTooLarge(u64),
    /// AEAD authentication failed: wrong master key or modified container.
    AuthenticationFailed,
    /// A compressed block is not a valid Zstandard block.
    DecompressionFailed,
    /// The container ended before a required field or block was complete.
    Truncated(&'static str),
    /// A block record header or block payload violates the format.
    InvalidBlock(&'static str),
    /// The encrypted footer or its offset table is malformed.
    InvalidFooter(&'static str),
    /// Trailing bytes were found after the final footer length field.
    TrailingData,
    /// The entry has an expiry timestamp that is not in the future anymore.
    Expired,
    /// The decrypted plaintext does not match the SHA-256 stored in the
    /// authenticated footer.
    PlaintextHashMismatch,
    /// A requested plaintext range starts beyond the end of the file.
    InvalidRange,
    /// Metadata size, plaintext size and actual data disagree.
    SizeMismatch {
        /// Size declared in metadata (or expected by the source file).
        expected: u64,
        /// Size actually observed.
        actual: u64,
    },
    /// Allocation of a decrypted output buffer failed.
    AllocationFailed,
    /// The destination `.vault` path already exists.
    DestinationExists(PathBuf),
    /// The path is not a regular file.
    NotRegularFile(PathBuf),
    /// A unique temporary file next to the destination could not be created.
    TempFileCreationFailed,
    /// The system clock is earlier than the Unix epoch.
    ClockBeforeUnixEpoch,
}

impl fmt::Display for VaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Crypto(error) => write!(formatter, "cryptographic error: {error}"),
            Self::InvalidMagic => {
                formatter.write_str("not a CryptoSneaker vault: invalid magic bytes")
            }
            Self::UnsupportedCipherSuite(suite) => {
                write!(formatter, "unsupported cipher suite: {suite}")
            }
            Self::InvalidHeaderLength(length) => {
                write!(formatter, "invalid encrypted header length: {length}")
            }
            Self::HeaderTooLarge(length) => {
                write!(formatter, "encrypted header is too large: {length} bytes")
            }
            Self::HeaderEncodingFailed => formatter.write_str("failed to encode vault header"),
            Self::InvalidHeaderEncoding => {
                formatter.write_str("decrypted vault header is not valid metadata")
            }
            Self::InvalidOriginalName(reason) => {
                write!(formatter, "invalid original file name: {reason}")
            }
            Self::InvalidRelativePath(reason) => {
                write!(formatter, "invalid relative path: {reason}")
            }
            Self::InvalidMimeType(reason) => write!(formatter, "invalid MIME type: {reason}"),
            Self::FileTooLarge(size) => {
                write!(formatter, "file is too large for a vault: {size} bytes")
            }
            Self::AuthenticationFailed => {
                formatter.write_str("vault authentication failed: wrong key or corrupted data")
            }
            Self::DecompressionFailed => formatter.write_str("compressed vault block is invalid"),
            Self::Truncated(field) => write!(formatter, "vault is truncated while reading {field}"),
            Self::InvalidBlock(reason) => write!(formatter, "invalid vault block: {reason}"),
            Self::InvalidFooter(reason) => write!(formatter, "invalid vault footer: {reason}"),
            Self::TrailingData => formatter.write_str("vault has trailing data after its footer"),
            Self::Expired => formatter.write_str("vault entry has expired"),
            Self::PlaintextHashMismatch => {
                formatter.write_str("decrypted plaintext does not match its authenticated SHA-256")
            }
            Self::InvalidRange => formatter.write_str("requested range starts beyond the file"),
            Self::SizeMismatch { expected, actual } => {
                write!(
                    formatter,
                    "size mismatch: expected {expected} bytes, got {actual}"
                )
            }
            Self::AllocationFailed => {
                formatter.write_str("memory allocation failed while decrypting the vault")
            }
            Self::DestinationExists(path) => {
                write!(formatter, "destination already exists: {}", path.display())
            }
            Self::NotRegularFile(path) => {
                write!(formatter, "path is not a regular file: {}", path.display())
            }
            Self::TempFileCreationFailed => {
                formatter.write_str("could not create a unique temporary file")
            }
            Self::ClockBeforeUnixEpoch => {
                formatter.write_str("system clock is earlier than the Unix epoch")
            }
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for VaultError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CryptoError> for VaultError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// A vault decrypted into memory. The plaintext buffer is zeroized on drop.
pub struct DecryptedVault {
    metadata: VaultMetadata,
    plaintext: Zeroizing<Vec<u8>>,
}

impl DecryptedVault {
    /// Decrypted and authenticated metadata.
    #[must_use]
    pub fn metadata(&self) -> &VaultMetadata {
        &self.metadata
    }

    /// Borrows the decrypted plaintext.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    /// Consumes the value, returning metadata and the zeroizing plaintext.
    #[must_use]
    pub fn into_parts(self) -> (VaultMetadata, Zeroizing<Vec<u8>>) {
        (self.metadata, self.plaintext)
    }
}

impl fmt::Debug for DecryptedVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecryptedVault")
            .field("metadata", &self.metadata)
            .field(
                "plaintext",
                &format_args!("<{} bytes redacted>", self.plaintext.len()),
            )
            .finish()
    }
}

/// Parsed fixed prefix of a vault container.
#[derive(Debug, Clone)]
struct Prefix {
    file_salt: [u8; FILE_SALT_LEN],
    header_nonce: [u8; HEADER_NONCE_LEN],
    block_nonce_prefix: [u8; BLOCK_NONCE_PREFIX_LEN],
    suite: CipherSuite,
    encrypted_header_len: u32,
}

impl Prefix {
    fn generate(suite: CipherSuite, encrypted_header_len: u32) -> Result<Self, VaultError> {
        let mut prefix = Self {
            file_salt: [0u8; FILE_SALT_LEN],
            header_nonce: [0u8; HEADER_NONCE_LEN],
            block_nonce_prefix: [0u8; BLOCK_NONCE_PREFIX_LEN],
            suite,
            encrypted_header_len,
        };
        crypto::fill_random(&mut prefix.file_salt)?;
        crypto::fill_random(&mut prefix.header_nonce)?;
        crypto::fill_random(&mut prefix.block_nonce_prefix)?;
        Ok(prefix)
    }

    fn parse(bytes: &[u8; FIXED_PREFIX_LEN]) -> Result<Self, VaultError> {
        if bytes[..MAGIC.len()] != MAGIC {
            return Err(VaultError::InvalidMagic);
        }
        let suite_id = u16::from_be_bytes(copy_array::<SUITE_ID_LEN>(
            &bytes[OFFSET_SUITE_ID..OFFSET_HEADER_LENGTH],
        ));
        let suite = CipherSuite::from_id(suite_id)?;
        let encrypted_header_len = u32::from_be_bytes(copy_array::<HEADER_LENGTH_LEN>(
            &bytes[OFFSET_HEADER_LENGTH..FIXED_PREFIX_LEN],
        ));
        let header_len = encrypted_header_len as usize;
        if !(AEAD_TAG_LEN..=MAX_ENCRYPTED_HEADER_LEN).contains(&header_len) {
            return Err(VaultError::InvalidHeaderLength(header_len));
        }

        Ok(Self {
            file_salt: copy_array::<FILE_SALT_LEN>(&bytes[OFFSET_FILE_SALT..OFFSET_HEADER_NONCE]),
            header_nonce: copy_array::<HEADER_NONCE_LEN>(
                &bytes[OFFSET_HEADER_NONCE..OFFSET_BLOCK_NONCE_PREFIX],
            ),
            block_nonce_prefix: copy_array::<BLOCK_NONCE_PREFIX_LEN>(
                &bytes[OFFSET_BLOCK_NONCE_PREFIX..OFFSET_SUITE_ID],
            ),
            suite,
            encrypted_header_len,
        })
    }

    fn to_bytes(&self) -> [u8; FIXED_PREFIX_LEN] {
        let mut bytes = [0u8; FIXED_PREFIX_LEN];
        bytes[OFFSET_MAGIC..OFFSET_FILE_SALT].copy_from_slice(&MAGIC);
        bytes[OFFSET_FILE_SALT..OFFSET_HEADER_NONCE].copy_from_slice(&self.file_salt);
        bytes[OFFSET_HEADER_NONCE..OFFSET_BLOCK_NONCE_PREFIX].copy_from_slice(&self.header_nonce);
        bytes[OFFSET_BLOCK_NONCE_PREFIX..OFFSET_SUITE_ID].copy_from_slice(&self.block_nonce_prefix);
        bytes[OFFSET_SUITE_ID..OFFSET_HEADER_LENGTH]
            .copy_from_slice(&self.suite.id().to_be_bytes());
        bytes[OFFSET_HEADER_LENGTH..FIXED_PREFIX_LEN]
            .copy_from_slice(&self.encrypted_header_len.to_be_bytes());
        bytes
    }
}

/// Header fields and derived keys needed to read or write the body.
struct HeaderContext {
    prefix: Prefix,
    prefix_bytes: [u8; FIXED_PREFIX_LEN],
    encrypted_header: Vec<u8>,
    keys: FileKeys,
}

impl HeaderContext {
    fn header_end_offset(&self) -> u64 {
        (FIXED_PREFIX_LEN + self.encrypted_header.len()) as u64
    }

    fn block_nonce(&self, index: u64) -> [u8; AEAD_NONCE_LEN] {
        nonce_for_index(&self.prefix.block_nonce_prefix, index)
    }

    fn footer_nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        nonce_for_index(&self.prefix.block_nonce_prefix, u64::MAX)
    }

    fn block_aad(&self, record_header: &[u8; BLOCK_RECORD_HEADER_LEN]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            FIXED_PREFIX_LEN + self.encrypted_header.len() + record_header.len(),
        );
        aad.extend_from_slice(&self.prefix_bytes);
        aad.extend_from_slice(&self.encrypted_header);
        aad.extend_from_slice(record_header);
        aad
    }

    fn footer_aad(&self, encrypted_footer_len: u32) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            FIXED_PREFIX_LEN + self.encrypted_header.len() + FOOTER_DOMAIN.len() + 4,
        );
        aad.extend_from_slice(&self.prefix_bytes);
        aad.extend_from_slice(&self.encrypted_header);
        aad.extend_from_slice(FOOTER_DOMAIN);
        aad.extend_from_slice(&encrypted_footer_len.to_be_bytes());
        aad
    }
}

fn nonce_for_index(prefix: &[u8; BLOCK_NONCE_PREFIX_LEN], index: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[..BLOCK_NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[BLOCK_NONCE_PREFIX_LEN..].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn copy_array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut array = [0u8; N];
    array.copy_from_slice(slice);
    array
}

pub(crate) fn validate_original_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() {
        return Err(VaultError::InvalidOriginalName("name is empty"));
    }
    if name == "." || name == ".." {
        return Err(VaultError::InvalidOriginalName(
            "name refers to a directory",
        ));
    }
    if name.encode_utf16().count() > MAX_ORIGINAL_NAME_UTF16_UNITS {
        return Err(VaultError::InvalidOriginalName(
            "name exceeds 255 UTF-16 code units",
        ));
    }
    for character in name.chars() {
        if character.is_control() {
            return Err(VaultError::InvalidOriginalName(
                "name contains control characters",
            ));
        }
        if matches!(
            character,
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
        ) {
            return Err(VaultError::InvalidOriginalName(
                "name contains characters forbidden on Windows",
            ));
        }
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(VaultError::InvalidOriginalName(
            "name ends with a space or a dot",
        ));
    }

    // Windows treats these device names as reserved even when an extension
    // follows (for example, "CON.txt").
    let stem = name.split('.').next().map_or(name, |value| value);
    let stem_upper = stem.to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "COM¹",
        "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
    ];
    if RESERVED.contains(&stem_upper.as_str()) {
        return Err(VaultError::InvalidOriginalName(
            "name is a reserved Windows device name",
        ));
    }

    Ok(())
}

fn validate_relative_path(
    relative_path: &str,
    expected_leaf: Option<&str>,
) -> Result<(), VaultError> {
    if relative_path.is_empty() {
        return Err(VaultError::InvalidRelativePath("path is empty"));
    }
    if relative_path.encode_utf16().count() > MAX_RELATIVE_PATH_UTF16_UNITS {
        return Err(VaultError::InvalidRelativePath(
            "path exceeds 4096 UTF-16 code units",
        ));
    }
    if relative_path.starts_with('/') || relative_path.ends_with('/') {
        return Err(VaultError::InvalidRelativePath(
            "path must not start or end with a slash",
        ));
    }
    let mut leaf = "";
    for component in relative_path.split('/') {
        if component.is_empty() {
            return Err(VaultError::InvalidRelativePath(
                "path contains an empty component",
            ));
        }
        validate_original_name(component)
            .map_err(|_| VaultError::InvalidRelativePath("path contains an unsafe component"))?;
        leaf = component;
    }
    if let Some(expected) = expected_leaf {
        if leaf != expected {
            return Err(VaultError::InvalidRelativePath(
                "last path component must equal original_name",
            ));
        }
    }
    Ok(())
}

fn validate_mime_type(mime_type: &str) -> Result<(), VaultError> {
    if mime_type.is_empty() {
        return Err(VaultError::InvalidMimeType("MIME type is empty"));
    }
    if mime_type.len() > MAX_MIME_TYPE_BYTES {
        return Err(VaultError::InvalidMimeType("MIME type exceeds 255 bytes"));
    }
    if !mime_type.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(VaultError::InvalidMimeType(
            "MIME type must contain printable ASCII only",
        ));
    }
    if mime_type.trim() != mime_type {
        return Err(VaultError::InvalidMimeType(
            "MIME type has leading or trailing whitespace",
        ));
    }

    let essence = mime_type.split(';').next().unwrap_or_default();
    let mut parts = essence.split('/');
    let valid_essence = matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(kind), Some(subtype), None) if !kind.is_empty() && !subtype.is_empty()
    );
    if !valid_essence {
        return Err(VaultError::InvalidMimeType(
            "MIME type must have a non-empty type/subtype essence",
        ));
    }

    Ok(())
}

fn map_open_crypto_error(error: CryptoError) -> VaultError {
    match error {
        CryptoError::AuthenticationFailed => VaultError::AuthenticationFailed,
        other => VaultError::Crypto(other),
    }
}

fn read_exact_or_truncated<R: Read + ?Sized>(
    reader: &mut R,
    buffer: &mut [u8],
    field: &'static str,
) -> Result<(), VaultError> {
    match reader.read_exact(buffer) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Err(VaultError::Truncated(field)),
        Err(error) => Err(VaultError::Io(error)),
    }
}

fn read_up_to<R: Read + ?Sized>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn expected_block_count(original_size: u64) -> Result<u64, VaultError> {
    if original_size > MAX_VAULT_PLAINTEXT_SIZE {
        return Err(VaultError::FileTooLarge(original_size));
    }
    if original_size == 0 {
        Ok(0)
    } else {
        Ok(original_size.div_ceil(BLOCK_PLAIN_SIZE as u64))
    }
}

fn expected_block_plaintext_len(index: u64, original_size: u64) -> Result<usize, VaultError> {
    let block_size = BLOCK_PLAIN_SIZE as u64;
    let block_start = index
        .checked_mul(block_size)
        .ok_or(VaultError::SizeMismatch {
            expected: original_size,
            actual: u64::MAX,
        })?;
    if block_start >= original_size {
        return Err(VaultError::InvalidBlock("block index is out of range"));
    }
    let remaining = original_size - block_start;
    let length = remaining.min(block_size) as usize;
    Ok(length)
}

fn seal_header(
    master_key: &MasterKey,
    metadata: &VaultMetadata,
    suite: CipherSuite,
) -> Result<HeaderContext, VaultError> {
    metadata.validate()?;

    let plaintext =
        Zeroizing::new(serde_json::to_vec(metadata).map_err(|_| VaultError::HeaderEncodingFailed)?);
    let header_len = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or(VaultError::HeaderTooLarge(usize::MAX))?;
    if header_len > MAX_ENCRYPTED_HEADER_LEN {
        return Err(VaultError::HeaderTooLarge(header_len));
    }
    let encrypted_header_len =
        u32::try_from(header_len).map_err(|_| VaultError::HeaderTooLarge(header_len))?;

    let prefix = Prefix::generate(suite, encrypted_header_len)?;
    let prefix_bytes = prefix.to_bytes();
    let keys = crypto::derive_file_keys(master_key, &prefix.file_salt, suite.id())?;
    let encrypted_header = crypto::seal(
        keys.header_key(),
        &prefix.header_nonce,
        &plaintext,
        &prefix_bytes,
    )?;

    Ok(HeaderContext {
        prefix,
        prefix_bytes,
        encrypted_header,
        keys,
    })
}

fn open_header<R: Read + ?Sized>(
    master_key: &MasterKey,
    reader: &mut R,
) -> Result<(HeaderContext, VaultMetadata), VaultError> {
    let mut prefix_bytes = [0u8; FIXED_PREFIX_LEN];
    read_exact_or_truncated(reader, &mut prefix_bytes, "prefix")?;
    let prefix = Prefix::parse(&prefix_bytes)?;

    let mut encrypted_header = vec![0u8; prefix.encrypted_header_len as usize];
    read_exact_or_truncated(reader, &mut encrypted_header, "encrypted header")?;

    let keys = crypto::derive_file_keys(master_key, &prefix.file_salt, prefix.suite.id())?;
    let plaintext = crypto::open(
        keys.header_key(),
        &prefix.header_nonce,
        &encrypted_header,
        &prefix_bytes,
    )
    .map_err(map_open_crypto_error)?;

    let metadata: VaultMetadata =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::InvalidHeaderEncoding)?;
    metadata.validate()?;

    Ok((
        HeaderContext {
            prefix,
            prefix_bytes,
            encrypted_header,
            keys,
        },
        metadata,
    ))
}

#[derive(Debug, Clone, Copy)]
struct BlockRecordHeader {
    index: u64,
    flags: u8,
    stored_len: u32,
    plaintext_len: u32,
}

impl BlockRecordHeader {
    fn encode(self) -> [u8; BLOCK_RECORD_HEADER_LEN] {
        let mut bytes = [0u8; BLOCK_RECORD_HEADER_LEN];
        bytes[0..8].copy_from_slice(&self.index.to_be_bytes());
        bytes[8] = self.flags;
        // bytes[9..12] remain zero (reserved).
        bytes[12..16].copy_from_slice(&self.stored_len.to_be_bytes());
        bytes[16..20].copy_from_slice(&self.plaintext_len.to_be_bytes());
        bytes
    }

    fn parse(bytes: &[u8; BLOCK_RECORD_HEADER_LEN]) -> Result<Self, VaultError> {
        let index = u64::from_be_bytes(copy_array::<8>(&bytes[0..8]));
        let flags = bytes[8];
        if bytes[9..12] != [0, 0, 0] {
            return Err(VaultError::InvalidBlock(
                "reserved header bytes are not zero",
            ));
        }
        if flags != 0 && flags != BLOCK_FLAG_COMPRESSED {
            return Err(VaultError::InvalidBlock("unknown block flags"));
        }
        let stored_len = u32::from_be_bytes(copy_array::<4>(&bytes[12..16]));
        if !(AEAD_TAG_LEN..=MAX_BLOCK_STORED_LEN).contains(&(stored_len as usize)) {
            return Err(VaultError::InvalidBlock("invalid stored block length"));
        }
        let plaintext_len = u32::from_be_bytes(copy_array::<4>(&bytes[16..20]));
        if plaintext_len == 0 || plaintext_len as usize > BLOCK_PLAIN_SIZE {
            return Err(VaultError::InvalidBlock("invalid plaintext block length"));
        }
        Ok(Self {
            index,
            flags,
            stored_len,
            plaintext_len,
        })
    }
}

struct EncodedBlock {
    record: Vec<u8>,
    stored_len: u64,
    compressed: bool,
}

fn encode_block(
    context: &HeaderContext,
    index: u64,
    plaintext: &[u8],
    compress: bool,
) -> Result<EncodedBlock, VaultError> {
    if plaintext.is_empty() || plaintext.len() > BLOCK_PLAIN_SIZE {
        return Err(VaultError::InvalidBlock("plaintext block has invalid size"));
    }

    // Compress per block only when enabled and only when it actually saves
    // space. Compressed bytes are plaintext-derived, so the buffer is
    // zeroized on drop.
    let compressed = if compress {
        Some(Zeroizing::new(
            zstd::bulk::compress(plaintext, 1).map_err(VaultError::Io)?,
        ))
    } else {
        None
    };
    let (flags, payload, is_compressed): (u8, &[u8], bool) = match &compressed {
        Some(bytes) if bytes.len() < plaintext.len() => (BLOCK_FLAG_COMPRESSED, &bytes[..], true),
        _ => (0, plaintext, false),
    };

    let stored_len = payload
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or(VaultError::AllocationFailed)?;
    let record_header = BlockRecordHeader {
        index,
        flags,
        stored_len: u32::try_from(stored_len).map_err(|_| VaultError::AllocationFailed)?,
        plaintext_len: u32::try_from(plaintext.len()).map_err(|_| VaultError::AllocationFailed)?,
    }
    .encode();

    let nonce = context.block_nonce(index);
    let aad = context.block_aad(&record_header);
    let ciphertext = crypto::seal(context.keys.body_key(), &nonce, payload, &aad)?;

    let mut record = Vec::with_capacity(BLOCK_RECORD_HEADER_LEN + ciphertext.len());
    record.extend_from_slice(&record_header);
    record.extend_from_slice(&ciphertext);
    Ok(EncodedBlock {
        record,
        stored_len: stored_len as u64,
        compressed: is_compressed,
    })
}

fn read_block<R: Read + ?Sized>(
    reader: &mut R,
    context: &HeaderContext,
    expected_index: u64,
    original_size: u64,
) -> Result<(Zeroizing<Vec<u8>>, u64), VaultError> {
    let mut record_header_bytes = [0u8; BLOCK_RECORD_HEADER_LEN];
    read_exact_or_truncated(reader, &mut record_header_bytes, "block header")?;
    let record_header = BlockRecordHeader::parse(&record_header_bytes)?;
    if record_header.index != expected_index {
        return Err(VaultError::InvalidBlock("block index mismatch"));
    }
    let expected_len = expected_block_plaintext_len(expected_index, original_size)?;
    if record_header.plaintext_len as usize != expected_len {
        return Err(VaultError::InvalidBlock("non-canonical block length"));
    }

    let mut ciphertext = vec![0u8; record_header.stored_len as usize];
    read_exact_or_truncated(reader, &mut ciphertext, "block ciphertext")?;
    let nonce = context.block_nonce(expected_index);
    let aad = context.block_aad(&record_header_bytes);
    let plaintext = crypto::open(context.keys.body_key(), &nonce, &ciphertext, &aad)
        .map_err(map_open_crypto_error)?;

    let block = if record_header.flags == BLOCK_FLAG_COMPRESSED {
        let mut decompressed = Zeroizing::new(vec![0u8; expected_len]);
        let written = zstd::bulk::decompress_to_buffer(&plaintext, &mut decompressed)
            .map_err(|_| VaultError::DecompressionFailed)?;
        if written != expected_len {
            return Err(VaultError::DecompressionFailed);
        }
        decompressed
    } else {
        if plaintext.len() != expected_len {
            return Err(VaultError::InvalidBlock(
                "raw block length does not match plaintext length",
            ));
        }
        plaintext
    };

    let record_len = (BLOCK_RECORD_HEADER_LEN + ciphertext.len()) as u64;
    Ok((block, record_len))
}

fn encode_footer_plaintext(
    offsets: &[u64],
    body_end: u64,
    plaintext_sha256: &[u8; 32],
    compression_enabled: bool,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let capacity = FOOTER_FIXED_PLAINTEXT_LEN
        .checked_add(
            offsets
                .len()
                .checked_mul(8)
                .ok_or(VaultError::AllocationFailed)?,
        )
        .ok_or(VaultError::AllocationFailed)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(capacity)
        .map_err(|_| VaultError::AllocationFailed)?;
    plaintext.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    plaintext.extend_from_slice(&body_end.to_be_bytes());
    plaintext.extend_from_slice(plaintext_sha256);
    let options = if compression_enabled {
        FOOTER_OPTION_COMPRESS
    } else {
        0
    };
    plaintext.extend_from_slice(&options.to_be_bytes());
    for offset in offsets {
        plaintext.extend_from_slice(&offset.to_be_bytes());
    }
    Ok(plaintext)
}

fn footer_plaintext_len(expected_blocks: u64) -> Result<usize, VaultError> {
    FOOTER_FIXED_PLAINTEXT_LEN
        .checked_add(
            usize::try_from(expected_blocks)
                .ok()
                .and_then(|count| count.checked_mul(8))
                .ok_or(VaultError::InvalidFooter("block table is too large"))?,
        )
        .ok_or(VaultError::InvalidFooter("block table is too large"))
}

fn write_footer<W: Write + ?Sized>(
    writer: &mut W,
    context: &HeaderContext,
    offsets: &[u64],
    body_end: u64,
    plaintext_sha256: &[u8; 32],
    compression_enabled: bool,
) -> Result<(), VaultError> {
    let plaintext =
        encode_footer_plaintext(offsets, body_end, plaintext_sha256, compression_enabled)?;
    let encrypted_len = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(VaultError::HeaderTooLarge(usize::MAX))?;
    let aad = context.footer_aad(encrypted_len);
    let nonce = context.footer_nonce();
    let ciphertext = crypto::seal(context.keys.footer_key(), &nonce, &plaintext, &aad)?;
    writer.write_all(&ciphertext)?;
    writer.write_all(&encrypted_len.to_be_bytes())?;
    Ok(())
}

struct FooterData {
    offsets: Vec<u64>,
    plaintext_sha256: [u8; 32],
}

fn parse_footer_plaintext(
    plaintext: &[u8],
    expected_blocks: u64,
    header_end: u64,
    footer_start: u64,
) -> Result<FooterData, VaultError> {
    let expected_len = footer_plaintext_len(expected_blocks)?;
    if plaintext.len() != expected_len {
        return Err(VaultError::InvalidFooter("unexpected footer length"));
    }
    let count = u64::from_be_bytes(copy_array::<8>(&plaintext[0..8]));
    if count != expected_blocks {
        return Err(VaultError::InvalidFooter("block count mismatch"));
    }
    let body_end = u64::from_be_bytes(copy_array::<8>(&plaintext[8..16]));
    if body_end != footer_start {
        return Err(VaultError::InvalidFooter(
            "footer end does not match the end of the blocks",
        ));
    }
    let plaintext_sha256 = copy_array::<32>(&plaintext[16..48]);
    let options = u64::from_be_bytes(copy_array::<8>(&plaintext[48..56]));
    if options & !FOOTER_OPTION_COMPRESS != 0 {
        return Err(VaultError::InvalidFooter("unknown footer options"));
    }

    let block_count = usize::try_from(expected_blocks)
        .map_err(|_| VaultError::InvalidFooter("block table is too large"))?;
    let mut offsets = Vec::new();
    offsets
        .try_reserve_exact(block_count)
        .map_err(|_| VaultError::AllocationFailed)?;
    let mut previous: Option<u64> = None;
    for chunk in plaintext[FOOTER_FIXED_PLAINTEXT_LEN..].as_chunks::<8>().0 {
        let offset = u64::from_be_bytes(*chunk);
        if offset < header_end || offset >= footer_start {
            return Err(VaultError::InvalidFooter("block offset is out of bounds"));
        }
        if previous.is_none() && offset != header_end {
            return Err(VaultError::InvalidFooter(
                "first block does not start after the header",
            ));
        }
        if previous.is_some_and(|previous| offset <= previous) {
            return Err(VaultError::InvalidFooter(
                "block offsets are not strictly increasing",
            ));
        }
        offsets.push(offset);
        previous = Some(offset);
    }
    if let Some(&last) = offsets.last() {
        let minimum_last_record = last
            .checked_add(BLOCK_RECORD_HEADER_LEN as u64 + AEAD_TAG_LEN as u64)
            .ok_or(VaultError::InvalidFooter("block offset overflow"))?;
        if minimum_last_record > footer_start {
            return Err(VaultError::InvalidFooter("last block overlaps the footer"));
        }
    }
    Ok(FooterData {
        offsets,
        plaintext_sha256,
    })
}

fn open_footer_ciphertext(
    context: &HeaderContext,
    encrypted_footer: &[u8],
    encrypted_footer_len: u32,
    expected_blocks: u64,
    header_end: u64,
    footer_start: u64,
) -> Result<FooterData, VaultError> {
    let expected_len = footer_plaintext_len(expected_blocks)?
        .checked_add(AEAD_TAG_LEN)
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;
    if encrypted_footer.len() != encrypted_footer_len as usize
        || encrypted_footer.len() != expected_len
    {
        return Err(VaultError::InvalidFooter("invalid encrypted footer length"));
    }
    let aad = context.footer_aad(encrypted_footer_len);
    let nonce = context.footer_nonce();
    let plaintext = crypto::open(context.keys.footer_key(), &nonce, encrypted_footer, &aad)
        .map_err(map_open_crypto_error)?;
    parse_footer_plaintext(&plaintext, expected_blocks, header_end, footer_start)
}

/// Sequentially reads and authenticates the footer after all blocks.
fn read_footer_sequential<R: Read + ?Sized>(
    reader: &mut R,
    context: &HeaderContext,
    metadata: &VaultMetadata,
    footer_start: u64,
) -> Result<FooterData, VaultError> {
    let expected_blocks = expected_block_count(metadata.original_size)?;
    let plaintext_len = footer_plaintext_len(expected_blocks)?;
    let encrypted_len = plaintext_len
        .checked_add(AEAD_TAG_LEN)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;

    let mut encrypted_footer = vec![0u8; encrypted_len as usize];
    read_exact_or_truncated(reader, &mut encrypted_footer, "footer")?;
    let mut length_bytes = [0u8; FOOTER_LENGTH_LEN];
    read_exact_or_truncated(reader, &mut length_bytes, "footer length")?;
    let stored_len = u32::from_be_bytes(length_bytes);
    if stored_len != encrypted_len {
        return Err(VaultError::InvalidFooter("footer length mismatch"));
    }

    let mut extra = [0u8; 1];
    loop {
        match reader.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => return Err(VaultError::TrailingData),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(VaultError::Io(error)),
        }
    }

    let header_end = context.header_end_offset();
    open_footer_ciphertext(
        context,
        &encrypted_footer,
        stored_len,
        expected_blocks,
        header_end,
        footer_start,
    )
}

struct FooterInfo {
    offsets: Vec<u64>,
    footer_start: u64,
}

/// Reads and authenticates the footer from a seekable container.
fn read_footer_seek<R: Read + Seek + ?Sized>(
    reader: &mut R,
    context: &HeaderContext,
    metadata: &VaultMetadata,
) -> Result<FooterInfo, VaultError> {
    let expected_blocks = expected_block_count(metadata.original_size)?;
    let plaintext_len = footer_plaintext_len(expected_blocks)?;
    let expected_encrypted_len = plaintext_len
        .checked_add(AEAD_TAG_LEN)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;

    let file_len = reader.seek(SeekFrom::End(0))?;
    let header_end = context.header_end_offset();
    let minimum_len = header_end
        .checked_add(expected_encrypted_len as u64 + FOOTER_LENGTH_LEN as u64)
        .ok_or(VaultError::InvalidFooter("container length overflow"))?;
    if file_len < minimum_len {
        return Err(VaultError::Truncated("footer"));
    }

    reader.seek(SeekFrom::Start(file_len - FOOTER_LENGTH_LEN as u64))?;
    let mut length_bytes = [0u8; FOOTER_LENGTH_LEN];
    read_exact_or_truncated(reader, &mut length_bytes, "footer length")?;
    let stored_len = u32::from_be_bytes(length_bytes);
    if stored_len != expected_encrypted_len {
        return Err(VaultError::InvalidFooter("footer length mismatch"));
    }

    let footer_start = file_len
        .checked_sub(FOOTER_LENGTH_LEN as u64 + stored_len as u64)
        .ok_or(VaultError::InvalidFooter("container length underflow"))?;
    if footer_start < header_end {
        return Err(VaultError::InvalidFooter("footer overlaps the header"));
    }
    reader.seek(SeekFrom::Start(footer_start))?;
    let mut encrypted_footer = vec![0u8; stored_len as usize];
    read_exact_or_truncated(reader, &mut encrypted_footer, "footer")?;
    let FooterData { offsets, .. } = open_footer_ciphertext(
        context,
        &encrypted_footer,
        stored_len,
        expected_blocks,
        header_end,
        footer_start,
    )?;
    Ok(FooterInfo {
        offsets,
        footer_start,
    })
}

fn write_encrypted<R: Read, W: Write + ?Sized>(
    master_key: &MasterKey,
    reader: &mut R,
    writer: &mut W,
    metadata: &VaultMetadata,
    options: EncryptOptions,
) -> Result<EncryptReport, VaultError> {
    metadata.validate()?;
    let expected_blocks = expected_block_count(metadata.original_size)?;
    let context = seal_header(master_key, metadata, options.suite)?;

    writer.write_all(&context.prefix_bytes)?;
    writer.write_all(&context.encrypted_header)?;

    let mut position = context.header_end_offset();
    let mut offsets = Vec::new();
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut compressed_blocks = 0u64;
    let mut raw_blocks = 0u64;
    let mut stored_block_bytes = 0u64;
    let mut raw_block_bytes = 0u64;

    let mut buffer = Zeroizing::new(vec![0u8; BLOCK_PLAIN_SIZE]);
    loop {
        let filled = read_up_to(reader, &mut buffer[..]).map_err(VaultError::Io)?;
        if filled == 0 {
            break;
        }
        let actual = total
            .checked_add(filled as u64)
            .ok_or(VaultError::SizeMismatch {
                expected: metadata.original_size,
                actual: u64::MAX,
            })?;
        if actual > metadata.original_size {
            return Err(VaultError::SizeMismatch {
                expected: metadata.original_size,
                actual,
            });
        }
        let index = offsets.len() as u64;
        if index >= MAX_BLOCKS {
            return Err(VaultError::FileTooLarge(metadata.original_size));
        }
        let block = encode_block(&context, index, &buffer[..filled], options.compress)?;
        writer.write_all(&block.record)?;
        offsets.push(position);
        position = position
            .checked_add(block.record.len() as u64)
            .ok_or(VaultError::FileTooLarge(u64::MAX))?;
        hasher.update(&buffer[..filled]);
        stored_block_bytes = stored_block_bytes
            .checked_add(block.stored_len)
            .ok_or(VaultError::AllocationFailed)?;
        raw_block_bytes = raw_block_bytes
            .checked_add(filled as u64 + AEAD_TAG_LEN as u64)
            .ok_or(VaultError::AllocationFailed)?;
        if block.compressed {
            compressed_blocks = compressed_blocks.saturating_add(1);
        } else {
            raw_blocks = raw_blocks.saturating_add(1);
        }
        total = actual;
        if filled < BLOCK_PLAIN_SIZE {
            break;
        }
    }

    if total != metadata.original_size {
        return Err(VaultError::SizeMismatch {
            expected: metadata.original_size,
            actual: total,
        });
    }
    if offsets.len() as u64 != expected_blocks {
        return Err(VaultError::SizeMismatch {
            expected: expected_blocks,
            actual: offsets.len() as u64,
        });
    }

    let digest: [u8; 32] = hasher.finalize().into();
    write_footer(
        writer,
        &context,
        &offsets,
        position,
        &digest,
        options.compress,
    )?;
    let saved_bytes = if options.compress {
        raw_block_bytes.saturating_sub(stored_block_bytes)
    } else {
        0
    };
    Ok(EncryptReport {
        suite: options.suite,
        compression_enabled: options.compress,
        blocks: offsets.len() as u64,
        compressed_blocks,
        raw_blocks,
        plaintext_bytes: total,
        stored_block_bytes,
        raw_block_bytes,
        saved_bytes,
    })
}

pub(crate) fn decrypt_stream<R: Read, F>(
    master_key: &MasterKey,
    reader: R,
    mut on_chunk: F,
) -> Result<(VaultMetadata, [u8; 32]), VaultError>
where
    F: FnMut(&[u8]) -> Result<(), VaultError>,
{
    let mut reader = BufReader::new(reader);
    let (context, metadata) = open_header(master_key, &mut reader)?;
    if metadata.is_expired(unix_timestamp_now()?) {
        return Err(VaultError::Expired);
    }
    let block_count = expected_block_count(metadata.original_size)?;
    let mut footer_start = context.header_end_offset();
    let mut hasher = Sha256::new();

    for index in 0..block_count {
        let (block, record_len) = read_block(&mut reader, &context, index, metadata.original_size)?;
        footer_start = footer_start
            .checked_add(record_len)
            .ok_or(VaultError::InvalidFooter("container length overflow"))?;
        hasher.update(&block);
        on_chunk(&block)?;
    }

    let footer = read_footer_sequential(&mut reader, &context, &metadata, footer_start)?;
    let digest: [u8; 32] = hasher.finalize().into();
    if digest != footer.plaintext_sha256 {
        return Err(VaultError::PlaintextHashMismatch);
    }
    Ok((metadata, digest))
}

mod range_cache;
pub(crate) use range_cache::RangeCache;
use range_cache::Version;

fn decrypt_range_reader<R: Read + Seek + ?Sized>(
    master_key: &MasterKey,
    reader: &mut R,
    offset: u64,
    length: u64,
    cache: Option<(&mut RangeCache, Version)>,
) -> Result<(VaultMetadata, Zeroizing<Vec<u8>>), VaultError> {
    reader.seek(SeekFrom::Start(0))?;
    let (context, metadata) = open_header(master_key, reader)?;
    if metadata.is_expired(unix_timestamp_now()?) {
        return Err(VaultError::Expired);
    }
    let total_size = metadata.original_size;
    if offset > total_size {
        return Err(VaultError::InvalidRange);
    }
    let wanted = length.min(total_size - offset);
    let wanted_usize = usize::try_from(wanted).map_err(|_| VaultError::AllocationFailed)?;
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(wanted_usize)
        .map_err(|_| VaultError::AllocationFailed)?;
    if wanted_usize == 0 {
        return Ok((metadata, output));
    }

    let fresh;
    let footer = if let Some((cache, version)) = cache.filter(|_| range_cache::fits(total_size)) {
        cache.lookup(reader, &context, &metadata, version)?
    } else {
        fresh = read_footer_seek(reader, &context, &metadata)?;
        &fresh
    };
    let block_size = BLOCK_PLAIN_SIZE as u64;
    let first_block = offset / block_size;
    let last_block = (offset + wanted - 1) / block_size;
    let range_end = offset + wanted;

    let mut next_position = None;
    for index in first_block..=last_block {
        let position = *footer
            .offsets
            .get(usize::try_from(index).map_err(|_| VaultError::InvalidFooter("bad index"))?)
            .ok_or(VaultError::InvalidFooter("block offset missing"))?;
        if position < context.header_end_offset() || position >= footer.footer_start {
            return Err(VaultError::InvalidFooter("block offset out of bounds"));
        }
        if next_position != Some(position) {
            reader.seek(SeekFrom::Start(position))?;
        }
        let (block, record_len) = read_block(reader, &context, index, metadata.original_size)?;
        let record_end = position
            .checked_add(record_len)
            .ok_or(VaultError::InvalidFooter("block offset overflow"))?;
        next_position = Some(record_end);
        if record_end > footer.footer_start {
            return Err(VaultError::InvalidFooter("block overlaps the footer"));
        }

        let block_start = index * block_size;
        let block_end = block_start + block.len() as u64;
        let copy_start = offset.max(block_start);
        let copy_end = range_end.min(block_end);
        if copy_start < copy_end {
            let from = (copy_start - block_start) as usize;
            let to = (copy_end - block_start) as usize;
            output.extend_from_slice(&block[from..to]);
        }
    }

    if output.len() != wanted_usize {
        return Err(VaultError::SizeMismatch {
            expected: wanted,
            actual: output.len() as u64,
        });
    }
    Ok((metadata, output))
}

/// Encrypts plaintext into a `.vault` container in memory.
///
/// `metadata.original_size` must equal `plaintext.len()`.
///
/// # Errors
///
/// Returns [`VaultError::SizeMismatch`] when the size does not match,
/// [`VaultError::InvalidOriginalName`] / [`VaultError::InvalidMimeType`] /
/// [`VaultError::FileTooLarge`] for invalid metadata, and crypto or allocation
/// errors from the underlying primitives.
pub fn encrypt_bytes(
    master_key: &MasterKey,
    plaintext: &[u8],
    metadata: &VaultMetadata,
) -> Result<Vec<u8>, VaultError> {
    encrypt_bytes_with_options(master_key, plaintext, metadata, EncryptOptions::default())
}

/// Encrypts plaintext into a `.vault` container in memory with explicit
/// options (cipher suite).
///
/// # Errors
///
/// See [`encrypt_bytes`].
pub fn encrypt_bytes_with_options(
    master_key: &MasterKey,
    plaintext: &[u8],
    metadata: &VaultMetadata,
    options: EncryptOptions,
) -> Result<Vec<u8>, VaultError> {
    encrypt_bytes_with_report(master_key, plaintext, metadata, options)
        .map(|(container, _report)| container)
}

/// Encrypts plaintext into a `.vault` container in memory and returns
/// compression statistics alongside the container.
///
/// # Errors
///
/// See [`encrypt_bytes`].
pub fn encrypt_bytes_with_report(
    master_key: &MasterKey,
    plaintext: &[u8],
    metadata: &VaultMetadata,
    options: EncryptOptions,
) -> Result<(Vec<u8>, EncryptReport), VaultError> {
    metadata.validate()?;
    let actual_size =
        u64::try_from(plaintext.len()).map_err(|_| VaultError::FileTooLarge(u64::MAX))?;
    if actual_size != metadata.original_size {
        return Err(VaultError::SizeMismatch {
            expected: metadata.original_size,
            actual: actual_size,
        });
    }

    let mut container = Vec::new();
    let mut source = Cursor::new(plaintext);
    let report = write_encrypted(master_key, &mut source, &mut container, metadata, options)?;
    Ok((container, report))
}

/// Encrypts everything readable from `reader` into `writer` as a `.vault`
/// container using independent blocks.
///
/// `metadata.original_size` must equal the number of bytes actually read.
/// If the reader produces a different amount, [`VaultError::SizeMismatch`] is
/// returned; bytes already written must then be discarded by the caller.
///
/// # Errors
///
/// Metadata, I/O, size and cryptographic errors.
pub fn encrypt_reader<R: Read, W: Write>(
    master_key: &MasterKey,
    mut reader: R,
    mut writer: W,
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    let _report = encrypt_reader_with_options(
        master_key,
        &mut reader,
        &mut writer,
        metadata,
        EncryptOptions::default(),
    )?;
    Ok(())
}

/// Like [`encrypt_reader`], with explicit options (cipher suite).
///
/// # Errors
///
/// See [`encrypt_reader`].
pub fn encrypt_reader_with_options<R: Read, W: Write + ?Sized>(
    master_key: &MasterKey,
    mut reader: R,
    writer: &mut W,
    metadata: &VaultMetadata,
    options: EncryptOptions,
) -> Result<EncryptReport, VaultError> {
    metadata.validate()?;
    write_encrypted(master_key, &mut reader, writer, metadata, options)
}

/// Reads and authenticates only the header of a container, without reading
/// its body.
///
/// # Errors
///
/// Returns format, authentication or I/O errors.
pub fn read_metadata_from_reader<R: Read>(
    master_key: &MasterKey,
    mut reader: R,
) -> Result<VaultMetadata, VaultError> {
    let (_context, metadata) = open_header(master_key, &mut reader)?;
    Ok(metadata)
}

/// Authenticate the two indexes without reading plaintext blocks or enforcing TTL.
pub(crate) fn inspect_structure(
    key: &MasterKey,
    file: &mut File,
) -> Result<(VaultMetadata, u64), VaultError> {
    let (context, metadata) = open_header(key, file)?;
    let footer = read_footer_seek(file, &context, &metadata)?;
    // Compare payload lengths only. Index records and authentication tags
    // are present with and without compression.
    let overhead = footer.offsets.len() as u64 * (BLOCK_RECORD_HEADER_LEN + AEAD_TAG_LEN) as u64;
    let payload = footer
        .footer_start
        .checked_sub(context.header_end_offset() + overhead)
        .ok_or(VaultError::InvalidFooter(
            "body shorter than record overhead",
        ))?;
    let savings = metadata
        .original_size
        .checked_sub(payload)
        .ok_or(VaultError::InvalidFooter(
            "stored payload larger than original",
        ))?;
    Ok((metadata, savings))
}

/// Reads and authenticates the header of an in-memory container without
/// inspecting its body.
///
/// # Errors
///
/// Returns format, authentication or I/O errors.
pub fn read_metadata_from_bytes(
    master_key: &MasterKey,
    container: &[u8],
) -> Result<VaultMetadata, VaultError> {
    read_metadata_from_reader(master_key, Cursor::new(container))
}

/// Opens a vault file and authenticates only its header.
///
/// # Errors
///
/// Returns format, authentication or I/O errors.
pub fn read_metadata_from_file(
    master_key: &MasterKey,
    vault_path: &Path,
) -> Result<VaultMetadata, VaultError> {
    let file = File::open(vault_path)?;
    read_metadata_from_reader(master_key, file)
}

/// Decrypts a `.vault` container from memory into a [`DecryptedVault`].
///
/// Plaintext is returned only after every block and the footer have been
/// authenticated, the block count matches the authenticated size, and no
/// trailing data is present.
///
/// # Errors
///
/// Returns format, authentication, size or allocation errors.
pub fn decrypt_bytes(
    master_key: &MasterKey,
    container: &[u8],
) -> Result<DecryptedVault, VaultError> {
    let mut plaintext = Zeroizing::new(Vec::new());
    let (metadata, _) = decrypt_stream(master_key, Cursor::new(container), |chunk| {
        plaintext
            .try_reserve(chunk.len())
            .map_err(|_| VaultError::AllocationFailed)?;
        plaintext.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(DecryptedVault {
        metadata,
        plaintext,
    })
}

/// Decrypts a `.vault` container from `reader`, writing authenticated blocks to
/// `writer`.
///
/// Blocks are written only after their own AEAD tag has been verified, but if
/// the footer or a later block fails authentication, earlier blocks have
/// already been written. Callers exporting to disk must write into a temporary
/// file and rename it only after this function returns `Ok`.
///
/// # Errors
///
/// Returns format, authentication, size or I/O errors.
pub fn decrypt_to_writer<R: Read, W: Write>(
    master_key: &MasterKey,
    reader: R,
    mut writer: W,
) -> Result<VaultMetadata, VaultError> {
    decrypt_stream(master_key, reader, |chunk| {
        writer.write_all(chunk)?;
        Ok(())
    })
    .map(|(metadata, _)| metadata)
}

/// Opens and fully decrypts a vault file into memory.
///
/// # Errors
///
/// Returns format, authentication, I/O or allocation errors.
pub fn decrypt_file(
    master_key: &MasterKey,
    vault_path: &Path,
) -> Result<DecryptedVault, VaultError> {
    let file = File::open(vault_path)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    let (metadata, _) = decrypt_stream(master_key, file, |chunk| {
        plaintext
            .try_reserve(chunk.len())
            .map_err(|_| VaultError::AllocationFailed)?;
        plaintext.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(DecryptedVault {
        metadata,
        plaintext,
    })
}

/// Decrypts an arbitrary plaintext byte range from an in-memory container.
///
/// Only the blocks that overlap `[offset, offset + length)` and the footer are
/// authenticated. If the range extends past the end of the file, the returned
/// bytes are truncated at the end of the file. A zero-length range returns no
/// bytes. The returned plaintext buffer is zeroized on drop.
///
/// # Errors
///
/// Returns [`VaultError::InvalidRange`] when `offset` is past the end of the
/// file, and format, authentication, allocation or I/O errors.
pub fn decrypt_bytes_range(
    master_key: &MasterKey,
    container: &[u8],
    offset: u64,
    length: u64,
) -> Result<(VaultMetadata, Zeroizing<Vec<u8>>), VaultError> {
    let mut cursor = Cursor::new(container);
    decrypt_range_reader(master_key, &mut cursor, offset, length, None)
}

/// Decrypts an arbitrary plaintext byte range from a `.vault` file without
/// reading the whole file.
///
/// # Errors
///
/// See [`decrypt_bytes_range`] plus file I/O errors.
pub fn decrypt_file_range(
    master_key: &MasterKey,
    vault_path: &Path,
    offset: u64,
    length: u64,
) -> Result<(VaultMetadata, Zeroizing<Vec<u8>>), VaultError> {
    let mut file = File::open(vault_path)?;
    decrypt_range_reader(master_key, &mut file, offset, length, None)
}

pub(crate) fn create_temp_file_near(
    destination_path: &Path,
) -> Result<(PathBuf, File), VaultError> {
    let parent = destination_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    const HEX: &[u8; 16] = b"0123456789abcdef";

    for _ in 0..16 {
        let mut random = [0u8; 12];
        crypto::fill_random(&mut random)?;

        let mut name = String::from(".cryptosneaker-");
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
            Err(error) => return Err(VaultError::Io(error)),
        }
    }

    Err(VaultError::TempFileCreationFailed)
}

struct TrackedReader<'a> {
    file: File,
    progress: &'a dyn Fn(usize) -> io::Result<()>,
}
impl Read for TrackedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        (self.progress)(n)?;
        Ok(n)
    }
}

fn write_temp_vault(
    master_key: &MasterKey,
    source_file: TrackedReader<'_>,
    temp_file: File,
    metadata: &VaultMetadata,
    options: EncryptOptions,
) -> Result<EncryptReport, VaultError> {
    let mut reader = BufReader::new(source_file);
    let mut writer = BufWriter::new(temp_file);

    let report = write_encrypted(master_key, &mut reader, &mut writer, metadata, options)?;
    writer.flush()?;
    let file = writer
        .into_inner()
        .map_err(|error| VaultError::Io(error.into_error()))?;
    file.sync_all()?;
    Ok(report)
}

/// Encrypts a regular file into a new `.vault` file using bounded memory.
///
/// The container is written to a unique temporary file in the destination
/// directory, flushed with `sync_all` and only then renamed to
/// `destination_path`. Existing destinations are not overwritten.
///
/// # Errors
///
/// Returns [`VaultError::DestinationExists`] if `destination_path` already
/// exists, [`VaultError::NotRegularFile`] if the source is not a regular file,
/// [`VaultError::SizeMismatch`] if the source size disagrees with metadata
/// (or changes while reading), and I/O or cryptographic errors.
pub fn encrypt_file(
    master_key: &MasterKey,
    source_path: &Path,
    destination_path: &Path,
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    let _report = encrypt_file_with_options(
        master_key,
        source_path,
        destination_path,
        metadata,
        EncryptOptions::default(),
    )?;
    Ok(())
}

/// Like [`encrypt_file`], with explicit options (cipher suite).
///
/// # Errors
///
/// See [`encrypt_file`].
pub fn encrypt_file_with_options(
    master_key: &MasterKey,
    source_path: &Path,
    destination_path: &Path,
    metadata: &VaultMetadata,
    options: EncryptOptions,
) -> Result<EncryptReport, VaultError> {
    metadata.validate()?;

    let source_metadata = fs::metadata(source_path)?;
    if !source_metadata.is_file() {
        return Err(VaultError::NotRegularFile(source_path.to_path_buf()));
    }
    encrypt_open_file(
        master_key,
        File::open(source_path)?,
        destination_path,
        metadata,
        options,
        &|_| Ok(()),
    )
}

pub(crate) fn encrypt_open_file(
    master_key: &MasterKey,
    source: File,
    destination_path: &Path,
    metadata: &VaultMetadata,
    options: EncryptOptions,
    progress: &dyn Fn(usize) -> io::Result<()>,
) -> Result<EncryptReport, VaultError> {
    metadata.validate()?;
    let source_metadata = source.metadata()?;
    if source_metadata.len() != metadata.original_size {
        return Err(VaultError::SizeMismatch {
            expected: metadata.original_size,
            actual: source_metadata.len(),
        });
    }
    if destination_path.exists() {
        return Err(VaultError::DestinationExists(
            destination_path.to_path_buf(),
        ));
    }

    let (temp_path, temp_file) = create_temp_file_near(destination_path)?;
    let result = write_temp_vault(
        master_key,
        TrackedReader {
            file: source,
            progress,
        },
        temp_file,
        metadata,
        options,
    )
    .and_then(|report| {
        progress(0)?;
        if destination_path.exists() {
            return Err(VaultError::DestinationExists(
                destination_path.to_path_buf(),
            ));
        }
        fs::rename(&temp_path, destination_path).map_err(VaultError::Io)?;
        Ok(report)
    });

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

/// Writes an encrypted directory marker container to a new `.vault` file.
///
/// `metadata` must be a directory entry created with [`VaultMetadata::directory`].
/// The container has zero blocks; the file is written atomically through a
/// temporary file and existing destinations are not overwritten.
///
/// # Errors
///
/// Returns [`VaultError::InvalidRelativePath`] when `metadata` is not a
/// directory marker, [`VaultError::DestinationExists`], or I/O/crypto errors.
pub fn encrypt_directory_marker(
    master_key: &MasterKey,
    destination_path: &Path,
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    metadata.validate()?;
    if !metadata.is_directory {
        return Err(VaultError::InvalidRelativePath(
            "directory marker metadata must have is_directory = true",
        ));
    }
    if destination_path.exists() {
        return Err(VaultError::DestinationExists(
            destination_path.to_path_buf(),
        ));
    }

    let (temp_path, temp_file) = create_temp_file_near(destination_path)?;
    let write_result = (|| -> Result<(), VaultError> {
        let mut writer = BufWriter::new(temp_file);
        let mut empty = Cursor::new(&[][..]);
        let _report = write_encrypted(
            master_key,
            &mut empty,
            &mut writer,
            metadata,
            EncryptOptions::default(),
        )?;
        writer.flush()?;
        let file = writer
            .into_inner()
            .map_err(|error| VaultError::Io(error.into_error()))?;
        file.sync_all()?;
        if destination_path.exists() {
            return Err(VaultError::DestinationExists(
                destination_path.to_path_buf(),
            ));
        }
        fs::rename(&temp_path, destination_path).map_err(VaultError::Io)
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

/// Atomically writes arbitrary bytes to `destination`, replacing an existing
/// file if present.
///
/// A unique temporary file is written in the destination directory, flushed
/// with `sync_all`, and then renamed over `destination`. Callers are
/// responsible for passing authenticated ciphertext (for example the output of
/// [`encrypt_bytes_with_options`]).
///
/// # Errors
///
/// Returns I/O errors or [`VaultError::TempFileCreationFailed`].
pub fn write_atomic_file(destination: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let (temp_path, mut temp_file) = create_temp_file_near(destination)?;
    let result = (|| -> std::io::Result<()> {
        temp_file.write_all(bytes)?;
        temp_file.flush()?;
        temp_file.sync_all()?;
        drop(temp_file);
        fs::rename(&temp_path, destination)
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(VaultError::Io(error));
    }
    Ok(())
}

/// Best-effort secure deletion of a regular file: overwrite every byte with
/// zeros, flush and `sync_all`, then unlink the file.
///
/// # Limitations
///
/// On SSDs with wear levelling, copy-on-write filesystems, NTFS journals,
/// Volume Shadow Copies, backups or cloud sync this cannot guarantee that old
/// blocks are physically destroyed.
///
/// # Errors
///
/// Returns [`VaultError::NotRegularFile`] for non-regular files, or an I/O
/// error if opening, overwriting, syncing or removing fails.
pub fn secure_delete_file(path: &Path) -> Result<(), VaultError> {
    let link_metadata = fs::symlink_metadata(path)?;
    if !link_metadata.file_type().is_file() {
        return Err(VaultError::NotRegularFile(path.to_path_buf()));
    }

    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut remaining = file.metadata()?.len();
    let zeros = vec![0u8; ZERO_BLOCK_LEN];

    while remaining > 0 {
        let take = remaining.min(ZERO_BLOCK_LEN as u64);
        let batch = usize::try_from(take).map_err(|_| VaultError::FileTooLarge(remaining))?;
        file.write_all(&zeros[..batch])?;
        remaining -= take;
    }
    file.flush()?;
    file.sync_all()?;
    drop(file);

    fs::remove_file(path)?;
    Ok(())
}

/// Builds validated metadata for an existing regular file.
///
/// # Errors
///
/// Returns [`VaultError::NotRegularFile`] for non-regular files,
/// [`VaultError::InvalidOriginalName`] when the file name is not valid UTF-8
/// or violates Windows naming rules, and I/O or validation errors.
pub fn metadata_for_path(
    source_path: &Path,
    created_at: Option<u64>,
) -> Result<VaultMetadata, VaultError> {
    metadata_for_path_with_relative(source_path, created_at, None)
}

/// Like [`metadata_for_path`], but stores a virtual relative path inside the
/// vault tree (for example `docs/report.pdf`). The leaf of `relative_path`
/// must equal the source file name.
///
/// # Errors
///
/// See [`metadata_for_path`] plus [`VaultError::InvalidRelativePath`].
pub fn metadata_for_path_with_relative(
    source_path: &Path,
    created_at: Option<u64>,
    relative_path: Option<&str>,
) -> Result<VaultMetadata, VaultError> {
    let metadata = fs::metadata(source_path)?;
    if !metadata.is_file() {
        return Err(VaultError::NotRegularFile(source_path.to_path_buf()));
    }

    let original_name = source_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(VaultError::InvalidOriginalName(
            "file name is missing or not valid Unicode",
        ))?;
    let created_at = match created_at {
        Some(value) => value,
        None => unix_timestamp_now()?,
    };
    let mime_type = guess_mime_type(original_name);
    let metadata = VaultMetadata::new(original_name, metadata.len(), created_at, mime_type)?;
    match relative_path {
        Some(path) => metadata.with_relative_path(path),
        None => Ok(metadata),
    }
}

/// Current Unix timestamp in seconds (UTC).
///
/// # Errors
///
/// Returns [`VaultError::ClockBeforeUnixEpoch`] if the system clock is set
/// before 1970-01-01.
pub fn unix_timestamp_now() -> Result<u64, VaultError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| VaultError::ClockBeforeUnixEpoch)
}

/// Returns `true` when the path has the `.vault` extension (ASCII
/// case-insensitive).
#[must_use]
pub fn has_vault_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(VAULT_EXTENSION))
}

/// Guesses a MIME type for metadata from a file name.
#[must_use]
pub fn guess_mime_type(original_name: &str) -> &'static str {
    let extension = Path::new(original_name)
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase);

    match extension.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("pdf") => "application/pdf",
        Some(
            "txt" | "text" | "log" | "md" | "markdown" | "rst" | "ini" | "cfg" | "conf" | "toml"
            | "yaml" | "yml" | "json" | "xml" | "csv" | "tsv" | "rs" | "py" | "js" | "mjs" | "cjs"
            | "ts" | "tsx" | "jsx" | "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "cs" | "go"
            | "java" | "kt" | "kts" | "swift" | "rb" | "php" | "pl" | "lua" | "sh" | "bash" | "zsh"
            | "ps1" | "bat" | "cmd" | "sql" | "html" | "htm" | "css" | "scss" | "sass" | "less"
            | "vue" | "svelte" | "gradle" | "properties" | "tex" | "org" | "diff" | "patch",
        ) => "text/plain",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_hash_mismatch_is_rejected_by_full_decryption() {
        let master = MasterKey::from_bytes([0x11; 32]);
        let plaintext = b"authenticated plaintext hash test";
        let metadata = VaultMetadata::new(
            "hash.txt",
            plaintext.len() as u64,
            1_700_000_000,
            "text/plain",
        )
        .unwrap();
        let context = seal_header(&master, &metadata, CipherSuite::XChaCha20Poly1305).unwrap();
        let offset = context.header_end_offset();
        let block = encode_block(&context, 0, plaintext, true).unwrap();

        let build_container = |hash: &[u8; 32]| {
            let mut container = Vec::new();
            container.extend_from_slice(&context.prefix_bytes);
            container.extend_from_slice(&context.encrypted_header);
            container.extend_from_slice(&block.record);
            let body_end = container.len() as u64;
            write_footer(&mut container, &context, &[offset], body_end, hash, true).unwrap();
            container
        };

        let wrong_hash = [0u8; 32];
        let bad_container = build_container(&wrong_hash);
        assert!(matches!(
            decrypt_bytes(&master, &bad_container),
            Err(VaultError::PlaintextHashMismatch)
        ));

        let good_hash: [u8; 32] = Sha256::digest(plaintext).into();
        let good_container = build_container(&good_hash);
        let decrypted = decrypt_bytes(&master, &good_container).unwrap();
        assert_eq!(decrypted.plaintext(), plaintext);
    }
}
