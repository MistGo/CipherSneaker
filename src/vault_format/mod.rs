//! Block-based `.vault` container: authenticated header, independently
//! authenticated 64 KiB blocks, encrypted offset footer, random range reads,
//! atomic file encryption and best-effort secure deletion.
//!
//! # Wire format (pre-release block format, version 2)
//!
//! All integers are big-endian.
//!
//! ```text
//! prefix (70 bytes) | encrypted header | block 0 | block 1 | ... | encrypted footer | footer length (4)
//! ```
//!
//! | Offset | Size | Field |
//! |---:|---:|---|
//! | 0 | 8 | Magic `VAULT\0\x02\0` |
//! | 8 | 16 | Random per-file salt for HKDF-SHA256 |
//! | 24 | 24 | Header nonce slot (suite 1 uses 24 bytes; suite 2 uses 12, suite 3 uses 16 and the rest must be zero) |
//! | 48 | 16 | Random prefix slot for per-block and footer nonces (unused bytes are zero) |
//! | 64 | 2 | Cipher suite identifier (`u16`; 1 = XChaCha20-Poly1305, 2 = AES-256-GCM, 3 = Kuznyechik-MGM) |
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
//! * Block nonce: the suite's nonce prefix followed by the 8-byte block
//!   index. Suite 1 uses a 16-byte prefix (24-byte nonce); suite 2 uses a
//!   4-byte prefix (12-byte nonce), suite 3 uses an 8-byte prefix (16-byte nonce). Each block is a 20-byte record header
//!   followed by the AEAD
//!   ciphertext (with 16-byte tag):
//!   `[u64 index][u8 flags][3 reserved zero bytes][u32 stored_len][u32 plaintext_len]`.
//!   Block AAD: the 70-byte prefix, the encrypted header and the 20-byte record
//!   header. `flags` bit 1 marks the final block and bit 0 marks
//!   Zstandard compression; all other bits are zero. A block is compressed
//!   only when it becomes smaller. Blocks hold up to 64 KiB of plaintext;
//!   every block except the last is exactly 64 KiB.
//! * Footer nonce: the suite's block nonce prefix followed by `u64::MAX`;
//!   the footer has its own HKDF-derived key. Footer plaintext:
//!   `[u64 block_count][u64 body_end][u8 plaintext_sha256[32]][u64 options][u64 offset]*[u32 padding_len][u8 padding]`.
//!   Footer AAD: the 70-byte prefix, the encrypted header, the ASCII domain
//!   `CSFTR002` and the `u32` footer length. Padding is random but
//!   authenticated; its length is canonical for the container size class.
//!
//! The authenticated metadata stores the exact original size. The number of
//! blocks and every block's plaintext length are derived from it, so full
//! decryption rejects truncation, reordering, appended data and cross-file
//! splicing. Non-empty range reads authenticate the footer and overlapping
//! blocks; zero-length range reads authenticate only the header.

#![forbid(unsafe_code)]

mod block;
mod concealment;
mod footer;
mod header;
mod range_cache;
mod reader;
mod verification;
mod writer;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::protected::ProtectedBuffer;

use crate::crypto::{CryptoError, AEAD_NONCE_LEN, AEAD_TAG_LEN, SALT_LEN};

pub(crate) use concealment::normalize_file_timestamps;
pub use concealment::{
    padded_container_len, LINEAR_CLASS_STEP, MAX_FOOTER_PADDING_LEN, MIN_CONTAINER_CLASS,
    NORMALIZED_FILESYSTEM_UNIX_SECONDS, POWER_OF_TWO_CLASS_LIMIT,
};
pub(crate) use range_cache::RangeCache;
pub(crate) use reader::decrypt_stream;
pub use reader::{
    decrypt_bytes, decrypt_bytes_range, decrypt_file, decrypt_file_range, decrypt_to_writer,
};
pub(crate) use verification::inspect_structure;
pub use verification::{
    read_metadata_from_bytes, read_metadata_from_file, read_metadata_from_reader,
};
pub(crate) use writer::{create_temp_file_near, encrypt_open_file};
pub use writer::{
    encrypt_bytes, encrypt_bytes_with_options, encrypt_bytes_with_report, encrypt_directory_marker,
    encrypt_directory_marker_with_options, encrypt_file, encrypt_file_with_options, encrypt_reader,
    encrypt_reader_with_options,
};

pub const MAGIC: [u8; 8] = *b"VAULT\x00\x02\x00";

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
/// Length of the footer `padding_len` field.
pub const FOOTER_PADDING_LEN_LEN: usize = 4;
/// Footer plaintext length excluding offsets and padding bytes.
pub const FOOTER_V2_FIXED_PLAINTEXT_LEN: usize =
    FOOTER_FIXED_PLAINTEXT_LEN + FOOTER_PADDING_LEN_LEN;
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
const BLOCK_FLAG_FINAL: u8 = 0x02;
const FOOTER_DOMAIN_V2: &[u8; 8] = b"CSFTR002";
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u16)]
pub enum CipherSuite {
    /// Suite 1: XChaCha20-Poly1305 (default).
    #[default]
    #[serde(rename = "xchacha20-poly1305")]
    XChaCha20Poly1305 = 1,
    /// Suite 2: AES-256-GCM for new version 2 containers.
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm = 2,
    /// Suite 3: Kuznyechik-MGM.
    #[serde(rename = "kuznyechik-mgm")]
    KuznyechikMgm = 3,
}

impl CipherSuite {
    /// Numeric identifier stored in the prefix and bound into HKDF labels.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// AEAD nonce length in bytes for this suite.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => AEAD_NONCE_LEN,
            Self::Aes256Gcm => crate::crypto::AES_GCM_NONCE_LEN,
            Self::KuznyechikMgm => crate::crypto::KUZNYECHIK_MGM_NONCE_LEN,
        }
    }

    /// Random prefix length used before the 8-byte block index in nonces.
    #[must_use]
    pub const fn block_nonce_prefix_len(self) -> usize {
        self.nonce_len() - 8
    }

    /// Human-readable name for selection in the interface.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305 (suite 1)",
            Self::Aes256Gcm => "AES-256-GCM (suite 2)",
            Self::KuznyechikMgm => "Kuznyechik-MGM (suite 3)",
        }
    }

    /// Parses a suite identifier from a container prefix.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::UnsupportedCipherSuite`] for unknown identifiers.
    pub fn from_id(id: u16) -> Result<Self, VaultError> {
        match id {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            3 => Ok(Self::KuznyechikMgm),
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
    /// Fixed-prefix fields violate the container's canonical constraints.
    InvalidHeader(&'static str),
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
                formatter.write_str("not a CipherSneaker vault: invalid magic bytes")
            }
            Self::InvalidHeader(reason) => {
                write!(formatter, "invalid vault header: {reason}")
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
    plaintext: ProtectedBuffer,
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
    pub fn into_parts(self) -> (VaultMetadata, ProtectedBuffer) {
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
    let result = (|| -> Result<(), VaultError> {
        temp_file.write_all(bytes)?;
        temp_file.flush()?;
        temp_file.sync_all()?;
        drop(temp_file);
        normalize_file_timestamps(&temp_path)?;
        fs::rename(&temp_path, destination).map_err(VaultError::Io)
    })();
    if let Err(error) = result {
        if let Err(cleanup) = fs::remove_file(&temp_path) {
            if cleanup.kind() != ErrorKind::NotFound {
                return Err(VaultError::Io(cleanup));
            }
        }
        return Err(error);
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
    secure_delete_file_with_progress(path, &mut |_| Ok(()))
}

fn open_regular(path: &Path, write: bool) -> Result<File, VaultError> {
    // Classify directories, symlinks, and other non-regular directory entries
    // before requesting regular-file write/delete access. The opened handle is
    // still validated below, so this check is never used as the security
    // decision for the object that will be read or overwritten.
    let link_metadata = fs::symlink_metadata(path)?;
    if !link_metadata.file_type().is_file() {
        return Err(VaultError::NotRegularFile(path.to_path_buf()));
    }
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the reparse point itself and inspect the resulting handle. A
        // path swapped after this call cannot redirect the handle to another
        // file during the overwrite.
        options.share_mode(0x0000_0007).custom_flags(0x0020_0000);
        if write {
            options.access_mode(0x8000_0000 | 0x4000_0000 | 0x0001_0000);
        }
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(VaultError::NotRegularFile(path.to_path_buf()));
        }
    }
    if !metadata.is_file() {
        return Err(VaultError::NotRegularFile(path.to_path_buf()));
    }
    Ok(file)
}

pub(crate) fn open_regular_read(path: &Path) -> Result<File, VaultError> {
    open_regular(path, false)
}

pub(crate) fn unlink_regular_file(path: &Path) -> Result<(), VaultError> {
    let file = open_regular(path, true)?;
    delete_open_file(file, path)?;
    Ok(())
}

fn open_regular_for_update(path: &Path) -> Result<File, VaultError> {
    open_regular(path, true)
}

fn delete_open_file(file: File, path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let _ = path;
        crate::win_security::delete_file_handle(&file)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        drop(file);
        fs::remove_file(path)
    }
}

/// Like [`secure_delete_file`], reporting bytes overwritten after each
/// successful write so a background job can show smooth progress. Returning an
/// I/O error from the callback stops the operation between overwrite chunks.
///
/// # Errors
///
/// See [`secure_delete_file`].
pub(crate) fn secure_delete_file_with_progress(
    path: &Path,
    progress: &mut dyn FnMut(usize) -> io::Result<()>,
) -> Result<(), VaultError> {
    let mut file = open_regular_for_update(path)?;
    let mut remaining = file.metadata()?.len();
    let zeros = vec![0u8; ZERO_BLOCK_LEN];

    while remaining > 0 {
        let take = remaining.min(ZERO_BLOCK_LEN as u64);
        let batch = usize::try_from(take).map_err(|_| VaultError::FileTooLarge(remaining))?;
        file.write_all(&zeros[..batch])?;
        progress(batch).map_err(VaultError::Io)?;
        remaining -= take;
    }
    file.flush()?;
    file.sync_all()?;
    delete_open_file(file, path)?;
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
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("ogg" | "oga") => "audio/ogg",
        Some("m4a") => "audio/mp4",
        Some("aac") => "audio/aac",
        Some("opus") => "audio/opus",
        Some("wma") => "audio/x-ms-wma",
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        Some("mov") => "video/quicktime",
        Some("wmv") => "video/x-ms-wmv",
        Some("mpeg" | "mpg") => "video/mpeg",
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
    use super::block::encode_block;
    use super::footer::write_footer;
    use super::header::seal_header;
    use super::*;
    use crate::crypto::MasterKey;
    use sha2::{Digest, Sha256};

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
        let block = encode_block(&context, 0, plaintext, true, true).unwrap();

        let build_container = |hash: &[u8; 32]| {
            let mut container = Vec::new();
            container.extend_from_slice(&context.prefix_bytes);
            container.extend_from_slice(&context.encrypted_header);
            container.extend_from_slice(&block.record);
            let body_end = container.len() as u64;
            let unpadded = body_end
                + FOOTER_V2_FIXED_PLAINTEXT_LEN as u64
                + 8
                + AEAD_TAG_LEN as u64
                + FOOTER_LENGTH_LEN as u64;
            let padding_len = (padded_container_len(unpadded).unwrap() - unpadded) as usize;
            write_footer(
                &mut container,
                &context,
                &[offset],
                body_end,
                hash,
                true,
                padding_len,
            )
            .unwrap();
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
