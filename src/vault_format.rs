//! Binary `.vault` container: authenticated header, STREAM-encrypted body,
//! streaming file helpers and best-effort secure deletion.
//!
//! # Wire format
//!
//! All integers are big-endian.
//!
//! Version 2 (current writer, magic `VAULT\0\x02\0`) compresses the plaintext
//! as a Zstandard frame stream **before** encrypting it. The compressed stream is
//! split into 64 KiB blocks for STREAM encryption. Version 1
//! (`VAULT\0\x01\0`) stores raw plaintext in the STREAM body and remains
//! readable for backward compatibility.
//!
//! | Offset | Size | Field |
//! |---:|---:|---|
//! | 0 | 8 | Magic: `VAULT\0\x02\0` (Zstandard) or `VAULT\0\x01\0` (raw v1) |
//! | 8 | 16 | Random per-file salt for HKDF-SHA256 |
//! | 24 | 24 | XChaCha20-Poly1305 nonce for the header |
//! | 48 | 19 | Base nonce for the STREAM body cipher |
//! | 67 | 2 | `u16` length `N` of the encrypted header (ciphertext + tag) |
//! | 69 | `N` | Encrypted JSON header |
//! | 69 + `N` | ... | Body chunks: `u32` length + ciphertext + 16-byte tag |
//!
//! The header is encrypted with the HKDF-derived `header_key`, using bytes
//! `0..67` of the prefix as associated data. Every body chunk is encrypted
//! with the independent `body_key` through `EncryptorBE32`/`DecryptorBE32`
//! (STREAM, 64 KiB plaintext chunks, 32-bit counter, final-block flag) and uses
//! the 69-byte prefix plus the encrypted header as associated data. This
//! binds the body to its header and defeats chunk reordering, truncation and
//! cross-file splicing.
//!
//! `Chunk Length` counts the ciphertext including the 16-byte Poly1305 tag,
//! so valid values are `16..=65552`. The header JSON always describes the
//! original plaintext size; for version 2 decompression is capped at that
//! size, so a malicious compressed stream cannot expand without bound.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::stream::{
    DecryptorBE32, EncryptorBE32, Nonce as StreamNonce, StreamBE32,
};
use chacha20poly1305::{Key, XChaCha20Poly1305};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    self, CryptoError, FileKeys, MasterKey, AEAD_NONCE_LEN, AEAD_TAG_LEN, SALT_LEN,
};

/// Legacy version 1 magic: raw (uncompressed) STREAM body.
pub const MAGIC_V1: [u8; 8] = *b"VAULT\x00\x01\x00";

/// Version 2 magic: Zstandard-frame-compressed body, encrypted with STREAM.
pub const MAGIC_V2: [u8; 8] = *b"VAULT\x00\x02\x00";

/// Magic bytes written at the beginning of new `.vault` containers.
pub const MAGIC: [u8; 8] = MAGIC_V2;

/// Compression mode of the STREAM body, encoded by the magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyCompression {
    /// Raw plaintext in STREAM chunks (legacy version 1).
    None,
    /// Zstandard frame stream split over STREAM chunks (version 2).
    Zstd,
}

/// Random per-file HKDF salt length.
pub const FILE_SALT_LEN: usize = SALT_LEN;

/// Header nonce length (XChaCha20-Poly1305).
pub const HEADER_NONCE_LEN: usize = AEAD_NONCE_LEN;

/// STREAM base nonce length: 24-byte XChaCha20 nonce minus 5 bytes of
/// counter/final-flag overhead.
pub const STREAM_NONCE_LEN: usize = 19;

/// Length of the encrypted-header length field.
pub const HEADER_LENGTH_LEN: usize = 2;

/// Length of a chunk length field.
pub const CHUNK_LENGTH_LEN: usize = 4;

/// Maximum plaintext size of one STREAM chunk: 64 KiB.
pub const STREAM_CHUNK_PLAIN_SIZE: usize = 64 * 1024;

/// Maximum ciphertext size of one STREAM chunk, including the 16-byte tag.
pub const STREAM_CHUNK_CIPHER_SIZE: usize = STREAM_CHUNK_PLAIN_SIZE + AEAD_TAG_LEN;

/// Minimal valid ciphertext size of a STREAM chunk (empty plaintext + tag).
pub const STREAM_CHUNK_MIN_CIPHER_SIZE: usize = AEAD_TAG_LEN;

/// Fixed prefix length: magic + salt + header nonce + stream nonce + header
/// length = 69 bytes.
pub const FIXED_PREFIX_LEN: usize = 69;

/// Length of the prefix slice authenticated as header AAD (everything except
/// the header length field itself, because the header length is included
/// there): 67 bytes.
pub const HEADER_AAD_LEN: usize = FIXED_PREFIX_LEN - HEADER_LENGTH_LEN;

/// Maximum encrypted header size representable by the `u16` length field.
pub const MAX_ENCRYPTED_HEADER_LEN: usize = u16::MAX as usize;

/// Maximum number of body chunks accepted by the format (32-bit STREAM
/// counter, with the final chunk at index `MAX_CHUNKS - 1`).
pub const MAX_CHUNKS: u64 = u32::MAX as u64;

/// Maximum plaintext size accepted by the format: `u32::MAX` chunks of 64 KiB.
pub const MAX_VAULT_PLAINTEXT_SIZE: u64 = MAX_CHUNKS * STREAM_CHUNK_PLAIN_SIZE as u64;

/// Maximum length of an original file name in UTF-16 code units (Windows
/// component limit).
pub const MAX_ORIGINAL_NAME_UTF16_UNITS: usize = 255;

/// Maximum MIME type length in bytes.
pub const MAX_MIME_TYPE_BYTES: usize = 255;

/// File extension of vault containers.
pub const VAULT_EXTENSION: &str = "vault";

const OFFSET_MAGIC: usize = 0;
const OFFSET_FILE_SALT: usize = OFFSET_MAGIC + MAGIC.len();
const OFFSET_HEADER_NONCE: usize = OFFSET_FILE_SALT + FILE_SALT_LEN;
const OFFSET_STREAM_NONCE: usize = OFFSET_HEADER_NONCE + HEADER_NONCE_LEN;
const OFFSET_HEADER_LENGTH: usize = OFFSET_STREAM_NONCE + STREAM_NONCE_LEN;

const _: () = assert!(OFFSET_HEADER_LENGTH + HEADER_LENGTH_LEN == FIXED_PREFIX_LEN);
const _: () = assert!(FIXED_PREFIX_LEN == 69);

const ZERO_BLOCK_LEN: usize = 64 * 1024;

type XStreamNonce = StreamNonce<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>;
type XEncryptor = EncryptorBE32<XChaCha20Poly1305>;
type XDecryptor = DecryptorBE32<XChaCha20Poly1305>;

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
        };
        metadata.validate()?;
        Ok(metadata)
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
        Ok(())
    }
}

impl Drop for VaultMetadata {
    fn drop(&mut self) {
        self.original_name.zeroize();
        self.mime_type.zeroize();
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
    /// The encrypted header length field is smaller than a Poly1305 tag.
    InvalidHeaderLength(usize),
    /// The encrypted header is longer than `u16::MAX` bytes.
    HeaderTooLarge(usize),
    /// The authenticated header could not be serialized as JSON.
    HeaderEncodingFailed,
    /// The authenticated header is not valid JSON or lacks required fields.
    InvalidHeaderEncoding,
    /// The original file name is not a safe Windows path component.
    InvalidOriginalName(&'static str),
    /// The MIME type fails format validation.
    InvalidMimeType(&'static str),
    /// The original size exceeds the maximum supported by the container.
    FileTooLarge(u64),
    /// AEAD authentication failed: wrong master key or modified container.
    AuthenticationFailed,
    /// The authenticated body is not a valid compressed stream, or it has
    /// trailing bytes after the end of the compressed frame.
    DecompressionFailed,
    /// The container ended before a required field or chunk was complete.
    Truncated(&'static str),
    /// A chunk length is outside `16..=65552`.
    InvalidChunkLength(u32),
    /// The body ended without a final STREAM chunk.
    MissingFinalChunk,
    /// The body contains more chunks than the STREAM counter permits.
    TooManyChunks,
    /// Metadata size, plaintext size and/or actual body size disagree.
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
            Self::InvalidMimeType(reason) => write!(formatter, "invalid MIME type: {reason}"),
            Self::FileTooLarge(size) => {
                write!(formatter, "file is too large for a vault: {size} bytes")
            }
            Self::AuthenticationFailed => {
                formatter.write_str("vault authentication failed: wrong key or corrupted data")
            }
            Self::DecompressionFailed => {
                formatter.write_str("compressed vault body is invalid or truncated")
            }
            Self::Truncated(field) => write!(formatter, "vault is truncated while reading {field}"),
            Self::InvalidChunkLength(length) => {
                write!(formatter, "invalid body chunk length: {length}")
            }
            Self::MissingFinalChunk => {
                formatter.write_str("vault body ended without a final chunk")
            }
            Self::TooManyChunks => formatter.write_str("vault body contains too many chunks"),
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
    compression: BodyCompression,
    file_salt: [u8; FILE_SALT_LEN],
    header_nonce: [u8; HEADER_NONCE_LEN],
    stream_nonce: [u8; STREAM_NONCE_LEN],
    encrypted_header_len: u16,
}

impl Prefix {
    fn generate() -> Result<Self, VaultError> {
        let mut prefix = Self {
            compression: BodyCompression::Zstd,
            file_salt: [0u8; FILE_SALT_LEN],
            header_nonce: [0u8; HEADER_NONCE_LEN],
            stream_nonce: [0u8; STREAM_NONCE_LEN],
            encrypted_header_len: 0,
        };
        crypto::fill_random(&mut prefix.file_salt)?;
        crypto::fill_random(&mut prefix.header_nonce)?;
        crypto::fill_random(&mut prefix.stream_nonce)?;
        Ok(prefix)
    }

    fn parse(bytes: &[u8; FIXED_PREFIX_LEN]) -> Result<Self, VaultError> {
        let compression = if bytes[..MAGIC.len()] == MAGIC_V2[..] {
            BodyCompression::Zstd
        } else if bytes[..MAGIC.len()] == MAGIC_V1[..] {
            BodyCompression::None
        } else {
            return Err(VaultError::InvalidMagic);
        };

        let file_salt = copy_array::<FILE_SALT_LEN>(&bytes[OFFSET_FILE_SALT..OFFSET_HEADER_NONCE]);
        let header_nonce =
            copy_array::<HEADER_NONCE_LEN>(&bytes[OFFSET_HEADER_NONCE..OFFSET_STREAM_NONCE]);
        let stream_nonce =
            copy_array::<STREAM_NONCE_LEN>(&bytes[OFFSET_STREAM_NONCE..OFFSET_HEADER_LENGTH]);
        let encrypted_header_len = u16::from_be_bytes(copy_array::<HEADER_LENGTH_LEN>(
            &bytes[OFFSET_HEADER_LENGTH..FIXED_PREFIX_LEN],
        ));

        if usize::from(encrypted_header_len) < AEAD_TAG_LEN {
            return Err(VaultError::InvalidHeaderLength(usize::from(
                encrypted_header_len,
            )));
        }

        Ok(Self {
            compression,
            file_salt,
            header_nonce,
            stream_nonce,
            encrypted_header_len,
        })
    }

    fn to_bytes(&self) -> [u8; FIXED_PREFIX_LEN] {
        let mut bytes = [0u8; FIXED_PREFIX_LEN];
        let magic = match self.compression {
            BodyCompression::None => MAGIC_V1,
            BodyCompression::Zstd => MAGIC_V2,
        };
        bytes[OFFSET_MAGIC..OFFSET_FILE_SALT].copy_from_slice(&magic);
        bytes[OFFSET_FILE_SALT..OFFSET_HEADER_NONCE].copy_from_slice(&self.file_salt);
        bytes[OFFSET_HEADER_NONCE..OFFSET_STREAM_NONCE].copy_from_slice(&self.header_nonce);
        bytes[OFFSET_STREAM_NONCE..OFFSET_HEADER_LENGTH].copy_from_slice(&self.stream_nonce);
        bytes[OFFSET_HEADER_LENGTH..FIXED_PREFIX_LEN]
            .copy_from_slice(&self.encrypted_header_len.to_be_bytes());
        bytes
    }
}

/// Header fields needed to write or decrypt the body of a container.
struct HeaderContext {
    prefix: Prefix,
    prefix_bytes: [u8; FIXED_PREFIX_LEN],
    encrypted_header: Vec<u8>,
    keys: FileKeys,
}

impl HeaderContext {
    fn body_aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(FIXED_PREFIX_LEN + self.encrypted_header.len());
        aad.extend_from_slice(&self.prefix_bytes);
        aad.extend_from_slice(&self.encrypted_header);
        aad
    }
}

fn copy_array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut array = [0u8; N];
    array.copy_from_slice(slice);
    array
}

fn validate_original_name(name: &str) -> Result<(), VaultError> {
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

fn seal_header(
    master_key: &MasterKey,
    metadata: &VaultMetadata,
) -> Result<HeaderContext, VaultError> {
    metadata.validate()?;

    let plaintext =
        Zeroizing::new(serde_json::to_vec(metadata).map_err(|_| VaultError::HeaderEncodingFailed)?);
    let encrypted_header_len = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or(VaultError::HeaderTooLarge(usize::MAX))?;
    if encrypted_header_len > MAX_ENCRYPTED_HEADER_LEN {
        return Err(VaultError::HeaderTooLarge(encrypted_header_len));
    }

    let mut prefix = Prefix::generate()?;
    prefix.encrypted_header_len = u16::try_from(encrypted_header_len)
        .map_err(|_| VaultError::HeaderTooLarge(encrypted_header_len))?;
    let prefix_bytes = prefix.to_bytes();

    let keys = crypto::derive_file_keys(master_key, &prefix.file_salt)?;
    let encrypted_header = crypto::seal(
        keys.header_key(),
        &prefix.header_nonce,
        &plaintext,
        &prefix_bytes[..HEADER_AAD_LEN],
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

    let mut encrypted_header = vec![0u8; usize::from(prefix.encrypted_header_len)];
    read_exact_or_truncated(reader, &mut encrypted_header, "encrypted header")?;

    let keys = crypto::derive_file_keys(master_key, &prefix.file_salt)?;
    let plaintext = crypto::open(
        keys.header_key(),
        &prefix.header_nonce,
        &encrypted_header,
        &prefix_bytes[..HEADER_AAD_LEN],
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

fn encrypt_next_chunk(
    encryptor: &mut XEncryptor,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN));
    buffer.extend_from_slice(plaintext);
    encryptor
        .encrypt_next_in_place(associated_data, &mut *buffer)
        .map_err(|_| VaultError::Crypto(CryptoError::EncryptionFailed))?;
    Ok(std::mem::take(&mut *buffer))
}

fn encrypt_last_chunk(
    encryptor: XEncryptor,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN));
    buffer.extend_from_slice(plaintext);
    encryptor
        .encrypt_last_in_place(associated_data, &mut *buffer)
        .map_err(|_| VaultError::Crypto(CryptoError::EncryptionFailed))?;
    Ok(std::mem::take(&mut *buffer))
}

fn write_chunk_frame<W: Write + ?Sized>(
    writer: &mut W,
    ciphertext: &[u8],
) -> Result<(), VaultError> {
    let length = u32::try_from(ciphertext.len()).map_err(|_| VaultError::TooManyChunks)?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(ciphertext)?;
    Ok(())
}

/// Adapter that turns compressed bytes written by the Zstandard encoder into
/// STREAM-encrypted body chunks. The final chunk is emitted by [`finish`].
struct ChunkedEncryptWriter<'a, W: Write + ?Sized> {
    encryptor: Option<XEncryptor>,
    writer: &'a mut W,
    body_aad: Vec<u8>,
    buffer: Zeroizing<Vec<u8>>,
    error: Rc<RefCell<Option<VaultError>>>,
}

impl<'a, W: Write + ?Sized> ChunkedEncryptWriter<'a, W> {
    fn new(encryptor: XEncryptor, writer: &'a mut W, body_aad: Vec<u8>) -> Self {
        Self {
            encryptor: Some(encryptor),
            writer,
            body_aad,
            buffer: Zeroizing::new(Vec::with_capacity(STREAM_CHUNK_PLAIN_SIZE)),
            error: Rc::new(RefCell::new(None)),
        }
    }

    fn record_error(&self, error: VaultError) -> io::Error {
        *self.error.borrow_mut() = Some(error);
        io::Error::new(ErrorKind::InvalidData, "vault encryption failed")
    }

    fn emit_non_final(&mut self) -> Result<(), VaultError> {
        let encryptor = self
            .encryptor
            .as_mut()
            .ok_or(VaultError::Crypto(CryptoError::EncryptionFailed))?;
        let ciphertext = encrypt_next_chunk(encryptor, &self.buffer, &self.body_aad)?;
        write_chunk_frame(&mut *self.writer, &ciphertext)?;
        self.buffer.zeroize();
        self.buffer.clear();
        Ok(())
    }

    fn finish(mut self) -> Result<(), VaultError> {
        let encryptor = self
            .encryptor
            .take()
            .ok_or(VaultError::Crypto(CryptoError::EncryptionFailed))?;
        let ciphertext = encrypt_last_chunk(encryptor, &self.buffer, &self.body_aad)?;
        write_chunk_frame(&mut *self.writer, &ciphertext)?;
        self.buffer.zeroize();
        self.buffer.clear();
        Ok(())
    }
}

impl<W: Write + ?Sized> Write for ChunkedEncryptWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut offset = 0usize;
        while offset < data.len() {
            let space = STREAM_CHUNK_PLAIN_SIZE - self.buffer.len();
            let take = space.min(data.len() - offset);
            self.buffer.extend_from_slice(&data[offset..offset + take]);
            offset += take;
            if self.buffer.len() == STREAM_CHUNK_PLAIN_SIZE {
                if let Err(error) = self.emit_non_final() {
                    return Err(self.record_error(error));
                }
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_encrypted<R: Read, W: Write + ?Sized>(
    master_key: &MasterKey,
    mut reader: R,
    writer: &mut W,
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    let header = seal_header(master_key, metadata)?;
    writer.write_all(&header.prefix_bytes)?;
    writer.write_all(&header.encrypted_header)?;

    let body_aad = header.body_aad();
    let stream_nonce = XStreamNonce::from_slice(&header.prefix.stream_nonce);
    let encryptor = XEncryptor::new(
        Key::from_slice(header.keys.body_key().expose_secret()),
        stream_nonce,
    );
    let chunk_writer = ChunkedEncryptWriter::new(encryptor, writer, body_aad);
    let error_slot = Rc::clone(&chunk_writer.error);
    let mut encoder = match zstd::stream::write::Encoder::new(chunk_writer, 1) {
        Ok(encoder) => encoder,
        Err(error) => {
            if let Some(vault_error) = error_slot.borrow_mut().take() {
                return Err(vault_error);
            }
            return Err(VaultError::Io(error));
        }
    };

    // Read plaintext, compress it through the Zstandard frame encoder and
    // stream the compressed bytes into STREAM chunks. The read buffer is
    // zeroized.
    let mut read_buffer = Zeroizing::new(vec![0u8; STREAM_CHUNK_PLAIN_SIZE]);
    let mut total_plaintext = 0u64;
    loop {
        let count = read_up_to(&mut reader, &mut read_buffer[..])?;
        if count == 0 {
            break;
        }
        total_plaintext =
            total_plaintext
                .checked_add(count as u64)
                .ok_or(VaultError::SizeMismatch {
                    expected: metadata.original_size,
                    actual: u64::MAX,
                })?;
        if total_plaintext > metadata.original_size {
            return Err(VaultError::SizeMismatch {
                expected: metadata.original_size,
                actual: total_plaintext,
            });
        }
        if let Err(error) = encoder.write_all(&read_buffer[..count]) {
            if let Some(vault_error) = error_slot.borrow_mut().take() {
                return Err(vault_error);
            }
            return Err(VaultError::Io(error));
        }
    }
    if total_plaintext != metadata.original_size {
        return Err(VaultError::SizeMismatch {
            expected: metadata.original_size,
            actual: total_plaintext,
        });
    }

    let chunk_writer = match encoder.finish() {
        Ok(writer) => writer,
        Err(error) => {
            if let Some(vault_error) = error_slot.borrow_mut().take() {
                return Err(vault_error);
            }
            return Err(VaultError::Io(io::Error::other(format!(
                "Zstandard compression failed: {error}"
            ))));
        }
    };
    if let Some(vault_error) = error_slot.borrow_mut().take() {
        return Err(vault_error);
    }
    chunk_writer.finish()
}

fn read_chunk_length<R: BufRead + ?Sized>(reader: &mut R) -> Result<u32, VaultError> {
    let mut length_bytes = [0u8; CHUNK_LENGTH_LEN];

    loop {
        match reader.read(&mut length_bytes[..1]) {
            Ok(0) => return Err(VaultError::MissingFinalChunk),
            Ok(_) => break,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    read_exact_or_truncated(reader, &mut length_bytes[1..], "chunk length")?;
    Ok(u32::from_be_bytes(length_bytes))
}

/// Sequential reader that decrypts and authenticates STREAM body chunks on
/// demand. Each chunk is verified before any of its bytes are handed out.
/// On error the original [`VaultError`] is stored in a shared slot, because
/// the `Read` trait can only return `io::Error`.
struct DecryptedBodyReader<R: BufRead> {
    reader: R,
    decryptor: Option<XDecryptor>,
    body_aad: Vec<u8>,
    chunk: Zeroizing<Vec<u8>>,
    position: usize,
    finished: bool,
    chunks: u64,
    error_slot: Rc<RefCell<Option<VaultError>>>,
}

impl<R: BufRead> DecryptedBodyReader<R> {
    fn new(reader: R, decryptor: XDecryptor, body_aad: Vec<u8>) -> Self {
        Self {
            reader,
            decryptor: Some(decryptor),
            body_aad,
            chunk: Zeroizing::new(Vec::new()),
            position: 0,
            finished: false,
            chunks: 0,
            error_slot: Rc::new(RefCell::new(None)),
        }
    }

    fn take_error(&self) -> Option<VaultError> {
        self.error_slot.borrow_mut().take()
    }

    fn is_finished(&self) -> bool {
        self.finished
    }

    /// Reads, authenticates and decrypts exactly one STREAM chunk.
    fn pull_chunk(&mut self) -> Result<(), VaultError> {
        if self.chunks >= MAX_CHUNKS {
            return Err(VaultError::TooManyChunks);
        }
        let chunk_length = read_chunk_length(&mut self.reader)?;
        if !(STREAM_CHUNK_MIN_CIPHER_SIZE..=STREAM_CHUNK_CIPHER_SIZE)
            .contains(&(chunk_length as usize))
        {
            return Err(VaultError::InvalidChunkLength(chunk_length));
        }

        let mut chunk = Zeroizing::new(vec![0u8; chunk_length as usize]);
        read_exact_or_truncated(&mut self.reader, &mut chunk[..], "chunk data")?;

        // Peek one byte through the BufReader to learn whether this is the
        // last frame. Appending bytes after a final frame makes the frame
        // non-final and fails authentication.
        let is_last = loop {
            match self.reader.fill_buf() {
                Ok(buffered) => break buffered.is_empty(),
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(VaultError::Io(error)),
            }
        };

        let decrypt_result = if is_last {
            self.decryptor
                .take()
                .ok_or(VaultError::AuthenticationFailed)?
                .decrypt_last_in_place(&self.body_aad, &mut *chunk)
        } else {
            self.decryptor
                .as_mut()
                .ok_or(VaultError::AuthenticationFailed)?
                .decrypt_next_in_place(&self.body_aad, &mut *chunk)
        };
        decrypt_result.map_err(|_| VaultError::AuthenticationFailed)?;

        self.chunk = chunk;
        self.position = 0;
        self.chunks += 1;
        if is_last {
            self.finished = true;
        }
        Ok(())
    }
}

impl<R: BufRead> Read for DecryptedBodyReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if self.position >= self.chunk.len() {
                if self.finished {
                    return Ok(0);
                }
                if let Err(error) = self.pull_chunk() {
                    *self.error_slot.borrow_mut() = Some(error);
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "vault body decryption failed",
                    ));
                }
                if self.position >= self.chunk.len() {
                    if self.finished {
                        return Ok(0);
                    }
                    continue;
                }
            }

            let available = self.chunk.len() - self.position;
            let count = output.len().min(available);
            output[..count].copy_from_slice(&self.chunk[self.position..self.position + count]);
            self.position += count;
            return Ok(count);
        }
    }
}

fn decrypt_stream<R, F>(
    master_key: &MasterKey,
    reader: R,
    mut on_chunk: F,
) -> Result<VaultMetadata, VaultError>
where
    R: Read,
    F: FnMut(&[u8]) -> Result<(), VaultError>,
{
    let mut reader = BufReader::new(reader);
    let (header, metadata) = open_header(master_key, &mut reader)?;

    let body_aad = header.body_aad();
    let stream_nonce = XStreamNonce::from_slice(&header.prefix.stream_nonce);
    let decryptor = XDecryptor::new(
        Key::from_slice(header.keys.body_key().expose_secret()),
        stream_nonce,
    );
    let compression = header.prefix.compression;
    let body = DecryptedBodyReader::new(reader, decryptor, body_aad);

    match compression {
        BodyCompression::None => decrypt_raw_body(body, &metadata, &mut on_chunk),
        BodyCompression::Zstd => decrypt_zstd_body(body, &metadata, &mut on_chunk),
    }
}

/// Version 1 body: STREAM plaintext is delivered directly to `on_chunk`.
fn decrypt_raw_body<R: BufRead, F>(
    mut body: DecryptedBodyReader<R>,
    metadata: &VaultMetadata,
    on_chunk: &mut F,
) -> Result<VaultMetadata, VaultError>
where
    F: FnMut(&[u8]) -> Result<(), VaultError>,
{
    let mut buffer = Zeroizing::new(vec![0u8; STREAM_CHUNK_PLAIN_SIZE]);
    let mut total_plaintext = 0u64;
    loop {
        match body.read(&mut buffer[..]) {
            Ok(0) => break,
            Ok(count) => {
                let actual =
                    total_plaintext
                        .checked_add(count as u64)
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
                on_chunk(&buffer[..count])?;
                buffer[..count].zeroize();
                total_plaintext = actual;
            }
            Err(error) => {
                return Err(body.take_error().unwrap_or(VaultError::Io(error)));
            }
        }
    }
    if !body.is_finished() {
        return Err(VaultError::MissingFinalChunk);
    }
    if total_plaintext != metadata.original_size {
        return Err(VaultError::SizeMismatch {
            expected: metadata.original_size,
            actual: total_plaintext,
        });
    }
    Ok(metadata.clone())
}

/// Version 2 body: decrypted STREAM bytes are a Zstandard frame that expands
/// to the original plaintext. Output is capped at `metadata.original_size`.
fn decrypt_zstd_body<R: BufRead, F>(
    body: DecryptedBodyReader<R>,
    metadata: &VaultMetadata,
    on_chunk: &mut F,
) -> Result<VaultMetadata, VaultError>
where
    F: FnMut(&[u8]) -> Result<(), VaultError>,
{
    let error_slot = Rc::clone(&body.error_slot);
    let mut decoder = zstd::stream::read::Decoder::new(body)
        .map_err(|error| {
            error_slot
                .borrow_mut()
                .take()
                .unwrap_or(VaultError::Io(error))
        })?
        .single_frame();

    let mut buffer = Zeroizing::new(vec![0u8; STREAM_CHUNK_PLAIN_SIZE]);
    let mut total_plaintext = 0u64;
    loop {
        match decoder.read(&mut buffer[..]) {
            Ok(0) => break,
            Ok(count) => {
                let actual =
                    total_plaintext
                        .checked_add(count as u64)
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
                on_chunk(&buffer[..count])?;
                buffer[..count].zeroize();
                total_plaintext = actual;
            }
            Err(_) => {
                if let Some(error) = error_slot.borrow_mut().take() {
                    return Err(error);
                }
                return Err(VaultError::DecompressionFailed);
            }
        }
    }

    if let Err(_error) = decoder.finish_frame() {
        if let Some(error) = error_slot.borrow_mut().take() {
            return Err(error);
        }
        return Err(VaultError::DecompressionFailed);
    }
    if let Some(error) = error_slot.borrow_mut().take() {
        return Err(error);
    }

    let buffered = decoder.into_inner();
    let body = buffered.into_inner();
    if !body.is_finished() {
        return Err(VaultError::DecompressionFailed);
    }
    if total_plaintext != metadata.original_size {
        return Err(VaultError::SizeMismatch {
            expected: metadata.original_size,
            actual: total_plaintext,
        });
    }
    Ok(metadata.clone())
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
    write_encrypted(master_key, Cursor::new(plaintext), &mut container, metadata)?;
    Ok(container)
}

/// Encrypts everything readable from `reader` into `writer` as a `.vault`
/// container, streaming in 64 KiB chunks.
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
    reader: R,
    mut writer: W,
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    metadata.validate()?;
    write_encrypted(master_key, reader, &mut writer, metadata)
}

/// Reads and authenticates only the header of a container, without reading
/// its body.
///
/// This is the operation used by the explorer to list vault files.
///
/// # Errors
///
/// Returns format, authentication or I/O errors.
pub fn read_metadata_from_reader<R: Read>(
    master_key: &MasterKey,
    mut reader: R,
) -> Result<VaultMetadata, VaultError> {
    let (_header, metadata) = open_header(master_key, &mut reader)?;
    Ok(metadata)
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
/// Only the prefix and the encrypted header are read from disk; the body is
/// never touched.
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
/// The plaintext is returned only after the final chunk has been
/// authenticated and the total size matches the authenticated metadata.
///
/// # Errors
///
/// Returns [`VaultError::AuthenticationFailed`] for a wrong key or modified
/// data, and format, size or allocation errors for malformed containers.
pub fn decrypt_bytes(
    master_key: &MasterKey,
    container: &[u8],
) -> Result<DecryptedVault, VaultError> {
    let mut plaintext = Zeroizing::new(Vec::new());
    let metadata = decrypt_stream(master_key, Cursor::new(container), |chunk| {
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

/// Decrypts a `.vault` container from `reader`, writing plaintext chunks to
/// `writer`.
///
/// Each chunk is written only after its AEAD tag has been verified. However,
/// if a later chunk fails authentication, earlier chunks have already been
/// written. Callers exporting to disk must write into a temporary file and
/// rename it only after this function returns `Ok`.
///
/// # Errors
///
/// Returns [`VaultError::AuthenticationFailed`] for a wrong key or modified
/// data, and format, size or I/O errors for malformed containers.
pub fn decrypt_to_writer<R: Read, W: Write>(
    master_key: &MasterKey,
    reader: R,
    mut writer: W,
) -> Result<VaultMetadata, VaultError> {
    decrypt_stream(master_key, reader, |chunk| {
        writer.write_all(chunk)?;
        Ok(())
    })
}

/// Opens and fully decrypts a vault file into memory.
///
/// Use this for the built-in viewer. For large exports prefer
/// [`decrypt_to_writer`] with an isolated temporary file.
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
    let metadata = decrypt_stream(master_key, file, |chunk| {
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

fn create_temp_file_near(destination_path: &Path) -> Result<(PathBuf, File), VaultError> {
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

fn write_temp_vault(
    master_key: &MasterKey,
    source_path: &Path,
    temp_file: File,
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    let source_file = File::open(source_path)?;
    let mut reader = BufReader::new(source_file);
    let mut writer = BufWriter::new(temp_file);

    write_encrypted(master_key, &mut reader, &mut writer, metadata)?;
    writer.flush()?;
    let file = writer
        .into_inner()
        .map_err(|error| VaultError::Io(error.into_error()))?;
    file.sync_all()?;
    Ok(())
}

/// Encrypts a regular file into a new `.vault` file using streaming I/O.
///
/// The container is first written to a unique temporary file in the
/// destination directory, flushed to disk and only then renamed to
/// `destination_path`. A partially written `.vault` file never appears under
/// the final name. Existing destinations are not overwritten.
///
/// # Errors
///
/// Returns [`VaultError::DestinationExists`] if `destination_path` already
/// exists, [`VaultError::NotRegularFile`] if the source is not a regular file,
/// [`VaultError::SizeMismatch`] if the source size disagrees with metadata
/// (or changes while reading), and I/O or cryptographic errors. On failure the
/// temporary file (ciphertext only) is removed on a best-effort basis.
pub fn encrypt_file(
    master_key: &MasterKey,
    source_path: &Path,
    destination_path: &Path,
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    metadata.validate()?;

    let source_metadata = fs::metadata(source_path)?;
    if !source_metadata.is_file() {
        return Err(VaultError::NotRegularFile(source_path.to_path_buf()));
    }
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
    let result = write_temp_vault(master_key, source_path, temp_file, metadata).and_then(|()| {
        // Best-effort no-clobber check; the final rename is atomic.
        if destination_path.exists() {
            return Err(VaultError::DestinationExists(
                destination_path.to_path_buf(),
            ));
        }
        fs::rename(&temp_path, destination_path).map_err(VaultError::Io)
    });

    if result.is_err() {
        // The temporary file contains only authenticated ciphertext (or an
        // incomplete ciphertext prefix); failure to clean it up is secondary
        // to returning the original error.
        let _ = fs::remove_file(&temp_path);
    }

    result
}

/// Best-effort secure deletion of a regular file: overwrite every byte with
/// zeros, flush and `sync_all`, then unlink the file.
///
/// # Limitations
///
/// On SSDs with wear levelling, copy-on-write filesystems, NTFS journals,
/// Volume Shadow Copies, backups or cloud sync this cannot guarantee that old
/// blocks are physically destroyed. The UI must present this as best-effort.
///
/// Symlinks, directories and other non-regular files are rejected. The file is
/// opened read/write and is not truncated before removal.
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
/// If `created_at` is `None`, the current Unix time is used. The MIME type is
/// guessed from the file extension with [`guess_mime_type`].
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

    VaultMetadata::new(original_name, metadata.len(), created_at, mime_type)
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
///
/// Recognizes the formats supported by the built-in viewer (`PNG`, `JPEG`,
/// `WEBP`, `PDF`), common text/code extensions (reported as `text/plain`) and
/// falls back to `application/octet-stream`.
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
