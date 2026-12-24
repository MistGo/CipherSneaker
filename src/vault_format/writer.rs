use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Cursor, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use crate::crypto::{self, MasterKey, AEAD_TAG_LEN};
use crate::protected::ProtectedBuffer;
use sha2::{Digest, Sha256};

use super::block::encode_block;
use super::concealment::{normalize_file_timestamps, padded_container_len};
use super::footer::write_footer;
use super::header::seal_header;
use super::{
    expected_block_count, read_up_to, EncryptOptions, EncryptReport, VaultError, VaultMetadata,
    BLOCK_PLAIN_SIZE, FOOTER_LENGTH_LEN, FOOTER_V2_FIXED_PLAINTEXT_LEN, MAX_BLOCKS,
    MAX_FOOTER_PADDING_LEN,
};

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

    let mut buffer = ProtectedBuffer::zeroed(BLOCK_PLAIN_SIZE);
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
        let block = encode_block(
            &context,
            index,
            &buffer[..filled],
            options.compress,
            index + 1 == expected_blocks,
        )?;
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
    let offset_table_bytes = offsets
        .len()
        .checked_mul(8)
        .ok_or(VaultError::AllocationFailed)?;
    let footer_plaintext_without_padding = FOOTER_V2_FIXED_PLAINTEXT_LEN
        .checked_add(offset_table_bytes)
        .ok_or(VaultError::AllocationFailed)?;
    let unpadded_total = position
        .checked_add(
            u64::try_from(footer_plaintext_without_padding)
                .map_err(|_| VaultError::AllocationFailed)?,
        )
        .and_then(|length| length.checked_add(AEAD_TAG_LEN as u64))
        .and_then(|length| length.checked_add(FOOTER_LENGTH_LEN as u64))
        .ok_or(VaultError::FileTooLarge(u64::MAX))?;
    let padded_total = padded_container_len(unpadded_total)?;
    let padding_len = usize::try_from(
        padded_total
            .checked_sub(unpadded_total)
            .ok_or(VaultError::AllocationFailed)?,
    )
    .map_err(|_| VaultError::AllocationFailed)?;
    if padding_len > MAX_FOOTER_PADDING_LEN {
        return Err(VaultError::InvalidFooter(
            "canonical padding exceeds the format bound",
        ));
    }
    write_footer(
        writer,
        &context,
        &offsets,
        position,
        &digest,
        options.compress,
        padding_len,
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

        let mut name = String::from(".ciphersneaker-");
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
        normalize_file_timestamps(&temp_path)?;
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
    encrypt_directory_marker_with_options(
        master_key,
        destination_path,
        metadata,
        EncryptOptions::default(),
    )
}

/// Like [`encrypt_directory_marker`], with an explicit cipher suite.
///
/// # Errors
///
/// See [`encrypt_directory_marker`].
pub fn encrypt_directory_marker_with_options(
    master_key: &MasterKey,
    destination_path: &Path,
    metadata: &VaultMetadata,
    options: EncryptOptions,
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
        let _report = write_encrypted(master_key, &mut empty, &mut writer, metadata, options)?;
        writer.flush()?;
        let file = writer
            .into_inner()
            .map_err(|error| VaultError::Io(error.into_error()))?;
        file.sync_all()?;
        drop(file);
        normalize_file_timestamps(&temp_path)?;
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
