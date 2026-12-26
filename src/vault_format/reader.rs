use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::block::read_block;
use super::footer::{read_footer_seek, read_footer_sequential};
use super::header::open_header;
use super::range_cache::{self, RangeCache, Version};
use super::{
    expected_block_count, unix_timestamp_now, DecryptedVault, VaultError, VaultMetadata,
    BLOCK_PLAIN_SIZE,
};
use crate::crypto::MasterKey;
use crate::protected::ProtectedBuffer;
use sha2::{Digest, Sha256};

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
        let (block, record_len) = read_block(
            &mut reader,
            &context,
            index,
            metadata.original_size,
            index + 1 == block_count,
        )?;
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

pub(super) fn decrypt_range_reader<R: Read + Seek + ?Sized>(
    master_key: &MasterKey,
    reader: &mut R,
    offset: u64,
    length: u64,
    cache: Option<(&mut RangeCache, Version)>,
) -> Result<(VaultMetadata, ProtectedBuffer), VaultError> {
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
    let mut output = ProtectedBuffer::empty();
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
    let block_count = expected_block_count(total_size)?;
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
        let (block, record_len) = read_block(
            reader,
            &context,
            index,
            metadata.original_size,
            index + 1 == block_count,
        )?;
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
            output
                .extend_from_slice(&block[from..to])
                .map_err(|_| VaultError::AllocationFailed)?;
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
    let mut plaintext = ProtectedBuffer::empty();
    let (metadata, _) = decrypt_stream(master_key, Cursor::new(container), |chunk| {
        plaintext
            .extend_from_slice(chunk)
            .map_err(|_| VaultError::AllocationFailed)?;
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
    let mut plaintext = ProtectedBuffer::empty();
    let (metadata, _) = decrypt_stream(master_key, file, |chunk| {
        plaintext
            .extend_from_slice(chunk)
            .map_err(|_| VaultError::AllocationFailed)?;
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
) -> Result<(VaultMetadata, ProtectedBuffer), VaultError> {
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
) -> Result<(VaultMetadata, ProtectedBuffer), VaultError> {
    let mut file = File::open(vault_path)?;
    decrypt_range_reader(master_key, &mut file, offset, length, None)
}
