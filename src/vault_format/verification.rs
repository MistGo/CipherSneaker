use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

use super::footer::read_footer_seek;
use super::header::open_header;
use super::{VaultError, VaultMetadata, BLOCK_RECORD_HEADER_LEN};
use crate::crypto::{MasterKey, AEAD_TAG_LEN};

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
