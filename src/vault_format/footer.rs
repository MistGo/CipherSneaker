use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};

use zeroize::Zeroizing;

use crate::crypto::{self, AEAD_TAG_LEN};

use super::header::{copy_array, HeaderContext};
use super::{
    expected_block_count, map_open_crypto_error, read_exact_or_truncated, VaultError,
    VaultMetadata, BLOCK_RECORD_HEADER_LEN, FOOTER_FIXED_PLAINTEXT_LEN, FOOTER_LENGTH_LEN,
    FOOTER_OPTION_COMPRESS,
};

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

pub(super) fn write_footer<W: Write + ?Sized>(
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

pub(super) struct FooterData {
    pub(super) offsets: Vec<u64>,
    pub(super) plaintext_sha256: [u8; 32],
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
pub(super) fn read_footer_sequential<R: Read + ?Sized>(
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

pub(super) struct FooterInfo {
    pub(super) offsets: Vec<u64>,
    pub(super) footer_start: u64,
}

/// Reads and authenticates the footer from a seekable container.
pub(super) fn read_footer_seek<R: Read + Seek + ?Sized>(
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
