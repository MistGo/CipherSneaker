use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};

use zeroize::Zeroizing;

use crate::crypto::{self, AEAD_TAG_LEN};

use super::concealment::{padded_container_len, MAX_FOOTER_PADDING_LEN};
use super::header::{copy_array, HeaderContext};
use super::{
    expected_block_count, read_exact_or_truncated, VaultError, VaultMetadata,
    BLOCK_RECORD_HEADER_LEN, FOOTER_FIXED_PLAINTEXT_LEN, FOOTER_LENGTH_LEN, FOOTER_OPTION_COMPRESS,
    FOOTER_PADDING_LEN_LEN, FOOTER_V2_FIXED_PLAINTEXT_LEN, MAX_BLOCKS,
};

fn offset_table_len(expected_blocks: u64) -> Result<usize, VaultError> {
    usize::try_from(expected_blocks)
        .ok()
        .and_then(|count| count.checked_mul(8))
        .ok_or(VaultError::InvalidFooter("block table is too large"))
}

/// Canonical unpadded container length before footer padding is added.
fn unpadded_len(footer_start: u64, expected_blocks: u64) -> Result<u64, VaultError> {
    let offset_bytes = u64::try_from(offset_table_len(expected_blocks)?)
        .map_err(|_| VaultError::InvalidFooter("block table is too large"))?;
    footer_start
        .checked_add(FOOTER_V2_FIXED_PLAINTEXT_LEN as u64)
        .and_then(|value| value.checked_add(offset_bytes))
        .and_then(|value| value.checked_add(AEAD_TAG_LEN as u64))
        .and_then(|value| value.checked_add(FOOTER_LENGTH_LEN as u64))
        .ok_or(VaultError::InvalidFooter("container length overflow"))
}

/// Expected authenticated padding length for a footer at its real position
/// after the blocks.
fn expected_padding(footer_start: u64, expected_blocks: u64) -> Result<(usize, u32), VaultError> {
    let unpadded = unpadded_len(footer_start, expected_blocks)?;
    let padded = padded_container_len(unpadded)?;
    let padding = padded
        .checked_sub(unpadded)
        .ok_or(VaultError::InvalidFooter("container size class underflow"))?;
    if padding > MAX_FOOTER_PADDING_LEN as u64 {
        return Err(VaultError::InvalidFooter(
            "padding exceeds the format bound",
        ));
    }
    let padding =
        u32::try_from(padding).map_err(|_| VaultError::InvalidFooter("padding length overflow"))?;
    Ok((padding as usize, padding))
}

fn encode_footer_plaintext(
    offsets: &[u64],
    body_end: u64,
    plaintext_sha256: &[u8; 32],
    compression_enabled: bool,
    padding_len: usize,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let capacity = FOOTER_V2_FIXED_PLAINTEXT_LEN
        .checked_add(
            offsets
                .len()
                .checked_mul(8)
                .ok_or(VaultError::AllocationFailed)?,
        )
        .and_then(|length| length.checked_add(padding_len))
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
    let padding_len = u32::try_from(padding_len)
        .map_err(|_| VaultError::InvalidFooter("padding length overflow"))?;
    plaintext.extend_from_slice(&padding_len.to_be_bytes());
    let padding_start = plaintext.len();
    plaintext.resize(capacity, 0);
    crypto::fill_random(&mut plaintext[padding_start..capacity])?;
    Ok(plaintext)
}

pub(super) fn write_footer<W: Write + ?Sized>(
    writer: &mut W,
    context: &HeaderContext,
    offsets: &[u64],
    body_end: u64,
    plaintext_sha256: &[u8; 32],
    compression_enabled: bool,
    padding_len: usize,
) -> Result<(), VaultError> {
    let plaintext = encode_footer_plaintext(
        offsets,
        body_end,
        plaintext_sha256,
        compression_enabled,
        padding_len,
    )?;
    let encrypted_len = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(VaultError::HeaderTooLarge(usize::MAX))?;
    let aad = context.footer_aad(encrypted_len);
    let nonce = context.footer_nonce();
    let ciphertext = context.seal(context.keys.footer_key(), &nonce, &plaintext, &aad)?;
    writer.write_all(&ciphertext)?;
    writer.write_all(&encrypted_len.to_be_bytes())?;
    Ok(())
}

pub(super) struct FooterData {
    pub(super) offsets: Vec<u64>,
    pub(super) plaintext_sha256: [u8; 32],
}

fn validate_offsets(
    plaintext: &[u8],
    expected_blocks: u64,
    header_end: u64,
    footer_start: u64,
) -> Result<Vec<u64>, VaultError> {
    let offsets_start = FOOTER_FIXED_PLAINTEXT_LEN;
    let offsets_end = offsets_start
        .checked_add(offset_table_len(expected_blocks)?)
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;
    let block_count = usize::try_from(expected_blocks)
        .map_err(|_| VaultError::InvalidFooter("block table is too large"))?;
    let mut offsets = Vec::new();
    offsets
        .try_reserve_exact(block_count)
        .map_err(|_| VaultError::AllocationFailed)?;
    let mut previous: Option<u64> = None;
    for chunk in plaintext[offsets_start..offsets_end].as_chunks::<8>().0 {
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
    Ok(offsets)
}

fn parse_footer_plaintext(
    plaintext: &[u8],
    expected_blocks: u64,
    header_end: u64,
    footer_start: u64,
) -> Result<FooterData, VaultError> {
    let offset_bytes = offset_table_len(expected_blocks)?;
    let minimum_len = FOOTER_V2_FIXED_PLAINTEXT_LEN
        .checked_add(offset_bytes)
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;
    if plaintext.len() < minimum_len {
        return Err(VaultError::InvalidFooter("footer is shorter than required"));
    }
    let count = u64::from_be_bytes(copy_array::<8>(&plaintext[0..8]));
    if count != expected_blocks || count > MAX_BLOCKS {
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
    let padding_len_at = FOOTER_FIXED_PLAINTEXT_LEN
        .checked_add(offset_bytes)
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;
    let padding_len_bytes = plaintext
        .get(padding_len_at..padding_len_at + FOOTER_PADDING_LEN_LEN)
        .ok_or(VaultError::InvalidFooter("missing padding length"))?;
    let padding_len = u32::from_be_bytes(copy_array::<4>(padding_len_bytes)) as usize;
    if padding_len > MAX_FOOTER_PADDING_LEN {
        return Err(VaultError::InvalidFooter(
            "padding exceeds the format bound",
        ));
    }
    let expected_len = padding_len_at
        .checked_add(FOOTER_PADDING_LEN_LEN)
        .and_then(|length| length.checked_add(padding_len))
        .ok_or(VaultError::InvalidFooter("footer length overflow"))?;
    if plaintext.len() != expected_len {
        return Err(VaultError::InvalidFooter("unexpected footer length"));
    }
    let (expected_padding, _) = expected_padding(footer_start, expected_blocks)?;
    if padding_len != expected_padding {
        return Err(VaultError::InvalidFooter(
            "non-canonical container padding length",
        ));
    }
    let offsets = validate_offsets(plaintext, expected_blocks, header_end, footer_start)?;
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
    let offset_bytes = offset_table_len(expected_blocks)?;
    let (padding, _) = expected_padding(footer_start, expected_blocks)?;
    let expected_len = FOOTER_V2_FIXED_PLAINTEXT_LEN
        .checked_add(offset_bytes)
        .and_then(|length| length.checked_add(padding))
        .and_then(|length| length.checked_add(AEAD_TAG_LEN))
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;
    if encrypted_footer.len() != encrypted_footer_len as usize
        || encrypted_footer.len() != expected_len
    {
        return Err(VaultError::InvalidFooter("invalid encrypted footer length"));
    }
    let aad = context.footer_aad(encrypted_footer_len);
    let nonce = context.footer_nonce();
    let plaintext = context.open(context.keys.footer_key(), &nonce, encrypted_footer, &aad)?;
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
    let offset_bytes = offset_table_len(expected_blocks)?;
    let (padding, _) = expected_padding(footer_start, expected_blocks)?;
    let encrypted_len = FOOTER_V2_FIXED_PLAINTEXT_LEN
        .checked_add(offset_bytes)
        .and_then(|length| length.checked_add(padding))
        .and_then(|length| length.checked_add(AEAD_TAG_LEN))
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(VaultError::InvalidFooter("footer length overflow"))?;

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
    let file_len = reader.seek(SeekFrom::End(0))?;
    let header_end = context.header_end_offset();
    let offset_bytes = offset_table_len(expected_blocks)?;
    let base = FOOTER_V2_FIXED_PLAINTEXT_LEN
        .checked_add(offset_bytes)
        .and_then(|length| length.checked_add(AEAD_TAG_LEN))
        .ok_or(VaultError::InvalidFooter("block table is too large"))?;
    let minimum_len = header_end
        .checked_add(base as u64 + FOOTER_LENGTH_LEN as u64)
        .ok_or(VaultError::InvalidFooter("container length overflow"))?;
    if file_len < minimum_len {
        return Err(VaultError::Truncated("footer"));
    }
    reader.seek(SeekFrom::Start(file_len - FOOTER_LENGTH_LEN as u64))?;
    let mut length_bytes = [0u8; FOOTER_LENGTH_LEN];
    read_exact_or_truncated(reader, &mut length_bytes, "footer length")?;
    let stored_len = u32::from_be_bytes(length_bytes);
    let maximum = base
        .checked_add(MAX_FOOTER_PADDING_LEN)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(VaultError::InvalidFooter("footer length overflow"))?;
    if stored_len < u32::try_from(base).unwrap_or(u32::MAX) || stored_len > maximum {
        return Err(VaultError::InvalidFooter("footer length out of bounds"));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_footer_plaintext() -> (Vec<u8>, u32) {
        let footer_start = 200u64;
        let expected_blocks = 1u64;
        let (padding_len, _) = expected_padding(footer_start, expected_blocks).unwrap();
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&expected_blocks.to_be_bytes());
        plaintext.extend_from_slice(&footer_start.to_be_bytes());
        plaintext.extend_from_slice(&[0u8; 32]);
        plaintext.extend_from_slice(&0u64.to_be_bytes());
        plaintext.extend_from_slice(&70u64.to_be_bytes());
        plaintext.extend_from_slice(&(padding_len as u32).to_be_bytes());
        plaintext.resize(FOOTER_V2_FIXED_PLAINTEXT_LEN + 8 + padding_len, 0);
        (plaintext, padding_len as u32)
    }

    #[test]
    fn canonical_padding_length_is_enforced() {
        let (plaintext, padding_len) = canonical_footer_plaintext();
        assert!(padding_len > 0);
        let parsed = parse_footer_plaintext(&plaintext, 1, 70, 200).unwrap();
        assert_eq!(parsed.offsets, vec![70]);

        // A forged shorter length accompanied by a matching shorter plaintext
        // is internally consistent but not in the canonical size class.
        let field = FOOTER_FIXED_PLAINTEXT_LEN + 8;
        let mut short = plaintext[..plaintext.len() - 1].to_vec();
        short[field..field + 4].copy_from_slice(&(padding_len - 1).to_be_bytes());
        assert!(matches!(
            parse_footer_plaintext(&short, 1, 70, 200),
            Err(VaultError::InvalidFooter(_))
        ));

        // The declared length must agree with the actual authenticated bytes.
        let mut mismatched = plaintext.clone();
        mismatched[field..field + 4].copy_from_slice(&(padding_len - 1).to_be_bytes());
        assert!(matches!(
            parse_footer_plaintext(&mismatched, 1, 70, 200),
            Err(VaultError::InvalidFooter(_))
        ));

        let mut extra = plaintext.clone();
        extra.push(0);
        assert!(matches!(
            parse_footer_plaintext(&extra, 1, 70, 200),
            Err(VaultError::InvalidFooter(_))
        ));

        let mut oversized = plaintext.clone();
        oversized[field..field + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            parse_footer_plaintext(&oversized, 1, 70, 200),
            Err(VaultError::InvalidFooter(_))
        ));
    }
}
