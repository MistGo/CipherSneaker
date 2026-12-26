use std::io::Read;

use zeroize::Zeroizing;

use crate::protected::ProtectedBuffer;

use crate::crypto::AEAD_TAG_LEN;

use super::header::{copy_array, HeaderContext};
use super::{
    expected_block_plaintext_len, read_exact_or_truncated, VaultError, BLOCK_FLAG_COMPRESSED,
    BLOCK_FLAG_FINAL, BLOCK_PLAIN_SIZE, BLOCK_RECORD_HEADER_LEN, MAX_BLOCK_STORED_LEN,
};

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
        if flags & !(BLOCK_FLAG_COMPRESSED | BLOCK_FLAG_FINAL) != 0 {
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

pub(super) struct EncodedBlock {
    pub(super) record: Vec<u8>,
    pub(super) stored_len: u64,
    pub(super) compressed: bool,
}

pub(super) fn encode_block(
    context: &HeaderContext,
    index: u64,
    plaintext: &[u8],
    compress: bool,
    final_block: bool,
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
    let final_flag = if final_block { BLOCK_FLAG_FINAL } else { 0 };
    let (flags, payload, is_compressed): (u8, &[u8], bool) = match &compressed {
        Some(bytes) if bytes.len() < plaintext.len() => {
            (BLOCK_FLAG_COMPRESSED | final_flag, &bytes[..], true)
        }
        _ => (final_flag, plaintext, false),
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
    let ciphertext = context.seal(context.keys.body_key(), &nonce, payload, &aad)?;

    let mut record = Vec::with_capacity(BLOCK_RECORD_HEADER_LEN + ciphertext.len());
    record.extend_from_slice(&record_header);
    record.extend_from_slice(&ciphertext);
    Ok(EncodedBlock {
        record,
        stored_len: stored_len as u64,
        compressed: is_compressed,
    })
}

pub(super) fn read_block<R: Read + ?Sized>(
    reader: &mut R,
    context: &HeaderContext,
    expected_index: u64,
    original_size: u64,
    expected_final: bool,
) -> Result<(ProtectedBuffer, u64), VaultError> {
    let mut record_header_bytes = [0u8; BLOCK_RECORD_HEADER_LEN];
    read_exact_or_truncated(reader, &mut record_header_bytes, "block header")?;
    let record_header = BlockRecordHeader::parse(&record_header_bytes)?;
    if record_header.index != expected_index {
        return Err(VaultError::InvalidBlock("block index mismatch"));
    }
    let marked_final = record_header.flags & BLOCK_FLAG_FINAL != 0;
    if marked_final != expected_final {
        return Err(VaultError::InvalidBlock("final block flag mismatch"));
    }
    let expected_len = expected_block_plaintext_len(expected_index, original_size)?;
    if record_header.plaintext_len as usize != expected_len {
        return Err(VaultError::InvalidBlock("non-canonical block length"));
    }

    let mut ciphertext = vec![0u8; record_header.stored_len as usize];
    read_exact_or_truncated(reader, &mut ciphertext, "block ciphertext")?;
    let nonce = context.block_nonce(expected_index);
    let aad = context.block_aad(&record_header_bytes);
    let plaintext = context.open(context.keys.body_key(), &nonce, &ciphertext, &aad)?;

    let block = if record_header.flags & BLOCK_FLAG_COMPRESSED != 0 {
        let mut decompressed =
            ProtectedBuffer::try_zeroed(expected_len).map_err(|_| VaultError::AllocationFailed)?;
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
