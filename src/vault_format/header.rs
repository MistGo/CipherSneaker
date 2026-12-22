use std::io::Read;

use zeroize::Zeroizing;

use crate::crypto::{self, FileKeys, MasterKey, AEAD_NONCE_LEN, AEAD_TAG_LEN};

use super::{
    map_open_crypto_error, read_exact_or_truncated, CipherSuite, VaultError, VaultMetadata,
    BLOCK_NONCE_PREFIX_LEN, BLOCK_RECORD_HEADER_LEN, FILE_SALT_LEN, FIXED_PREFIX_LEN,
    FOOTER_DOMAIN, HEADER_LENGTH_LEN, HEADER_NONCE_LEN, MAGIC, MAX_ENCRYPTED_HEADER_LEN,
    OFFSET_BLOCK_NONCE_PREFIX, OFFSET_FILE_SALT, OFFSET_HEADER_LENGTH, OFFSET_HEADER_NONCE,
    OFFSET_MAGIC, OFFSET_SUITE_ID, SUITE_ID_LEN,
};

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
pub(super) struct HeaderContext {
    prefix: Prefix,
    pub(super) prefix_bytes: [u8; FIXED_PREFIX_LEN],
    pub(super) encrypted_header: Vec<u8>,
    pub(super) keys: FileKeys,
}

impl HeaderContext {
    pub(super) fn header_end_offset(&self) -> u64 {
        (FIXED_PREFIX_LEN + self.encrypted_header.len()) as u64
    }

    pub(super) fn block_nonce(&self, index: u64) -> [u8; AEAD_NONCE_LEN] {
        nonce_for_index(&self.prefix.block_nonce_prefix, index)
    }

    pub(super) fn footer_nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        nonce_for_index(&self.prefix.block_nonce_prefix, u64::MAX)
    }

    pub(super) fn block_aad(&self, record_header: &[u8; BLOCK_RECORD_HEADER_LEN]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            FIXED_PREFIX_LEN + self.encrypted_header.len() + record_header.len(),
        );
        aad.extend_from_slice(&self.prefix_bytes);
        aad.extend_from_slice(&self.encrypted_header);
        aad.extend_from_slice(record_header);
        aad
    }

    pub(super) fn footer_aad(&self, encrypted_footer_len: u32) -> Vec<u8> {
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

pub(super) fn nonce_for_index(
    prefix: &[u8; BLOCK_NONCE_PREFIX_LEN],
    index: u64,
) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[..BLOCK_NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[BLOCK_NONCE_PREFIX_LEN..].copy_from_slice(&index.to_be_bytes());
    nonce
}

pub(super) fn copy_array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut array = [0u8; N];
    array.copy_from_slice(slice);
    array
}

pub(super) fn seal_header(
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

pub(super) fn open_header<R: Read + ?Sized>(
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
