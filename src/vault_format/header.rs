use std::io::Read;

use zeroize::Zeroizing;

use crate::crypto::{
    self, FileKeys, MasterKey, SecretKey, AEAD_NONCE_LEN, AEAD_TAG_LEN, AES_GCM_NONCE_LEN,
    KUZNYECHIK_MGM_NONCE_LEN,
};

use super::{
    map_open_crypto_error, read_exact_or_truncated, CipherSuite, VaultError, VaultMetadata,
    BLOCK_NONCE_PREFIX_LEN, BLOCK_RECORD_HEADER_LEN, FILE_SALT_LEN, FIXED_PREFIX_LEN,
    FOOTER_DOMAIN_V2, HEADER_LENGTH_LEN, HEADER_NONCE_LEN, MAGIC, MAX_ENCRYPTED_HEADER_LEN,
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
        crypto::fill_random(&mut prefix.header_nonce[..suite.nonce_len()])?;
        crypto::fill_random(&mut prefix.block_nonce_prefix[..suite.block_nonce_prefix_len()])?;
        if suite == CipherSuite::KuznyechikMgm {
            prefix.header_nonce[0] &= 0x7f;
            prefix.block_nonce_prefix[0] &= 0x7f;
        }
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

        let header_nonce_slice = &bytes[OFFSET_HEADER_NONCE..OFFSET_BLOCK_NONCE_PREFIX];
        let prefix_slice = &bytes[OFFSET_BLOCK_NONCE_PREFIX..OFFSET_SUITE_ID];
        if header_nonce_slice[suite.nonce_len()..]
            .iter()
            .any(|byte| *byte != 0)
            || prefix_slice[suite.block_nonce_prefix_len()..]
                .iter()
                .any(|byte| *byte != 0)
            || (suite == CipherSuite::KuznyechikMgm
                && ((header_nonce_slice[0] | prefix_slice[0]) & 0x80) != 0)
        {
            return Err(VaultError::InvalidHeader(
                "unused suite nonce bytes are not zero",
            ));
        }

        Ok(Self {
            file_salt: copy_array::<FILE_SALT_LEN>(&bytes[OFFSET_FILE_SALT..OFFSET_HEADER_NONCE]),
            header_nonce: copy_array::<HEADER_NONCE_LEN>(header_nonce_slice),
            block_nonce_prefix: copy_array::<BLOCK_NONCE_PREFIX_LEN>(prefix_slice),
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
    pub(super) fn suite(&self) -> CipherSuite {
        self.prefix.suite
    }

    pub(super) fn header_end_offset(&self) -> u64 {
        (FIXED_PREFIX_LEN + self.encrypted_header.len()) as u64
    }

    fn suite_nonce(
        &self,
        prefix: &[u8; BLOCK_NONCE_PREFIX_LEN],
        index: u64,
    ) -> [u8; AEAD_NONCE_LEN] {
        let nonce_len = self.prefix.suite.nonce_len();
        let prefix_len = nonce_len - 8;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce[..prefix_len].copy_from_slice(&prefix[..prefix_len]);
        nonce[prefix_len..nonce_len].copy_from_slice(&index.to_be_bytes());
        nonce
    }

    pub(super) fn block_nonce(&self, index: u64) -> [u8; AEAD_NONCE_LEN] {
        self.suite_nonce(&self.prefix.block_nonce_prefix, index)
    }

    pub(super) fn footer_nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        self.suite_nonce(&self.prefix.block_nonce_prefix, u64::MAX)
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
            FIXED_PREFIX_LEN + self.encrypted_header.len() + FOOTER_DOMAIN_V2.len() + 4,
        );
        aad.extend_from_slice(&self.prefix_bytes);
        aad.extend_from_slice(&self.encrypted_header);
        aad.extend_from_slice(FOOTER_DOMAIN_V2);
        aad.extend_from_slice(&encrypted_footer_len.to_be_bytes());
        aad
    }

    pub(super) fn seal(
        &self,
        key: &SecretKey,
        nonce: &[u8; AEAD_NONCE_LEN],
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        match self.suite() {
            CipherSuite::XChaCha20Poly1305 => {
                Ok(crypto::seal(key, nonce, plaintext, associated_data)?)
            }
            CipherSuite::Aes256Gcm => {
                let nonce = copy_array::<AES_GCM_NONCE_LEN>(&nonce[..AES_GCM_NONCE_LEN]);
                Ok(crypto::seal_aes256_gcm(
                    key,
                    &nonce,
                    plaintext,
                    associated_data,
                )?)
            }
            CipherSuite::KuznyechikMgm => {
                let nonce =
                    copy_array::<KUZNYECHIK_MGM_NONCE_LEN>(&nonce[..KUZNYECHIK_MGM_NONCE_LEN]);
                Ok(crypto::seal_kuznyechik_mgm(
                    key,
                    &nonce,
                    plaintext,
                    associated_data,
                )?)
            }
        }
    }

    pub(super) fn open(
        &self,
        key: &SecretKey,
        nonce: &[u8; AEAD_NONCE_LEN],
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> Result<crate::protected::ProtectedBuffer, VaultError> {
        match self.suite() {
            CipherSuite::XChaCha20Poly1305 => {
                crate::crypto::open(key, nonce, ciphertext, associated_data)
                    .map_err(map_open_crypto_error)
            }
            CipherSuite::Aes256Gcm => {
                let nonce = copy_array::<AES_GCM_NONCE_LEN>(&nonce[..AES_GCM_NONCE_LEN]);
                crypto::open_aes256_gcm(key, &nonce, ciphertext, associated_data)
                    .map_err(map_open_crypto_error)
            }
            CipherSuite::KuznyechikMgm => {
                let nonce =
                    copy_array::<KUZNYECHIK_MGM_NONCE_LEN>(&nonce[..KUZNYECHIK_MGM_NONCE_LEN]);
                crypto::open_kuznyechik_mgm(key, &nonce, ciphertext, associated_data)
                    .map_err(map_open_crypto_error)
            }
        }
    }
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
    let context = HeaderContext {
        prefix,
        prefix_bytes,
        encrypted_header: Vec::new(),
        keys,
    };
    let encrypted_header = context.seal(
        context.keys.header_key(),
        &context.prefix.header_nonce,
        &plaintext,
        &prefix_bytes,
    )?;

    Ok(HeaderContext {
        prefix: context.prefix,
        prefix_bytes: context.prefix_bytes,
        encrypted_header,
        keys: context.keys,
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
    let context = HeaderContext {
        prefix,
        prefix_bytes,
        encrypted_header,
        keys,
    };
    let plaintext = context.open(
        context.keys.header_key(),
        &context.prefix.header_nonce,
        &context.encrypted_header,
        &prefix_bytes,
    )?;

    let metadata: VaultMetadata =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::InvalidHeaderEncoding)?;
    metadata.validate()?;

    Ok((context, metadata))
}
