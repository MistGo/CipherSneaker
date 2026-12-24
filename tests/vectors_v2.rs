//! Independent byte-level reference assembly for the version 2 pre-release
//! container. It uses the public AEAD primitives and HKDF directly, builds the
//! framing and JSON metadata literally, and fixes the padding bytes so the
//! whole container has a reproducible digest. The production writer uses
//! random padding and must decrypt this vector.

use ciphersneaker::crypto::{seal, seal_aes256_gcm, MasterKey, SecretKey};
use ciphersneaker::vault_format::{
    decrypt_bytes, decrypt_bytes_range, padded_container_len, read_metadata_from_bytes, VaultError,
    VaultMetadata, BLOCK_PLAIN_SIZE, FIXED_PREFIX_LEN, FOOTER_LENGTH_LEN,
    FOOTER_V2_FIXED_PLAINTEXT_LEN, MAGIC,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

const MASTER: [u8; 32] = [0x0b; 32];
const SALT: [u8; 16] = [0x10; 16];
const PLAINTEXT_LEN: usize = 70_000;
const HEADER_PREFIX: &[u8] = b"ciphersneaker/v1/file/";
const FOOTER_DOMAIN: &[u8] = b"CSFTR002";

fn plaintext() -> Vec<u8> {
    (0..PLAINTEXT_LEN)
        .map(|index| ((index * 37 + 11) % 251) as u8)
        .collect()
}

fn metadata() -> VaultMetadata {
    VaultMetadata::new(
        "vectored.txt",
        PLAINTEXT_LEN as u64,
        1_700_000_000,
        "text/plain",
    )
    .unwrap()
    .with_relative_path("Docs/vectored.txt")
    .unwrap()
    .with_expires_at(1_900_000_000)
    .unwrap()
}

fn derive(master: &[u8; 32], salt: &[u8; 16], role: &[u8], suite: u16) -> SecretKey {
    let hkdf = Hkdf::<Sha256>::new(Some(salt.as_slice()), master);
    let mut info = Vec::new();
    info.extend_from_slice(HEADER_PREFIX);
    info.extend_from_slice(role);
    info.extend_from_slice(&suite.to_be_bytes());
    let mut key = [0u8; 32];
    hkdf.expand(&info, &mut key).unwrap();
    SecretKey::from_bytes(key)
}

fn reference_size_class(unpadded: u64) -> u64 {
    if unpadded < 4096 {
        4096
    } else if unpadded <= 1_048_576 {
        unpadded.next_power_of_two()
    } else {
        unpadded.div_ceil(262_144) * 262_144
    }
}

fn padding_byte(index: usize) -> u8 {
    ((index * 29 + 7) % 251) as u8
}

fn build_vector(suite: u16) -> (Vec<u8>, VaultMetadata, Vec<u8>) {
    assert!(matches!(suite, 1 | 2));
    let metadata = metadata();
    let plaintext = plaintext();
    let header_plaintext = serde_json::to_vec(&metadata).unwrap();
    let encrypted_header_len = (header_plaintext.len() + 16) as u32;
    let nonce_len = if suite == 1 { 24 } else { 12 };
    let prefix_len = nonce_len - 8;
    let mut header_nonce = [0u8; 24];
    header_nonce[..nonce_len].fill(0x20);
    let mut block_prefix = [0u8; 16];
    block_prefix[..prefix_len].fill(0x30);

    let mut prefix = [0u8; FIXED_PREFIX_LEN];
    prefix[0..8].copy_from_slice(&MAGIC);
    prefix[8..24].copy_from_slice(&SALT);
    prefix[24..48].copy_from_slice(&header_nonce);
    prefix[48..64].copy_from_slice(&block_prefix);
    prefix[64..66].copy_from_slice(&suite.to_be_bytes());
    prefix[66..70].copy_from_slice(&encrypted_header_len.to_be_bytes());
    assert_eq!(FIXED_PREFIX_LEN, 24 + 24 + 16 + 2 + 4);
    assert_eq!(
        64 + 2 + 4,
        FIXED_PREFIX_LEN,
        "literal prefix layout must match public constants"
    );

    let header_key = derive(&MASTER, &SALT, b"header-key", suite);
    let body_key = derive(&MASTER, &SALT, b"block-key", suite);
    let footer_key = derive(&MASTER, &SALT, b"footer-key", suite);
    let encrypted_header = if suite == 1 {
        seal(&header_key, &header_nonce, &header_plaintext, &prefix).unwrap()
    } else {
        let nonce: [u8; 12] = header_nonce[..12].try_into().unwrap();
        seal_aes256_gcm(&header_key, &nonce, &header_plaintext, &prefix).unwrap()
    };
    assert_eq!(encrypted_header.len() as u32, encrypted_header_len);

    let mut container = Vec::new();
    container.extend_from_slice(&prefix);
    container.extend_from_slice(&encrypted_header);
    let mut offsets = Vec::new();
    let block_count = plaintext.len().div_ceil(BLOCK_PLAIN_SIZE);
    for (index, chunk) in plaintext.chunks(BLOCK_PLAIN_SIZE).enumerate() {
        offsets.push(container.len() as u64);
        let flags = if index + 1 == block_count { 0x02u8 } else { 0 };
        let mut record_header = [0u8; 20];
        record_header[0..8].copy_from_slice(&(index as u64).to_be_bytes());
        record_header[8] = flags;
        record_header[12..16].copy_from_slice(&((chunk.len() + 16) as u32).to_be_bytes());
        record_header[16..20].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
        let mut nonce = [0u8; 24];
        nonce[..prefix_len].copy_from_slice(&block_prefix[..prefix_len]);
        nonce[prefix_len..nonce_len].copy_from_slice(&(index as u64).to_be_bytes());
        let mut aad = Vec::new();
        aad.extend_from_slice(&prefix);
        aad.extend_from_slice(&encrypted_header);
        aad.extend_from_slice(&record_header);
        let ciphertext = if suite == 1 {
            seal(&body_key, &nonce, chunk, &aad).unwrap()
        } else {
            let nonce: [u8; 12] = nonce[..12].try_into().unwrap();
            seal_aes256_gcm(&body_key, &nonce, chunk, &aad).unwrap()
        };
        container.extend_from_slice(&record_header);
        container.extend_from_slice(&ciphertext);
    }
    assert_eq!(offsets.len(), 2);
    let body_end = container.len() as u64;
    let plaintext_hash: [u8; 32] = Sha256::digest(&plaintext).into();

    let offset_bytes = offsets.len() * 8;
    let footer_base = FOOTER_V2_FIXED_PLAINTEXT_LEN + offset_bytes;
    let unpadded_total = body_end + (footer_base + 16 + FOOTER_LENGTH_LEN) as u64;
    assert_eq!(
        padded_container_len(unpadded_total).unwrap(),
        reference_size_class(unpadded_total)
    );
    let target = reference_size_class(unpadded_total);
    let padding_len = (target - unpadded_total) as usize;
    let footer_ciphertext_len = (footer_base + padding_len + 16) as u32;

    let footer_plaintext_len = FOOTER_V2_FIXED_PLAINTEXT_LEN + offset_bytes + padding_len;
    let mut footer_plaintext = Vec::with_capacity(footer_plaintext_len);
    footer_plaintext.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    footer_plaintext.extend_from_slice(&body_end.to_be_bytes());
    footer_plaintext.extend_from_slice(&plaintext_hash);
    footer_plaintext.extend_from_slice(&0u64.to_be_bytes()); // compression disabled
    for offset in &offsets {
        footer_plaintext.extend_from_slice(&offset.to_be_bytes());
    }
    footer_plaintext.extend_from_slice(&(padding_len as u32).to_be_bytes());
    footer_plaintext.extend((0..padding_len).map(padding_byte));
    assert_eq!(footer_plaintext.len() + 16, footer_ciphertext_len as usize);

    let mut footer_nonce = [0u8; 24];
    footer_nonce[..prefix_len].copy_from_slice(&block_prefix[..prefix_len]);
    footer_nonce[prefix_len..nonce_len].copy_from_slice(&u64::MAX.to_be_bytes());
    let mut footer_aad = Vec::new();
    footer_aad.extend_from_slice(&prefix);
    footer_aad.extend_from_slice(&encrypted_header);
    footer_aad.extend_from_slice(FOOTER_DOMAIN);
    footer_aad.extend_from_slice(&footer_ciphertext_len.to_be_bytes());
    let encrypted_footer = if suite == 1 {
        seal(&footer_key, &footer_nonce, &footer_plaintext, &footer_aad).unwrap()
    } else {
        let nonce: [u8; 12] = footer_nonce[..12].try_into().unwrap();
        seal_aes256_gcm(&footer_key, &nonce, &footer_plaintext, &footer_aad).unwrap()
    };
    container.extend_from_slice(&encrypted_footer);
    container.extend_from_slice(&footer_ciphertext_len.to_be_bytes());
    assert_eq!(container.len() as u64, target);
    (container, metadata, plaintext)
}

fn verify_vector(suite: u16, expected_len: usize, expected_sha256: &str) {
    let (container, metadata, plaintext) = build_vector(suite);
    assert_eq!(container.len(), expected_len);
    let digest_hex = Sha256::digest(&container)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(digest_hex, expected_sha256);
    let master = MasterKey::from_bytes(MASTER);
    assert_eq!(
        read_metadata_from_bytes(&master, &container).unwrap(),
        metadata
    );
    let decrypted = decrypt_bytes(&master, &container).unwrap();
    assert_eq!(decrypted.metadata(), &metadata);
    assert_eq!(decrypted.plaintext(), plaintext.as_slice());
    let (_, first) = decrypt_bytes_range(&master, &container, 0, 32).unwrap();
    assert_eq!(first.as_slice(), &plaintext[..32]);
    let (_, last) = decrypt_bytes_range(&master, &container, 65_530, 30).unwrap();
    assert_eq!(last.as_slice(), &plaintext[65_530..65_560]);
    let mut flipped = container.clone();
    flipped[container.len() - 9] ^= 1;
    assert!(matches!(
        decrypt_bytes(&master, &flipped),
        Err(VaultError::AuthenticationFailed)
    ));
}

#[test]
fn independent_version_2_xchacha20_poly1305_vector() {
    verify_vector(
        1,
        131_072,
        "a6e4de6e0e3bf1f907edf3b0a23392aff777efcd6ed4acbc8a4515e832259721",
    );
}

#[test]
fn independent_version_2_aes256_gcm_vector() {
    verify_vector(
        2,
        131_072,
        "23575339557b63d5bb33dd55f1d71cec65148f14dc7a4c00eef561578101acbe",
    );
}
