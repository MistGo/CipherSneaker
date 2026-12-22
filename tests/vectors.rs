//! Frozen format test vector for `.vault` container format version 1
//! (pre-release candidate). The vector is built independently from the
//! production writer using only the public cryptographic primitives and the
//! specification in `FORMAT.md`.

use ciphersneaker::crypto::{derive_file_keys, seal, MasterKey};
use ciphersneaker::vault_format::{
    decrypt_bytes, VaultError, VaultMetadata, BLOCK_PLAIN_SIZE, FIXED_PREFIX_LEN,
    FOOTER_FIXED_PLAINTEXT_LEN, FOOTER_LENGTH_LEN, HEADER_LENGTH_LEN, MAGIC, SUITE_ID_LEN,
};
use sha2::{Digest, Sha256};

const EXPECTED_CONTAINER_LEN: usize = 70_413;
const EXPECTED_CONTAINER_SHA256: &str =
    "b069f9d3b06eb543bad4f382b0655b11e4ad52f7dabcc8a64b1b662716c46b9e";

fn vector_plaintext(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 37 + 11) % 251) as u8)
        .collect()
}

fn build_vector_container() -> (VaultMetadata, Vec<u8>, Vec<u8>) {
    let master = MasterKey::from_bytes([0x0b; 32]);
    let plaintext = vector_plaintext(70_000);
    let metadata = VaultMetadata::new(
        "vectored.txt",
        plaintext.len() as u64,
        1_700_000_000,
        "text/plain",
    )
    .unwrap()
    .with_relative_path("Docs/vectored.txt")
    .unwrap()
    .with_expires_at(1_900_000_000)
    .unwrap();

    // Fixed "random" prefix fields for a reproducible container.
    let file_salt = [0x10u8; 16];
    let header_nonce = [0x20u8; 24];
    let block_nonce_prefix = [0x30u8; 16];

    let header_plaintext = serde_json::to_vec(&metadata).unwrap();
    let encrypted_header_len = u32::try_from(header_plaintext.len() + 16).unwrap();

    // Prefix layout: magic(8) salt(16) header_nonce(24) block_nonce_prefix(16)
    // suite_id(2) header_len(4).
    let mut prefix = [0u8; FIXED_PREFIX_LEN];
    prefix[0..8].copy_from_slice(&MAGIC);
    prefix[8..24].copy_from_slice(&file_salt);
    prefix[24..48].copy_from_slice(&header_nonce);
    prefix[48..64].copy_from_slice(&block_nonce_prefix);
    prefix[64..64 + SUITE_ID_LEN].copy_from_slice(&1u16.to_be_bytes());
    prefix[64 + SUITE_ID_LEN..FIXED_PREFIX_LEN]
        .copy_from_slice(&encrypted_header_len.to_be_bytes());
    assert_eq!(64 + SUITE_ID_LEN + HEADER_LENGTH_LEN, FIXED_PREFIX_LEN);

    let keys = derive_file_keys(&master, &file_salt, 1).unwrap();
    let encrypted_header =
        seal(keys.header_key(), &header_nonce, &header_plaintext, &prefix).unwrap();

    let mut container = Vec::new();
    container.extend_from_slice(&prefix);
    container.extend_from_slice(&encrypted_header);

    let mut offsets = Vec::new();
    for (index, chunk) in plaintext.chunks(BLOCK_PLAIN_SIZE).enumerate() {
        offsets.push(container.len() as u64);
        let index = index as u64;
        let mut record_header = [0u8; 20];
        record_header[0..8].copy_from_slice(&index.to_be_bytes());
        record_header[8] = 0; // raw, no compression
        record_header[12..16]
            .copy_from_slice(&u32::try_from(chunk.len() + 16).unwrap().to_be_bytes());
        record_header[16..20].copy_from_slice(&u32::try_from(chunk.len()).unwrap().to_be_bytes());
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&block_nonce_prefix);
        nonce[16..].copy_from_slice(&index.to_be_bytes());
        let mut aad = Vec::new();
        aad.extend_from_slice(&prefix);
        aad.extend_from_slice(&encrypted_header);
        aad.extend_from_slice(&record_header);
        let ciphertext = seal(keys.body_key(), &nonce, chunk, &aad).unwrap();
        container.extend_from_slice(&record_header);
        container.extend_from_slice(&ciphertext);
    }
    assert_eq!(offsets.len(), 2);

    let body_end = container.len() as u64;
    let plaintext_hash: [u8; 32] = Sha256::digest(&plaintext).into();
    let footer_len = u32::try_from(FOOTER_FIXED_PLAINTEXT_LEN + offsets.len() * 8 + 16).unwrap();
    let mut footer_plaintext = Vec::new();
    footer_plaintext.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    footer_plaintext.extend_from_slice(&body_end.to_be_bytes());
    footer_plaintext.extend_from_slice(&plaintext_hash);
    footer_plaintext.extend_from_slice(&0u64.to_be_bytes()); // compression disabled
    for offset in &offsets {
        footer_plaintext.extend_from_slice(&offset.to_be_bytes());
    }
    assert_eq!(footer_plaintext.len() + 16, footer_len as usize);
    let mut footer_nonce = [0u8; 24];
    footer_nonce[..16].copy_from_slice(&block_nonce_prefix);
    footer_nonce[16..].copy_from_slice(&u64::MAX.to_be_bytes());
    let mut footer_aad = Vec::new();
    footer_aad.extend_from_slice(&prefix);
    footer_aad.extend_from_slice(&encrypted_header);
    footer_aad.extend_from_slice(b"CSFTR001");
    footer_aad.extend_from_slice(&footer_len.to_be_bytes());
    let encrypted_footer = seal(
        keys.footer_key(),
        &footer_nonce,
        &footer_plaintext,
        &footer_aad,
    )
    .unwrap();
    container.extend_from_slice(&encrypted_footer);
    container.extend_from_slice(&footer_len.to_be_bytes());
    assert_eq!(
        footer_len as usize + FOOTER_LENGTH_LEN,
        88 + FOOTER_LENGTH_LEN
    );

    (metadata, plaintext, container)
}

#[test]
fn frozen_v1_container_vector_matches_specification() {
    let (metadata, plaintext, container) = build_vector_container();
    let digest = Sha256::digest(&container);
    let digest_hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    println!(
        "vector_len={} vector_sha256={}",
        container.len(),
        digest_hex
    );
    assert_eq!(
        container.len(),
        EXPECTED_CONTAINER_LEN,
        "container length changed; update FORMAT.md vector only for an intentional format break"
    );
    assert_eq!(
        digest_hex, EXPECTED_CONTAINER_SHA256,
        "container bytes changed; update FORMAT.md vector only for an intentional format break"
    );

    // Production reader must accept the independently built frozen vector.
    let decrypted = decrypt_bytes(&MasterKey::from_bytes([0x0b; 32]), &container).unwrap();
    assert_eq!(decrypted.metadata(), &metadata);
    assert_eq!(decrypted.plaintext(), plaintext.as_slice());

    // A wrong key and a single flipped byte are rejected.
    assert!(matches!(
        decrypt_bytes(&MasterKey::from_bytes([0x0c; 32]), &container),
        Err(VaultError::AuthenticationFailed)
    ));
    let mut tampered = container.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(decrypt_bytes(&MasterKey::from_bytes([0x0b; 32]), &tampered).is_err());
}
