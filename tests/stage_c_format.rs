use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ciphersneaker::crypto::MasterKey;
use ciphersneaker::vault_format::{
    decrypt_bytes, decrypt_bytes_range, decrypt_file, encrypt_bytes, encrypt_bytes_with_options,
    encrypt_directory_marker, encrypt_directory_marker_with_options, encrypt_file_with_options,
    encrypt_reader_with_options, padded_container_len, read_metadata_from_bytes,
    read_metadata_from_file, write_atomic_file, CipherSuite, EncryptOptions, VaultError,
    VaultMetadata, BLOCK_PLAIN_SIZE, FOOTER_LENGTH_LEN, LINEAR_CLASS_STEP, MAGIC,
    MIN_CONTAINER_CLASS, NORMALIZED_FILESYSTEM_UNIX_SECONDS, POWER_OF_TWO_CLASS_LIMIT,
};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ciphersneaker-stage-c-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pattern(length: usize, seed: u8) -> Vec<u8> {
    (0..length)
        .map(|index| ((index as u64).wrapping_mul(73) ^ u64::from(seed)) as u8)
        .collect()
}

fn metadata(size: u64) -> VaultMetadata {
    VaultMetadata::new(
        "suite-file.bin",
        size,
        1_700_000_000,
        "application/octet-stream",
    )
    .unwrap()
}

fn block_offsets(container: &[u8]) -> Vec<usize> {
    let header_len = u32::from_be_bytes(container[66..70].try_into().unwrap()) as usize;
    let footer_len =
        u32::from_be_bytes(container[container.len() - 4..].try_into().unwrap()) as usize;
    let footer_start = container.len() - FOOTER_LENGTH_LEN - footer_len;
    let mut position = 70 + header_len;
    let mut blocks = Vec::new();
    while position < footer_start {
        blocks.push(position);
        let stored_len =
            u32::from_be_bytes(container[position + 12..position + 16].try_into().unwrap())
                as usize;
        position += 20 + stored_len;
    }
    assert_eq!(position, footer_start);
    blocks
}

fn is_canonical_size(length: usize) -> bool {
    let length = length as u64;
    if length < MIN_CONTAINER_CLASS {
        return false;
    }
    if length <= POWER_OF_TWO_CLASS_LIMIT {
        length.is_power_of_two()
    } else {
        length.is_multiple_of(LINEAR_CLASS_STEP)
    }
}

#[test]
fn both_cipher_suites_roundtrip_every_read_write_path() {
    let master = MasterKey::from_bytes([0x2c; 32]);
    for suite in [
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::Aes256Gcm,
        CipherSuite::KuznyechikMgm,
    ] {
        for (case, size) in [0usize, 1, 4093, 65_535, 65_536, 65_537, 131_073]
            .into_iter()
            .enumerate()
        {
            let plaintext = pattern(size, (case * 17 + suite.id() as usize) as u8);
            let meta = metadata(size as u64);
            let options = EncryptOptions {
                suite,
                compress: true,
            };
            let container =
                encrypt_bytes_with_options(&master, &plaintext, &meta, options).unwrap();

            assert_eq!(&container[..8], &MAGIC);
            assert_eq!(
                u16::from_be_bytes(container[64..66].try_into().unwrap()),
                suite.id()
            );
            assert!(is_canonical_size(container.len()));
            assert!(container.len() as u64 >= MIN_CONTAINER_CLASS);
            if suite == CipherSuite::Aes256Gcm {
                assert!(container[24 + 12..48].iter().all(|byte| *byte == 0));
                assert!(container[48 + 4..64].iter().all(|byte| *byte == 0));
            }
            if suite == CipherSuite::KuznyechikMgm {
                assert_eq!(container[24] & 0x80, 0);
                assert_eq!(container[48] & 0x80, 0);
                assert!(container[24 + 16..48].iter().all(|byte| *byte == 0));
                assert!(container[48 + 8..64].iter().all(|byte| *byte == 0));
                let mut invalid_nonce = container.clone();
                invalid_nonce[24] |= 0x80;
                assert!(read_metadata_from_bytes(&master, &invalid_nonce).is_err());
            }
            let blocks = block_offsets(&container);
            let expected_blocks = size.div_ceil(BLOCK_PLAIN_SIZE);
            assert_eq!(blocks.len(), expected_blocks);
            for (index, offset) in blocks.iter().enumerate() {
                let flags = container[offset + 8];
                assert_eq!(flags & 0x02 != 0, index + 1 == expected_blocks);
            }

            assert_eq!(read_metadata_from_bytes(&master, &container).unwrap(), meta);
            let decrypted = decrypt_bytes(&master, &container).unwrap();
            assert_eq!(decrypted.metadata(), &meta);
            assert_eq!(decrypted.plaintext(), plaintext.as_slice());

            if let Some(first_block) = blocks.first() {
                let mut tampered = container.clone();
                tampered[first_block + 20] ^= 0x80;
                assert!(decrypt_bytes(&master, &tampered).is_err());
            }

            for (offset, length) in [
                (0, 0),
                (0, 17),
                (size as u64 / 2, 37),
                (size as u64, 10),
                (size as u64, 0),
            ] {
                let (range_meta, range) =
                    decrypt_bytes_range(&master, &container, offset, length).unwrap();
                assert_eq!(range_meta, meta);
                let start = offset.min(size as u64) as usize;
                let end = (offset.saturating_add(length)).min(size as u64) as usize;
                assert_eq!(range.as_slice(), &plaintext[start..end]);
            }

            let mut streamed = Vec::new();
            let report = encrypt_reader_with_options(
                &master,
                std::io::Cursor::new(plaintext.as_slice()),
                &mut streamed,
                &meta,
                options,
            )
            .unwrap();
            assert_eq!(report.suite, suite);
            assert!(is_canonical_size(streamed.len()));
            assert_eq!(
                decrypt_bytes(&master, &streamed).unwrap().plaintext(),
                plaintext.as_slice()
            );
        }
    }
}

#[test]
fn aes_container_rejects_suite_downgrade_and_wrong_key() {
    let master = MasterKey::from_bytes([0x2d; 32]);
    let plaintext = pattern(140_000, 9);
    let meta = metadata(plaintext.len() as u64);
    let options = EncryptOptions {
        suite: CipherSuite::Aes256Gcm,
        compress: true,
    };
    let container = encrypt_bytes_with_options(&master, &plaintext, &meta, options).unwrap();
    let mut old_magic = container.clone();
    old_magic[..8].copy_from_slice(b"VAULT\x00\x01\x00");
    assert!(matches!(
        read_metadata_from_bytes(&master, &old_magic),
        Err(VaultError::InvalidMagic)
    ));
    assert!(matches!(
        decrypt_bytes(&master, &old_magic),
        Err(VaultError::InvalidMagic)
    ));
    assert!(matches!(
        decrypt_bytes(&MasterKey::from_bytes([0x2e; 32]), &container),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut downgraded = container.clone();
    downgraded[64..66].copy_from_slice(&1u16.to_be_bytes());
    assert!(matches!(
        decrypt_bytes(&master, &downgraded),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(matches!(
        decrypt_bytes_range(&master, &downgraded, 0, 10),
        Err(VaultError::AuthenticationFailed)
    ));

    // Unused nonce-slot bytes must be zero for AES-GCM. Non-zero reserved
    // bytes are rejected before key derivation or decryption.
    for offset in [24 + 12, 48 + 4, 63] {
        let mut tampered = container.clone();
        tampered[offset] = 1;
        assert!(matches!(
            read_metadata_from_bytes(&master, &tampered),
            Err(VaultError::InvalidHeader(_))
        ));
    }
}

#[test]
fn aes_directory_markers_roundtrip_and_carry_the_selected_suite() {
    let directory = TestDir::new("aes-marker");
    let master = MasterKey::from_bytes([0x2f; 32]);
    let path = directory.0.join("marker.vault");
    let metadata = VaultMetadata::directory("Docs/Empty AES", 1_700_000_000).unwrap();
    encrypt_directory_marker_with_options(
        &master,
        &path,
        &metadata,
        EncryptOptions {
            suite: CipherSuite::Aes256Gcm,
            compress: false,
        },
    )
    .unwrap();
    let container = fs::read(&path).unwrap();
    assert_eq!(&container[..8], &MAGIC);
    assert_eq!(u16::from_be_bytes(container[64..66].try_into().unwrap()), 2);
    assert!(is_canonical_size(container.len()));
    assert!(block_offsets(&container).is_empty());
    assert_eq!(read_metadata_from_file(&master, &path).unwrap(), metadata);
    let opened = decrypt_file(&master, &path).unwrap();
    assert_eq!(opened.metadata(), &metadata);
    assert!(opened.plaintext().is_empty());
}

#[test]
fn final_block_marker_is_required_and_authenticated() {
    let master = MasterKey::from_bytes([0x3d; 32]);
    let plaintext = pattern(BLOCK_PLAIN_SIZE * 2 + 19, 31);
    let meta = metadata(plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    let blocks = block_offsets(&container);
    assert_eq!(blocks.len(), 3);
    assert_eq!(container[blocks[0] + 8] & 2, 0);
    assert_eq!(container[blocks[1] + 8] & 2, 0);
    assert_eq!(container[blocks[2] + 8] & 2, 2);

    for (block, value) in [(0usize, 0x02u8), (1, 0x02), (2, 0x00), (2, 0x01)] {
        let mut tampered = container.clone();
        tampered[blocks[block] + 8] = value;
        assert!(matches!(
            decrypt_bytes(&master, &tampered),
            Err(VaultError::InvalidBlock(_))
        ));
        if block == 2 {
            assert!(matches!(
                decrypt_bytes_range(&master, &tampered, 2 * BLOCK_PLAIN_SIZE as u64, 10),
                Err(VaultError::InvalidBlock(_))
            ));
            // Non-overlapping ranges authenticate only their own blocks.
            assert!(decrypt_bytes_range(&master, &tampered, 0, 10).is_ok());
        }
    }
    let mut unknown = container.clone();
    unknown[blocks[1] + 8] |= 0x04;
    assert!(matches!(
        decrypt_bytes(&master, &unknown),
        Err(VaultError::InvalidBlock(_))
    ));
}

#[test]
fn size_classes_pad_similar_small_files_to_the_same_external_length() {
    assert_eq!(padded_container_len(0).unwrap(), 4096);
    assert_eq!(padded_container_len(4095).unwrap(), 4096);
    assert_eq!(padded_container_len(4096).unwrap(), 4096);
    assert_eq!(padded_container_len(4097).unwrap(), 8192);
    assert_eq!(padded_container_len(524_289).unwrap(), 1_048_576);
    assert_eq!(padded_container_len(1_048_576).unwrap(), 1_048_576);
    assert_eq!(padded_container_len(1_048_577).unwrap(), 1_310_720);
    assert!(matches!(
        padded_container_len(u64::MAX),
        Err(VaultError::FileTooLarge(_))
    ));

    let master = MasterKey::from_bytes([0x4d; 32]);
    let small_a = encrypt_bytes(&master, &vec![0x11; 1000], &metadata(1000)).unwrap();
    let small_b = encrypt_bytes(&master, &vec![0x22; 2000], &metadata(2000)).unwrap();
    assert_eq!(small_a.len(), 4096);
    assert_eq!(small_a.len(), small_b.len());
    assert_ne!(small_a, small_b);
    assert_eq!(
        decrypt_bytes(&master, &small_a).unwrap().plaintext(),
        vec![0x11; 1000]
    );
    assert_eq!(
        decrypt_bytes(&master, &small_b).unwrap().plaintext(),
        vec![0x22; 2000]
    );

    for size in [
        0usize, 17, 1000, 3500, 65_000, 200_000, 1_000_000, 1_300_000, 2_500_000,
    ] {
        let plaintext = pattern(size, 5);
        let container = encrypt_bytes(&master, &plaintext, &metadata(size as u64)).unwrap();
        assert!(
            is_canonical_size(container.len()),
            "{size} -> {} is not a canonical external class",
            container.len()
        );
        assert_eq!(
            padded_container_len(container.len() as u64).unwrap(),
            container.len() as u64
        );
    }
}

#[cfg(windows)]
#[test]
fn published_artifacts_get_fixed_external_timestamps() {
    use std::os::windows::fs::MetadataExt;

    let directory = TestDir::new("timestamps");
    let source = directory.0.join("source.bin");
    fs::write(&source, pattern(70_000, 77)).unwrap();
    let destination = directory.0.join("destination.vault");
    let meta = metadata(70_000);
    encrypt_file_with_options(
        &MasterKey::from_bytes([0x5e; 32]),
        &source,
        &destination,
        &meta,
        EncryptOptions {
            suite: CipherSuite::Aes256Gcm,
            compress: true,
        },
    )
    .unwrap();
    let expected = (NORMALIZED_FILESYSTEM_UNIX_SECONDS + 11_644_473_600) * 10_000_000;
    let read_times = |path: &Path| {
        let metadata = fs::metadata(path).unwrap();
        (
            metadata.creation_time(),
            metadata.last_write_time(),
            metadata.last_access_time(),
        )
    };
    assert_eq!(read_times(&destination), (expected, expected, expected));

    let atomic = directory.0.join("atomic.bin");
    write_atomic_file(&atomic, b"first").unwrap();
    assert_eq!(read_times(&atomic), (expected, expected, expected));
    write_atomic_file(&atomic, b"replacement").unwrap();
    assert_eq!(read_times(&atomic), (expected, expected, expected));
    assert_eq!(fs::read(&atomic).unwrap(), b"replacement");

    let marker = directory.0.join("marker.vault");
    encrypt_directory_marker(
        &MasterKey::from_bytes([0x5e; 32]),
        &marker,
        &VaultMetadata::directory("Docs/Empty", 1).unwrap(),
    )
    .unwrap();
    assert_eq!(read_times(&marker), (expected, expected, expected));

    // The timestamp normalisation must not corrupt the readable container.
    assert_eq!(
        read_metadata_from_file(&MasterKey::from_bytes([0x5e; 32]), &destination).unwrap(),
        meta
    );
    assert_eq!(
        decrypt_file(&MasterKey::from_bytes([0x5e; 32]), &destination)
            .unwrap()
            .plaintext()
            .len(),
        70_000
    );
}
