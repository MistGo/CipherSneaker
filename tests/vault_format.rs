use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ciphersneaker::crypto::MasterKey;
use ciphersneaker::vault_format::{
    decrypt_bytes, decrypt_bytes_range, decrypt_file, decrypt_file_range, decrypt_to_writer,
    encrypt_bytes, encrypt_bytes_with_options, encrypt_bytes_with_report, encrypt_directory_marker,
    encrypt_file, encrypt_file_with_options, encrypt_reader, guess_mime_type, has_vault_extension,
    metadata_for_path, metadata_for_path_with_relative, padded_container_len,
    read_metadata_from_bytes, read_metadata_from_file, read_metadata_from_reader,
    secure_delete_file, unix_timestamp_now, CipherSuite, EncryptOptions, VaultError, VaultMetadata,
    BLOCK_NONCE_PREFIX_LEN, BLOCK_PLAIN_SIZE, BLOCK_RECORD_HEADER_LEN, DIRECTORY_MIME_TYPE,
    FILE_SALT_LEN, FIXED_PREFIX_LEN, FOOTER_LENGTH_LEN, FOOTER_V2_FIXED_PLAINTEXT_LEN,
    HEADER_LENGTH_LEN, HEADER_NONCE_LEN, MAGIC, MAX_BLOCK_STORED_LEN, MAX_ENCRYPTED_HEADER_LEN,
    MAX_FOOTER_PADDING_LEN, MAX_MIME_TYPE_BYTES, MAX_ORIGINAL_NAME_UTF16_UNITS,
    MAX_RELATIVE_PATH_UTF16_UNITS, MAX_VAULT_PLAINTEXT_SIZE, MIN_CONTAINER_CLASS, SUITE_ID_LEN,
};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ciphersneaker-vault-test-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const AEAD_TAG_LEN: usize = 16;
const FINAL_BLOCK_FLAG: u8 = 0x02;

fn assert_final_flags(layout: &Layout) {
    for (index, block) in layout.blocks.iter().enumerate() {
        let is_final = index + 1 == layout.blocks.len();
        assert_eq!(
            block.flags & FINAL_BLOCK_FLAG != 0,
            is_final,
            "final-block flag on block {index}"
        );
    }
}

fn assert_padded_layout(layout: &Layout, container_len: usize) {
    assert_eq!(layout.blocks.len() as u64, {
        let block_size = BLOCK_PLAIN_SIZE as u64;
        let plaintext_len = layout
            .blocks
            .iter()
            .map(|block| block.plaintext_len as u64)
            .sum::<u64>();
        if plaintext_len == 0 {
            0
        } else {
            plaintext_len.div_ceil(block_size)
        }
    });
    let base = FOOTER_V2_FIXED_PLAINTEXT_LEN + 8 * layout.blocks.len() + AEAD_TAG_LEN;
    assert!(layout.footer_len >= base);
    let padding = layout.footer_len - base;
    assert!(padding <= MAX_FOOTER_PADDING_LEN);
    let unpadded = layout.footer_start + base + FOOTER_LENGTH_LEN;
    let expected_len = padded_container_len(unpadded as u64).unwrap() as usize;
    assert_eq!(container_len, expected_len);
    assert!(container_len >= MIN_CONTAINER_CLASS as usize);
    assert_eq!(container_len % 4096, 0);
    assert_final_flags(layout);
}

fn master_key(seed: u8) -> MasterKey {
    MasterKey::from_bytes([seed; 32])
}

fn metadata(name: &str, size: u64) -> VaultMetadata {
    VaultMetadata::new(name, size, 1_700_000_123, "application/octet-stream")
        .expect("valid test metadata")
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Deterministic high-entropy bytes that Zstandard cannot compress.
fn incompressible(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut output = Vec::with_capacity(len);
    while output.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        for byte in state.to_le_bytes() {
            if output.len() < len {
                output.push(byte);
            }
        }
    }
    output
}

fn read_u32_be(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().expect("4 bytes"))
}

fn read_u64_be(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().expect("8 bytes"))
}

#[derive(Debug, Clone)]
struct BlockSpan {
    start: usize,
    end: usize,
    index: u64,
    flags: u8,
    stored_len: usize,
    plaintext_len: usize,
}

#[derive(Debug, Clone)]
struct Layout {
    header_end: usize,
    footer_start: usize,
    footer_len: usize,
    blocks: Vec<BlockSpan>,
}

/// Parses the public container layout without any key.
fn parse_layout(container: &[u8]) -> Layout {
    assert!(container.len() >= FIXED_PREFIX_LEN + FOOTER_LENGTH_LEN + AEAD_TAG_LEN);
    assert_eq!(&container[..8], &MAGIC);
    let header_len = read_u32_be(container, 66) as usize;
    let header_end = FIXED_PREFIX_LEN + header_len;
    assert!(header_len >= AEAD_TAG_LEN);
    let footer_len = read_u32_be(container, container.len() - 4) as usize;
    let footer_start = container.len() - 4 - footer_len;
    assert!(footer_start >= header_end);

    let mut blocks = Vec::new();
    let mut position = header_end;
    while position < footer_start {
        assert!(position + BLOCK_RECORD_HEADER_LEN <= footer_start);
        let index = read_u64_be(container, position);
        let flags = container[position + 8];
        assert_eq!(&container[position + 9..position + 12], &[0, 0, 0]);
        let stored_len = read_u32_be(container, position + 12) as usize;
        let plaintext_len = read_u32_be(container, position + 16) as usize;
        let end = position + BLOCK_RECORD_HEADER_LEN + stored_len;
        assert!(end <= footer_start, "block overlaps footer");
        blocks.push(BlockSpan {
            start: position,
            end,
            index,
            flags,
            stored_len,
            plaintext_len,
        });
        position = end;
    }
    assert_eq!(position, footer_start, "blocks must end at the footer");
    Layout {
        header_end,
        footer_start,
        footer_len,
        blocks,
    }
}

#[test]
fn format_constants_and_prefix_layout_match_the_specification() {
    assert_eq!(MAGIC, *b"VAULT\x00\x02\x00");
    assert_eq!(MAGIC.len(), 8);
    assert_eq!(FILE_SALT_LEN, 16);
    assert_eq!(HEADER_NONCE_LEN, 24);
    assert_eq!(BLOCK_NONCE_PREFIX_LEN, 16);
    assert_eq!(SUITE_ID_LEN, 2);
    assert_eq!(HEADER_LENGTH_LEN, 4);
    assert_eq!(
        FIXED_PREFIX_LEN,
        MAGIC.len()
            + FILE_SALT_LEN
            + HEADER_NONCE_LEN
            + BLOCK_NONCE_PREFIX_LEN
            + SUITE_ID_LEN
            + HEADER_LENGTH_LEN
    );
    assert_eq!(FIXED_PREFIX_LEN, 70);
    assert_eq!(BLOCK_PLAIN_SIZE, 65_536);
    assert_eq!(BLOCK_RECORD_HEADER_LEN, 20);
    assert_eq!(MAX_BLOCK_STORED_LEN, BLOCK_PLAIN_SIZE + AEAD_TAG_LEN);
    assert_eq!(FOOTER_LENGTH_LEN, 4);
    assert_eq!(MAX_ENCRYPTED_HEADER_LEN, 1024 * 1024);
    assert_eq!(MAX_ORIGINAL_NAME_UTF16_UNITS, 255);
    assert_eq!(MAX_MIME_TYPE_BYTES, 255);
    assert_eq!(
        MAX_VAULT_PLAINTEXT_SIZE,
        (1 << 24) * BLOCK_PLAIN_SIZE as u64
    );
}

#[test]
fn cipher_suite_id_is_authenticated_and_unknown_suites_are_rejected() {
    let master = master_key(0x61);
    let plaintext = incompressible(10_000, 0x99);
    let meta = metadata("suite.bin", plaintext.len() as u64);
    let container = encrypt_bytes_with_options(
        &master,
        &plaintext,
        &meta,
        EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            ..EncryptOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        CipherSuite::from_id(1).unwrap(),
        CipherSuite::XChaCha20Poly1305
    );
    assert_eq!(CipherSuite::XChaCha20Poly1305.id(), 1);
    assert_eq!(CipherSuite::from_id(2).unwrap(), CipherSuite::Aes256Gcm);
    assert_eq!(CipherSuite::Aes256Gcm.id(), 2);
    assert_eq!(CipherSuite::from_id(3).unwrap(), CipherSuite::KuznyechikMgm);
    assert_eq!(CipherSuite::KuznyechikMgm.id(), 3);
    assert_eq!(CipherSuite::XChaCha20Poly1305.nonce_len(), 24);
    assert_eq!(CipherSuite::Aes256Gcm.nonce_len(), 12);
    assert_eq!(CipherSuite::KuznyechikMgm.nonce_len(), 16);
    assert_eq!(u16::from_be_bytes(container[64..66].try_into().unwrap()), 1);
    let layout = parse_layout(&container);
    assert_eq!(read_metadata_from_bytes(&master, &container).unwrap(), meta);
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        plaintext.as_slice()
    );

    // An unknown suite identifier is rejected before any key derivation or
    // decryption is attempted. Flipping other suite bytes also fails.
    for unknown in [0u16, 4, 99, u16::MAX] {
        assert!(matches!(
            CipherSuite::from_id(unknown),
            Err(VaultError::UnsupportedCipherSuite(id)) if id == unknown
        ));
        let mut tampered = container.clone();
        tampered[64..66].copy_from_slice(&unknown.to_be_bytes());
        assert!(matches!(
            read_metadata_from_bytes(&master, &tampered),
            Err(VaultError::UnsupportedCipherSuite(id)) if id == unknown
        ));
        assert!(matches!(
            decrypt_bytes(&master, &tampered),
            Err(VaultError::UnsupportedCipherSuite(id)) if id == unknown
        ));
        assert!(matches!(
            decrypt_bytes_range(&master, &tampered, 0, 8),
            Err(VaultError::UnsupportedCipherSuite(id)) if id == unknown
        ));
    }

    // Header AAD covers the suite bytes: after changing the suite back to a
    // known one, the header authentication must fail.
    let mut tampered = container.clone();
    tampered[64..66].copy_from_slice(&1u16.to_be_bytes());
    tampered[layout.header_end - 1] ^= 0x01;
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::AuthenticationFailed)
    ));

    // The file API accepts explicit options as well.
    let directory = TestDir::new("suite-file");
    let source = directory.path().join("source.bin");
    fs::write(&source, &plaintext).unwrap();
    let destination = directory.path().join("suite.vault");
    encrypt_file_with_options(
        &master,
        &source,
        &destination,
        &meta,
        EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            ..EncryptOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        u16::from_be_bytes(fs::read(&destination).unwrap()[64..66].try_into().unwrap()),
        0x0001
    );
    let decrypted = decrypt_file(&master, &destination).unwrap();
    assert_eq!(decrypted.plaintext(), plaintext.as_slice());
}

#[test]
fn empty_file_roundtrip_and_minimal_layout() {
    let master = master_key(1);
    let meta = metadata("empty.txt", 0);
    let container = encrypt_bytes(&master, &[], &meta).unwrap();
    let layout = parse_layout(&container);

    assert!(layout.blocks.is_empty());
    assert_padded_layout(&layout, container.len());
    assert_eq!(read_metadata_from_bytes(&master, &container).unwrap(), meta);

    let (range_metadata, range) = decrypt_bytes_range(&master, &container, 0, 0).unwrap();
    assert_eq!(range_metadata, meta);
    assert!(range.is_empty());
    assert!(matches!(
        decrypt_bytes_range(&master, &container, 1, 0),
        Err(VaultError::InvalidRange)
    ));

    let decrypted = decrypt_bytes(&master, &container).unwrap();
    assert_eq!(decrypted.metadata(), &meta);
    assert!(decrypted.plaintext().is_empty());

    let header_only = &container[..layout.header_end];
    assert!(matches!(
        decrypt_bytes(&master, header_only),
        Err(VaultError::Truncated("footer"))
    ));
}

#[test]
fn roundtrip_for_boundary_and_multi_block_sizes() {
    let master = master_key(7);
    let sizes = [
        0usize, 1, 17, 1024, 65_535, 65_536, 65_537, 131_071, 131_072, 131_073, 200_003,
    ];

    for (index, size) in sizes.into_iter().enumerate() {
        let plaintext = pattern(size, index as u8);
        let mime = if size % 2 == 0 {
            "application/octet-stream"
        } else {
            "text/plain"
        };
        let meta = VaultMetadata::new(
            format!("payload-{size}.bin"),
            size as u64,
            1_700_000_123 + index as u64,
            mime,
        )
        .unwrap();

        let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
        let layout = parse_layout(&container);
        let expected_blocks = size.div_ceil(BLOCK_PLAIN_SIZE);
        assert_eq!(
            layout.blocks.len(),
            expected_blocks,
            "block count for {size}"
        );
        assert_padded_layout(&layout, container.len());

        let mut remaining = size;
        for (block_index, block) in layout.blocks.iter().enumerate() {
            assert_eq!(block.index, block_index as u64);
            let expected_len = remaining.min(BLOCK_PLAIN_SIZE);
            assert_eq!(block.plaintext_len, expected_len);
            assert!(block.stored_len >= AEAD_TAG_LEN);
            assert!(block.stored_len <= MAX_BLOCK_STORED_LEN);
            remaining -= expected_len;
        }
        assert_eq!(remaining, 0);

        assert_eq!(read_metadata_from_bytes(&master, &container).unwrap(), meta);
        let decrypted = decrypt_bytes(&master, &container).unwrap();
        assert_eq!(decrypted.metadata(), &meta);
        assert_eq!(decrypted.plaintext(), plaintext.as_slice());

        let (_, zeroizing_plaintext) = decrypted.into_parts();
        assert_eq!(&zeroizing_plaintext[..], plaintext.as_slice());
    }
}

#[test]
fn blocks_compress_independently_and_store_incompressible_data_raw() {
    let master = master_key(9);

    // Four blocks of repetitive data compress well block by block.
    let repetitive = vec![b'A'; 200_000];
    let meta = metadata("repetitive.txt", repetitive.len() as u64);
    let container = encrypt_bytes(&master, &repetitive, &meta).unwrap();
    let layout = parse_layout(&container);
    assert_eq!(layout.blocks.len(), 4);
    for block in &layout.blocks {
        assert!(block.flags & 1 != 0, "compressed block flag");
        assert!(
            block.stored_len < 2_000,
            "64 KiB of repeated bytes must shrink (got {})",
            block.stored_len
        );
    }
    assert!(container.len() < 20_000);
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        repetitive
    );

    // Incompressible data is stored raw, with only AEAD and format overhead.
    let random = incompressible(200_000, 0x5eed);
    let meta = metadata("random.bin", random.len() as u64);
    let container = encrypt_bytes(&master, &random, &meta).unwrap();
    let layout = parse_layout(&container);
    assert_eq!(layout.blocks.len(), 4);
    for block in &layout.blocks {
        assert!(block.flags & !FINAL_BLOCK_FLAG == 0, "raw block flag");
        assert_eq!(block.stored_len, block.plaintext_len + AEAD_TAG_LEN);
    }
    assert!(container.len() > random.len());
    assert_eq!(
        container.len(),
        padded_container_len(container.len() as u64).unwrap() as usize
    );
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        random
    );

    // Compression is decided per block: repetitive first block, random second.
    let mut mixed = vec![b'B'; BLOCK_PLAIN_SIZE];
    mixed.extend_from_slice(&incompressible(BLOCK_PLAIN_SIZE, 0xabc));
    let meta = metadata("mixed.bin", mixed.len() as u64);
    let container = encrypt_bytes(&master, &mixed, &meta).unwrap();
    let layout = parse_layout(&container);
    assert_eq!(layout.blocks.len(), 2);
    assert_eq!(layout.blocks[0].flags & 1, 1);
    assert_eq!(layout.blocks[1].flags, FINAL_BLOCK_FLAG);
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        mixed
    );
}

#[test]
fn authenticated_tampering_is_rejected() {
    let master = master_key(3);
    let plaintext = incompressible(200_000, 3);
    let meta = metadata("payload.bin", plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    let layout = parse_layout(&container);
    assert!(layout.blocks.len() >= 4);

    let assert_rejected = |name: &str, bytes: &[u8]| {
        assert!(
            decrypt_bytes(&master, bytes).is_err(),
            "{name} must be rejected"
        );
        assert!(
            decrypt_bytes_range(&master, bytes, 0, plaintext.len() as u64).is_err(),
            "{name} must be rejected by range reads too"
        );
    };

    // Header ciphertext flip.
    let mut tampered = container.clone();
    tampered[layout.header_end - 1] ^= 0x01;
    assert_rejected("header flip", &tampered);

    // Prefix: salt, nonces, header length.
    for offset in [8usize, 24, 48, 64, 66] {
        let mut tampered = container.clone();
        tampered[offset] ^= 0x01;
        assert_rejected("prefix flip", &tampered);
    }

    // Block ciphertext flip.
    let mut tampered = container.clone();
    tampered[layout.blocks[0].start + BLOCK_RECORD_HEADER_LEN + 5] ^= 0x01;
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::AuthenticationFailed)
    ));

    // Swap the ciphertext payloads of two blocks while keeping their headers.
    let mut tampered = container.clone();
    let first = &layout.blocks[0];
    let second = &layout.blocks[1];
    let first_ct = tampered[first.start + BLOCK_RECORD_HEADER_LEN..first.end].to_vec();
    let second_ct = tampered[second.start + BLOCK_RECORD_HEADER_LEN..second.end].to_vec();
    if first_ct.len() == second_ct.len() {
        tampered[first.start + BLOCK_RECORD_HEADER_LEN..first.end].copy_from_slice(&second_ct);
        tampered[second.start + BLOCK_RECORD_HEADER_LEN..second.end].copy_from_slice(&first_ct);
        assert_rejected("swapped ciphertexts", &tampered);
    }

    // Swap two whole block records.
    let mut swapped = Vec::new();
    swapped.extend_from_slice(&container[..layout.blocks[0].start]);
    swapped.extend_from_slice(&container[layout.blocks[1].start..layout.blocks[1].end]);
    swapped.extend_from_slice(&container[layout.blocks[0].start..layout.blocks[0].end]);
    swapped.extend_from_slice(&container[layout.blocks[1].end..]);
    assert_rejected("swapped whole blocks", &swapped);

    // Remove the final block: the footer no longer matches the body end.
    let final_block = layout.blocks.last().unwrap();
    let mut without_final = Vec::new();
    without_final.extend_from_slice(&container[..final_block.start]);
    without_final.extend_from_slice(&container[layout.footer_start..]);
    assert_rejected("removed final block", &without_final);

    // Append garbage and append a duplicated footer.
    let mut appended = container.clone();
    appended.push(0);
    assert_rejected("appended byte", &appended);

    let mut duplicated_footer = container.clone();
    duplicated_footer.extend_from_slice(&container[layout.footer_start..]);
    assert_rejected("duplicated footer", &duplicated_footer);

    // Footer ciphertext flip and footer length field flip.
    let mut tampered = container.clone();
    tampered[layout.footer_start + 4] ^= 0x01;
    assert_rejected("footer flip", &tampered);

    let mut tampered = container.clone();
    let last = container.len() - 1;
    tampered[last] ^= 0x01;
    assert_rejected("footer length flip", &tampered);
}

#[test]
fn wrong_keys_and_cross_file_splicing_are_rejected() {
    let master_a = master_key(0xa1);
    let master_b = master_key(0xb2);
    let plain_a = incompressible(150_000, 1);
    let plain_b = incompressible(150_000, 2);
    let meta = metadata("same.bin", plain_a.len() as u64);
    let container_a = encrypt_bytes(&master_a, &plain_a, &meta).unwrap();
    let container_b = encrypt_bytes(&master_b, &plain_b, &meta).unwrap();
    let layout_a = parse_layout(&container_a);
    let layout_b = parse_layout(&container_b);

    assert_eq!(
        read_metadata_from_bytes(&master_b, &container_a)
            .unwrap_err()
            .to_string(),
        VaultError::AuthenticationFailed.to_string()
    );
    assert!(matches!(
        decrypt_bytes(&master_b, &container_a),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(matches!(
        decrypt_bytes_range(&master_b, &container_a, 0, 10),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(matches!(
        decrypt_bytes(&master_a, &container_b),
        Err(VaultError::AuthenticationFailed)
    ));

    // Authentic header of A with body/footer of B.
    let mut spliced = container_a[..layout_a.header_end].to_vec();
    spliced.extend_from_slice(&container_b[layout_b.header_end..]);
    assert!(decrypt_bytes(&master_a, &spliced).is_err());
    assert!(decrypt_bytes_range(&master_a, &spliced, 0, 10).is_err());

    // Authentic header and first block of A with remaining body of B.
    let mut spliced = container_a[..layout_a.blocks[0].end].to_vec();
    spliced.extend_from_slice(&container_b[layout_b.blocks[1].start..]);
    assert!(decrypt_bytes(&master_a, &spliced).is_err());

    // A block from B placed into A at the same index.
    let mut spliced = container_a.clone();
    let a_block = &layout_a.blocks[1];
    let b_block = &layout_b.blocks[1];
    assert_eq!(a_block.start, b_block.start);
    assert_eq!(a_block.end, b_block.end);
    spliced[a_block.start..a_block.end].copy_from_slice(&container_b[b_block.start..b_block.end]);
    assert!(decrypt_bytes(&master_a, &spliced).is_err());
}

#[test]
fn metadata_is_available_without_reading_the_body() {
    let directory = TestDir::new("header-only");
    let master = master_key(5);
    let plaintext = incompressible(150_000, 7);
    let meta = metadata("long.bin", plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    let layout = parse_layout(&container);
    assert!(layout.blocks.len() >= 3);

    let header_only = &container[..layout.header_end];
    assert_eq!(
        read_metadata_from_bytes(&master, header_only).unwrap(),
        meta
    );
    assert!(decrypt_bytes(&master, header_only).is_err());

    let path = directory.path().join("header-only.vault");
    fs::write(&path, header_only).unwrap();
    assert_eq!(read_metadata_from_file(&master, &path).unwrap(), meta);

    // Body modifications never affect the header-only read path.
    let mut modified_body = container.clone();
    let body_offset = layout.blocks[0].start + BLOCK_RECORD_HEADER_LEN + 5;
    modified_body[body_offset] ^= 0xff;
    assert_eq!(
        read_metadata_from_bytes(&master, &modified_body).unwrap(),
        meta
    );
    assert_eq!(read_metadata_from_file(&master, &path).unwrap(), meta);

    // Truncated prefix, truncated encrypted header and unknown magic.
    fs::write(&path, &container[..FIXED_PREFIX_LEN - 1]).unwrap();
    assert!(matches!(
        read_metadata_from_file(&master, &path),
        Err(VaultError::Truncated("prefix"))
    ));
    fs::write(&path, &container[..layout.header_end - 1]).unwrap();
    assert!(matches!(
        read_metadata_from_file(&master, &path),
        Err(VaultError::Truncated("encrypted header"))
    ));
    let mut bad_magic = container.clone();
    bad_magic[7] = 99;
    assert!(matches!(
        read_metadata_from_bytes(&master, &bad_magic),
        Err(VaultError::InvalidMagic)
    ));

    // Header length bounds checked before allocation.
    let mut bad_prefix = [0u8; FIXED_PREFIX_LEN];
    bad_prefix[..8].copy_from_slice(&MAGIC);
    bad_prefix[64..66].copy_from_slice(&1u16.to_be_bytes());
    bad_prefix[66..70].copy_from_slice(&1u32.to_be_bytes());
    assert!(matches!(
        read_metadata_from_reader(&master, Cursor::new(bad_prefix)),
        Err(VaultError::InvalidHeaderLength(1))
    ));
    bad_prefix[66..70].copy_from_slice(&((MAX_ENCRYPTED_HEADER_LEN + 1) as u32).to_be_bytes());
    assert!(matches!(
        read_metadata_from_reader(&master, Cursor::new(bad_prefix)),
        Err(VaultError::InvalidHeaderLength(length)) if length == MAX_ENCRYPTED_HEADER_LEN + 1
    ));

    // Two consecutive metadata reads from a stream leave the caller's cursor
    // right after the header.
    let mut cursor = Cursor::new(&container[..]);
    let first_meta = read_metadata_from_reader(&master, &mut cursor).unwrap();
    assert_eq!(first_meta, meta);
    assert_eq!(cursor.position() as usize, layout.header_end);
}

#[test]
fn every_truncation_and_single_byte_flip_is_rejected() {
    let master = master_key(0x42);
    let plaintext = incompressible(37, 0x77);
    let meta = metadata("small.bin", plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    assert!(container.len() > 150);

    for cut in 0..container.len() {
        assert!(
            decrypt_bytes(&master, &container[..cut]).is_err(),
            "truncation at byte {cut} must be rejected"
        );
    }

    for index in 0..container.len() {
        let mut tampered = container.clone();
        tampered[index] ^= 0x01;
        assert!(
            decrypt_bytes(&master, &tampered).is_err(),
            "single-byte flip at offset {index} must be rejected"
        );
    }
}

struct ShortWriter {
    data: Vec<u8>,
    limit: usize,
}

impl ShortWriter {
    fn new(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            limit: limit.max(1),
        }
    }
}

impl Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let take = buf.len().min(self.limit);
        self.data.extend_from_slice(&buf[..take]);
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct TrickyReader {
    data: Vec<u8>,
    position: usize,
    step: usize,
    interrupt_once: bool,
}

impl TrickyReader {
    fn new(data: Vec<u8>, step: usize) -> Self {
        Self {
            data,
            position: 0,
            step: step.max(1),
            interrupt_once: true,
        }
    }
}

impl Read for TrickyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupt_once {
            self.interrupt_once = false;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let take = buf
            .len()
            .min(self.step)
            .min(self.data.len() - self.position);
        buf[..take].copy_from_slice(&self.data[self.position..self.position + take]);
        self.position += take;
        Ok(take)
    }
}

#[test]
fn streaming_roundtrip_handles_short_reads_writes_and_interrupts() {
    let master = master_key(11);
    let plaintext = incompressible(300_000, 11);
    let meta = metadata("streamed.bin", plaintext.len() as u64);

    let mut writer = ShortWriter::new(100);
    encrypt_reader(
        &master,
        TrickyReader::new(plaintext.clone(), 777),
        &mut writer,
        &meta,
    )
    .unwrap();
    let container = writer.data;
    let layout = parse_layout(&container);
    assert!(layout.blocks.len() >= 4);
    assert_eq!(&container[..8], &MAGIC);

    let mut decrypted = ShortWriter::new(97);
    let returned_meta = decrypt_to_writer(
        &master,
        TrickyReader::new(container.clone(), 55),
        &mut decrypted,
    )
    .unwrap();
    assert_eq!(returned_meta, meta);
    assert_eq!(decrypted.data, plaintext);
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        plaintext.as_slice()
    );

    // Truncated stream fails during decrypt_to_writer.
    let mut output = Vec::new();
    assert!(decrypt_to_writer(
        &master,
        Cursor::new(&container[..container.len() - 1]),
        &mut output
    )
    .is_err());
}

#[test]
fn streaming_encryption_detects_size_mismatch() {
    let master = master_key(13);
    let plaintext = b"hello world";

    let too_large = metadata("mismatch.bin", 100);
    let mut output = Vec::new();
    assert!(matches!(
        encrypt_reader(
            &master,
            Cursor::new(plaintext.as_slice()),
            &mut output,
            &too_large
        ),
        Err(VaultError::SizeMismatch {
            expected: 100,
            actual: 11
        })
    ));
    // The writer received a partial container without a footer.
    assert!(!output.is_empty());
    assert!(decrypt_bytes(&master, &output).is_err());

    let too_small = metadata("mismatch.bin", 5);
    let mut output = Vec::new();
    assert!(matches!(
        encrypt_reader(
            &master,
            Cursor::new(plaintext.as_slice()),
            &mut output,
            &too_small
        ),
        Err(VaultError::SizeMismatch {
            expected: 5,
            actual: 11
        })
    ));

    assert!(matches!(
        encrypt_bytes(&master, plaintext, &too_large),
        Err(VaultError::SizeMismatch {
            expected: 100,
            actual: 11
        })
    ));
}

#[test]
fn malformed_block_headers_and_footer_are_rejected_before_authentication() {
    let master = master_key(21);
    // Use a compressible block so its stored_len is small while the record
    // header can still be mutated independently.
    let plaintext = vec![b'Z'; 200];
    let meta = metadata("headers.bin", plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    let layout = parse_layout(&container);
    assert_eq!(layout.blocks.len(), 1);
    let block_start = layout.blocks[0].start;

    let mutate_block = |offset: usize, value: u8| {
        let mut tampered = container.clone();
        tampered[block_start + offset] = value;
        decrypt_bytes(&master, &tampered)
    };
    assert!(matches!(
        mutate_block(8, 0x04),
        Err(VaultError::InvalidBlock(_))
    ));
    assert!(matches!(
        mutate_block(8, 0x80),
        Err(VaultError::InvalidBlock(_))
    ));
    assert!(matches!(
        mutate_block(9, 1),
        Err(VaultError::InvalidBlock(_))
    ));
    let mut tampered = container.clone();
    tampered[block_start + 12..block_start + 16].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::InvalidBlock(_))
    ));
    let mut tampered = container.clone();
    tampered[block_start + 12..block_start + 16]
        .copy_from_slice(&((MAX_BLOCK_STORED_LEN + 1) as u32).to_be_bytes());
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::InvalidBlock(_))
    ));
    let mut tampered = container.clone();
    tampered[block_start + 16..block_start + 20].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::InvalidBlock(_))
    ));
    let mut tampered = container.clone();
    tampered[block_start..block_start + 8].copy_from_slice(&5u64.to_be_bytes());
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::InvalidBlock(_))
    ));
    // Valid flags but wrong plaintext length: parse succeeds, canonical check fails.
    let mut tampered = container.clone();
    tampered[block_start + 16..block_start + 20].copy_from_slice(&1u32.to_be_bytes());
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::InvalidBlock(_))
    ));

    // Invalid footer length field.
    let mut tampered = container.clone();
    let last = container.len() - 1;
    tampered[last] = 0;
    assert!(matches!(
        decrypt_bytes(&master, &tampered),
        Err(VaultError::InvalidFooter(_))
    ));

    // Duplicate footer: sequential reader sees trailing data, random access
    // rejects the shifted footer boundary.
    let mut duplicated = container.clone();
    duplicated.extend_from_slice(&container[layout.footer_start..]);
    assert!(matches!(
        decrypt_bytes(&master, &duplicated),
        Err(VaultError::TrailingData)
    ));
    assert!(matches!(
        decrypt_bytes_range(&master, &duplicated, 0, 10),
        Err(VaultError::InvalidFooter(_))
    ));
}

#[test]
fn random_range_reads_authenticate_only_overlapping_blocks() {
    let directory = TestDir::new("range");
    let master = master_key(0x30);
    let plaintext = incompressible(200_000, 0x1234);
    let meta = metadata("range.bin", plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    let layout = parse_layout(&container);
    assert!(layout.blocks.len() >= 4);

    let path = directory.path().join("range.vault");
    fs::write(&path, &container).unwrap();

    let size = plaintext.len() as u64;
    let cases: [(u64, u64); 10] = [
        (0, 0),
        (0, 10),
        (size, 10),
        (65_530, 20),
        (65_536, 1),
        (131_072, 65_540),
        (131_070, 4),
        (199_990, 100),
        (199_999, 100),
        (0, size + 100),
    ];
    for (offset, length) in cases {
        let start = usize::try_from(offset).unwrap();
        let end = usize::try_from(offset + length)
            .unwrap()
            .min(plaintext.len());
        let expected = &plaintext[start..end];

        let (bytes_meta, bytes_range) =
            decrypt_bytes_range(&master, &container, offset, length).unwrap();
        assert_eq!(bytes_meta, meta);
        assert_eq!(
            bytes_range.as_slice(),
            expected,
            "bytes range {offset}+{length}"
        );

        let (file_meta, file_range) = decrypt_file_range(&master, &path, offset, length).unwrap();
        assert_eq!(file_meta, meta);
        assert_eq!(
            file_range.as_slice(),
            expected,
            "file range {offset}+{length}"
        );
    }

    assert!(matches!(
        decrypt_bytes_range(&master, &container, size + 1, 1),
        Err(VaultError::InvalidRange)
    ));
    assert!(matches!(
        decrypt_file_range(&master, &path, size + 1, 1),
        Err(VaultError::InvalidRange)
    ));

    // A range read authenticates only the footer and overlapping blocks:
    // corrupting block 0 does not prevent reading block 2.
    let mut tampered = container.clone();
    tampered[layout.blocks[0].start + BLOCK_RECORD_HEADER_LEN + 3] ^= 0x01;
    assert!(decrypt_bytes_range(&master, &tampered, 0, 10).is_err());
    let (_, unaffected) = decrypt_bytes_range(&master, &tampered, 2 * 65_536, 10).unwrap();
    assert_eq!(
        unaffected.as_slice(),
        &plaintext[2 * 65_536..2 * 65_536 + 10]
    );
    // Sequential decrypt still rejects the corrupted block 0.
    assert!(decrypt_bytes(&master, &tampered).is_err());

    // Any footer corruption rejects even otherwise untouched ranges.
    let mut tampered = container.clone();
    tampered[layout.footer_start + 2] ^= 0x01;
    assert!(decrypt_bytes_range(&master, &tampered, 2 * 65_536, 10).is_err());
}

#[test]
fn file_encryption_is_atomic_and_roundtrips() {
    let directory = TestDir::new("files");
    let master = master_key(17);

    let source = directory.path().join("source.bin");
    let plaintext = incompressible(200_003, 0x5151);
    fs::write(&source, &plaintext).unwrap();
    let meta = metadata_for_path(&source, Some(1_700_000_500)).unwrap();
    assert_eq!(meta.original_name, "source.bin");
    assert_eq!(meta.original_size, plaintext.len() as u64);
    assert_eq!(meta.created_at, 1_700_000_500);
    assert_eq!(meta.mime_type, "application/octet-stream");

    let destination = directory.path().join("target.vault");
    encrypt_file(&master, &source, &destination, &meta).unwrap();
    assert!(destination.is_file());
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".ciphersneaker-")
    }));

    let decrypted = decrypt_file(&master, &destination).unwrap();
    assert_eq!(decrypted.metadata(), &meta);
    assert_eq!(decrypted.plaintext(), plaintext.as_slice());
    assert_eq!(
        read_metadata_from_file(&master, &destination).unwrap(),
        meta
    );
    let (_, range) = decrypt_file_range(&master, &destination, 65_530, 20).unwrap();
    assert_eq!(range.as_slice(), &plaintext[65_530..65_550]);

    // Existing destinations are never overwritten.
    assert!(matches!(
        encrypt_file(&master, &source, &destination, &meta),
        Err(VaultError::DestinationExists(path)) if path == destination
    ));

    // Empty file.
    let empty_source = directory.path().join("empty.txt");
    fs::write(&empty_source, b"").unwrap();
    let empty_meta = metadata_for_path(&empty_source, Some(42)).unwrap();
    let empty_dest = directory.path().join("empty.vault");
    encrypt_file(&master, &empty_source, &empty_dest, &empty_meta).unwrap();
    let empty = decrypt_file(&master, &empty_dest).unwrap();
    assert_eq!(empty.metadata(), &empty_meta);
    assert!(empty.plaintext().is_empty());

    // Non-regular source and metadata size mismatches are rejected.
    assert!(matches!(
        metadata_for_path(directory.path(), None),
        Err(VaultError::NotRegularFile(_))
    ));
    let wrong_meta = metadata("source.bin", 10);
    assert!(matches!(
        encrypt_file(
            &master,
            &source,
            &directory.path().join("x.vault"),
            &wrong_meta
        ),
        Err(VaultError::SizeMismatch {
            expected: 10,
            actual: 200_003
        })
    ));
    assert!(!directory.path().join("x.vault").exists());
    assert!(matches!(
        decrypt_file(&master, &directory.path().join("missing.vault")),
        Err(VaultError::Io(_))
    ));
}

#[test]
fn metadata_validation_rejects_unsafe_names_mime_and_sizes() {
    let valid_name = "report-2026.pdf";
    let meta = VaultMetadata::new(valid_name, 123, 1, "application/pdf").unwrap();
    assert_eq!(meta.original_name, valid_name);
    assert_eq!(meta.original_size, 123);

    // Names.
    for name in [
        "",
        ".",
        "..",
        "CON",
        "con.txt",
        "LPT1.log",
        "trailing ",
        "trailing.",
        "a/b",
        "a\\b",
        "a:b",
        "a*b",
        "a?b",
        "a\"b",
        "a|b",
        "a<b",
        "a>b",
        "line\nbreak",
        "tab\tname",
    ] {
        assert!(
            matches!(
                VaultMetadata::new(name, 0, 0, "text/plain"),
                Err(VaultError::InvalidOriginalName(_))
            ),
            "name {name:?} must be rejected"
        );
    }
    let long_name = "a".repeat(MAX_ORIGINAL_NAME_UTF16_UNITS + 1);
    assert!(matches!(
        VaultMetadata::new(long_name, 0, 0, "text/plain"),
        Err(VaultError::InvalidOriginalName(_))
    ));
    let max_name = "a".repeat(MAX_ORIGINAL_NAME_UTF16_UNITS);
    assert!(VaultMetadata::new(max_name, 0, 0, "text/plain").is_ok());
    assert!(VaultMetadata::new("отчёт.txt", 0, 0, "text/plain").is_ok());
    assert!(VaultMetadata::new("CONSOLE.txt", 0, 0, "text/plain").is_ok());

    // MIME types.
    for mime in [
        "",
        " text/plain",
        "text/plain ",
        "text",
        "text/",
        "/plain",
        "text/plain/extra",
        "text/pläin",
        "text/plain\r\n",
    ] {
        assert!(
            matches!(
                VaultMetadata::new("file.txt", 0, 0, mime),
                Err(VaultError::InvalidMimeType(_))
            ),
            "mime {mime:?} must be rejected"
        );
    }
    assert!(VaultMetadata::new("file.txt", 0, 0, "text/plain; charset=utf-8").is_ok());
    let long_mime = format!("text/{}", "a".repeat(MAX_MIME_TYPE_BYTES));
    assert!(matches!(
        VaultMetadata::new("file.txt", 0, 0, long_mime),
        Err(VaultError::InvalidMimeType(_))
    ));

    // Sizes.
    assert!(matches!(
        VaultMetadata::new(
            "big.bin",
            MAX_VAULT_PLAINTEXT_SIZE + 1,
            0,
            "application/octet-stream"
        ),
        Err(VaultError::FileTooLarge(_))
    ));
    assert!(VaultMetadata::new(
        "ok.bin",
        MAX_VAULT_PLAINTEXT_SIZE,
        0,
        "application/octet-stream"
    )
    .is_ok());
    let mut invalid = meta.clone();
    invalid.original_name = "bad/name".to_owned();
    assert!(matches!(
        invalid.validate(),
        Err(VaultError::InvalidOriginalName(_))
    ));
}

#[test]
fn helper_functions_for_paths_and_mime_types() {
    assert!(has_vault_extension(Path::new("file.vault")));
    assert!(has_vault_extension(Path::new("FILE.VAULT")));
    assert!(!has_vault_extension(Path::new("file.txt")));
    assert!(!has_vault_extension(Path::new("vault")));

    assert_eq!(guess_mime_type("photo.PNG"), "image/png");
    assert_eq!(guess_mime_type("photo.jpeg"), "image/jpeg");
    assert_eq!(guess_mime_type("photo.webp"), "image/webp");
    assert_eq!(guess_mime_type("paper.pdf"), "application/pdf");
    assert_eq!(guess_mime_type("main.rs"), "text/plain");
    assert_eq!(guess_mime_type("unknown.zzz"), "application/octet-stream");
    assert_eq!(guess_mime_type("noextension"), "application/octet-stream");

    assert!(unix_timestamp_now().unwrap() > 1_600_000_000);
    assert_eq!(
        VaultMetadata::new("a.bin", 1, 1, "x/y")
            .unwrap()
            .original_size,
        1
    );
}

#[test]
fn secure_delete_overwrites_with_zeros_before_unlinking() {
    let directory = TestDir::new("secure-delete");
    let path = directory.path().join("secret.bin");
    fs::write(&path, vec![0xAB; 200_000]).unwrap();

    let hard_link = directory.path().join("secret-alias.bin");
    fs::hard_link(&path, &hard_link).unwrap();

    secure_delete_file(&path).unwrap();
    assert!(!path.exists());
    assert!(hard_link.exists());
    let remaining = fs::read(&hard_link).unwrap();
    assert_eq!(remaining.len(), 200_000);
    assert!(remaining.iter().all(|&byte| byte == 0));

    fs::remove_file(&hard_link).unwrap();
    fs::write(directory.path().join("empty.bin"), b"").unwrap();
    secure_delete_file(&directory.path().join("empty.bin")).unwrap();
    assert!(!directory.path().join("empty.bin").exists());

    assert!(matches!(
        secure_delete_file(directory.path()),
        Err(VaultError::NotRegularFile(_))
    ));
    assert!(matches!(
        secure_delete_file(&directory.path().join("missing.bin")),
        Err(VaultError::Io(_))
    ));
}

#[test]
fn directory_metadata_and_markers_roundtrip() {
    let directory = TestDir::new("directory-metadata");
    let master = master_key(0x44);

    // Root file: path falls back to original_name and optional fields are not
    // serialized for compact root headers.
    let root = metadata("root.txt", 5);
    assert!(!root.is_directory);
    assert!(root.relative_path.is_none());
    assert_eq!(root.relative_path_str(), "root.txt");
    let root_json = serde_json::to_value(&root).unwrap();
    assert!(root_json.get("relative_path").is_none());
    assert!(root_json.get("is_directory").is_none());
    let parsed_root: VaultMetadata = serde_json::from_value(root_json).unwrap();
    assert_eq!(parsed_root, root);

    // Nested file keeps a virtual path; its leaf must match original_name.
    let nested = metadata("report.pdf", 123)
        .with_relative_path("Docs/Sub/report.pdf")
        .unwrap();
    assert_eq!(nested.relative_path.as_deref(), Some("Docs/Sub/report.pdf"));
    assert_eq!(nested.relative_path_str(), "Docs/Sub/report.pdf");
    let nested_json = serde_json::to_value(&nested).unwrap();
    assert_eq!(nested_json["relative_path"], "Docs/Sub/report.pdf");
    assert!(nested_json.get("is_directory").is_none());
    let parsed_nested: VaultMetadata = serde_json::from_value(nested_json).unwrap();
    assert_eq!(parsed_nested, nested);

    // Unsafe or inconsistent relative paths are rejected.
    for path in [
        "",
        "/leading",
        "trailing/",
        "a//b.txt",
        "a/./b.txt",
        "a/../b.txt",
        "a\\b.txt",
        "C:/b.txt",
        "Docs/CON.txt",
        "Docs/name.",
        "Docs/name ",
    ] {
        assert!(
            matches!(
                metadata("b.txt", 0).with_relative_path(path),
                Err(VaultError::InvalidRelativePath(_))
            ),
            "path {path:?} must be rejected"
        );
    }
    let too_long_component = format!("Docs/{}.txt", "a".repeat(252));
    assert!(matches!(
        metadata("a.txt", 0).with_relative_path(too_long_component),
        Err(VaultError::InvalidRelativePath(_))
    ));
    let too_long_path = format!("{}/a.txt", "d".repeat(MAX_RELATIVE_PATH_UTF16_UNITS));
    assert!(matches!(
        metadata("a.txt", 0).with_relative_path(too_long_path),
        Err(VaultError::InvalidRelativePath(_))
    ));
    assert!(metadata("report.pdf", 0)
        .with_relative_path("Docs/other.pdf")
        .is_err());
    assert!(matches!(
        VaultMetadata::new("CON.txt", 0, 0, "text/plain"),
        Err(VaultError::InvalidOriginalName(_))
    ));

    // Directory markers have zero size, inode/directory and a stored path.
    let dir_meta = VaultMetadata::directory("Docs/Empty Folder", 777).unwrap();
    assert!(dir_meta.is_directory);
    assert_eq!(dir_meta.original_name, "Empty Folder");
    assert_eq!(dir_meta.original_size, 0);
    assert_eq!(dir_meta.mime_type, DIRECTORY_MIME_TYPE);
    assert_eq!(dir_meta.relative_path_str(), "Docs/Empty Folder");
    assert_eq!(dir_meta.created_at, 777);

    let mut invalid_dir = dir_meta.clone();
    invalid_dir.original_size = 1;
    assert!(matches!(
        invalid_dir.validate(),
        Err(VaultError::InvalidRelativePath(_))
    ));
    let mut wrong_mime_dir = dir_meta.clone();
    wrong_mime_dir.mime_type = "text/plain".to_owned();
    assert!(matches!(
        wrong_mime_dir.validate(),
        Err(VaultError::InvalidMimeType(_))
    ));
    let mut file_as_dir = metadata("fake.txt", 0);
    file_as_dir.mime_type = DIRECTORY_MIME_TYPE.to_owned();
    assert!(matches!(
        file_as_dir.validate(),
        Err(VaultError::InvalidMimeType(_))
    ));
    assert!(matches!(
        VaultMetadata::directory("", 0),
        Err(VaultError::InvalidRelativePath(_))
    ));
    assert!(matches!(
        VaultMetadata::directory("Docs/../empty", 0),
        Err(VaultError::InvalidRelativePath(_))
    ));

    // Directory marker container: metadata-only, zero blocks, atomic write.
    let marker_path = directory.path().join("dir-marker.vault");
    encrypt_directory_marker(&master, &marker_path, &dir_meta).unwrap();
    assert!(marker_path.is_file());
    assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".ciphersneaker-")
    }));
    let layout = parse_layout(&fs::read(&marker_path).unwrap());
    assert!(layout.blocks.is_empty());
    assert_eq!(
        read_metadata_from_file(&master, &marker_path).unwrap(),
        dir_meta
    );
    let decrypted = decrypt_file(&master, &marker_path).unwrap();
    assert_eq!(decrypted.metadata(), &dir_meta);
    assert!(decrypted.metadata().is_directory);
    assert!(decrypted.plaintext().is_empty());
    assert!(matches!(
        encrypt_directory_marker(&master, &marker_path, &dir_meta),
        Err(VaultError::DestinationExists(_))
    ));
    let file_meta = metadata("not-a-dir.txt", 0);
    assert!(matches!(
        encrypt_directory_marker(&master, &directory.path().join("bad.vault"), &file_meta),
        Err(VaultError::InvalidRelativePath(_))
    ));

    // metadata_for_path_with_relative keeps the leaf check.
    let source = directory.path().join("source.txt");
    fs::write(&source, b"hello").unwrap();
    let relative =
        metadata_for_path_with_relative(&source, Some(10), Some("Folder/source.txt")).unwrap();
    assert_eq!(relative.relative_path_str(), "Folder/source.txt");
    assert_eq!(relative.original_name, "source.txt");
    assert!(matches!(
        metadata_for_path_with_relative(&source, Some(10), Some("Folder/other.txt")),
        Err(VaultError::InvalidRelativePath(_))
    ));
    let root_again = metadata_for_path_with_relative(&source, Some(10), None).unwrap();
    assert!(root_again.relative_path.is_none());
}

#[test]
fn compression_options_and_report_advice() {
    let master = master_key(0x71);
    let repetitive = vec![b'K'; 200_000];
    let random = incompressible(200_000, 0x7171);

    // Compression on: repetitive data shrinks and the report recommends it.
    let meta = metadata("repetitive.txt", repetitive.len() as u64);
    let (container, report) = encrypt_bytes_with_report(
        &master,
        &repetitive,
        &meta,
        EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            compress: true,
        },
    )
    .unwrap();
    assert!(report.compression_enabled);
    assert_eq!(report.blocks, 4);
    assert_eq!(report.compressed_blocks, 4);
    assert_eq!(report.raw_blocks, 0);
    assert_eq!(report.plaintext_bytes, 200_000);
    assert!(report.saved_bytes > 150_000);
    assert!(report.saved_percent() > 50);
    assert_eq!(report.compression_recommended(), Some(true));
    let layout = parse_layout(&container);
    assert!(layout.blocks.iter().all(|block| block.flags & 1 != 0));
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        repetitive.as_slice()
    );

    // Compression off: blocks are raw, report says compression was disabled.
    let (container_off, report_off) = encrypt_bytes_with_report(
        &master,
        &repetitive,
        &meta,
        EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            compress: false,
        },
    )
    .unwrap();
    assert!(!report_off.compression_enabled);
    assert_eq!(report_off.blocks, 4);
    assert_eq!(report_off.compressed_blocks, 0);
    assert_eq!(report_off.raw_blocks, 4);
    assert_eq!(report_off.saved_bytes, 0);
    assert_eq!(report_off.saved_percent(), 0);
    assert_eq!(report_off.compression_recommended(), None);
    let layout_off = parse_layout(&container_off);
    assert!(layout_off
        .blocks
        .iter()
        .all(|block| block.flags & !FINAL_BLOCK_FLAG == 0));
    for block in &layout_off.blocks {
        assert_eq!(block.stored_len, block.plaintext_len + AEAD_TAG_LEN);
    }
    assert!(container_off.len() > container.len());
    assert_eq!(
        decrypt_bytes(&master, &container_off).unwrap().plaintext(),
        repetitive.as_slice()
    );

    // Incompressible data: compression is on but nothing shrinks.
    let meta_random = metadata("random.bin", random.len() as u64);
    let (container, report) = encrypt_bytes_with_report(
        &master,
        &random,
        &meta_random,
        EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            compress: true,
        },
    )
    .unwrap();
    assert!(report.compression_enabled);
    assert_eq!(report.blocks, 4);
    assert_eq!(report.compressed_blocks, 0);
    assert_eq!(report.raw_blocks, 4);
    assert_eq!(report.saved_bytes, 0);
    assert_eq!(report.compression_recommended(), Some(false));
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        random.as_slice()
    );

    // Empty file: no blocks, nothing to save.
    let empty_meta = metadata("empty.bin", 0);
    let (_, empty_report) =
        encrypt_bytes_with_report(&master, &[], &empty_meta, EncryptOptions::default()).unwrap();
    assert_eq!(empty_report.blocks, 0);
    assert_eq!(empty_report.saved_bytes, 0);
    assert_eq!(empty_report.compression_recommended(), Some(false));

    // File API returns the same report.
    let directory = TestDir::new("compress-file");
    let source = directory.path().join("repetitive.txt");
    fs::write(&source, &repetitive).unwrap();
    let destination = directory.path().join("repetitive.vault");
    let file_report = encrypt_file_with_options(
        &master,
        &source,
        &destination,
        &meta,
        EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            compress: true,
        },
    )
    .unwrap();
    assert_eq!(file_report.compressed_blocks, 4);
    assert_eq!(file_report.compression_recommended(), Some(true));
}

#[test]
fn expiry_rejects_decryption_but_metadata_still_lists_entries() {
    let directory = TestDir::new("expiry");
    let master = master_key(0x72);
    let now = unix_timestamp_now().unwrap();
    let future = now + 3_600;
    let past = now.saturating_sub(1);
    let plaintext = incompressible(5_000, 0x7272);
    let meta_future = metadata("future.bin", plaintext.len() as u64)
        .with_expires_at(future)
        .unwrap();
    assert_eq!(meta_future.expires_at, Some(future));
    assert!(!meta_future.is_expired(now));
    assert!(!meta_future.is_expired(future - 1));
    assert!(meta_future.is_expired(future));
    assert!(meta_future.is_expired(future + 100));

    // Metadata JSON stores expires_at only when present.
    let root_json = serde_json::to_value(metadata("root.bin", 0)).unwrap();
    assert!(root_json.get("expires_at").is_none());
    let future_json = serde_json::to_value(&meta_future).unwrap();
    assert_eq!(future_json["expires_at"], future);

    // Future expiry works for all read paths.
    let container = encrypt_bytes(&master, &plaintext, &meta_future).unwrap();
    assert_eq!(
        read_metadata_from_bytes(&master, &container).unwrap(),
        meta_future
    );
    assert_eq!(
        decrypt_bytes(&master, &container).unwrap().plaintext(),
        plaintext.as_slice()
    );
    let (_, range) = decrypt_bytes_range(&master, &container, 100, 50).unwrap();
    assert_eq!(range.as_slice(), &plaintext[100..150]);

    // Expired entry: metadata listing still works (so the app can find and
    // delete it), but decrypt/export/range are rejected.
    let meta_past = metadata("expired.bin", plaintext.len() as u64)
        .with_expires_at(past)
        .unwrap();
    assert!(meta_past.is_expired(now));
    let container = encrypt_bytes(&master, &plaintext, &meta_past).unwrap();
    assert_eq!(
        read_metadata_from_bytes(&master, &container).unwrap(),
        meta_past
    );
    assert!(matches!(
        decrypt_bytes(&master, &container),
        Err(VaultError::Expired)
    ));
    assert!(matches!(
        decrypt_bytes_range(&master, &container, 0, 10),
        Err(VaultError::Expired)
    ));
    let mut output = Vec::new();
    assert!(matches!(
        decrypt_to_writer(&master, Cursor::new(&container), &mut output),
        Err(VaultError::Expired)
    ));
    assert!(output.is_empty());

    let vault_path = directory.path().join("expired.vault");
    fs::write(&vault_path, &container).unwrap();
    assert_eq!(
        read_metadata_from_file(&master, &vault_path).unwrap(),
        meta_past
    );
    assert!(matches!(
        decrypt_file(&master, &vault_path),
        Err(VaultError::Expired)
    ));
    assert!(matches!(
        decrypt_file_range(&master, &vault_path, 0, 10),
        Err(VaultError::Expired)
    ));

    // Directory markers can also carry an expiry.
    let expired_dir = VaultMetadata::directory("Old", now)
        .unwrap()
        .with_expires_at(past)
        .unwrap();
    assert!(expired_dir.is_expired(now));
    let marker_path = directory.path().join("old-dir.vault");
    encrypt_directory_marker(&master, &marker_path, &expired_dir).unwrap();
    assert_eq!(
        read_metadata_from_file(&master, &marker_path).unwrap(),
        expired_dir
    );
    assert!(matches!(
        decrypt_file(&master, &marker_path),
        Err(VaultError::Expired)
    ));
}
