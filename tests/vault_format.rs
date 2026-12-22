use std::fs;
use std::io::{self, Cursor, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::stream::{EncryptorBE32, Nonce as StreamNonce, StreamBE32};
use chacha20poly1305::aead::Payload;
use chacha20poly1305::{Key, XChaCha20Poly1305};
use cryptosneaker::crypto::{self, derive_file_keys, MasterKey, AEAD_TAG_LEN};
use cryptosneaker::vault_format::{
    decrypt_bytes, decrypt_file, decrypt_to_writer, encrypt_bytes, encrypt_file, encrypt_reader,
    guess_mime_type, has_vault_extension, metadata_for_path, read_metadata_from_bytes,
    read_metadata_from_file, secure_delete_file, unix_timestamp_now, VaultError, VaultMetadata,
    CHUNK_LENGTH_LEN, FILE_SALT_LEN, FIXED_PREFIX_LEN, HEADER_AAD_LEN, HEADER_LENGTH_LEN,
    HEADER_NONCE_LEN, MAGIC, MAGIC_V1, MAGIC_V2, MAX_ENCRYPTED_HEADER_LEN,
    MAX_VAULT_PLAINTEXT_SIZE, STREAM_CHUNK_CIPHER_SIZE, STREAM_CHUNK_PLAIN_SIZE, STREAM_NONCE_LEN,
};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let name = format!(
            "cryptosneaker-test-{label}-{}-{nanos}-{id}",
            std::process::id()
        );
        let path = std::env::temp_dir().join(name);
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

fn metadata(name: &str, size: u64) -> VaultMetadata {
    VaultMetadata::new(name, size, 1_700_000_000, "text/plain").expect("valid test metadata")
}

fn master_key() -> MasterKey {
    MasterKey::generate().expect("generate test master key")
}

fn read_u16_be(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_be(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Returns `(header_end, frames)`, where each frame is `(start, end)` and
/// includes its 4-byte length prefix.
fn frame_ranges(container: &[u8]) -> (usize, Vec<(usize, usize)>) {
    assert!(container.len() >= FIXED_PREFIX_LEN);
    assert_eq!(&container[..MAGIC.len()], &MAGIC);
    let header_len = usize::from(read_u16_be(container, 67));
    let header_end = FIXED_PREFIX_LEN + header_len;
    assert!(header_end <= container.len());

    let mut frames = Vec::new();
    let mut offset = header_end;
    while offset < container.len() {
        assert!(offset + CHUNK_LENGTH_LEN <= container.len());
        let length = read_u32_be(container, offset) as usize;
        let end = offset + CHUNK_LENGTH_LEN + length;
        assert!(end <= container.len());
        frames.push((offset, end));
        offset = end;
    }
    assert_eq!(
        offset,
        container.len(),
        "container must have no trailing bytes"
    );
    (header_end, frames)
}

fn assert_no_temp_files(directory: &Path) {
    for entry in fs::read_dir(directory).expect("read temp directory") {
        let entry = entry.expect("read directory entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.starts_with(".cryptosneaker-"),
            "leftover temporary file: {name}"
        );
    }
}

struct TrickyReader {
    data: Vec<u8>,
    position: usize,
    max_step: usize,
    interrupt_next: bool,
}

impl TrickyReader {
    fn new(data: Vec<u8>, max_step: usize) -> Self {
        Self {
            data,
            position: 0,
            max_step,
            interrupt_next: true,
        }
    }
}

impl Read for TrickyReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::Error::new(ErrorKind::Interrupted, "test interrupt"));
        }
        if self.position >= self.data.len() || buffer.is_empty() {
            return Ok(0);
        }
        let count = self
            .max_step
            .min(buffer.len())
            .min(self.data.len() - self.position);
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

struct ShortWriter {
    data: Vec<u8>,
    max_step: usize,
}

impl ShortWriter {
    fn new(max_step: usize) -> Self {
        Self {
            data: Vec::new(),
            max_step,
        }
    }
}

impl Write for ShortWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let count = self.max_step.min(buffer.len());
        self.data.extend_from_slice(&buffer[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn format_constants_match_the_specification() {
    assert_eq!(MAGIC_V1, *b"VAULT\x00\x01\x00");
    assert_eq!(MAGIC_V2, *b"VAULT\x00\x02\x00");
    assert_eq!(MAGIC, MAGIC_V2);
    assert_eq!(MAGIC.len(), 8);
    assert_eq!(FILE_SALT_LEN, 16);
    assert_eq!(HEADER_NONCE_LEN, 24);
    assert_eq!(STREAM_NONCE_LEN, 19);
    assert_eq!(HEADER_LENGTH_LEN, 2);
    assert_eq!(FIXED_PREFIX_LEN, 8 + 16 + 24 + 19 + 2);
    assert_eq!(FIXED_PREFIX_LEN, 69);
    assert_eq!(HEADER_AAD_LEN, 67);
    assert_eq!(STREAM_CHUNK_CIPHER_SIZE, 65_552);
    assert_eq!(STREAM_CHUNK_PLAIN_SIZE, 65_536);
    assert_eq!(MAX_VAULT_PLAINTEXT_SIZE, 281_474_976_645_120);
}

#[test]
fn empty_file_roundtrip_and_minimal_layout() {
    let master = master_key();
    let meta = metadata("empty.txt", 0);

    let container = encrypt_bytes(&master, &[], &meta).unwrap();
    let header_len = usize::from(read_u16_be(&container, 67));
    assert!(header_len >= AEAD_TAG_LEN);
    assert_eq!(&container[..8], &MAGIC_V2);

    let (header_end, frames) = frame_ranges(&container);
    assert_eq!(header_end, FIXED_PREFIX_LEN + header_len);
    assert_eq!(
        frames.len(),
        1,
        "empty file contains one final STREAM chunk with an empty Zstandard frame"
    );
    let cipher_length = read_u32_be(&container, header_end) as usize;
    assert!((AEAD_TAG_LEN..=STREAM_CHUNK_CIPHER_SIZE).contains(&cipher_length));
    assert_eq!(
        container.len(),
        FIXED_PREFIX_LEN + header_len + CHUNK_LENGTH_LEN + cipher_length
    );

    assert_eq!(read_metadata_from_bytes(&master, &container).unwrap(), meta);

    let decrypted = decrypt_bytes(&master, &container).unwrap();
    assert_eq!(decrypted.metadata(), &meta);
    assert!(decrypted.plaintext().is_empty());
    assert!(!format!("{decrypted:?}").contains("plaintext: ["));
}

#[test]
fn roundtrip_for_boundary_and_multi_chunk_sizes() {
    let master = master_key();
    let sizes = [
        1usize, 17, 1024, 65_535, 65_536, 65_537, 131_071, 131_072, 131_073, 200_003,
    ];

    for (index, size) in sizes.into_iter().enumerate() {
        let plaintext = pattern(size, index as u8);
        let meta = VaultMetadata::new(
            format!("payload-{size}.bin"),
            size as u64,
            1_700_000_123 + index as u64,
            "application/octet-stream",
        )
        .unwrap();

        let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
        assert_eq!(&container[..8], &MAGIC_V2);
        let (header_end, frames) = frame_ranges(&container);
        assert!(!frames.is_empty());
        for (frame_index, &(start, end)) in frames.iter().enumerate() {
            let cipher_len = read_u32_be(&container, start) as usize;
            assert_eq!(end - start, CHUNK_LENGTH_LEN + cipher_len);
            assert!((AEAD_TAG_LEN..=STREAM_CHUNK_CIPHER_SIZE).contains(&cipher_len));
            if frame_index + 1 < frames.len() {
                assert_eq!(
                    cipher_len, STREAM_CHUNK_CIPHER_SIZE,
                    "all non-final chunks must be full 64 KiB plaintext chunks"
                );
            }
        }
        if let Some(&(_, last_end)) = frames.last() {
            assert_eq!(last_end, container.len());
        }
        assert!(header_end < container.len());

        assert_eq!(read_metadata_from_bytes(&master, &container).unwrap(), meta);

        let decrypted = decrypt_bytes(&master, &container).unwrap();
        assert_eq!(decrypted.metadata(), &meta);
        assert_eq!(decrypted.plaintext(), plaintext.as_slice());

        let (_, zeroizing_plaintext) = decrypted.into_parts();
        assert_eq!(&zeroizing_plaintext[..], plaintext.as_slice());
    }
}

#[test]
fn v2_body_is_zstd_compressed_and_incompressible_data_still_roundtrips() {
    let master = master_key();

    // Highly repetitive data must become much smaller than the plaintext.
    let repetitive = vec![b'A'; 200_000];
    let meta = metadata("repetitive.txt", repetitive.len() as u64);
    let container = encrypt_bytes(&master, &repetitive, &meta).unwrap();
    assert_eq!(&container[..8], &MAGIC_V2);
    assert!(
        container.len() < 20_000,
        "repetitive data must shrink: {} bytes",
        container.len()
    );
    let decrypted = decrypt_bytes(&master, &container).unwrap();
    assert_eq!(decrypted.plaintext(), repetitive.as_slice());

    // Incompressible data expands only by the Zstandard frame and STREAM
    // overhead, spans several chunks and still roundtrips byte for byte.
    let random = incompressible(200_000, 0x5eed);
    let meta = metadata("random.bin", random.len() as u64);
    let container = encrypt_bytes(&master, &random, &meta).unwrap();
    let (_, frames) = frame_ranges(&container);
    assert!(frames.len() >= 4);
    assert!(container.len() > random.len());
    let decrypted = decrypt_bytes(&master, &container).unwrap();
    assert_eq!(decrypted.plaintext(), random.as_slice());
}

#[test]
fn metadata_is_available_without_reading_the_body() {
    let directory = TestDir::new("header-only");
    let master = master_key();
    let plaintext = incompressible(150_000, 7);
    let meta = metadata("long.bin", plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    let (header_end, frames) = frame_ranges(&container);
    assert!(frames.len() >= 3);

    // Header-only slice: metadata reads succeed, body decryption reports a
    // missing final chunk.
    let header_only = &container[..header_end];
    assert_eq!(
        read_metadata_from_bytes(&master, header_only).unwrap(),
        meta
    );
    assert!(matches!(
        decrypt_bytes(&master, header_only),
        Err(VaultError::MissingFinalChunk)
    ));

    // Header-only file on disk.
    let path = directory.path().join("header-only.vault");
    fs::write(&path, header_only).unwrap();
    assert_eq!(read_metadata_from_file(&master, &path).unwrap(), meta);

    // Body modifications never affect the header-only read path.
    let mut modified_body = container.clone();
    let body_offset = header_end + CHUNK_LENGTH_LEN + 5;
    modified_body[body_offset] ^= 0xff;
    assert_eq!(
        read_metadata_from_bytes(&master, &modified_body).unwrap(),
        meta
    );

    // Truncated prefix and truncated encrypted header.
    fs::write(&path, &container[..FIXED_PREFIX_LEN - 1]).unwrap();
    assert!(matches!(
        read_metadata_from_file(&master, &path),
        Err(VaultError::Truncated("prefix"))
    ));

    fs::write(&path, &container[..header_end - 1]).unwrap();
    assert!(matches!(
        read_metadata_from_file(&master, &path),
        Err(VaultError::Truncated("encrypted header"))
    ));

    // Invalid magic.
    let mut bad_magic = header_only.to_vec();
    bad_magic[0] = b'X';
    fs::write(&path, &bad_magic).unwrap();
    assert!(matches!(
        read_metadata_from_file(&master, &path),
        Err(VaultError::InvalidMagic)
    ));
}

#[test]
fn authenticated_tampering_is_rejected() {
    let master = master_key();
    let plaintext = incompressible(200_000, 3);
    let meta = metadata("payload.bin", plaintext.len() as u64);
    let container = encrypt_bytes(&master, &plaintext, &meta).unwrap();
    let (header_end, frames) = frame_ranges(&container);
    assert!(frames.len() >= 3);

    // Magic.
    let mut bad = container.clone();
    bad[2] ^= 0x01;
    assert!(matches!(
        decrypt_bytes(&master, &bad),
        Err(VaultError::InvalidMagic)
    ));

    // File salt changes every derived key.
    let mut bad = container.clone();
    bad[8] ^= 0x01;
    assert!(matches!(
        decrypt_bytes(&master, &bad),
        Err(VaultError::AuthenticationFailed)
    ));

    // Stream nonce is bound into the header AAD.
    let mut bad = container.clone();
    bad[48] ^= 0x01;
    assert!(matches!(
        decrypt_bytes(&master, &bad),
        Err(VaultError::AuthenticationFailed)
    ));

    // Header ciphertext.
    let mut bad = container.clone();
    bad[header_end - 1] ^= 0x01;
    assert!(matches!(
        decrypt_bytes(&master, &bad),
        Err(VaultError::AuthenticationFailed)
    ));

    // Body ciphertext in the first chunk.
    let mut bad = container.clone();
    bad[frames[0].0 + CHUNK_LENGTH_LEN + 10] ^= 0x01;
    assert!(matches!(
        decrypt_bytes(&master, &bad),
        Err(VaultError::AuthenticationFailed)
    ));

    // Dropping the whole final frame turns the previous non-final chunk into
    // a candidate final chunk; the STREAM final flag check rejects it.
    let final_frame_start = frames.last().expect("at least one frame").0;
    let without_final = &container[..final_frame_start];
    assert!(matches!(
        decrypt_bytes(&master, without_final),
        Err(VaultError::AuthenticationFailed)
    ));

    // Truncating inside the final frame.
    let without_last_byte = &container[..container.len() - 1];
    assert!(matches!(
        decrypt_bytes(&master, without_last_byte),
        Err(VaultError::Truncated("chunk data"))
    ));

    // Appending a byte after the final frame must fail, not be ignored.
    let mut extended = container.clone();
    extended.push(0x00);
    assert!(matches!(
        decrypt_bytes(&master, &extended),
        Err(VaultError::AuthenticationFailed)
    ));

    // Swapping two non-final chunks violates the STREAM counter.
    let mut swapped = Vec::with_capacity(container.len());
    swapped.extend_from_slice(&container[..header_end]);
    swapped.extend_from_slice(&container[frames[1].0..frames[1].1]);
    swapped.extend_from_slice(&container[frames[0].0..frames[0].1]);
    swapped.extend_from_slice(&container[frames[2].0..]);
    assert!(matches!(
        decrypt_bytes(&master, &swapped),
        Err(VaultError::AuthenticationFailed)
    ));

    // Invalid chunk lengths are rejected before allocation.
    for invalid_length in [0u32, 1, 15, 65_553, u32::MAX] {
        let mut bad = container.clone();
        bad[header_end..header_end + CHUNK_LENGTH_LEN]
            .copy_from_slice(&invalid_length.to_be_bytes());
        assert!(matches!(
            decrypt_bytes(&master, &bad),
            Err(VaultError::InvalidChunkLength(length)) if length == invalid_length
        ));
    }

    // Header length field.
    for invalid_header_length in [0u16, 1, 15] {
        let mut bad = container.clone();
        bad[67..69].copy_from_slice(&invalid_header_length.to_be_bytes());
        assert!(matches!(
            read_metadata_from_bytes(&master, &bad),
            Err(VaultError::InvalidHeaderLength(length))
                if length == usize::from(invalid_header_length)
        ));
    }
}

#[test]
fn wrong_keys_and_cross_file_splicing_are_rejected() {
    let master_a = MasterKey::generate().unwrap();
    let master_b = MasterKey::generate().unwrap();
    let meta = metadata("same.bin", 150_000);
    let plain_a = pattern(150_000, 1);
    let plain_b = pattern(150_000, 2);

    let container_a = encrypt_bytes(&master_a, &plain_a, &meta).unwrap();
    let container_b = encrypt_bytes(&master_b, &plain_b, &meta).unwrap();
    let (header_end_a, _) = frame_ranges(&container_a);
    let (header_end_b, _) = frame_ranges(&container_b);

    // Wrong master key.
    assert!(matches!(
        decrypt_bytes(&master_b, &container_a),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(matches!(
        read_metadata_from_bytes(&master_b, &container_a),
        Err(VaultError::AuthenticationFailed)
    ));

    // Header from A + body from B.
    let mut spliced = Vec::new();
    spliced.extend_from_slice(&container_a[..header_end_a]);
    spliced.extend_from_slice(&container_b[header_end_b..]);
    assert!(matches!(
        decrypt_bytes(&master_a, &spliced),
        Err(VaultError::AuthenticationFailed)
    ));

    // Header from B + body from A.
    let mut spliced = Vec::new();
    spliced.extend_from_slice(&container_b[..header_end_b]);
    spliced.extend_from_slice(&container_a[header_end_a..]);
    assert!(matches!(
        decrypt_bytes(&master_b, &spliced),
        Err(VaultError::AuthenticationFailed)
    ));

    // Two files under the same master key: the body is bound to its own
    // encrypted header through AAD, so swapping bodies also fails.
    let container_c = encrypt_bytes(&master_a, &pattern(150_000, 9), &meta).unwrap();
    let (header_end_c, _) = frame_ranges(&container_c);
    let mut spliced = Vec::new();
    spliced.extend_from_slice(&container_a[..header_end_a]);
    spliced.extend_from_slice(&container_c[header_end_c..]);
    assert!(matches!(
        decrypt_bytes(&master_a, &spliced),
        Err(VaultError::AuthenticationFailed)
    ));

    // Prefix from A + encrypted header from C fails the header AAD check.
    let header_len_a = header_end_a - FIXED_PREFIX_LEN;
    let header_len_c = header_end_c - FIXED_PREFIX_LEN;
    if header_len_a == header_len_c {
        let mut spliced = Vec::new();
        spliced.extend_from_slice(&container_a[..FIXED_PREFIX_LEN]);
        spliced.extend_from_slice(&container_c[FIXED_PREFIX_LEN..header_end_c]);
        spliced.extend_from_slice(&container_a[header_end_a..]);
        assert!(matches!(
            decrypt_bytes(&master_a, &spliced),
            Err(VaultError::AuthenticationFailed)
        ));
    }
}

#[test]
fn every_truncation_and_single_byte_flip_is_rejected() {
    let master = master_key();
    let meta = metadata("short.txt", 5);
    let container = encrypt_bytes(&master, b"hello", &meta).unwrap();

    for length in 0..container.len() {
        assert!(
            decrypt_bytes(&master, &container[..length]).is_err(),
            "truncation to {length} bytes must be rejected"
        );
    }

    for index in 0..container.len() {
        let mut corrupted = container.clone();
        corrupted[index] ^= 0x01;
        assert!(
            decrypt_bytes(&master, &corrupted).is_err(),
            "flipping byte {index} must be rejected"
        );
    }

    let garbage = [0xabu8; 256];
    assert!(matches!(
        decrypt_bytes(&master, &garbage),
        Err(VaultError::InvalidMagic)
    ));
}

#[test]
fn authenticated_size_mismatch_is_rejected() {
    let master = MasterKey::from_bytes([0x42; 32]);
    let forged = forge_container_with_declared_size(&master, b"abc", 10);

    // The header itself validates and claims 10 bytes.
    let inspected = read_metadata_from_bytes(&master, &forged).unwrap();
    assert_eq!(inspected.original_size, 10);

    // The body contains 3 bytes; even though every tag is valid, the size
    // mismatch must reject the container.
    assert!(matches!(
        decrypt_bytes(&master, &forged),
        Err(VaultError::SizeMismatch {
            expected: 10,
            actual: 3
        })
    ));
}

/// Builds a container whose header is validly authenticated but declares a
/// different original size than the body actually contains. This exercises
/// the post-decryption size check independently of the writer.
fn forge_container_with_declared_size(
    master: &MasterKey,
    plaintext: &[u8],
    declared_size: u64,
) -> Vec<u8> {
    let meta = VaultMetadata::new("forged.txt", declared_size, 1, "text/plain").unwrap();
    let header_json = serde_json::to_vec(&meta).unwrap();
    let encrypted_header_len = header_json.len() + AEAD_TAG_LEN;
    assert!(encrypted_header_len <= MAX_ENCRYPTED_HEADER_LEN);

    let mut prefix = vec![0u8; FIXED_PREFIX_LEN];
    // Legacy version 1 container: raw STREAM body without Zstandard.
    prefix[..MAGIC.len()].copy_from_slice(&MAGIC_V1);
    crypto::fill_random(&mut prefix[8..24]).unwrap();
    crypto::fill_random(&mut prefix[24..48]).unwrap();
    crypto::fill_random(&mut prefix[48..67]).unwrap();
    prefix[67..69].copy_from_slice(&(encrypted_header_len as u16).to_be_bytes());

    let salt: [u8; 16] = prefix[8..24].try_into().unwrap();
    let header_nonce: [u8; 24] = prefix[24..48].try_into().unwrap();
    let stream_nonce_bytes: [u8; 19] = prefix[48..67].try_into().unwrap();

    let keys = derive_file_keys(master, &salt).unwrap();
    let encrypted_header = crypto::seal(
        keys.header_key(),
        &header_nonce,
        &header_json,
        &prefix[..HEADER_AAD_LEN],
    )
    .unwrap();

    let mut body_aad = prefix.clone();
    body_aad.extend_from_slice(&encrypted_header);

    let stream_nonce = StreamNonce::<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>::from_slice(
        &stream_nonce_bytes,
    );
    let encryptor = EncryptorBE32::<XChaCha20Poly1305>::new(
        Key::from_slice(keys.body_key().expose_secret()),
        stream_nonce,
    );
    let ciphertext = encryptor
        .encrypt_last(Payload {
            msg: plaintext,
            aad: &body_aad,
        })
        .unwrap();

    let mut container = prefix;
    container.extend_from_slice(&encrypted_header);
    container.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    container.extend_from_slice(&ciphertext);
    container
}

#[test]
fn streaming_roundtrip_handles_short_reads_writes_and_interrupts() {
    let master = master_key();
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
    let (_, frames) = frame_ranges(&container);
    assert!(frames.len() >= 4);

    let mut decrypted_writer = ShortWriter::new(97);
    let decrypted_meta = decrypt_to_writer(
        &master,
        TrickyReader::new(container.clone(), 113),
        &mut decrypted_writer,
    )
    .unwrap();
    assert_eq!(decrypted_meta, meta);
    assert_eq!(decrypted_writer.data, plaintext);

    let mut plain_vec_writer = Vec::new();
    decrypt_to_writer(&master, Cursor::new(&container), &mut plain_vec_writer).unwrap();
    assert_eq!(plain_vec_writer, plaintext);

    // Empty stream via encrypt_reader.
    let empty_meta = metadata("empty.bin", 0);
    let mut empty_container = Vec::new();
    encrypt_reader(
        &master,
        TrickyReader::new(Vec::new(), 5),
        &mut empty_container,
        &empty_meta,
    )
    .unwrap();
    assert!(matches!(
        decrypt_bytes(&master, &empty_container),
        Ok(decrypted) if decrypted.plaintext().is_empty()
            && decrypted.metadata().original_size == 0
    ));
}

#[test]
fn streaming_encryption_detects_size_mismatch() {
    let master = master_key();
    let data = b"12345".to_vec();

    // Reader produces fewer bytes than declared.
    let too_big = metadata("mismatch.bin", 10);
    let mut output = Vec::new();
    assert!(matches!(
        encrypt_reader(&master, Cursor::new(&data), &mut output, &too_big),
        Err(VaultError::SizeMismatch {
            expected: 10,
            actual: 5
        })
    ));

    // Reader produces more bytes than declared.
    let too_small = metadata("mismatch.bin", 3);
    let mut output = Vec::new();
    assert!(matches!(
        encrypt_reader(&master, Cursor::new(&data), &mut output, &too_small),
        Err(VaultError::SizeMismatch {
            expected: 3,
            actual: 5
        })
    ));

    // A mismatch larger than one chunk is detected before unbounded output.
    let large = pattern(70_000, 5);
    let declared_small = metadata("mismatch.bin", 65_000);
    let mut output = Vec::new();
    assert!(matches!(
        encrypt_reader(&master, Cursor::new(&large), &mut output, &declared_small),
        Err(VaultError::SizeMismatch {
            expected: 65_000,
            actual: 65_536
        })
    ));
}

#[test]
fn file_encryption_is_atomic_and_roundtrips() {
    let directory = TestDir::new("file-roundtrip");
    let master = master_key();
    let plaintext = pattern(150_000, 21);
    let source = directory.path().join("source report.bin");
    fs::write(&source, &plaintext).unwrap();

    let meta = metadata_for_path(&source, Some(42)).unwrap();
    assert_eq!(meta.original_name, "source report.bin");
    assert_eq!(meta.original_size, plaintext.len() as u64);
    assert_eq!(meta.created_at, 42);
    assert_eq!(meta.mime_type, "application/octet-stream");

    let destination = directory.path().join("opaque.vault");
    encrypt_file(&master, &source, &destination, &meta).unwrap();
    assert!(destination.is_file());
    assert!(source.is_file(), "the source file must not be removed");
    assert_no_temp_files(directory.path());

    assert_eq!(
        read_metadata_from_file(&master, &destination).unwrap(),
        meta
    );

    let decrypted = decrypt_file(&master, &destination).unwrap();
    assert_eq!(decrypted.metadata(), &meta);
    assert_eq!(decrypted.plaintext(), plaintext.as_slice());

    let file = fs::File::open(&destination).unwrap();
    let mut exported = ShortWriter::new(4096);
    let exported_meta = decrypt_to_writer(&master, file, &mut exported).unwrap();
    assert_eq!(exported_meta, meta);
    assert_eq!(exported.data, plaintext);

    // Existing destination is never overwritten.
    let original_container = fs::read(&destination).unwrap();
    let other_meta = metadata("another.bin", plaintext.len() as u64);
    assert!(matches!(
        encrypt_file(&master, &source, &destination, &other_meta),
        Err(VaultError::DestinationExists(path)) if path == destination
    ));
    assert_eq!(fs::read(&destination).unwrap(), original_container);
    assert_no_temp_files(directory.path());

    // Wrong master key.
    let wrong_master = master_key();
    assert!(matches!(
        read_metadata_from_file(&wrong_master, &destination),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(matches!(
        decrypt_file(&wrong_master, &destination),
        Err(VaultError::AuthenticationFailed)
    ));

    // Source size mismatch fails before creating a destination or temp file.
    let bad_meta =
        VaultMetadata::new("source report.bin", 999, 42, "application/octet-stream").unwrap();
    let untouched_destination = directory.path().join("untouched.vault");
    assert!(matches!(
        encrypt_file(&master, &source, &untouched_destination, &bad_meta),
        Err(VaultError::SizeMismatch {
            expected: 999,
            actual: 150_000
        })
    ));
    assert!(!untouched_destination.exists());
    assert_no_temp_files(directory.path());

    // Non-regular source.
    let directory_destination = directory.path().join("directory.vault");
    assert!(matches!(
        encrypt_file(&master, directory.path(), &directory_destination, &meta),
        Err(VaultError::NotRegularFile(_))
    ));
    assert!(!directory_destination.exists());
    assert_no_temp_files(directory.path());

    // Missing destination directory.
    let missing_parent = directory.path().join("missing").join("out.vault");
    assert!(matches!(
        encrypt_file(&master, &source, &missing_parent, &meta),
        Err(VaultError::Io(_))
    ));
    assert_no_temp_files(directory.path());
}

#[test]
fn file_encryption_supports_empty_files() {
    let directory = TestDir::new("empty-file");
    let master = master_key();
    let source = directory.path().join("empty.txt");
    fs::write(&source, b"").unwrap();

    let meta = metadata_for_path(&source, Some(7)).unwrap();
    assert_eq!(meta.original_size, 0);
    assert_eq!(meta.mime_type, "text/plain");

    let destination = directory.path().join("empty.vault");
    encrypt_file(&master, &source, &destination, &meta).unwrap();
    assert_eq!(
        read_metadata_from_file(&master, &destination).unwrap(),
        meta
    );

    let decrypted = decrypt_file(&master, &destination).unwrap();
    assert!(decrypted.plaintext().is_empty());
    assert_eq!(decrypted.metadata(), &meta);
    assert_no_temp_files(directory.path());
}

#[test]
fn metadata_validation_rejects_unsafe_names_mime_and_sizes() {
    let valid_names = [
        "report.txt",
        "Отчёт 2026.pdf",
        "фото (1).png",
        "COM10.txt",
        "console.log",
        ".hidden",
        &"a".repeat(255),
    ];
    for name in valid_names {
        assert!(
            VaultMetadata::new(name, 0, 0, "text/plain").is_ok(),
            "name should be valid: {name}"
        );
    }

    let invalid_names = [
        String::new(),
        ".".to_owned(),
        "..".to_owned(),
        "a/b".to_owned(),
        "a\\b".to_owned(),
        "../x".to_owned(),
        "a:b".to_owned(),
        "a*b".to_owned(),
        "a?b".to_owned(),
        "a\"b".to_owned(),
        "a<b".to_owned(),
        "a>b".to_owned(),
        "a|b".to_owned(),
        "trailing.".to_owned(),
        "trailing ".to_owned(),
        "CON".to_owned(),
        "con.txt".to_owned(),
        "NUL.tar.gz".to_owned(),
        "COM1".to_owned(),
        "LPT9.log".to_owned(),
        "COM¹".to_owned(),
        "a\nb".to_owned(),
        "a\0b".to_owned(),
        "a".repeat(256),
    ];
    for name in invalid_names {
        assert!(
            matches!(
                VaultMetadata::new(name.as_str(), 0, 0, "text/plain"),
                Err(VaultError::InvalidOriginalName(_))
            ),
            "name must be rejected: {name:?}"
        );
    }

    let valid_mimes = [
        "text/plain",
        "text/plain; charset=utf-8",
        "image/svg+xml",
        "application/vnd.cryptosneaker+json",
    ];
    for mime in valid_mimes {
        assert!(VaultMetadata::new("file.bin", 0, 0, mime).is_ok());
    }

    let too_long_mime = format!("{}/{}", "a".repeat(130), "b".repeat(125));
    assert_eq!(too_long_mime.len(), 256);
    let invalid_mimes = [
        String::new(),
        "text".to_owned(),
        "text/".to_owned(),
        "/plain".to_owned(),
        "text/plain\n".to_owned(),
        " text/plain".to_owned(),
        "text/plain ".to_owned(),
        "text/plain\r\nX: y".to_owned(),
        "text/plain/extra".to_owned(),
        "текст/plain".to_owned(),
        too_long_mime,
    ];
    for mime in invalid_mimes {
        assert!(
            matches!(
                VaultMetadata::new("file.bin", 0, 0, mime.as_str()),
                Err(VaultError::InvalidMimeType(_))
            ),
            "MIME type must be rejected: {mime:?}"
        );
    }

    assert!(matches!(
        VaultMetadata::new("file.bin", MAX_VAULT_PLAINTEXT_SIZE + 1, 0, "text/plain"),
        Err(VaultError::FileTooLarge(_))
    ));
    assert!(VaultMetadata::new("file.bin", MAX_VAULT_PLAINTEXT_SIZE, 0, "text/plain").is_ok());

    // The writer revalidates metadata even if struct fields were built
    // directly, and checks plaintext length against original_size.
    let master = master_key();
    let invalid = VaultMetadata {
        original_name: "../escape.txt".to_owned(),
        original_size: 3,
        created_at: 0,
        mime_type: "text/plain".to_owned(),
    };
    assert!(matches!(
        encrypt_bytes(&master, b"abc", &invalid),
        Err(VaultError::InvalidOriginalName(_))
    ));

    let wrong_size = metadata("size.txt", 10);
    assert!(matches!(
        encrypt_bytes(&master, b"abc", &wrong_size),
        Err(VaultError::SizeMismatch {
            expected: 10,
            actual: 3
        })
    ));
}

#[test]
fn helper_functions_for_paths_and_mime_types() {
    assert_eq!(guess_mime_type("photo.PNG"), "image/png");
    assert_eq!(guess_mime_type("photo.jpeg"), "image/jpeg");
    assert_eq!(guess_mime_type("photo.JPG"), "image/jpeg");
    assert_eq!(guess_mime_type("animation.webp"), "image/webp");
    assert_eq!(guess_mime_type("document.PDF"), "application/pdf");
    assert_eq!(guess_mime_type("notes.txt"), "text/plain");
    assert_eq!(guess_mime_type("main.rs"), "text/plain");
    assert_eq!(guess_mime_type("README"), "application/octet-stream");
    assert_eq!(guess_mime_type("archive.zip"), "application/octet-stream");

    assert!(has_vault_extension(Path::new("a.vault")));
    assert!(has_vault_extension(Path::new("A.VAULT")));
    assert!(has_vault_extension(Path::new("dir/file.Vault")));
    assert!(!has_vault_extension(Path::new("a.vault.tmp")));
    assert!(!has_vault_extension(Path::new("vault")));
    assert!(!has_vault_extension(Path::new(".vault")));

    assert!(unix_timestamp_now().unwrap() > 1_600_000_000);

    let directory = TestDir::new("metadata-for-path");
    let photo = directory.path().join("Picture.PNG");
    fs::write(&photo, pattern(2048, 1)).unwrap();
    let meta = metadata_for_path(&photo, Some(123)).unwrap();
    assert_eq!(meta.original_name, "Picture.PNG");
    assert_eq!(meta.original_size, 2048);
    assert_eq!(meta.created_at, 123);
    assert_eq!(meta.mime_type, "image/png");

    let current = metadata_for_path(&photo, None).unwrap();
    assert!(current.created_at > 1_600_000_000);

    assert!(matches!(
        metadata_for_path(directory.path(), Some(1)),
        Err(VaultError::NotRegularFile(_))
    ));
    assert!(matches!(
        metadata_for_path(&directory.path().join("missing.txt"), Some(1)),
        Err(VaultError::Io(_))
    ));
}

#[test]
fn secure_delete_overwrites_with_zeros_before_unlinking() {
    let directory = TestDir::new("secure-delete");
    let path = directory.path().join("secret.bin");
    let original = pattern(150_000, 0x5c);
    fs::write(&path, &original).unwrap();

    // A hard link lets the test observe the overwritten bytes after the
    // original name has been unlinked.
    let alias = directory.path().join("alias.bin");
    fs::hard_link(&path, &alias).unwrap();

    secure_delete_file(&path).unwrap();
    assert!(!path.exists());
    assert!(alias.exists());

    let remaining = fs::read(&alias).unwrap();
    assert_eq!(remaining.len(), original.len());
    assert!(
        remaining.iter().all(|&byte| byte == 0),
        "every byte must be overwritten with zero before deletion"
    );

    // Empty file.
    let empty = directory.path().join("empty.bin");
    fs::write(&empty, b"").unwrap();
    secure_delete_file(&empty).unwrap();
    assert!(!empty.exists());

    // Missing file.
    assert!(matches!(
        secure_delete_file(&directory.path().join("missing.bin")),
        Err(VaultError::Io(_))
    ));

    // Directories are rejected and left untouched.
    let subdirectory = directory.path().join("keep-me");
    fs::create_dir(&subdirectory).unwrap();
    assert!(matches!(
        secure_delete_file(&subdirectory),
        Err(VaultError::NotRegularFile(_))
    ));
    assert!(subdirectory.is_dir());
    assert_no_temp_files(directory.path());
}
