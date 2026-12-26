use ciphersneaker::crypto::{
    derive_file_keys, derive_password_key, derive_subkey, fill_random, open, open_aes256_gcm,
    open_kuznyechik_mgm, seal, seal_aes256_gcm, seal_kuznyechik_mgm, CryptoError, KdfParams,
    MasterKey, SecretKey, AEAD_NONCE_LEN, AEAD_TAG_LEN, AES_GCM_NONCE_LEN,
    KUZNYECHIK_MGM_NONCE_LEN, MAX_KDF_MEMORY_KIB,
};

fn cheap_kdf_params() -> KdfParams {
    KdfParams::new(1024, 1, 1).expect("cheap test parameters must be valid")
}

#[test]
fn kdf_params_reject_unsafe_or_invalid_values() {
    assert_eq!(KdfParams::default(), KdfParams::RECOMMENDED);
    assert_eq!(KdfParams::RECOMMENDED.memory_kib(), 64 * 1024);
    assert_eq!(KdfParams::RECOMMENDED.iterations(), 3);
    assert_eq!(KdfParams::RECOMMENDED.parallelism(), 4);

    assert!(KdfParams::new(64 * 1024, 3, 4).is_ok());
    assert!(KdfParams::new(8, 1, 1).is_ok());
    assert!(KdfParams::new(MAX_KDF_MEMORY_KIB, 16, 16).is_ok());

    let invalid_cases = [
        (0, 1, 1),
        (7, 1, 1),
        (0, 1, 0),
        (64 * 1024, 0, 1),
        (64 * 1024, 1, 0),
        (64 * 1024, 1, 17),
        (64 * 1024, 17, 1),
        (15, 1, 2),
        (MAX_KDF_MEMORY_KIB + 1, 1, 1),
    ];
    for (memory_kib, iterations, parallelism) in invalid_cases {
        assert!(
            matches!(
                KdfParams::new(memory_kib, iterations, parallelism),
                Err(CryptoError::InvalidKdfParams(_))
            ),
            "parameters ({memory_kib}, {iterations}, {parallelism}) must be rejected"
        );
    }
}

#[test]
fn argon2id_is_deterministic_and_separates_inputs() {
    let params = cheap_kdf_params();
    let salt = [0x11u8; 16];
    let other_salt = [0x22u8; 16];

    let first = derive_password_key(b"correct horse battery staple", &salt, params).unwrap();
    let second = derive_password_key(b"correct horse battery staple", &salt, params).unwrap();
    assert_eq!(first.expose_secret(), second.expose_secret());

    let other_password =
        derive_password_key(b"correct horse battery stapl3", &salt, params).unwrap();
    assert_ne!(first.expose_secret(), other_password.expose_secret());

    let other_salt_key =
        derive_password_key(b"correct horse battery staple", &other_salt, params).unwrap();
    assert_ne!(first.expose_secret(), other_salt_key.expose_secret());

    let more_passes = KdfParams::new(1024, 2, 1).unwrap();
    let other_params =
        derive_password_key(b"correct horse battery staple", &salt, more_passes).unwrap();
    assert_ne!(first.expose_secret(), other_params.expose_secret());

    assert_eq!(first.expose_secret().len(), 32);
}

#[test]
fn debug_output_redacts_key_material() {
    let secret = SecretKey::from_bytes([0xab; 32]);
    let master = MasterKey::from_bytes([0xcd; 32]);
    let keys = derive_file_keys(&master, &[0x5a; 16], 1).unwrap();

    let secret_debug = format!("{secret:?}");
    let master_debug = format!("{master:?}");
    let keys_debug = format!("{keys:?}");

    assert_eq!(secret_debug, "SecretKey([REDACTED])");
    assert_eq!(master_debug, "MasterKey([REDACTED])");
    assert_eq!(keys_debug, "FileKeys([REDACTED])");
    assert!(!secret_debug.contains("171"));
    assert!(!master_debug.contains("205"));
}

#[test]
fn random_keys_are_distinct_and_random_fill_works() {
    let mut buffer = [0u8; 64];
    fill_random(&mut buffer).unwrap();
    assert!(buffer.iter().any(|&byte| byte != 0));

    let mut second_buffer = [0u8; 64];
    fill_random(&mut second_buffer).unwrap();
    assert_ne!(buffer, second_buffer);

    let keys: Vec<SecretKey> = (0..4).map(|_| SecretKey::generate().unwrap()).collect();
    for (index, key) in keys.iter().enumerate() {
        for other in keys.iter().skip(index + 1) {
            assert_ne!(key.expose_secret(), other.expose_secret());
        }
    }
}

#[cfg(windows)]
#[test]
fn generated_and_derived_keys_are_pinned_against_paging() {
    let generated = SecretKey::generate().unwrap();
    assert!(generated.is_memory_locked());
    let master = MasterKey::generate().unwrap();
    assert!(master.is_memory_locked());
    let file_keys = derive_file_keys(&master, &[0x33; 16], 1).unwrap();
    assert!(file_keys.header_key().is_memory_locked());
    assert!(file_keys.body_key().is_memory_locked());
    assert!(file_keys.footer_key().is_memory_locked());
    assert_eq!(generated.expose_secret().len(), 32);
}

#[test]
fn file_keys_are_deterministic_and_domain_separated() {
    let master = MasterKey::generate().unwrap();
    let other_master = MasterKey::generate().unwrap();
    let salt = [0x01u8; 16];
    let other_salt = [0x02u8; 16];

    let first = derive_file_keys(&master, &salt, 1).unwrap();
    let second = derive_file_keys(&master, &salt, 1).unwrap();
    assert_eq!(
        first.header_key().expose_secret(),
        second.header_key().expose_secret()
    );
    assert_eq!(
        first.body_key().expose_secret(),
        second.body_key().expose_secret()
    );
    assert_eq!(
        first.footer_key().expose_secret(),
        second.footer_key().expose_secret()
    );
    assert_ne!(
        first.header_key().expose_secret(),
        first.body_key().expose_secret()
    );
    assert_ne!(
        first.body_key().expose_secret(),
        first.footer_key().expose_secret()
    );

    // Cipher-suite binding: the same master key and salt with another suite
    // identifier must derive completely different keys.
    let other_suite_keys = derive_file_keys(&master, &salt, 2).unwrap();
    assert_ne!(
        first.header_key().expose_secret(),
        other_suite_keys.header_key().expose_secret()
    );
    assert_ne!(
        first.body_key().expose_secret(),
        other_suite_keys.body_key().expose_secret()
    );
    assert_ne!(
        first.footer_key().expose_secret(),
        other_suite_keys.footer_key().expose_secret()
    );

    let other_salt_keys = derive_file_keys(&master, &other_salt, 1).unwrap();
    assert_ne!(
        first.header_key().expose_secret(),
        other_salt_keys.header_key().expose_secret()
    );
    assert_ne!(
        first.body_key().expose_secret(),
        other_salt_keys.body_key().expose_secret()
    );

    let other_master_keys = derive_file_keys(&other_master, &salt, 1).unwrap();
    assert_ne!(
        first.header_key().expose_secret(),
        other_master_keys.header_key().expose_secret()
    );
    assert_ne!(
        first.body_key().expose_secret(),
        other_master_keys.body_key().expose_secret()
    );

    let label_a = derive_subkey(first.body_key(), Some(&salt), b"test/a").unwrap();
    let label_b = derive_subkey(first.body_key(), Some(&salt), b"test/b").unwrap();
    let label_a_again = derive_subkey(first.body_key(), Some(&salt), b"test/a").unwrap();
    assert_eq!(label_a.expose_secret(), label_a_again.expose_secret());
    assert_ne!(label_a.expose_secret(), label_b.expose_secret());
    assert_ne!(label_a.expose_secret(), first.body_key().expose_secret());
}

#[test]
fn xchacha_roundtrip_and_authentication_failures() {
    let key = SecretKey::generate().unwrap();
    let wrong_key = SecretKey::generate().unwrap();
    let nonce = [0x42u8; AEAD_NONCE_LEN];
    let wrong_nonce = [0x43u8; AEAD_NONCE_LEN];
    let plaintext = b"attack at dawn; bring the good tea";
    let aad = b"header-context";

    let ciphertext = seal(&key, &nonce, plaintext, aad).unwrap();
    assert_eq!(ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);
    assert_ne!(&ciphertext[..plaintext.len()], plaintext);

    let decrypted = open(&key, &nonce, &ciphertext, aad).unwrap();
    assert_eq!(&decrypted[..], plaintext);

    // Wrong key, wrong nonce and wrong AAD.
    assert_eq!(
        open(&wrong_key, &nonce, &ciphertext, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        open(&key, &wrong_nonce, &ciphertext, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        open(&key, &nonce, &ciphertext, b"other-context").unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Modified ciphertext and modified tag.
    let mut modified_ciphertext = ciphertext.clone();
    modified_ciphertext[0] ^= 0x01;
    assert_eq!(
        open(&key, &nonce, &modified_ciphertext, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    let mut modified_tag = ciphertext.clone();
    let last = modified_tag.len() - 1;
    modified_tag[last] ^= 0x80;
    assert_eq!(
        open(&key, &nonce, &modified_tag, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Truncated ciphertext, including anything shorter than a tag.
    for truncated_len in [0, 1, AEAD_TAG_LEN - 1, AEAD_TAG_LEN, ciphertext.len() - 1] {
        assert_eq!(
            open(&key, &nonce, &ciphertext[..truncated_len], aad).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    assert_eq!(
        open(&key, &nonce, &ciphertext[..ciphertext.len() - 1], aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn empty_plaintext_produces_only_a_tag() {
    let key = SecretKey::generate().unwrap();
    let nonce = [0x07u8; AEAD_NONCE_LEN];

    let ciphertext = seal(&key, &nonce, &[], b"aad").unwrap();
    assert_eq!(ciphertext.len(), AEAD_TAG_LEN);

    let decrypted = open(&key, &nonce, &ciphertext, b"aad").unwrap();
    assert!(decrypted.is_empty());
    assert_eq!(
        open(&key, &nonce, &ciphertext, b"different").unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn aes256_gcm_roundtrip_and_authentication_failures() {
    let key = SecretKey::generate().unwrap();
    let wrong_key = SecretKey::generate().unwrap();
    let nonce = [0x42u8; AES_GCM_NONCE_LEN];
    let wrong_nonce = [0x43u8; AES_GCM_NONCE_LEN];
    let plaintext = b"attack at dawn; bring the strong tea";
    let aad = b"version-2 suite-2 header context";

    let ciphertext = seal_aes256_gcm(&key, &nonce, plaintext, aad).unwrap();
    assert_eq!(ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);
    assert_ne!(&ciphertext[..plaintext.len()], plaintext);
    assert_eq!(
        &open_aes256_gcm(&key, &nonce, &ciphertext, aad).unwrap()[..],
        plaintext
    );
    assert_eq!(
        open_aes256_gcm(&wrong_key, &nonce, &ciphertext, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        open_aes256_gcm(&key, &wrong_nonce, &ciphertext, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        open_aes256_gcm(&key, &nonce, &ciphertext, b"other-context").unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    for index in [0usize, ciphertext.len() - 1] {
        let mut modified = ciphertext.clone();
        modified[index] ^= 0x80;
        assert_eq!(
            open_aes256_gcm(&key, &nonce, &modified, aad).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
    for truncated_len in [0, 1, AEAD_TAG_LEN - 1, AEAD_TAG_LEN, ciphertext.len() - 1] {
        assert_eq!(
            open_aes256_gcm(&key, &nonce, &ciphertext[..truncated_len], aad).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
    let empty = seal_aes256_gcm(&key, &nonce, &[], aad).unwrap();
    assert_eq!(empty.len(), AEAD_TAG_LEN);
    assert!(open_aes256_gcm(&key, &nonce, &empty, aad)
        .unwrap()
        .is_empty());
}

#[test]
fn kuznyechik_mgm_roundtrip_and_authentication_failures() {
    let key = SecretKey::generate().unwrap();
    let wrong_key = SecretKey::generate().unwrap();
    let nonce = [0x42u8; KUZNYECHIK_MGM_NONCE_LEN];
    let wrong_nonce = [0x43u8; KUZNYECHIK_MGM_NONCE_LEN];
    let plaintext = b"attack at dawn; bring the GOST tea";
    let aad = b"version-2 suite-3 header context";

    let ciphertext = seal_kuznyechik_mgm(&key, &nonce, plaintext, aad).unwrap();
    assert_eq!(ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);
    assert_ne!(&ciphertext[..plaintext.len()], plaintext);
    assert_eq!(
        &open_kuznyechik_mgm(&key, &nonce, &ciphertext, aad).unwrap()[..],
        plaintext
    );
    assert_eq!(
        open_kuznyechik_mgm(&wrong_key, &nonce, &ciphertext, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        open_kuznyechik_mgm(&key, &wrong_nonce, &ciphertext, aad).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        open_kuznyechik_mgm(&key, &nonce, &ciphertext, b"other-context").unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    for index in [0usize, ciphertext.len() - 1] {
        let mut modified = ciphertext.clone();
        modified[index] ^= 0x80;
        assert_eq!(
            open_kuznyechik_mgm(&key, &nonce, &modified, aad).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
    for truncated_len in [0, 1, AEAD_TAG_LEN - 1, AEAD_TAG_LEN, ciphertext.len() - 1] {
        assert_eq!(
            open_kuznyechik_mgm(&key, &nonce, &ciphertext[..truncated_len], aad).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    let mut invalid_nonce = nonce;
    invalid_nonce[0] |= 0x80;
    assert_eq!(
        seal_kuznyechik_mgm(&key, &invalid_nonce, plaintext, aad).unwrap_err(),
        CryptoError::EncryptionFailed
    );
}

#[test]
fn kuznyechik_mgm_matches_rfc9058_example_one() {
    // RFC 9058, Appendix A.1.1, Example 1.
    let key = SecretKey::from_bytes([
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ]);
    let nonce = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99,
        0x88,
    ];
    let aad = [
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
        0x03, 0x03, 0xea, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
    ];
    let plaintext = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99,
        0x88, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xee,
        0xff, 0x0a, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xee,
        0xff, 0x0a, 0x00, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xee,
        0xff, 0x0a, 0x00, 0x11, 0xaa, 0xbb, 0xcc,
    ];
    let expected = [
        0xa9, 0x75, 0x7b, 0x81, 0x47, 0x95, 0x6e, 0x90, 0x55, 0xb8, 0xa3, 0x3d, 0xe8, 0x9f, 0x42,
        0xfc, 0x80, 0x75, 0xd2, 0x21, 0x2b, 0xf9, 0xfd, 0x5b, 0xd3, 0xf7, 0x06, 0x9a, 0xad, 0xc1,
        0x6b, 0x39, 0x49, 0x7a, 0xb1, 0x59, 0x15, 0xa6, 0xba, 0x85, 0x93, 0x6b, 0x5d, 0x0e, 0xa9,
        0xf6, 0x85, 0x1c, 0xc6, 0x0c, 0x14, 0xd4, 0xd3, 0xf8, 0x83, 0xd0, 0xab, 0x94, 0x42, 0x06,
        0x95, 0xc7, 0x6d, 0xeb, 0x2c, 0x75, 0x52, 0xcf, 0x5d, 0x65, 0x6f, 0x40, 0xc3, 0x4f, 0x5c,
        0x46, 0xe8, 0xbb, 0x0e, 0x29, 0xfc, 0xdb, 0x4c,
    ];

    let ciphertext = seal_kuznyechik_mgm(&key, &nonce, &plaintext, &aad).unwrap();
    assert_eq!(ciphertext, expected);
    assert_eq!(
        &open_kuznyechik_mgm(&key, &nonce, &expected, &aad).unwrap()[..],
        plaintext
    );
}

#[test]
fn kuznyechik_mgm_matches_rfc9058_example_two() {
    // RFC 9058, Appendix A.1.2, Example 2.
    let key = SecretKey::from_bytes([
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x88,
    ]);
    let nonce = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99,
        0x88,
    ];
    let aad = [0x01; 16];
    let expected = [
        0x79, 0x01, 0xe9, 0xea, 0x20, 0x85, 0xcd, 0x24, 0x7e, 0xd2, 0x49, 0x69, 0x5f, 0x9f, 0x8a,
        0x85,
    ];

    let ciphertext = seal_kuznyechik_mgm(&key, &nonce, &[], &aad).unwrap();
    assert_eq!(ciphertext, expected);
    assert!(open_kuznyechik_mgm(&key, &nonce, &expected, &aad)
        .unwrap()
        .is_empty());
}
