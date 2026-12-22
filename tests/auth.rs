use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ciphersneaker::auth::{
    attempt_delay_secs, current_unix_time, AttemptState, AuthError, Keyfile, QrMatrix,
    RecoveryCode, TotpProvisioning, VaultConfig, VaultSetup, CONFIG_VERSION, FREE_FAILED_ATTEMPTS,
    KEYFILE_LEN, MAX_ATTEMPT_DELAY_SECS, MIN_PASSWORD_LEN, RECOVERY_CODE_CHARS, TOTP_ACCOUNT,
    TOTP_ISSUER, VAULT_STATE_FILE,
};
use ciphersneaker::crypto::KdfParams;
use totp_rs::{Algorithm, Builder, Secret, Totp};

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
        let path = std::env::temp_dir().join(format!(
            "ciphersneaker-auth-test-{label}-{}-{nanos}-{id}",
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

const PASSWORD: &[u8] = b"correct horse battery staple";
const NEW_PASSWORD: &[u8] = b"a brand new master password";
const TIME: u64 = 1_700_000_100;

fn cheap_params() -> KdfParams {
    KdfParams::new(1024, 1, 1).expect("valid cheap test parameters")
}

fn totp_for_secret(secret_base32: &str) -> Totp {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(Secret::try_from_base32(secret_base32).expect("valid Base32 secret"))
        .with_account_name(TOTP_ACCOUNT)
        .with_issuer(Some(TOTP_ISSUER))
        .build()
        .expect("build test TOTP")
}

fn code_at(totp: &Totp, time: u64) -> String {
    totp.generate(time).to_string()
}

/// Produces a code from outside the accepted `-1..=+1` step window that is
/// guaranteed not to collide with any accepted code for this timestamp.
fn code_outside_window(totp: &Totp, time: u64) -> String {
    let accepted = [
        totp.generate(time - 30).to_string(),
        totp.generate(time).to_string(),
        totp.generate(time + 30).to_string(),
    ];
    for step in 2..20u64 {
        let candidate = totp.generate(time + step * 30).to_string();
        if !accepted.contains(&candidate) {
            return candidate;
        }
    }
    panic!("could not find a TOTP code outside the accepted window");
}

struct Fixture {
    config: VaultConfig,
    totp: Totp,
    totp_secret: String,
    recovery_code: String,
    path: PathBuf,
}

fn create_fixture(directory: &TestDir, password: &[u8], keyfile: Option<&Keyfile>) -> Fixture {
    let mut setup = VaultSetup::new(password, cheap_params(), keyfile).unwrap();
    let totp_secret = setup
        .provisioning()
        .expect("TOTP enabled")
        .secret_base32()
        .to_owned();
    let recovery_code = setup.recovery_code().grouped();
    let totp = totp_for_secret(&totp_secret);
    let first_code = code_at(&totp, TIME);
    setup.confirm_totp(&first_code, TIME).unwrap();

    let path = VaultConfig::path_in_dir(directory.path());
    setup.save(&path).unwrap();
    let config = VaultConfig::load(&path).unwrap();

    Fixture {
        config,
        totp,
        totp_secret,
        recovery_code,
        path,
    }
}

fn assert_no_temp_files(directory: &Path) {
    for entry in fs::read_dir(directory).expect("read test directory") {
        let name = entry.expect("directory entry").file_name();
        assert!(
            !name.to_string_lossy().starts_with(".ciphersneaker-config-"),
            "leftover config temp file: {}",
            name.to_string_lossy()
        );
    }
}

#[test]
fn setup_totp_qr_recovery_and_unlock_flow() {
    let directory = TestDir::new("full-flow");
    let setup = VaultSetup::new(PASSWORD, cheap_params(), None).unwrap();

    let provisioning = setup.provisioning().expect("TOTP enabled");
    let secret_base32 = provisioning.secret_base32().to_owned();
    let uri = provisioning.otpauth_uri().to_owned();
    let recovery_code = setup.recovery_code().grouped();
    let config_debug = format!("{:?}", setup.config());
    let setup_debug = format!("{setup:?}");
    let provisioning_debug = format!("{provisioning:?}");
    let recovery_debug = format!("{:?}", setup.recovery_code());

    assert_eq!(secret_base32.len(), 32);
    assert!(uri.starts_with("otpauth://totp/CipherSneaker:vault?"));
    assert!(uri.contains(&format!("secret={secret_base32}")));
    assert!(uri.contains("issuer=CipherSneaker"));
    assert_eq!(recovery_code.len(), RECOVERY_CODE_CHARS + 5);
    assert_eq!(
        RecoveryCode::parse(&recovery_code).unwrap().as_str().len(),
        RECOVERY_CODE_CHARS
    );

    let qr: &QrMatrix = provisioning.qr();
    assert!(qr.width() >= 21 + 8);
    assert_eq!(qr.modules().len(), qr.width() * qr.width());
    for y in 0..4 {
        for x in 0..qr.width() {
            assert!(!qr.is_dark(x, y), "top quiet zone must be light");
            assert!(!qr.is_dark(x, qr.width() - 1 - y), "bottom quiet zone");
            assert!(!qr.is_dark(y, x), "left quiet zone");
            assert!(!qr.is_dark(qr.width() - 1 - y, x), "right quiet zone");
        }
    }
    assert!(qr.modules().iter().any(|&module| module != 0));
    assert!(!qr.is_dark(qr.width(), 0));
    assert!(!qr.is_dark(0, qr.width()));

    // Debug output must not leak secrets.
    for debug in [
        &format!("{setup:?}"),
        &format!("{provisioning:?}"),
        &provisioning_debug,
    ] {
        assert!(!debug.contains(&secret_base32));
        assert!(!debug.contains(&uri));
    }
    assert!(!config_debug.contains(&secret_base32));
    assert!(!config_debug.contains(&recovery_code));
    assert!(!setup_debug.contains(&recovery_code));
    assert!(!setup_debug.contains(&secret_base32));
    assert_eq!(recovery_debug, "RecoveryCode([REDACTED])");

    // Saving before confirming the first TOTP code is forbidden.
    let config_path = VaultConfig::path_in_dir(directory.path());
    assert!(matches!(
        setup.save(&config_path),
        Err(AuthError::SetupNotConfirmed)
    ));
    assert!(!config_path.exists());

    // Fresh setup for the actual save.
    let mut setup = VaultSetup::new(PASSWORD, cheap_params(), None).unwrap();
    let secret_base32 = setup
        .provisioning()
        .expect("TOTP enabled")
        .secret_base32()
        .to_owned();
    let recovery_code = setup.recovery_code().grouped();
    let totp = totp_for_secret(&secret_base32);

    assert!(matches!(
        setup.confirm_totp("12345", TIME),
        Err(AuthError::InvalidTotpCode)
    ));
    assert!(!setup.is_confirmed());

    let outside = code_outside_window(&totp, TIME);
    assert!(matches!(
        setup.confirm_totp(&outside, TIME),
        Err(AuthError::InvalidTotpCode)
    ));
    assert!(!setup.is_confirmed());

    // Formatted input is accepted; skew permits the next 30-second step.
    let next_code = code_at(&totp, TIME + 30);
    let formatted = format!("{} {}", &next_code[..3], &next_code[3..]);
    setup.confirm_totp(&formatted, TIME).unwrap();
    assert!(setup.is_confirmed());

    setup.save(&config_path).unwrap();
    assert!(config_path.is_file());
    assert_no_temp_files(directory.path());

    let serialized = fs::read_to_string(&config_path).unwrap();
    assert!(!serialized.contains(&secret_base32));
    assert!(!serialized.contains(&recovery_code.replace('-', "")));
    assert!(!serialized.contains("correct horse battery staple"));
    assert!(serialized.contains("\"version\":1"));

    let mut config = VaultConfig::load(&config_path).unwrap();
    assert_eq!(config.version(), CONFIG_VERSION);
    assert_eq!(config.kdf_params().unwrap(), cheap_params());
    assert!(!config.keyfile_enabled());
    assert_eq!(
        VaultConfig::load_from_dir(directory.path())
            .unwrap()
            .version(),
        1
    );
    assert!(VaultConfig::exists_in_dir(directory.path()));

    // Wrong password and malformed TOTP.
    assert!(matches!(
        config.unlock_with_time(b"wrong password!!", None, &code_at(&totp, TIME), TIME),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));
    assert!(matches!(
        config.unlock_with_time(PASSWORD, None, "abcdef", TIME),
        Err(AuthError::InvalidTotpCode)
    ));

    // Correct password, but a code outside the +/-1 step window.
    let current_code = code_at(&totp, TIME);
    assert!(matches!(
        config.unlock_with_time(PASSWORD, None, &outside, TIME),
        Err(AuthError::InvalidTotpCode)
    ));

    // Correct credentials; previous and next step codes are accepted by skew.
    let unlocked = config
        .unlock_with_time(PASSWORD, None, &current_code, TIME)
        .unwrap();
    let master_key = unlocked.master_key().expose_secret().to_owned();
    assert_eq!(master_key.len(), 32);
    assert_eq!(format!("{unlocked:?}"), "UnlockedVault([REDACTED])");

    let previous = code_at(&totp, TIME - 30);
    assert!(config
        .unlock_with_time(PASSWORD, None, &previous, TIME)
        .is_ok());
    assert!(config
        .unlock_with_time(PASSWORD, None, &next_code, TIME)
        .is_ok());

    // The recovery code recovers the same master key and tolerates grouping
    // and lowercase input.
    let recovered = config
        .recover_master_key(&recovery_code.to_ascii_lowercase())
        .unwrap();
    assert_eq!(recovered.expose_secret(), &master_key);

    // Wrong and malformed recovery codes.
    let mut wrong_recovery = recovery_code.replace('-', "");
    let replacement = if wrong_recovery.starts_with('A') {
        'B'
    } else {
        'A'
    };
    wrong_recovery.replace_range(..1, &replacement.to_string());
    assert!(matches!(
        config.recover_master_key(&wrong_recovery),
        Err(AuthError::InvalidRecoveryCode)
    ));
    assert!(matches!(
        config.recover_master_key("not-a-valid-code"),
        Err(AuthError::InvalidRecoveryCode)
    ));

    // The recovery code wraps the master key independently of the password
    // wrap, and the stored file contains no plaintext recovery code.
    let json: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    let recovery_hex = json["recovery"]["wrapped_master_key"]["ciphertext"]
        .as_str()
        .unwrap();
    assert_ne!(recovery_hex.len(), 0);
    assert!(!serialized.contains(&recovery_code));
}

#[test]
fn keyfile_storage_and_required_unlock_factor() {
    let directory = TestDir::new("keyfile");
    let keyfile = Keyfile::generate().unwrap();
    assert_eq!(keyfile.expose_secret().len(), KEYFILE_LEN);
    assert_eq!(format!("{keyfile:?}"), "Keyfile([REDACTED])");

    let keyfile_path = directory.path().join("master.key");
    keyfile.write_new_file(&keyfile_path).unwrap();
    assert_eq!(fs::metadata(&keyfile_path).unwrap().len(), 64);

    // Existing key files are never overwritten.
    assert!(matches!(
        keyfile.write_new_file(&keyfile_path),
        Err(AuthError::Io(_))
    ));

    let loaded = Keyfile::read_from_file(&keyfile_path).unwrap();
    assert_eq!(loaded.expose_secret(), keyfile.expose_secret());

    // Wrong size and non-regular files are rejected.
    let short_path = directory.path().join("short.key");
    fs::write(&short_path, [0u8; 63]).unwrap();
    assert!(matches!(
        Keyfile::read_from_file(&short_path),
        Err(AuthError::InvalidKeyfile(_))
    ));
    assert!(matches!(
        Keyfile::read_from_file(directory.path()),
        Err(AuthError::InvalidKeyfile(_))
    ));

    let mut fixture = create_fixture(&directory, PASSWORD, Some(&keyfile));
    assert!(fixture.config.keyfile_enabled());
    let code = code_at(&fixture.totp, TIME);

    assert!(matches!(
        fixture.config.unlock_with_time(PASSWORD, None, &code, TIME),
        Err(AuthError::KeyfileRequired)
    ));

    let wrong_keyfile = Keyfile::generate().unwrap();
    assert!(matches!(
        fixture
            .config
            .unlock_with_time(PASSWORD, Some(&wrong_keyfile), &code, TIME),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));
    assert!(matches!(
        fixture
            .config
            .unlock_with_time(b"wrong password!!", Some(&keyfile), &code, TIME),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));

    let unlocked = fixture
        .config
        .unlock_with_time(PASSWORD, Some(&keyfile), &code, TIME)
        .unwrap();
    let recovered = fixture
        .config
        .recover_master_key(&fixture.recovery_code)
        .unwrap();
    assert_eq!(
        unlocked.master_key().expose_secret(),
        recovered.expose_secret()
    );

    let reloaded = VaultConfig::load(&fixture.path).unwrap();
    assert!(reloaded.keyfile_enabled());
}

#[test]
fn password_change_rewraps_master_key_and_keeps_recovery() {
    let directory = TestDir::new("change-password");
    let mut fixture = create_fixture(&directory, PASSWORD, None);
    let code = code_at(&fixture.totp, TIME);
    let original_master = fixture
        .config
        .unlock_with_time(PASSWORD, None, &code, TIME)
        .unwrap()
        .into_master_key();

    // Wrong current password and weak new password.
    assert!(matches!(
        fixture
            .config
            .change_password(b"wrong password!!", None, NEW_PASSWORD, None),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));
    assert!(matches!(
        fixture
            .config
            .change_password(PASSWORD, None, b"short", None),
        Err(AuthError::WeakPassword)
    ));

    let new_keyfile = Keyfile::generate().unwrap();
    let changed = fixture
        .config
        .change_password(PASSWORD, None, NEW_PASSWORD, Some(&new_keyfile))
        .unwrap();
    assert!(changed.keyfile_enabled());
    changed.save(&fixture.path).unwrap();
    assert_no_temp_files(directory.path());

    let mut reloaded = VaultConfig::load(&fixture.path).unwrap();
    assert!(matches!(
        reloaded.unlock_with_time(PASSWORD, None, &code, TIME),
        Err(AuthError::KeyfileRequired)
    ));
    assert!(matches!(
        reloaded.unlock_with_time(PASSWORD, Some(&new_keyfile), &code, TIME),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));
    assert!(matches!(
        reloaded.unlock_with_time(NEW_PASSWORD, None, &code, TIME),
        Err(AuthError::KeyfileRequired)
    ));

    let unlocked = reloaded
        .unlock_with_time(NEW_PASSWORD, Some(&new_keyfile), &code, TIME)
        .unwrap();
    assert_eq!(
        unlocked.master_key().expose_secret(),
        original_master.expose_secret()
    );

    // The old recovery code still unwraps the same master key.
    let recovered = reloaded.recover_master_key(&fixture.recovery_code).unwrap();
    assert_eq!(recovered.expose_secret(), original_master.expose_secret());

    // Disabling the key file again works and keeps TOTP valid.
    let mut disabled = reloaded
        .change_password(NEW_PASSWORD, Some(&new_keyfile), NEW_PASSWORD, None)
        .unwrap();
    assert!(!disabled.keyfile_enabled());
    assert!(disabled
        .unlock_with_time(NEW_PASSWORD, None, &code, TIME)
        .is_ok());
}

#[test]
fn recovery_reset_rotates_password_totp_and_recovery_code() {
    let directory = TestDir::new("recovery-reset");
    let mut fixture = create_fixture(&directory, PASSWORD, None);
    let old_totp_code = code_at(&fixture.totp, TIME);
    let master_before = fixture
        .config
        .unlock_with_time(PASSWORD, None, &old_totp_code, TIME)
        .unwrap()
        .master_key()
        .expose_secret()
        .to_owned();

    // Wrong recovery code and weak new password.
    assert!(matches!(
        VaultSetup::reset_with_recovery(
            &mut fixture.config,
            "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF",
            NEW_PASSWORD,
            None,
            true
        ),
        Err(AuthError::InvalidRecoveryCode)
    ));
    assert!(matches!(
        VaultSetup::reset_with_recovery(
            &mut fixture.config,
            &fixture.recovery_code,
            b"short",
            None,
            true
        ),
        Err(AuthError::WeakPassword)
    ));

    let mut reset = VaultSetup::reset_with_recovery(
        &mut fixture.config,
        &fixture.recovery_code,
        NEW_PASSWORD,
        None,
        true,
    )
    .unwrap();

    let new_secret = reset
        .provisioning()
        .expect("TOTP enabled")
        .secret_base32()
        .to_owned();
    let new_recovery = reset.recovery_code().grouped();
    let new_totp = totp_for_secret(&new_secret);
    let reset_time = TIME + 300;

    assert_ne!(new_secret, fixture.totp_secret);
    assert_ne!(new_recovery, fixture.recovery_code);
    assert!(reset
        .provisioning()
        .expect("TOTP enabled")
        .otpauth_uri()
        .contains(&new_secret));

    // Before confirmation, the old settings still work and the new settings
    // are not written.
    assert!(fixture
        .config
        .unlock_with_time(
            PASSWORD,
            None,
            &code_at(&fixture.totp, reset_time),
            reset_time
        )
        .is_ok());
    assert!(matches!(
        reset.confirm_totp(&code_at(&new_totp, reset_time + 60), reset_time),
        Err(AuthError::InvalidTotpCode)
    ));

    let new_code = code_at(&new_totp, reset_time);
    reset.confirm_totp(&new_code, reset_time).unwrap();
    reset.save(&fixture.path).unwrap();
    assert_no_temp_files(directory.path());

    let mut reloaded = VaultConfig::load(&fixture.path).unwrap();

    // Old password no longer unlocks.
    assert!(matches!(
        reloaded.unlock_with_time(PASSWORD, None, &new_code, reset_time),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));

    // The new password and newly enrolled authenticator unlock the same
    // master key.
    let unlocked = reloaded
        .unlock_with_time(NEW_PASSWORD, None, &new_code, reset_time)
        .unwrap();
    assert_eq!(
        unlocked.master_key().expose_secret(),
        master_before.as_slice()
    );

    // The old authenticator no longer works.
    let accepted: Vec<String> = [reset_time - 30, reset_time, reset_time + 30]
        .into_iter()
        .map(|time| code_at(&new_totp, time))
        .collect();
    let mut old_authenticator_code = code_at(&fixture.totp, reset_time);
    let mut probe_time = reset_time + 30;
    while accepted.contains(&old_authenticator_code) {
        old_authenticator_code = code_at(&fixture.totp, probe_time);
        probe_time += 30;
    }
    assert!(matches!(
        reloaded.unlock_with_time(NEW_PASSWORD, None, &old_authenticator_code, reset_time),
        Err(AuthError::InvalidTotpCode)
    ));

    // The old recovery code is invalid after the reset, the new one works.
    assert!(matches!(
        reloaded.recover_master_key(&fixture.recovery_code),
        Err(AuthError::InvalidRecoveryCode)
    ));
    let recovered = reloaded.recover_master_key(&new_recovery).unwrap();
    assert_eq!(recovered.expose_secret(), master_before.as_slice());
}

#[test]
fn corrupted_settings_are_rejected_or_fail_authentication() {
    let directory = TestDir::new("corrupt-config");
    let fixture = create_fixture(&directory, PASSWORD, None);
    let original_text = fs::read_to_string(&fixture.path).unwrap();
    let code = code_at(&fixture.totp, TIME);
    let temp_config_path = directory.path().join("modified-config.json");

    let write_json = |value: &serde_json::Value| {
        fs::write(
            &temp_config_path,
            serde_json::to_vec(value).expect("serialize JSON"),
        )
        .unwrap();
    };

    // Unsupported version.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    value["version"] = serde_json::json!(2);
    write_json(&value);
    assert!(matches!(
        VaultConfig::load(&temp_config_path),
        Err(AuthError::UnsupportedConfigVersion(2))
    ));

    // Invalid KDF parameters.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    value["kdf"]["memory_kib"] = serde_json::json!(0);
    write_json(&value);
    assert!(matches!(
        VaultConfig::load(&temp_config_path),
        Err(AuthError::CorruptConfig(_))
    ));

    // Invalid hex / wrong nonce length in a wrapped box.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    value["wrapped_master_key"]["nonce"] = serde_json::json!("00");
    write_json(&value);
    assert!(matches!(
        VaultConfig::load(&temp_config_path),
        Err(AuthError::CorruptConfig(_))
    ));

    // Wrong ciphertext length.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    value["totp"]["ciphertext"] = serde_json::json!("00112233");
    write_json(&value);
    assert!(matches!(
        VaultConfig::load(&temp_config_path),
        Err(AuthError::CorruptConfig(_))
    ));

    // Unknown extra field.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    value["unexpected"] = serde_json::json!(true);
    write_json(&value);
    assert!(matches!(
        VaultConfig::load(&temp_config_path),
        Err(AuthError::CorruptConfig(_))
    ));

    // Inconsistent TOTP flag and secret: disabled with a secret, enabled
    // without a secret.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    value["totp_enabled"] = serde_json::json!(false);
    write_json(&value);
    assert!(matches!(
        VaultConfig::load(&temp_config_path),
        Err(AuthError::CorruptConfig(_))
    ));
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    value["totp"] = serde_json::Value::Null;
    write_json(&value);
    assert!(matches!(
        VaultConfig::load(&temp_config_path),
        Err(AuthError::CorruptConfig(_))
    ));

    // Legacy settings without the new optional fields load with TOTP enabled
    // and a zero attempt counter, and still unlock.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("totp_enabled");
    object.remove("failed_attempts");
    object.remove("last_failed_at");
    write_json(&value);
    let mut legacy = VaultConfig::load(&temp_config_path).unwrap();
    assert!(legacy.totp_enabled());
    assert_eq!(legacy.failed_attempts(), 0);
    assert!(legacy.unlock_with_time(PASSWORD, None, &code, TIME).is_ok());

    // Structurally valid config with a flipped ciphertext byte fails
    // authentication at unlock time.
    let mut value: serde_json::Value = serde_json::from_str(&original_text).unwrap();
    let ciphertext = value["wrapped_master_key"]["ciphertext"]
        .as_str()
        .unwrap()
        .to_owned();
    let replacement = if ciphertext.starts_with('0') {
        '1'
    } else {
        '0'
    };
    let mut tampered = ciphertext;
    tampered.replace_range(..1, &replacement.to_string());
    value["wrapped_master_key"]["ciphertext"] = serde_json::json!(tampered);
    write_json(&value);
    let mut tampered_config = VaultConfig::load(&temp_config_path).unwrap();
    assert!(matches!(
        tampered_config.unlock_with_time(PASSWORD, None, &code, TIME),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));

    // Missing, non-regular and malformed UTF-8 files.
    assert!(matches!(
        VaultConfig::load(&directory.path().join("missing.json")),
        Err(AuthError::Io(_))
    ));
    assert!(matches!(
        VaultConfig::load(directory.path()),
        Err(AuthError::CorruptConfig(_))
    ));
    let invalid_utf8 = directory.path().join("invalid-utf8.json");
    fs::write(&invalid_utf8, [0xff, 0xfe, 0xfd]).unwrap();
    assert!(matches!(
        VaultConfig::load(&invalid_utf8),
        Err(AuthError::CorruptConfig(_))
    ));
    let empty = directory.path().join("empty.json");
    fs::write(&empty, b"").unwrap();
    assert!(matches!(
        VaultConfig::load(&empty),
        Err(AuthError::CorruptConfig(_))
    ));
    assert_no_temp_files(directory.path());
}

#[test]
fn setup_validates_password_strength_and_public_helpers() {
    assert!(matches!(
        VaultSetup::new(&[b'a'; MIN_PASSWORD_LEN - 1], cheap_params(), None),
        Err(AuthError::WeakPassword)
    ));
    // Password length is counted in characters for valid UTF-8, not bytes.
    assert!(matches!(
        VaultSetup::new("одиннадцать".as_bytes(), cheap_params(), None),
        Err(AuthError::WeakPassword)
    ));
    let cyrillic_password = "двенадцать12";
    assert_eq!(cyrillic_password.chars().count(), MIN_PASSWORD_LEN);
    assert!(VaultSetup::new(cyrillic_password.as_bytes(), cheap_params(), None).is_ok());

    let now = current_unix_time().unwrap();
    assert!(now > 1_600_000_000);

    // Basic public constructor sanity for the provisioning helper types.
    let setup = VaultSetup::new(&[b'a'; MIN_PASSWORD_LEN], cheap_params(), None).unwrap();
    let provisioning: &TotpProvisioning = setup.provisioning().expect("TOTP enabled");
    assert!(provisioning
        .otpauth_uri()
        .contains(provisioning.secret_base32()));
    assert!(provisioning.qr().width() > 21);
}

#[test]
fn totp_can_be_disabled_in_setup_and_toggled_on_an_existing_vault() {
    let directory = TestDir::new("optional-totp");

    // New vault with TOTP disabled: no secret is generated, no TOTP
    // confirmation is needed, and the settings save immediately.
    let setup = VaultSetup::new_with_totp(PASSWORD, cheap_params(), None, false).unwrap();
    assert!(setup.provisioning().is_none());
    assert!(setup.is_confirmed());
    let recovery_code = setup.recovery_code().grouped();
    let path = VaultConfig::path_in_dir(directory.path());
    setup.save(&path).unwrap();

    let mut config = VaultConfig::load(&path).unwrap();
    assert!(!config.totp_enabled());
    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(json["totp_enabled"], serde_json::json!(false));
    assert!(json["totp"].is_null());

    let master_key = config
        .unlock_with_time(PASSWORD, None, "", TIME)
        .unwrap()
        .into_master_key();
    assert!(matches!(
        config.unlock_with_time(b"wrong password!!", None, "", TIME),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));

    // Recovery still works while TOTP is disabled, and it resets the attempt
    // counter in memory.
    let mut recovery_probe = config.clone();
    let recovered = recovery_probe
        .recover_master_key_with_time(&recovery_code, TIME)
        .unwrap();
    assert_eq!(recovered.expose_secret(), master_key.expose_secret());

    // Enable TOTP on the existing vault: a fresh secret is generated and must
    // be confirmed before anything is saved.
    let enrollment = config.prepare_totp_enrollment(&master_key).unwrap();
    let new_secret = enrollment.provisioning().secret_base32().to_owned();
    let new_totp = totp_for_secret(&new_secret);
    assert!(!format!("{enrollment:?}").contains(&new_secret));
    assert!(matches!(
        enrollment.confirm("abcdef", TIME),
        Err(AuthError::InvalidTotpCode)
    ));
    assert!(matches!(
        enrollment.confirm(&code_outside_window(&new_totp, TIME), TIME),
        Err(AuthError::InvalidTotpCode)
    ));
    let enabled = enrollment.confirm(&code_at(&new_totp, TIME), TIME).unwrap();
    assert!(enabled.totp_enabled());
    assert!(matches!(
        enabled.prepare_totp_enrollment(&master_key),
        Err(AuthError::TotpAlreadyEnabled)
    ));
    enabled.save(&path).unwrap();

    let mut config = VaultConfig::load(&path).unwrap();
    assert!(config.totp_enabled());
    assert!(matches!(
        config.unlock_with_time(PASSWORD, None, "", TIME),
        Err(AuthError::InvalidTotpCode)
    ));
    let new_code = code_at(&new_totp, TIME);
    let unlocked = config
        .unlock_with_time(PASSWORD, None, &new_code, TIME)
        .unwrap();
    assert_eq!(
        unlocked.master_key().expose_secret(),
        master_key.expose_secret()
    );

    // Disabling TOTP requires a current authenticator code.
    assert!(matches!(
        config.disable_totp(&master_key, &code_outside_window(&new_totp, TIME), TIME),
        Err(AuthError::InvalidTotpCode)
    ));
    assert!(config.totp_enabled());
    let disabled = config.disable_totp(&master_key, &new_code, TIME).unwrap();
    assert!(!disabled.totp_enabled());
    assert!(matches!(
        disabled.disable_totp(&master_key, &new_code, TIME),
        Err(AuthError::TotpDisabled)
    ));
    disabled.save(&path).unwrap();
    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(json["totp_enabled"], serde_json::json!(false));
    assert!(json["totp"].is_null());

    let mut reloaded = VaultConfig::load(&path).unwrap();
    assert!(reloaded.unlock_with_time(PASSWORD, None, "", TIME).is_ok());
    // The recovery code is unchanged by disabling TOTP.
    assert!(reloaded
        .recover_master_key_with_time(&recovery_code, TIME)
        .is_ok());

    // Recovery reset can leave TOTP disabled: no QR/confirmation is required,
    // the new password works without a code, and the recovery code rotates.
    let reset = VaultSetup::reset_with_recovery_at(
        &mut reloaded,
        &recovery_code,
        NEW_PASSWORD,
        None,
        false,
        TIME,
    )
    .unwrap();
    assert!(reset.provisioning().is_none());
    assert!(reset.is_confirmed());
    let new_recovery_code = reset.recovery_code().grouped();
    assert_ne!(new_recovery_code, recovery_code);
    reset.save(&path).unwrap();

    let mut final_config = VaultConfig::load(&path).unwrap();
    assert!(!final_config.totp_enabled());
    assert!(final_config
        .unlock_with_time(NEW_PASSWORD, None, "", TIME)
        .is_ok());
    assert!(matches!(
        final_config.unlock_with_time(PASSWORD, None, "", TIME),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));
    assert!(matches!(
        final_config.recover_master_key_with_time(&recovery_code, TIME),
        Err(AuthError::InvalidRecoveryCode)
    ));
    let recovered = final_config
        .recover_master_key_with_time(&new_recovery_code, TIME)
        .unwrap();
    assert_eq!(recovered.expose_secret(), master_key.expose_secret());
    assert_no_temp_files(directory.path());
}

#[test]
fn failed_attempts_use_phone_style_delays_persist_and_share_recovery_counter() {
    let directory = TestDir::new("throttle");
    let mut fixture = create_fixture(&directory, PASSWORD, None);
    let code = code_at(&fixture.totp, TIME);
    let outside = code_outside_window(&fixture.totp, TIME);

    assert_eq!(attempt_delay_secs(0), 0);
    assert_eq!(attempt_delay_secs(FREE_FAILED_ATTEMPTS), 0);
    assert_eq!(attempt_delay_secs(5), 30);
    assert_eq!(attempt_delay_secs(6), 60);
    assert_eq!(attempt_delay_secs(7), 120);
    assert_eq!(attempt_delay_secs(8), 300);
    assert_eq!(attempt_delay_secs(9), 900);
    assert_eq!(attempt_delay_secs(10), 1_800);
    assert_eq!(attempt_delay_secs(11), 3_600);
    assert_eq!(attempt_delay_secs(u32::MAX), MAX_ATTEMPT_DELAY_SECS);

    // First four failures are free and accumulate across password and TOTP.
    for expected in 1..=4u32 {
        assert!(matches!(
            fixture
                .config
                .unlock_with_time(b"wrong password!!", None, &code, TIME),
            Err(AuthError::InvalidPasswordOrKeyfile)
        ));
        assert_eq!(fixture.config.failed_attempts(), expected);
        assert_eq!(fixture.config.retry_after_seconds(TIME), 0);
    }

    // Fifth failure (correct password, wrong TOTP) starts a 30-second delay.
    assert!(matches!(
        fixture
            .config
            .unlock_with_time(PASSWORD, None, &outside, TIME),
        Err(AuthError::InvalidTotpCode)
    ));
    assert_eq!(fixture.config.failed_attempts(), 5);
    assert_eq!(fixture.config.retry_after_seconds(TIME), 30);
    fixture
        .config
        .save_attempts_to_dir(directory.path())
        .unwrap();
    let config_text = fs::read_to_string(&fixture.path).unwrap();
    assert!(!config_text.contains("failed_attempts"));
    assert!(!config_text.contains("last_failed_at"));
    let state_path = directory.path().join(".vault-state.json");
    let state_text = fs::read_to_string(&state_path).unwrap();
    assert!(state_text.contains("\"failed_attempts\":5"));

    // The delay survives a restart; while it is active even correct
    // credentials are rejected before Argon2id runs.
    let mut locked = VaultConfig::load(&fixture.path).unwrap();
    locked.load_attempts_from_dir(directory.path()).unwrap();
    assert_eq!(locked.failed_attempts(), 5);
    assert_eq!(locked.retry_after_seconds(TIME), 30);
    assert!(matches!(
        locked.unlock_with_time(PASSWORD, None, &code, TIME),
        Err(AuthError::TooManyAttempts {
            retry_after_secs: 30
        })
    ));
    assert!(matches!(
        locked.unlock_with_time(PASSWORD, None, &code, TIME + 29),
        Err(AuthError::TooManyAttempts {
            retry_after_secs: 1
        })
    ));
    // Blocked calls do not increment the counter. Rolling the clock back
    // applies the full delay rather than a huge or zero duration.
    assert_eq!(locked.failed_attempts(), 5);
    assert_eq!(locked.retry_after_seconds(TIME - 10_000), 30);
    assert_eq!(locked.retry_after_seconds(0), 30);

    // After 30 seconds a wrong password becomes failure #6 with a 60 s delay.
    assert!(matches!(
        locked.unlock_with_time(b"wrong password!!", None, &code, TIME + 30),
        Err(AuthError::InvalidPasswordOrKeyfile)
    ));
    assert_eq!(locked.failed_attempts(), 6);
    assert_eq!(locked.retry_after_seconds(TIME + 30), 60);
    assert!(matches!(
        locked.unlock_with_time(PASSWORD, None, &code, TIME + 89),
        Err(AuthError::TooManyAttempts {
            retry_after_secs: 1
        })
    ));

    // Recovery shares the same lockout and is rejected without running.
    assert!(matches!(
        locked.recover_master_key_with_time(&fixture.recovery_code, TIME + 85),
        Err(AuthError::TooManyAttempts {
            retry_after_secs: 5
        })
    ));

    // Once the delay expires, a correct unlock resets the counter.
    let code_at_90 = code_at(&fixture.totp, TIME + 90);
    let unlocked = locked
        .unlock_with_time(PASSWORD, None, &code_at_90, TIME + 90)
        .unwrap();
    assert_eq!(unlocked.master_key().expose_secret().len(), 32);
    assert_eq!(locked.failed_attempts(), 0);
    assert_eq!(locked.retry_after_seconds(TIME + 90), 0);
    locked.save_attempts_to_dir(directory.path()).unwrap();
    let state_text = fs::read_to_string(&state_path).unwrap();
    assert!(state_text.contains("\"failed_attempts\":0"));

    // Five wrong recovery codes trigger the same schedule, and a reset is
    // blocked until the delay expires.
    let mut fresh = VaultConfig::load(&fixture.path).unwrap();
    fresh.load_attempts_from_dir(directory.path()).unwrap();
    assert_eq!(fresh.failed_attempts(), 0);
    for _ in 0..5 {
        assert!(matches!(
            fresh.recover_master_key_with_time("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF", TIME + 1_000),
            Err(AuthError::InvalidRecoveryCode)
        ));
    }
    assert_eq!(fresh.failed_attempts(), 5);
    assert_eq!(fresh.retry_after_seconds(TIME + 1_000), 30);
    assert!(matches!(
        VaultSetup::reset_with_recovery_at(
            &mut fresh,
            &fixture.recovery_code,
            NEW_PASSWORD,
            None,
            true,
            TIME + 1_010
        ),
        Err(AuthError::TooManyAttempts {
            retry_after_secs: 20
        })
    ));
    let reset = VaultSetup::reset_with_recovery_at(
        &mut fresh,
        &fixture.recovery_code,
        NEW_PASSWORD,
        None,
        true,
        TIME + 1_030,
    )
    .unwrap();
    assert_eq!(fresh.failed_attempts(), 0);
    assert_eq!(reset.config().failed_attempts(), 0);
    assert!(reset.provisioning().is_some());
}

#[test]
fn attempt_state_is_separate_best_effort_and_corruption_is_detected() {
    let directory = TestDir::new("attempt-state");
    let state_path = directory.path().join(VAULT_STATE_FILE);
    assert_eq!(state_path.file_name().unwrap(), ".vault-state.json");

    // Missing state file is a clean state.
    let clean = AttemptState::load_from_dir(directory.path()).unwrap();
    assert_eq!(clean, AttemptState::new());
    assert_eq!(clean.failed_attempts(), 0);
    assert_eq!(clean.retry_after_seconds(TIME), 0);

    // A real config records five failures in memory, then saves only the
    // runtime state to the separate state file.
    let fixture = create_fixture(&directory, PASSWORD, None);
    let mut config = fixture.config.clone();
    let code = code_at(&fixture.totp, TIME);
    for _ in 0..5 {
        assert!(matches!(
            config.unlock_with_time(b"wrong password!!", None, &code, TIME),
            Err(AuthError::InvalidPasswordOrKeyfile)
        ));
    }
    assert_eq!(config.failed_attempts(), 5);
    config.save_attempts_to_dir(directory.path()).unwrap();
    let loaded = AttemptState::load_from_dir(directory.path()).unwrap();
    assert_eq!(loaded.failed_attempts(), 5);
    assert_eq!(loaded.retry_after_seconds(TIME), 30);
    assert_eq!(loaded.retry_after_seconds(TIME - 1_000), 30);
    assert_eq!(loaded.retry_after_seconds(TIME + 10), 20);
    assert_eq!(loaded.retry_after_seconds(TIME + 30), 0);
    let state_text = fs::read_to_string(&state_path).unwrap();
    assert!(state_text.contains("failed_attempts"));
    assert!(state_text.contains("last_failed_at"));
    let config_text = fs::read_to_string(&fixture.path).unwrap();
    assert!(!config_text.contains("failed_attempts"));
    assert!(!config_text.contains("last_failed_at"));

    // A corrupt or oversized state file is reported, not silently trusted.
    fs::write(&state_path, b"not json").unwrap();
    assert!(matches!(
        AttemptState::load_from_dir(directory.path()),
        Err(AuthError::CorruptConfig(_))
    ));
    fs::write(&state_path, vec![b' '; 5000]).unwrap();
    assert!(matches!(
        AttemptState::load_from_dir(directory.path()),
        Err(AuthError::CorruptConfig(_))
    ));

    // Loading a corrupt state into a config leaves the in-memory counter
    // unchanged when the caller ignores the error (best-effort app behavior).
    let mut fallback = config.clone();
    assert!(fallback.load_attempts_from_dir(directory.path()).is_err());
    assert_eq!(fallback.failed_attempts(), 5);
    fallback.reset_attempts();
    assert_eq!(fallback.failed_attempts(), 0);

    // Missing file resets cleanly.
    fs::remove_file(&state_path).unwrap();
    assert_eq!(
        AttemptState::load_from_dir(directory.path()).unwrap(),
        AttemptState::new()
    );
}
