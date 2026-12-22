use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use totp_rs::Totp;

use super::password::{
    decode_hex_exact, derive_password_kek, derive_recovery_kek, encode_hex, open_sealed,
    random_array, seal_master_key, unwrap_master_key, validate_new_password, validate_sealed,
    Keyfile, RecoveryCode, SealedBox,
};
use super::totp::{build_totp, generate_totp_material, normalize_totp_code};
use super::{
    atomic_write, current_unix_time, AttemptState, AuthError, TotpProvisioning, UnlockedVault,
    AAD_TOTP_SECRET, AAD_WRAP_MASTER_PASSWORD, AAD_WRAP_MASTER_RECOVERY, CONFIG_VERSION,
    INFO_TOTP_KEY, MAX_CONFIG_FILE_BYTES, TOTP_SECRET_LEN, VAULT_CONFIG_FILE,
};
use crate::crypto::{KdfParams, MasterKey, KEY_LEN, SALT_LEN};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfData {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryData {
    salt: String,
    wrapped_master_key: SealedBox,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultConfigData {
    version: u32,
    kdf: KdfData,
    keyfile_enabled: bool,
    wrapped_master_key: SealedBox,
    recovery: RecoveryData,
    #[serde(default = "default_true")]
    totp_enabled: bool,
    #[serde(default)]
    totp: Option<SealedBox>,
}

impl VaultConfigData {
    fn validate(&self) -> Result<(), AuthError> {
        if self.version != CONFIG_VERSION {
            return Err(AuthError::UnsupportedConfigVersion(self.version));
        }
        KdfParams::new(
            self.kdf.memory_kib,
            self.kdf.iterations,
            self.kdf.parallelism,
        )
        .map_err(|_| AuthError::CorruptConfig("invalid Argon2id parameters"))?;
        decode_hex_exact::<SALT_LEN>(&self.kdf.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid Argon2id salt"))?;
        validate_sealed(
            &self.wrapped_master_key,
            KEY_LEN,
            "invalid wrapped master key",
        )?;
        decode_hex_exact::<SALT_LEN>(&self.recovery.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid recovery salt"))?;
        validate_sealed(
            &self.recovery.wrapped_master_key,
            KEY_LEN,
            "invalid recovery key wrap",
        )?;
        match (self.totp_enabled, &self.totp) {
            (true, Some(sealed)) => {
                validate_sealed(sealed, TOTP_SECRET_LEN, "invalid TOTP secret box")?;
            }
            (true, None) => {
                return Err(AuthError::CorruptConfig(
                    "TOTP is enabled but the secret is missing",
                ));
            }
            (false, Some(_)) => {
                return Err(AuthError::CorruptConfig(
                    "TOTP is disabled but a secret is still stored",
                ));
            }
            (false, None) => {}
        }
        Ok(())
    }
}

fn is_credential_failure(error: &AuthError) -> bool {
    matches!(
        error,
        AuthError::InvalidPasswordOrKeyfile
            | AuthError::InvalidTotpCode
            | AuthError::InvalidRecoveryCode
    )
}

/// Loaded vault settings. All secrets inside are encrypted ("wrapped").
/// Runtime failed-attempt state is kept separately in [`AttemptState`].
#[derive(Clone)]
pub struct VaultConfig {
    data: VaultConfigData,
    attempts: AttemptState,
}

impl VaultConfig {
    fn from_data(data: VaultConfigData) -> Result<Self, AuthError> {
        data.validate()?;
        Ok(Self {
            data,
            attempts: AttemptState::new(),
        })
    }

    /// Loads `.vault-state.json` from `directory` into this settings object.
    /// A missing state file resets the counter; a corrupt file is ignored by
    /// callers that treat throttling as best effort.
    ///
    /// # Errors
    ///
    /// Returns I/O or parse errors from the state file.
    pub fn load_attempts_from_dir(&mut self, directory: &Path) -> Result<(), AuthError> {
        self.attempts = AttemptState::load_from_dir(directory)?;
        Ok(())
    }

    /// Atomically saves the current attempt state to `.vault-state.json` in
    /// `directory` without touching `.vault-config.json`.
    ///
    /// # Errors
    ///
    /// Returns I/O, encoding or temporary-file errors.
    pub fn save_attempts_to_dir(&self, directory: &Path) -> Result<(), AuthError> {
        self.attempts.save_to_dir(directory)
    }

    /// Resets the in-memory failed-attempt counter.
    pub fn reset_attempts(&mut self) {
        self.attempts.reset();
    }

    /// Borrows the runtime attempt state.
    #[must_use]
    pub const fn attempts(&self) -> &AttemptState {
        &self.attempts
    }

    /// Full path of the vault settings file inside `directory`.
    #[must_use]
    pub fn path_in_dir(directory: &Path) -> PathBuf {
        directory.join(VAULT_CONFIG_FILE)
    }

    /// Returns `true` when a vault settings file exists in `directory`.
    #[must_use]
    pub fn exists_in_dir(directory: &Path) -> bool {
        Self::path_in_dir(directory).is_file()
    }

    /// Loads and structurally validates vault settings from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Io`] for read failures and
    /// [`AuthError::CorruptConfig`] / [`AuthError::UnsupportedConfigVersion`]
    /// for malformed or unsupported files.
    pub fn load(path: &Path) -> Result<Self, AuthError> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(AuthError::CorruptConfig(
                "vault settings path is not a regular file",
            ));
        }
        if metadata.len() > MAX_CONFIG_FILE_BYTES {
            return Err(AuthError::CorruptConfig("vault settings file is too large"));
        }

        let bytes = fs::read(path)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| AuthError::CorruptConfig("vault settings are not valid UTF-8"))?;
        let data: VaultConfigData = serde_json::from_str(text)
            .map_err(|_| AuthError::CorruptConfig("vault settings are not valid JSON"))?;
        Self::from_data(data)
    }

    /// Loads vault settings from `directory/.vault-config.json`.
    ///
    /// # Errors
    ///
    /// See [`VaultConfig::load`].
    pub fn load_from_dir(directory: &Path) -> Result<Self, AuthError> {
        Self::load(&Self::path_in_dir(directory))
    }

    /// Atomically writes the settings to `path`: a temporary file in the same
    /// directory is written, flushed and synced, then renamed over `path`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Io`], [`AuthError::ConfigEncodingFailed`] or
    /// [`AuthError::TempFileCreationFailed`].
    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        let serialized =
            serde_json::to_vec(&self.data).map_err(|_| AuthError::ConfigEncodingFailed)?;
        if serialized.len() as u64 > MAX_CONFIG_FILE_BYTES {
            return Err(AuthError::ConfigEncodingFailed);
        }
        atomic_write(path, &serialized, ".cryptosneaker-config-")
    }

    /// Saves the settings to `directory/.vault-config.json`.
    ///
    /// # Errors
    ///
    /// See [`VaultConfig::save`].
    pub fn save_to_dir(&self, directory: &Path) -> Result<(), AuthError> {
        self.save(&Self::path_in_dir(directory))
    }

    /// Settings format version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.data.version
    }

    /// Validated Argon2id parameters stored in the settings.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::CorruptConfig`] if the parameters are invalid.
    pub fn kdf_params(&self) -> Result<KdfParams, AuthError> {
        KdfParams::new(
            self.data.kdf.memory_kib,
            self.data.kdf.iterations,
            self.data.kdf.parallelism,
        )
        .map_err(|_| AuthError::CorruptConfig("invalid Argon2id parameters"))
    }

    /// Returns `true` when unlocking requires the 64-byte key file.
    #[must_use]
    pub fn keyfile_enabled(&self) -> bool {
        self.data.keyfile_enabled
    }

    fn password_salt(&self) -> Result<[u8; SALT_LEN], AuthError> {
        decode_hex_exact::<SALT_LEN>(&self.data.kdf.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid Argon2id salt"))
    }

    fn recovery_salt(&self) -> Result<[u8; SALT_LEN], AuthError> {
        decode_hex_exact::<SALT_LEN>(&self.data.recovery.salt)
            .map_err(|_| AuthError::CorruptConfig("invalid recovery salt"))
    }

    fn unwrap_master_with_password(
        &self,
        password: &[u8],
        keyfile: Option<&Keyfile>,
    ) -> Result<MasterKey, AuthError> {
        if self.data.keyfile_enabled && keyfile.is_none() {
            return Err(AuthError::KeyfileRequired);
        }

        let effective_keyfile = if self.data.keyfile_enabled {
            keyfile
        } else {
            None
        };
        let salt = self.password_salt()?;
        let params = self.kdf_params()?;
        let kek = derive_password_kek(password, &salt, params, effective_keyfile)?;

        match unwrap_master_key(
            &self.data.wrapped_master_key,
            &kek,
            AAD_WRAP_MASTER_PASSWORD,
        ) {
            Err(AuthError::AuthenticationFailed) => Err(AuthError::InvalidPasswordOrKeyfile),
            other => other,
        }
    }

    /// Returns `true` when unlocking requires a TOTP code.
    #[must_use]
    pub fn totp_enabled(&self) -> bool {
        self.data.totp_enabled
    }

    /// Number of consecutive failed unlock/recovery attempts recorded in the
    /// runtime attempt state.
    #[must_use]
    pub fn failed_attempts(&self) -> u32 {
        self.attempts.failed_attempts()
    }

    /// Seconds left until the next unlock or recovery attempt is allowed.
    ///
    /// The timer is derived from the attempt counter and last failure time.
    /// Moving the clock backwards never shortens it: while `unix_time` is
    /// earlier than the recorded failure time, the full current delay applies.
    #[must_use]
    pub fn retry_after_seconds(&self, unix_time: u64) -> u64 {
        self.attempts.retry_after_seconds(unix_time)
    }

    fn check_throttle(&self, unix_time: u64) -> Result<(), AuthError> {
        self.attempts.check_throttle(unix_time)
    }

    fn record_failure(&mut self, unix_time: u64) {
        self.attempts.record_failure(unix_time);
    }

    fn reset_failures(&mut self) {
        self.attempts.reset();
    }

    fn totp_for_master(&self, master_key: &MasterKey) -> Result<Totp, AuthError> {
        let Some(sealed) = self.data.totp.as_ref() else {
            return Err(AuthError::TotpDisabled);
        };
        let totp_key = master_key.derive_subkey(None, INFO_TOTP_KEY)?;
        let secret =
            open_sealed(sealed, &totp_key, AAD_TOTP_SECRET).map_err(|error| match error {
                AuthError::AuthenticationFailed => {
                    AuthError::CorruptConfig("TOTP secret failed authentication")
                }
                other => other,
            })?;
        build_totp(&secret[..])
    }

    fn attempt_master_key(
        &self,
        password: &[u8],
        keyfile: Option<&Keyfile>,
        totp_code: &str,
        unix_time: u64,
    ) -> Result<MasterKey, AuthError> {
        let master_key = self.unwrap_master_with_password(password, keyfile)?;
        if self.data.totp_enabled {
            let totp = self.totp_for_master(&master_key)?;
            let normalized = normalize_totp_code(totp_code).ok_or(AuthError::InvalidTotpCode)?;
            if totp.check(&normalized, unix_time).is_none() {
                return Err(AuthError::InvalidTotpCode);
            }
        }
        Ok(master_key)
    }

    fn finish_attempt(
        &mut self,
        outcome: Result<MasterKey, AuthError>,
        unix_time: u64,
    ) -> Result<MasterKey, AuthError> {
        match outcome {
            Ok(master_key) => {
                self.reset_failures();
                Ok(master_key)
            }
            Err(error) if is_credential_failure(&error) => {
                self.record_failure(unix_time);
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Unlocks the vault with the master password, optional key file and, when
    /// TOTP is enabled, a TOTP code checked against the current system time.
    ///
    /// Failed credential attempts are counted in memory. Call
    /// [`VaultConfig::save`] afterwards to persist the attempt counter.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::KeyfileRequired`],
    /// [`AuthError::InvalidPasswordOrKeyfile`], [`AuthError::InvalidTotpCode`],
    /// [`AuthError::TooManyAttempts`], [`AuthError::ClockBeforeUnixEpoch`] or
    /// configuration errors.
    pub fn unlock(
        &mut self,
        password: &[u8],
        keyfile: Option<&Keyfile>,
        totp_code: &str,
    ) -> Result<UnlockedVault, AuthError> {
        let now = current_unix_time()?;
        self.unlock_with_time(password, keyfile, totp_code, now)
    }

    /// Like [`VaultConfig::unlock`], but verifies the TOTP code and the retry
    /// timer against the supplied Unix timestamp in seconds.
    ///
    /// The password is tried exactly once, as typed. A single call records at
    /// most one failed attempt.
    ///
    /// # Errors
    ///
    /// See [`VaultConfig::unlock`].
    pub fn unlock_with_time(
        &mut self,
        password: &[u8],
        keyfile: Option<&Keyfile>,
        totp_code: &str,
        unix_time: u64,
    ) -> Result<UnlockedVault, AuthError> {
        self.check_throttle(unix_time)?;
        let outcome = self.attempt_master_key(password, keyfile, totp_code, unix_time);
        let master_key = self.finish_attempt(outcome, unix_time)?;
        Ok(UnlockedVault::new(master_key))
    }

    /// Recovers the master key using a 24-character recovery code, bypassing
    /// the password, key file and TOTP.
    ///
    /// Failed recovery attempts share the persistent attempt counter.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidRecoveryCode`] for a malformed or incorrect
    /// code, [`AuthError::TooManyAttempts`] while the retry timer is active, or
    /// configuration errors.
    pub fn recover_master_key(&mut self, recovery_code: &str) -> Result<MasterKey, AuthError> {
        let now = current_unix_time()?;
        self.recover_master_key_with_time(recovery_code, now)
    }

    /// Like [`VaultConfig::recover_master_key`], with an explicit timestamp
    /// for deterministic tests.
    ///
    /// # Errors
    ///
    /// See [`VaultConfig::recover_master_key`].
    pub fn recover_master_key_with_time(
        &mut self,
        recovery_code: &str,
        unix_time: u64,
    ) -> Result<MasterKey, AuthError> {
        self.check_throttle(unix_time)?;
        let outcome = (|| -> Result<MasterKey, AuthError> {
            let code = RecoveryCode::parse(recovery_code)?;
            let salt = self.recovery_salt()?;
            let kek = derive_recovery_kek(code.as_str(), &salt)?;

            match unwrap_master_key(
                &self.data.recovery.wrapped_master_key,
                &kek,
                AAD_WRAP_MASTER_RECOVERY,
            ) {
                Err(AuthError::AuthenticationFailed) => Err(AuthError::InvalidRecoveryCode),
                other => other,
            }
        })();
        self.finish_attempt(outcome, unix_time)
    }

    /// Returns a new settings object with TOTP disabled and its sealed secret
    /// removed. `master_key` must be the unlocked master key of this vault; the
    /// current TOTP code is verified before TOTP is turned off.
    ///
    /// The caller is responsible for saving the returned settings.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::TotpDisabled`] when TOTP is already off,
    /// [`AuthError::InvalidTotpCode`] for a wrong code, or configuration/crypto
    /// errors.
    pub fn disable_totp(
        &self,
        master_key: &MasterKey,
        totp_code: &str,
        unix_time: u64,
    ) -> Result<Self, AuthError> {
        if !self.data.totp_enabled {
            return Err(AuthError::TotpDisabled);
        }
        let totp = self.totp_for_master(master_key)?;
        let normalized = normalize_totp_code(totp_code).ok_or(AuthError::InvalidTotpCode)?;
        if totp.check(&normalized, unix_time).is_none() {
            return Err(AuthError::InvalidTotpCode);
        }
        let mut data = self.data.clone();
        data.totp_enabled = false;
        data.totp = None;
        Self::from_data(data)
    }

    /// Starts enrolling a new TOTP secret for a vault where TOTP is currently
    /// disabled. The returned [`TotpEnrollment`] must be confirmed with the
    /// first code before its settings may be saved.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::TotpAlreadyEnabled`] when TOTP is already enabled,
    /// or crypto/configuration errors.
    pub fn prepare_totp_enrollment(
        &self,
        master_key: &MasterKey,
    ) -> Result<TotpEnrollment, AuthError> {
        if self.data.totp_enabled {
            return Err(AuthError::TotpAlreadyEnabled);
        }
        let (totp, sealed, provisioning) = generate_totp_material(master_key)?;
        let mut data = self.data.clone();
        data.totp_enabled = true;
        data.totp = Some(sealed);
        let config = Self::from_data(data)?;
        Ok(TotpEnrollment {
            config,
            totp,
            provisioning,
        })
    }

    /// Changes the master password (and optionally the key file) without
    /// touching encrypted files, TOTP enrollment or the existing recovery
    /// code. A fresh Argon2id salt is generated.
    ///
    /// The current credentials must be supplied; this method does not verify
    /// a TOTP code.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::WeakPassword`],
    /// [`AuthError::InvalidPasswordOrKeyfile`], [`AuthError::KeyfileRequired`]
    /// or configuration/crypto errors.
    pub fn change_password(
        &self,
        current_password: &[u8],
        current_keyfile: Option<&Keyfile>,
        new_password: &[u8],
        new_keyfile: Option<&Keyfile>,
    ) -> Result<Self, AuthError> {
        validate_new_password(new_password)?;
        let master_key = self.unwrap_master_with_password(current_password, current_keyfile)?;
        let params = self.kdf_params()?;
        let new_salt = random_array::<SALT_LEN>()?;
        let kek = derive_password_kek(new_password, &new_salt, params, new_keyfile)?;
        let wrapped_master_key = seal_master_key(&kek, &master_key, AAD_WRAP_MASTER_PASSWORD)?;

        let mut data = self.data.clone();
        data.kdf = KdfData {
            memory_kib: params.memory_kib(),
            iterations: params.iterations(),
            parallelism: params.parallelism(),
            salt: encode_hex(&new_salt),
        };
        data.keyfile_enabled = new_keyfile.is_some();
        data.wrapped_master_key = wrapped_master_key;
        Self::from_data(data)
    }
}

impl fmt::Debug for VaultConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultConfig")
            .field("version", &self.data.version)
            .field("keyfile_enabled", &self.data.keyfile_enabled)
            .finish_non_exhaustive()
    }
}

fn build_setup_from_master(
    master_key: MasterKey,
    password: &[u8],
    keyfile: Option<&Keyfile>,
    params: KdfParams,
    kdf_salt: [u8; SALT_LEN],
    totp_enabled: bool,
) -> Result<VaultSetup, AuthError> {
    validate_new_password(password)?;

    let kek = derive_password_kek(password, &kdf_salt, params, keyfile)?;
    let wrapped_master_key = seal_master_key(&kek, &master_key, AAD_WRAP_MASTER_PASSWORD)?;

    let recovery_code = RecoveryCode::generate()?;
    let recovery_salt = random_array::<SALT_LEN>()?;
    let recovery_kek = derive_recovery_kek(recovery_code.as_str(), &recovery_salt)?;
    let wrapped_recovery = seal_master_key(&recovery_kek, &master_key, AAD_WRAP_MASTER_RECOVERY)?;

    let (totp, totp_sealed, provisioning) = if totp_enabled {
        let (totp, sealed, provisioning) = generate_totp_material(&master_key)?;
        (Some(totp), Some(sealed), Some(provisioning))
    } else {
        (None, None, None)
    };

    let data = VaultConfigData {
        version: CONFIG_VERSION,
        kdf: KdfData {
            memory_kib: params.memory_kib(),
            iterations: params.iterations(),
            parallelism: params.parallelism(),
            salt: encode_hex(&kdf_salt),
        },
        keyfile_enabled: keyfile.is_some(),
        wrapped_master_key,
        recovery: RecoveryData {
            salt: encode_hex(&recovery_salt),
            wrapped_master_key: wrapped_recovery,
        },
        totp_enabled,
        totp: totp_sealed,
    };
    let config = VaultConfig::from_data(data)?;

    Ok(VaultSetup {
        config,
        totp,
        provisioning,
        recovery_code,
        confirmed: !totp_enabled,
    })
}

/// An in-progress vault setup. It holds the TOTP secret and recovery code in
/// memory until the user confirms the first TOTP code and the settings are
/// saved. The master key is dropped (and wiped) as soon as the setup is
/// prepared, because confirmation only needs the freshly generated TOTP
/// enrollment.
pub struct VaultSetup {
    config: VaultConfig,
    totp: Option<Totp>,
    provisioning: Option<TotpProvisioning>,
    recovery_code: RecoveryCode,
    confirmed: bool,
}

impl VaultSetup {
    /// Starts a new vault with TOTP enabled: generates a random master key,
    /// wraps it under the password (+ optional key file) and under a new
    /// recovery code, and creates a fresh TOTP secret. The Argon2id salt is
    /// generated from the OS CSPRNG.
    ///
    /// The settings are not written to disk until [`VaultSetup::confirm_totp`]
    /// succeeds and [`VaultSetup::save`] is called.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::WeakPassword`] or crypto/configuration errors.
    pub fn new(
        password: &[u8],
        params: KdfParams,
        keyfile: Option<&Keyfile>,
    ) -> Result<Self, AuthError> {
        Self::new_with_totp(password, params, keyfile, true)
    }

    /// Like [`VaultSetup::new`], but TOTP two-factor authentication can be
    /// disabled for the new vault. When `totp_enabled` is `false`, no TOTP
    /// secret is generated and no TOTP confirmation is required before saving.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::WeakPassword`] or crypto/configuration errors.
    pub fn new_with_totp(
        password: &[u8],
        params: KdfParams,
        keyfile: Option<&Keyfile>,
        totp_enabled: bool,
    ) -> Result<Self, AuthError> {
        validate_new_password(password)?;

        let kdf_salt = random_array::<SALT_LEN>()?;
        let master_key = MasterKey::generate()?;
        build_setup_from_master(
            master_key,
            password,
            keyfile,
            params,
            kdf_salt,
            totp_enabled,
        )
    }

    /// Verifies a TOTP code against a supplied Unix timestamp, marking the
    /// setup as confirmed on success. When TOTP is disabled the setup is
    /// already confirmed and this method returns `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidTotpCode`] for a malformed or wrong code.
    pub fn confirm_totp(&mut self, code: &str, unix_time: u64) -> Result<(), AuthError> {
        let Some(totp) = &self.totp else {
            self.confirmed = true;
            return Ok(());
        };
        let normalized = normalize_totp_code(code).ok_or(AuthError::InvalidTotpCode)?;
        if totp.check(&normalized, unix_time).is_some() {
            self.confirmed = true;
            Ok(())
        } else {
            Err(AuthError::InvalidTotpCode)
        }
    }

    /// Verifies a TOTP code against the current system time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidTotpCode`] or
    /// [`AuthError::ClockBeforeUnixEpoch`].
    pub fn confirm_totp_now(&mut self, code: &str) -> Result<(), AuthError> {
        self.confirm_totp(code, current_unix_time()?)
    }

    /// Returns `true` once a TOTP code has been confirmed.
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// The generated settings (not yet saved unless [`VaultSetup::save`] was
    /// called).
    #[must_use]
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// TOTP enrollment data to show in the setup wizard, or `None` when TOTP
    /// is disabled for this setup.
    #[must_use]
    pub fn provisioning(&self) -> Option<&TotpProvisioning> {
        self.provisioning.as_ref()
    }

    /// The new 24-character recovery code to show once to the user.
    #[must_use]
    pub fn recovery_code(&self) -> &RecoveryCode {
        &self.recovery_code
    }

    /// Saves the settings after the first TOTP code has been confirmed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SetupNotConfirmed`] if no code was confirmed, or
    /// errors from [`VaultConfig::save`].
    pub fn save(self, path: &Path) -> Result<(), AuthError> {
        if !self.confirmed {
            return Err(AuthError::SetupNotConfirmed);
        }
        self.config.save(path)
    }

    /// Saves the settings into `directory/.vault-config.json` after TOTP
    /// confirmation.
    ///
    /// # Errors
    ///
    /// See [`VaultSetup::save`].
    pub fn save_to_dir(self, directory: &Path) -> Result<(), AuthError> {
        if !self.confirmed {
            return Err(AuthError::SetupNotConfirmed);
        }
        self.config.save_to_dir(directory)
    }

    /// Starts a recovery reset: the recovery code unwraps the existing master
    /// key, then a new password wrap, a new recovery code and, when
    /// `totp_enabled` is `true`, a new TOTP secret are generated. Existing
    /// `.vault` files stay readable because the master key itself does not
    /// change.
    ///
    /// The returned setup must be confirmed with the new TOTP code (when
    /// enabled) and saved over the old settings. Until then the old settings
    /// remain in force. Failed recovery attempts share the persistent unlock
    /// attempt counter in `config`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::WeakPassword`],
    /// [`AuthError::InvalidRecoveryCode`], [`AuthError::TooManyAttempts`] or
    /// configuration/crypto errors.
    pub fn reset_with_recovery(
        config: &mut VaultConfig,
        recovery_code: &str,
        new_password: &[u8],
        new_keyfile: Option<&Keyfile>,
        totp_enabled: bool,
    ) -> Result<Self, AuthError> {
        let now = current_unix_time()?;
        Self::reset_with_recovery_at(
            config,
            recovery_code,
            new_password,
            new_keyfile,
            totp_enabled,
            now,
        )
    }

    /// Deterministic variant of [`VaultSetup::reset_with_recovery`].
    ///
    /// # Errors
    ///
    /// See [`VaultSetup::reset_with_recovery`].
    pub fn reset_with_recovery_at(
        config: &mut VaultConfig,
        recovery_code: &str,
        new_password: &[u8],
        new_keyfile: Option<&Keyfile>,
        totp_enabled: bool,
        unix_time: u64,
    ) -> Result<Self, AuthError> {
        validate_new_password(new_password)?;
        let master_key = config.recover_master_key_with_time(recovery_code, unix_time)?;
        let params = config.kdf_params()?;
        let kdf_salt = random_array::<SALT_LEN>()?;
        build_setup_from_master(
            master_key,
            new_password,
            new_keyfile,
            params,
            kdf_salt,
            totp_enabled,
        )
    }
}

/// Pending enrollment of a new TOTP secret for an unlocked vault where TOTP
/// is currently disabled. Use [`TotpEnrollment::confirm`] and save the returned
/// [`VaultConfig`].
pub struct TotpEnrollment {
    config: VaultConfig,
    totp: Totp,
    provisioning: TotpProvisioning,
}

impl TotpEnrollment {
    /// Enrollment data (QR code, manual secret, `otpauth://` URI) to display.
    #[must_use]
    pub fn provisioning(&self) -> &TotpProvisioning {
        &self.provisioning
    }

    /// Returns the settings that will be valid once the enrollment is
    /// confirmed. Do not save these before calling [`TotpEnrollment::confirm`].
    #[must_use]
    pub fn pending_config(&self) -> &VaultConfig {
        &self.config
    }

    /// Verifies the first TOTP code and returns the new settings with TOTP
    /// enabled. A wrong code leaves the enrollment usable for another try.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidTotpCode`] for a malformed or wrong code.
    pub fn confirm(&self, code: &str, unix_time: u64) -> Result<VaultConfig, AuthError> {
        let normalized = normalize_totp_code(code).ok_or(AuthError::InvalidTotpCode)?;
        if self.totp.check(&normalized, unix_time).is_none() {
            return Err(AuthError::InvalidTotpCode);
        }
        Ok(self.config.clone())
    }

    /// Verifies the first TOTP code against the current system time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidTotpCode`] or
    /// [`AuthError::ClockBeforeUnixEpoch`].
    pub fn confirm_now(&self, code: &str) -> Result<VaultConfig, AuthError> {
        self.confirm(code, current_unix_time()?)
    }
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpEnrollment")
            .field("config", &self.config)
            .field("provisioning", &self.provisioning)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for VaultSetup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultSetup")
            .field("confirmed", &self.confirmed)
            .field("config", &self.config)
            .field("provisioning", &self.provisioning)
            .field("recovery_code", &self.recovery_code)
            .finish_non_exhaustive()
    }
}
