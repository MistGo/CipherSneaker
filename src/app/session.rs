use super::*;

impl CipherSneakerApp {
    /// Called once before every UI pass to process background events and
    /// auto-lock rules.
    pub fn tick(&mut self) {
        if self
            .daily
            .dirty
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(1))
        {
            self.save_daily();
        }
        if let Some(deadline) = self.clipboard_clear_deadline {
            if Instant::now() >= deadline
                || self.copied_sequence != win_security::clipboard_sequence()
            {
                self.clear_private();
            }
        }

        let mut events = Vec::new();
        if let Some(monitor) = &self.monitor {
            loop {
                match monitor.try_recv() {
                    Ok(event) => events.push(event),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                }
            }
        }
        for event in events {
            self.handle_security_event(event);
        }
        if let Some(monitor) = &self.monitor {
            self.security = monitor.snapshot();
        }
        if self.security.screenshot_alert().is_some() {
            if let Some(viewer) = &mut self.viewer {
                viewer.hidden = true;
            }
        }
        let viewer_expired = self.viewer.as_ref().is_some_and(|viewer| {
            viewer
                .expires_at
                .is_some_and(|expires_at| unix_timestamp_now().is_ok_and(|now| now >= expires_at))
        });
        if viewer_expired {
            self.viewer = None;
            self.clear_private();
            self.status_message = Some("The open file expired and was closed.".to_owned());
            self.refresh_entries();
        }

        if self.backups.open || (self.master_key.is_some() && self.screen == Screen::Explorer) {
            self.doctor.refresh_space(&self.vault_dir);
            if let Some(hwnd) = self.hwnd {
                if win_security::is_window_minimized(hwnd) {
                    self.lock_now(Some("Locked because the window was minimized".to_owned()));
                    return;
                }
            }
            if let Ok(idle) = win_security::idle_duration() {
                if idle >= AUTO_LOCK_IDLE {
                    self.lock_now(Some(
                        "Locked automatically after five minutes without input".to_owned(),
                    ));
                    return;
                }
            }
            if self.last_refresh.elapsed() >= Duration::from_secs(3)
                && self.mount.is_none()
                && self.job.is_none()
                && !self.backups.open
                && !self.doctor.open
            {
                self.last_refresh = Instant::now();
                self.refresh_entries();
            }
        }
    }

    fn handle_security_event(&mut self, event: SecurityEvent) {
        match event {
            SecurityEvent::CaptureAppsChanged(_) => {}
            SecurityEvent::ScreenshotDetected { .. } => {
                if let Some(viewer) = &mut self.viewer {
                    viewer.hidden = true;
                }
                self.status_message = Some("Screenshot attempt detected.".to_owned());
            }
            SecurityEvent::MonitorError(message) => {
                self.monitor_error = Some(message);
            }
        }
    }

    /// Re-reads the list of valid `.vault` files using header-only reads.
    pub fn refresh_entries(&mut self) {
        if self.doctor.open || self.mount.is_some() {
            return;
        }
        let Some(key) = &self.master_key else {
            self.entries.clear();
            return;
        };

        let mut entries = Vec::new();
        self.read_errors = 0;
        if let Ok(directory) = fs::read_dir(&self.vault_dir) {
            for entry in directory {
                let Ok(entry) = entry else {
                    self.read_errors += 1;
                    continue;
                };
                let path = entry.path();
                if !crate::vault_format::has_vault_extension(&path) {
                    continue;
                }
                if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    self.read_errors += 1;
                    continue;
                }
                if let Ok(metadata) = read_metadata_from_file(key, &path) {
                    entries.push(VaultEntry {
                        disk_path: path,
                        metadata,
                    });
                } else {
                    self.read_errors += 1;
                }
            }
        } else {
            self.read_errors += 1;
        }
        entries.sort_by(|left, right| {
            left.metadata
                .relative_path_str()
                .to_ascii_lowercase()
                .cmp(&right.metadata.relative_path_str().to_ascii_lowercase())
                .then_with(|| {
                    left.metadata
                        .relative_path_str()
                        .cmp(right.metadata.relative_path_str())
                })
        });
        let (removed, purge_errors) = purge_expired_entries(&mut entries, self.daily.read_only());
        self.entries = entries;
        if removed > 0 {
            let mut message = format!("Removed {removed} expired container(s).");
            if !purge_errors.is_empty() {
                message.push_str(&format!(" Errors: {}", purge_errors.join("; ")));
            }
            self.status_message = Some(message);
        }
        if let Some(selected) = self.selected_entry {
            if selected >= self.entries.len() {
                self.selected_entry = None;
            }
        }
    }

    /// Mounts or unmounts the Work Session drive through native WinFsp.
    pub fn toggle_mount(&mut self) {
        self.range_cache.clear();
        if let Some(mut mounted) = self.mount.take() {
            match mounted.try_unmount() {
                Ok(()) => {
                    self.status_message =
                        Some("Drive unmounted. Pending changes were saved.".to_owned());
                }
                Err(error) => {
                    self.mount = Some(mounted);
                    self.lock_now(Some(format!("Unmount failed: {error}")));
                    return;
                }
            }
            self.refresh_entries();
            return;
        }

        let Some(key) = self.master_key.clone() else {
            return;
        };
        let Some(lock) = self.session_lock.clone() else {
            self.status_message = Some("Unlock the writable vault first.".into());
            return;
        };
        match MountedVault::mount_locked(key, &self.vault_dir, lock, self.daily.read_only()) {
            Ok(mounted) => {
                let info = mounted.info().clone();
                self.status_message = Some(format!(
                    "Mounted at {} using {}. External programs on this drive are not protected from screenshots.",
                    info.drive_path, info.engine
                ));
                self.mount = Some(mounted);
            }
            Err(error) => {
                self.status_message = Some(format!("Mount failed: {error}"));
            }
        }
    }

    pub(crate) fn finish_pending_save(&mut self) {
        self.flush_pending = false;
        if let Some(mut mounted) = self.mount.take() {
            if let Err(error) = mounted.try_unmount() {
                self.lock_reason = Some(format!("Write failed: {error}"));
                self.mount = Some(mounted);
            } else {
                self.lock_reason = Some("Pending changes saved. Vault locked.".into());
            }
        }
    }

    pub(crate) fn panic_lock(&mut self) {
        if let Some(mounted) = self.mount.take() {
            mounted.force_unmount();
        }
        self.flush_pending = false;
        self.lock_now(Some(
            "Panic Lock. Pending writes may have been discarded.".into(),
        ));
    }

    /// Stop the driver and hide private UI before the final flush.
    pub fn lock_now(&mut self, reason: Option<String>) {
        let reason = if self.job.take().is_some_and(|mut job| !job.stop()) {
            Some("Locked. Background cleanup failed. Check the export destination for partial plaintext.".to_owned())
        } else {
            reason
        };
        self.range_cache.clear();
        self.save_daily();
        let reason = if self.daily.dirty.is_some() {
            Some("Could not save pending notes or favorites before locking.".into())
        } else {
            reason
        };
        self.recovery = Default::default();
        self.daily = Default::default();
        self.backups = Default::default();
        self.doctor = Default::default();
        self.scan_only = false;
        self.clear_private();
        // There is nothing to lock before the first vault has been created:
        // wipe the in-progress setup and stay on the setup screen.
        if self.config.is_none() && self.master_key.is_none() && self.mount.is_none() {
            self.viewer = None;
            self.editor = None;
            self.lock.clear_credentials();
            self.totp_settings.clear();
            self.setup.reset();
            self.screen = Screen::Setup;
            return;
        }
        if let Some(mounted) = self.mount.as_mut() {
            mounted.stop_io();
            self.flush_pending = true;
        }
        self.viewer = None;
        self.editor = None;
        self.entries.clear();
        self.selected_entry = None;
        self.pending_delete = None;
        self.pending_source_delete = None;
        self.lock.clear_credentials();
        self.totp_settings.clear();
        self.setup.reset();
        self.master_key = None;
        self.session_lock = None;
        self.lock_reason = reason;
        if let Some(monitor) = &self.monitor {
            monitor.acknowledge_screenshot();
        }
        if self.config.is_none() && VaultConfig::exists_in_dir(&self.vault_dir) {
            self.config = load_config_with_attempts(&self.vault_dir).ok();
        }
        self.screen = Screen::Lock;
    }

    /// Generates a fresh key file and writes it to the selected path.
    pub fn setup_create_keyfile(&mut self, path: PathBuf) {
        match Keyfile::generate().and_then(|keyfile| {
            keyfile.write_new_file(&path)?;
            Ok(keyfile)
        }) {
            Ok(keyfile) => {
                self.setup.keyfile = Some(keyfile);
                self.setup.keyfile_path = Some(path);
                self.setup.error = None;
                self.setup.message =
                    Some("Key file written. Keep it on a separate drive.".to_owned());
            }
            Err(error) => self.setup.error = Some(format!("Could not write key file: {error}")),
        }
    }

    /// Creates the pending setup (master key wraps, TOTP secret, recovery code)
    /// and advances the wizard to the TOTP step.
    pub fn setup_generate(&mut self) {
        self.setup.error = None;
        if let Err(message) =
            validate_new_password_input(&self.setup.password, &self.setup.confirm_password)
        {
            self.setup.error = Some(message.to_owned());
            return;
        }
        if self.setup.use_keyfile && self.setup.keyfile.is_none() {
            self.setup.error = Some("Choose a location for master.key first.".to_owned());
            return;
        }
        let keyfile = if self.setup.use_keyfile {
            self.setup.keyfile.as_ref()
        } else {
            None
        };
        match VaultSetup::new_with_totp(
            self.setup.password.as_bytes(),
            KdfParams::default(),
            keyfile,
            self.setup.totp_enabled,
        ) {
            Ok(setup) => {
                self.setup.pending_setup = Some(setup);
                self.setup.totp_code.zeroize();
                self.setup.recovery_reveal_until = None;
                self.setup.recovery_saved = false;
                self.setup.recovery_notice = None;
                self.setup.message = None;
                self.setup.step = SetupStep::Totp;
            }
            Err(error) => {
                self.setup.error = Some(match error {
                    AuthError::WeakPassword => {
                        "The master password must have at least 12 characters.".to_owned()
                    }
                    other => other.to_string(),
                });
            }
        }
    }

    /// Confirms the first TOTP code and saves the vault settings.
    pub fn setup_confirm(&mut self) {
        if !self.setup.recovery_saved {
            self.setup.error =
                Some("Confirm that you saved the recovery code before continuing.".to_owned());
            return;
        }
        let Some(mut setup) = self.setup.pending_setup.take() else {
            return;
        };
        if let Err(error) = setup.confirm_totp_now(&self.setup.totp_code) {
            self.setup.error = Some(format!("TOTP confirmation failed: {error}"));
            self.setup.pending_setup = Some(setup);
            return;
        }
        match setup.save_to_dir(&self.vault_dir) {
            Ok(()) => match load_config_with_attempts(&self.vault_dir) {
                Ok(mut config) => {
                    let totp_enabled = config.totp_enabled();
                    config.reset_attempts();
                    let _ = config.save_attempts_to_dir(&self.vault_dir);
                    self.config = Some(config);
                    self.setup.reset();
                    self.screen = Screen::Lock;
                    self.lock.error = None;
                    self.lock.notice = Some(if totp_enabled {
                        "Vault created. Unlock with your password and authenticator.".to_owned()
                    } else {
                        "Vault created with TOTP disabled. Unlock with your password.".to_owned()
                    });
                }
                Err(error) => {
                    self.setup.error =
                        Some(format!("Vault saved but could not be reloaded: {error}"));
                }
            },
            Err(error) => {
                self.setup.error = Some(format!("Could not save vault settings: {error}"));
            }
        }
    }

    /// Unlocks the vault from the lock screen. The password is tried once,
    /// exactly as typed; leading or trailing whitespace is never stripped.
    pub fn unlock(&mut self) {
        self.lock.error = None;
        self.lock.password_hint = None;
        let whitespace_present = has_outer_whitespace(&self.lock.password);

        let outcome = {
            let Some(config) = self.config.as_mut() else {
                self.lock.error = Some("Vault settings are not loaded.".to_owned());
                return;
            };
            config.unlock(
                self.lock.password.as_bytes(),
                self.lock.keyfile.as_ref(),
                &self.lock.totp_code,
            )
        };
        // Attempt state lives in its own .vault-state.json file, separate from
        // the cryptographic settings, so the backoff survives restarts without
        // rewriting .vault-config.json.
        let persist_error = self
            .config
            .as_ref()
            .and_then(|config| config.save_attempts_to_dir(&self.vault_dir).err());

        match outcome {
            Ok(unlocked) => {
                self.master_key = Some(Arc::new(unlocked.into_master_key()));
                self.lock.clear_credentials();
                self.lock.error = None;
                self.lock.password_hint = None;
                self.lock.notice = None;
                self.lock_reason = None;
                self.totp_settings.clear();
                self.screen = Screen::Explorer;
                self.last_refresh = Instant::now();
                if self.scan_only {
                    self.doctor.open = true;
                    self.doctor.isolated = true;
                    return;
                }
                let recovery = (|| -> Result<_, crate::mount::MountError> {
                    self.session_lock =
                        Some(Arc::new(crate::mount::VaultLock::acquire(&self.vault_dir)?));
                    if self.daily.read_only() {
                        if crate::storage::transactions::pending(&self.vault_dir)? {
                            return Err(crate::mount::MountError::InvalidOptions);
                        }
                        return Ok(None);
                    }
                    crate::storage::transactions::recover(
                        &self.vault_dir,
                        self.master_key.as_deref().expect("unlocked"),
                    )
                })();
                let mut status = match recovery {
                    Ok(info) => info
                        .unwrap_or("Vault unlocked. Drop files here to encrypt them.")
                        .to_owned(),
                    Err(error) => {
                        self.lock_now(Some(format!("Vault unavailable: {error}. Use Vault Doctor for read-only inspection.")));
                        return;
                    }
                };
                self.refresh_entries();
                if let Some(error) = persist_error {
                    status.push_str(&format!(
                        " Warning: the attempt counter could not be saved: {error}"
                    ));
                }
                self.status_message = Some(status);
                self.load_daily();
                self.scan_recovery(false);
                if !self.recovery.open && self.daily.mode != daily::Mode::Internal {
                    self.toggle_mount();
                }
            }
            Err(error) => {
                let throttled = matches!(error, AuthError::TooManyAttempts { .. });
                let mut message = match error {
                    AuthError::KeyfileRequired => {
                        "Select the master.key file to unlock.".to_owned()
                    }
                    AuthError::InvalidPasswordOrKeyfile => {
                        "Invalid password or key file.".to_owned()
                    }
                    AuthError::InvalidTotpCode => "Invalid or expired TOTP code.".to_owned(),
                    AuthError::TooManyAttempts { retry_after_secs } => format!(
                        "Too many failed attempts. Try again in {retry_after_secs} seconds."
                    ),
                    other => other.to_string(),
                };
                if let Some(error) = persist_error {
                    message.push_str(&format!(
                        " Warning: the attempt counter could not be saved: {error}"
                    ));
                }
                self.lock.error = Some(message);
                if whitespace_present && !throttled {
                    self.lock.password_hint = Some(
                        "The password starts or ends with whitespace. Whitespace is not stripped, so remove accidental spaces and check Caps Lock and keyboard layout."
                            .to_owned(),
                    );
                }
            }
        }
    }

    /// Seconds left before another unlock or recovery attempt is accepted.
    #[must_use]
    pub fn lock_retry_after_seconds(&self) -> u64 {
        let Some(config) = &self.config else {
            return 0;
        };
        let Ok(now) = current_unix_time() else {
            return 0;
        };
        config.retry_after_seconds(now)
    }

    fn persist_config_after_attempt(&self) -> Option<String> {
        self.config
            .as_ref()
            .and_then(|config| config.save_attempts_to_dir(&self.vault_dir).err())
            .map(|error| format!("Warning: attempt counter could not be saved: {error}"))
    }

    /// Disables TOTP for the currently unlocked vault after verifying the
    /// current authenticator code.
    pub fn disable_totp(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.totp_settings.error = None;
        let Some(config) = self.config.as_ref() else {
            return;
        };
        let Some(master_key) = self.master_key.as_deref() else {
            self.totp_settings.error = Some("Unlock the vault first.".to_owned());
            return;
        };
        let now = match current_unix_time() {
            Ok(now) => now,
            Err(error) => {
                self.totp_settings.error = Some(error.to_string());
                return;
            }
        };
        match config.disable_totp(master_key, &self.totp_settings.code, now) {
            Ok(new_config) => match new_config.save_to_dir(&self.vault_dir) {
                Ok(()) => {
                    self.config = Some(new_config);
                    self.totp_settings.code.zeroize();
                    self.totp_settings.error = None;
                    self.status_message =
                        Some("TOTP two-factor authentication disabled for this vault.".to_owned());
                }
                Err(error) => {
                    self.totp_settings.error =
                        Some(format!("Could not save vault settings: {error}"));
                }
            },
            Err(error) => {
                self.totp_settings.error = Some(match error {
                    AuthError::InvalidTotpCode => "Invalid or expired TOTP code.".to_owned(),
                    other => other.to_string(),
                });
            }
        }
    }

    /// Starts enrolling a new TOTP secret for the unlocked vault.
    pub fn begin_enable_totp(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.totp_settings.error = None;
        self.totp_settings.code.zeroize();
        self.totp_settings.confirm_code.zeroize();
        let Some(config) = self.config.as_ref() else {
            return;
        };
        let Some(master_key) = self.master_key.as_deref() else {
            self.totp_settings.error = Some("Unlock the vault first.".to_owned());
            return;
        };
        match config.prepare_totp_enrollment(master_key) {
            Ok(enrollment) => {
                self.totp_settings.enrollment = Some(enrollment);
            }
            Err(error) => {
                self.totp_settings.error = Some(error.to_string());
            }
        }
    }

    /// Confirms the first code of a pending TOTP enrollment and saves settings.
    pub fn confirm_enable_totp(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.totp_settings.error = None;
        let Some(enrollment) = self.totp_settings.enrollment.as_ref() else {
            return;
        };
        match enrollment.confirm_now(&self.totp_settings.confirm_code) {
            Ok(new_config) => match new_config.save_to_dir(&self.vault_dir) {
                Ok(()) => {
                    self.config = Some(new_config);
                    self.totp_settings.clear();
                    self.status_message =
                        Some("TOTP two-factor authentication enabled for this vault.".to_owned());
                }
                Err(error) => {
                    self.totp_settings.error =
                        Some(format!("Could not save vault settings: {error}"));
                }
            },
            Err(error) => {
                self.totp_settings.error = Some(match error {
                    AuthError::InvalidTotpCode => "Invalid or expired TOTP code.".to_owned(),
                    other => other.to_string(),
                });
            }
        }
    }

    /// Cancels a pending TOTP enrollment.
    pub fn cancel_enable_totp(&mut self) {
        self.totp_settings.clear();
    }

    /// Starts a recovery reset using the 24-character recovery code.
    pub fn recovery_start(&mut self) {
        if let Err(message) =
            validate_new_password_input(&self.lock.new_password, &self.lock.confirm_new_password)
        {
            self.lock.error = Some(message.to_owned());
            return;
        }
        let totp_enabled = self.lock.reset_totp_enabled;
        let outcome = {
            let Some(config) = self.config.as_mut() else {
                return;
            };
            VaultSetup::reset_with_recovery(
                config,
                &self.lock.recovery_code,
                self.lock.new_password.as_bytes(),
                None,
                totp_enabled,
            )
        };
        // Failed recovery guesses use the same persistent attempt counter.
        let persist_error = self.persist_config_after_attempt();
        match outcome {
            Ok(setup) => {
                self.lock.pending_reset = Some(setup);
                self.lock.error = persist_error;
                self.lock.reset_totp_code.zeroize();
                self.lock.reset_recovery_reveal_until = None;
                self.lock.reset_recovery_saved = false;
                self.lock.reset_recovery_notice = None;
            }
            Err(error) => {
                let mut message = match error {
                    AuthError::InvalidRecoveryCode => "Invalid recovery code.".to_owned(),
                    AuthError::WeakPassword => {
                        "The new password must have at least 12 characters.".to_owned()
                    }
                    AuthError::TooManyAttempts { retry_after_secs } => format!(
                        "Too many failed attempts. Try again in {retry_after_secs} seconds."
                    ),
                    other => other.to_string(),
                };
                if let Some(warning) = persist_error {
                    message.push_str(&format!(" {warning}"));
                }
                self.lock.error = Some(message);
            }
        }
    }

    /// Confirms the new authenticator and saves the reset settings.
    pub fn recovery_confirm(&mut self) {
        if !self.lock.reset_recovery_saved {
            self.lock.error =
                Some("Confirm that you saved the new recovery code before continuing.".to_owned());
            return;
        }
        let Some(mut setup) = self.lock.pending_reset.take() else {
            return;
        };
        if let Err(error) = setup.confirm_totp_now(&self.lock.reset_totp_code) {
            self.lock.error = Some(format!("TOTP confirmation failed: {error}"));
            self.lock.pending_reset = Some(setup);
            return;
        }
        match setup.save_to_dir(&self.vault_dir) {
            Ok(()) => match load_config_with_attempts(&self.vault_dir) {
                Ok(mut config) => {
                    let totp_enabled = config.totp_enabled();
                    config.reset_attempts();
                    let _ = config.save_attempts_to_dir(&self.vault_dir);
                    self.config = Some(config);
                    self.lock.clear_credentials();
                    self.lock.error = None;
                    self.lock.notice = Some(if totp_enabled {
                        "Recovery complete. Unlock with the new password, new authenticator and new recovery code."
                            .to_owned()
                    } else {
                        "Recovery complete with TOTP disabled. Unlock with the new password and new recovery code."
                            .to_owned()
                    });
                }
                Err(error) => {
                    self.lock.error = Some(format!("Settings saved but not reloaded: {error}"))
                }
            },
            Err(error) => self.lock.error = Some(format!("Could not save settings: {error}")),
        }
    }
}

/// Returns `true` for characters that must never be accepted in a password:
/// control characters and common zero-width / bidirectional formatting marks.
#[must_use]
pub fn is_disallowed_password_char(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{00AD}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Removes control and zero-width characters from a password input field.
/// Returns `true` when something was removed.
pub fn sanitize_password_field(value: &mut String) -> bool {
    let before = value.len();
    value.retain(|character| !is_disallowed_password_char(character));
    value.len() != before
}

/// Returns `true` when the password starts or ends with whitespace.
#[must_use]
pub fn has_outer_whitespace(password: &str) -> bool {
    password.chars().next().is_some_and(char::is_whitespace)
        || password
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace)
}

/// Validates a new password and its confirmation for setup and recovery.
/// Outer whitespace and control/zero-width characters are rejected so an
/// accidental trailing space can never lock the user out later.
pub fn validate_new_password_input(password: &str, confirmation: &str) -> Result<(), &'static str> {
    if password.chars().count() < 12 {
        return Err("The master password must contain at least 12 characters.");
    }
    if password != confirmation {
        return Err("Passwords do not match.");
    }
    if has_outer_whitespace(password) {
        return Err("The password must not start or end with spaces or other whitespace.");
    }
    if password.chars().any(is_disallowed_password_char) {
        return Err("The password contains control or invisible zero-width characters.");
    }
    Ok(())
}

/// Deletes expired entries (and everything under an expired directory marker)
/// on a best-effort basis and removes them from `entries`.
pub(super) fn purge_expired_entries(
    entries: &mut Vec<VaultEntry>,
    read_only: bool,
) -> (usize, Vec<String>) {
    let Ok(now) = unix_timestamp_now() else {
        return (0, Vec::new());
    };
    let expired_dirs: Vec<String> = entries
        .iter()
        .filter(|entry| entry.metadata.is_directory && entry.metadata.is_expired(now))
        .map(|entry| format!("{}/", entry.metadata.relative_path_str()))
        .collect();
    let mut targets: Vec<(PathBuf, String)> = Vec::new();
    for entry in entries.iter() {
        let relative = entry.metadata.relative_path_str();
        let expired = entry.metadata.is_expired(now)
            || expired_dirs
                .iter()
                .any(|prefix| relative.starts_with(prefix));
        if expired {
            targets.push((entry.disk_path.clone(), relative.to_owned()));
        }
    }
    if targets.is_empty() {
        return (0, Vec::new());
    }

    if read_only {
        entries.retain(|entry| !targets.iter().any(|(path, _)| path == &entry.disk_path));
        return (0, vec![]);
    }
    let mut removed_paths = Vec::new();
    let mut errors = Vec::new();
    for (path, relative) in &targets {
        match crate::versions::delete(path) {
            Ok(()) => removed_paths.push(path.clone()),
            Err(error) => errors.push(format!("{relative}: {error}")),
        }
    }
    entries.retain(|entry| !removed_paths.contains(&entry.disk_path));
    (removed_paths.len(), errors)
}

pub(super) fn load_config_with_attempts(directory: &Path) -> Result<VaultConfig, AuthError> {
    let mut config = VaultConfig::load_from_dir(directory)?;
    // Attempt state is best effort: a missing or corrupt state file starts
    // from a clean counter instead of blocking the lock screen forever.
    let _ = config.load_attempts_from_dir(directory);
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_input_validation_and_sanitizing() {
        let good = "correct horse battery";
        assert!(validate_new_password_input(good, good).is_ok());
        assert!(validate_new_password_input("short", "short").is_err());
        assert!(validate_new_password_input("correct horse battery", "other").is_err());
        assert!(
            validate_new_password_input("correct horse battery ", "correct horse battery ")
                .is_err()
        );
        assert!(
            validate_new_password_input(" correct horse battery", " correct horse battery")
                .is_err()
        );
        assert!(validate_new_password_input(
            "correct horse bat\u{200b}tery",
            "correct horse bat\u{200b}tery"
        )
        .is_err());
        assert!(has_outer_whitespace("secret "));
        assert!(has_outer_whitespace(" secret"));
        assert!(!has_outer_whitespace("two words inside"));

        let mut pasted = "correct horse\r\nbattery\u{200b}".to_owned();
        assert!(sanitize_password_field(&mut pasted));
        assert_eq!(pasted, "correct horsebattery");
        assert!(!sanitize_password_field(&mut pasted));
    }
}
