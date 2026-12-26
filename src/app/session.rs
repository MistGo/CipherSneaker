use super::*;

/// Returns whether the recovery-code challenge may open. The user must have
/// performed a reveal/copy/save action, waited the fixed delay, and any private
/// clipboard copy must already have been cleared.
pub fn recovery_confirmation_ready(
    started: Option<Instant>,
    clipboard_pending: bool,
    now: Instant,
) -> bool {
    !clipboard_pending
        && started.is_some_and(|started| {
            now.saturating_duration_since(started) >= RECOVERY_COPY_CONFIRMATION_WAIT
        })
}

impl CipherSneakerApp {
    /// Called once before every UI pass to process background events and
    /// auto-lock rules.
    pub fn tick(&mut self) {
        if self.exit_requested {
            return;
        }
        // Drain synchronous power/session notifications before capture checks,
        // refresh work, or any other operation that could touch private data.
        if let Some(trigger) = self.session_events.take_lock_trigger() {
            self.lock_now(Some(trigger.message().to_owned()));
            return;
        }
        self.maintain_capture_protection();
        self.refresh_display_topology();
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
                if let ViewerContent::Text { display, .. } | ViewerContent::Hex { display, .. } =
                    &mut viewer.content
                {
                    if let Err(error) = display.seal() {
                        self.lock_now(Some(format!(
                            "Locked because hidden viewer text could not be protected in memory: {error}"
                        )));
                        return;
                    }
                }
            }
            if let Some(editor) = &mut self.editor {
                if let Err(error) = editor.text.seal() {
                    self.lock_now(Some(format!(
                        "Locked because hidden editor text could not be protected in memory: {error}"
                    )));
                    return;
                }
            }
            self.recovery.hide_preview();
            if let Err(error) = self.daily.seal_private() {
                self.lock_now(Some(format!(
                    "Locked because hidden notes or credential fields could not be protected in memory: {error}"
                )));
                return;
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

        if self.auto_close_armed {
            if let Ok(idle) = win_security::idle_duration() {
                self.check_auto_close(idle);
                if self.exit_requested {
                    return;
                }
            }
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
            if self.last_refresh.elapsed() >= self.entry_load_interval
                && self.mount.is_none()
                && self.job.is_none()
                && !self.backups.open
                && !self.doctor.open
            {
                self.refresh_entries();
            }
        }
    }

    fn handle_security_event(&mut self, event: SecurityEvent) {
        match event {
            SecurityEvent::CaptureAppsChanged(_) => {}
            SecurityEvent::ScreenshotDetected {
                source,
                clipboard_cleared,
            } => {
                if let Some(viewer) = &mut self.viewer {
                    viewer.hidden = true;
                }
                self.status_message = Some("Screenshot attempt detected.".to_owned());
                self.audit_record(
                    audit::AuditCategory::Security,
                    format!(
                        "Screenshot alarm raised: {source:?}; clipboard image cleared: {clipboard_cleared}."
                    ),
                );
            }
            SecurityEvent::CaptureIgnoredOutside { .. } => {}
            SecurityEvent::MonitorError(message) => {
                self.monitor_error = Some(message);
            }
        }
    }

    /// Re-reads the live display affinity instead of trusting the startup call.
    /// Losing capture exclusion hides private UI and locks the vault immediately.
    fn maintain_capture_protection(&mut self) {
        let Some(hwnd) = self.hwnd else {
            return;
        };
        let active = match win_security::capture_protection_active(hwnd) {
            Ok(active) => active,
            Err(error) => {
                let was_ok = self.capture_protection_ok;
                self.capture_protection_ok = false;
                self.capture_warning = Some(format!(
                    "Screen-capture protection could not be verified: {error}. The vault stays locked."
                ));
                if was_ok || self.master_key.is_some() {
                    self.lock_now(Some(
                        "Locked because screen-capture protection could not be verified.".into(),
                    ));
                }
                return;
            }
        };
        if active {
            self.capture_protection_ok = true;
            return;
        }
        let was_active = self.capture_protection_ok;
        self.capture_protection_ok = false;
        if was_active {
            self.capture_warning = Some(
                "Screen-capture protection was lost. Private UI was hidden and the vault locked; capture exclusion is being restored."
                    .into(),
            );
            self.lock_now(Some(
                "Locked because screen-capture protection was lost.".into(),
            ));
        } else if self.capture_warning.is_none() {
            self.capture_warning = Some(
                "Screen-capture protection is not active. Unlocking stays blocked until it is restored."
                    .into(),
            );
        }
        match win_security::set_capture_protection(hwnd) {
            Ok(()) => match win_security::capture_protection_active(hwnd) {
                Ok(true) => {
                    self.capture_protection_ok = true;
                    if !was_active {
                        self.capture_warning = None;
                    }
                }
                Ok(false) => {
                    self.capture_protection_ok = false;
                    self.capture_warning = Some(
                        "Screen-capture protection was reapplied but Windows still reports it inactive. Unlocking is blocked."
                            .into(),
                    );
                }
                Err(error) => {
                    self.capture_protection_ok = false;
                    self.capture_warning = Some(format!(
                        "Screen-capture protection could not be verified after reapply: {error}. Unlocking is blocked."
                    ));
                }
            },
            Err(error) => {
                self.capture_protection_ok = false;
                self.capture_warning = Some(format!(
                    "Screen-capture protection could not be restored: {error}. The vault stays locked."
                ));
            }
        }
    }

    /// Samples monitor count and clone/extend topology about once per second.
    /// Any change locks the vault before capture exclusion is re-verified.
    fn refresh_display_topology(&mut self) {
        if self.hwnd.is_none() || self.last_display_check.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.last_display_check = Instant::now();
        let current = match win_security::display_topology() {
            Ok(topology) => topology,
            Err(error) => {
                let first_failure = self.display_watch_warning.is_none();
                self.display_watch_warning = Some(format!(
                    "Display configuration could not be verified: {error}. The vault stays locked until a successful check."
                ));
                if first_failure || self.master_key.is_some() {
                    self.lock_now(Some(format!(
                        "Locked because display configuration could not be verified: {error}"
                    )));
                }
                return;
            }
        };
        self.display_watch_warning = None;
        let previous = self.display_topology.replace(current);
        if let Some(previous) = previous.filter(|previous| *previous != current) {
            let reason = format!(
                "Locked because the display configuration changed: {} -> {}.",
                previous.summary(),
                current.summary()
            );
            self.lock_now(Some(reason));
        }
    }

    /// Applies the configured full-exit idle timeout using the observed input
    /// idle time. Returns `true` when shutdown is ready.
    fn check_auto_close(&mut self, idle: Duration) -> bool {
        if !self.auto_close_armed {
            return false;
        }
        let Some(limit) = self.preferences.auto_close.duration() else {
            self.auto_close_blocked = false;
            return false;
        };
        if idle < limit {
            self.auto_close_blocked = false;
            return false;
        }
        if self.auto_close_blocked || self.exit_requested {
            return self.exit_requested;
        }
        if let Some(job) = self.job.as_mut() {
            if !job.stop(&mut self.config, &mut self.mount) {
                self.lock_now(Some(
                    "Auto-close stopped background cleanup, but its temporary plaintext could not be removed. Review the destination before closing."
                        .into(),
                ));
                self.auto_close_blocked = true;
                return false;
            }
            self.job.take();
        }
        if let Some(mounted) = self.mount.as_mut() {
            if let Err(error) = mounted.try_unmount() {
                self.lock_now(Some(format!(
                    "Auto-close could not save pending drive changes: {error}"
                )));
                self.auto_close_blocked = true;
                return false;
            }
        }
        let reason = format!(
            "Auto-closed after {} without input.",
            self.preferences.auto_close.label()
        );
        self.lock_now(Some(reason.clone()));
        if self.mount_lock_warning.is_none() && self.lock_reason.as_deref() == Some(reason.as_str())
        {
            self.exit_requested = true;
        } else {
            self.auto_close_blocked = true;
        }
        self.exit_requested
    }

    /// Requests a background re-read of valid `.vault` files. The returned
    /// progress is per container; the UI remains responsive while encrypted
    /// headers are authenticated and expired entries are purged.
    pub fn refresh_entries(&mut self) {
        self.begin_entry_load(false);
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
        let root = self.vault_dir.clone();
        let read_only = self.daily.read_only();
        let suite = self.preferences.new_file_suite;
        self.begin_job("Mounting vault drive", 0, move |progress| {
            progress.check()?;
            let result = MountedVault::mount_locked_with_suite(key, &root, lock, read_only, suite)
                .map_err(|error| error.to_string());
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(mounted) => {
                    let info = mounted.info().clone();
                    app.status_message = Some(format!(
                        "Mounted at {} using {}. External programs on this drive are not protected from screenshots.",
                        info.drive_path, info.engine
                    ));
                    app.mount = Some(mounted);
                }
                Err(error) => app.status_message = Some(format!("Mount failed: {error}")),
            })))
        });
    }

    pub(crate) fn panic_lock(&mut self) {
        if let Some(mounted) = self.mount.take() {
            mounted.force_unmount();
        }
        self.lock_now(Some(
            "Panic Lock. Pending writes may have been discarded.".into(),
        ));
    }

    /// Stops I/O and private UI immediately, then flushes or discards pending
    /// drive writes and releases the mount, its key material and its directory
    /// lock before showing the lock screen.
    pub fn lock_now(&mut self, reason: Option<String>) {
        let mut mounted = self.mount.take();
        if let Some(mount) = mounted.as_mut() {
            mount.stop_io();
        }
        let mut reason = if let Some(mut job) = self.job.take() {
            if job.stop(&mut self.config, &mut self.mount) {
                reason
            } else {
                Some(format!("Locked. {}", job.interruption_warning()))
            }
        } else {
            reason
        };
        self.audit_before_lock(reason.as_deref());
        self.range_cache.clear();
        self.save_daily();
        if let Some(mut save_job) = self.job.take() {
            let completed = if save_job.is_secure_notes_save() {
                save_job.finish_and_apply(self)
            } else {
                save_job.stop(&mut self.config, &mut self.mount)
            };
            if !completed {
                reason = Some(
                    "Could not finish saving pending notes or favorites before locking.".into(),
                );
            }
        }
        reason = if self.daily.dirty.is_some() {
            Some("Could not save pending notes or favorites before locking.".into())
        } else {
            reason
        };
        self.recovery = Default::default();
        self.daily = Default::default();
        self.backups = Default::default();
        self.doctor = Default::default();
        self.scan_only = false;
        self.entries_refresh_pending = false;
        self.mount_after_entry_load = false;
        self.clear_private();
        // There is nothing to lock before the first vault has been created:
        // wipe the in-progress setup and stay on the setup screen.
        if self.config.is_none() && self.master_key.is_none() && mounted.is_none() {
            self.viewer = None;
            self.editor = None;
            self.lock.clear_credentials();
            self.totp_settings.clear();
            self.setup.reset();
            self.screen = Screen::Setup;
            return;
        }
        self.viewer = None;
        self.editor = None;
        self.entries.clear();
        self.selected_entry = None;
        self.pending_delete = None;
        self.pending_source_delete = None;
        self.pending_export = None;
        self.lock.clear_credentials();
        self.totp_settings.clear();
        self.setup.reset();
        self.master_key = None;
        self.session_lock = None;
        if let Some(mount_failure) = mounted.and_then(|mounted| mounted.lock_and_release().err()) {
            self.mount_lock_warning = Some(if mount_failure.unsaved_files > 0 {
                format!(
                    "The Work Session drive could not save {} pending file(s) before locking: {}. Those unsaved changes were discarded, and the drive, its master key and buffered state were wiped.",
                    mount_failure.unsaved_files, mount_failure.error
                )
            } else {
                format!(
                    "Could not finish saving the Work Session drive before locking: {}. The drive, its master key and buffered state were wiped; pending changes may not have been saved.",
                    mount_failure.error
                )
            });
        }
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
        self.setup.error = None;
        self.begin_job("Creating key file", 0, move |progress| {
            progress.check()?;
            let result = Keyfile::generate()
                .and_then(|keyfile| {
                    keyfile.write_new_file(&path)?;
                    Ok(keyfile)
                })
                .map_err(|error| error.to_string());
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(keyfile) => {
                    app.setup.keyfile = Some(keyfile);
                    app.setup.keyfile_path = Some(path);
                    app.setup.error = None;
                    app.setup.message =
                        Some("Key file written. Keep it on a separate drive.".to_owned());
                }
                Err(error) => {
                    app.setup.error = Some(format!("Could not write key file: {error}"));
                }
            })))
        });
    }

    pub(crate) fn save_recovery_file_background(
        &mut self,
        path: PathBuf,
        code: String,
        setup: bool,
    ) {
        let display_path = path.display().to_string();
        let code = Zeroizing::new(code);
        self.begin_job("Saving recovery file", 0, move |progress| {
            progress.check()?;
            let result = write_recovery_file(&path, &code).map_err(|error| error.to_string());
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(()) if setup => {
                    app.setup.recovery_notice = Some(format!(
                        "Recovery code saved to {display_path} (plaintext file!)."
                    ));
                }
                Ok(()) => {
                    app.lock
                        .reset_recovery_started_at
                        .get_or_insert_with(Instant::now);
                    app.lock.reset_recovery_notice = Some(format!(
                        "New recovery code saved to {display_path} (plaintext file!)."
                    ));
                }
                Err(error) if setup => {
                    app.setup.error = Some(format!("Could not save recovery file: {error}"));
                }
                Err(error) => {
                    app.lock.error = Some(format!("Could not save recovery file: {error}"));
                }
            })))
        });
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
            self.setup
                .keyfile
                .as_ref()
                .map(|keyfile| Keyfile::from_bytes(*keyfile.expose_secret()))
        } else {
            None
        };
        let password = self.setup.password.as_str().to_owned();
        let totp_enabled = self.setup.totp_enabled;
        self.begin_job("Preparing vault credentials", 0, move |progress| {
            progress.check()?;
            let result = VaultSetup::new_with_totp(
                password.as_bytes(),
                KdfParams::default(),
                keyfile.as_ref(),
                totp_enabled,
            );
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(setup) => {
                    app.setup.pending_setup = Some(setup);
                    app.setup.totp_code.zeroize();
                    app.setup.recovery_reveal_until = None;
                    app.setup.recovery_saved = false;
                    app.setup.recovery_verify_only = false;
                    app.setup.recovery_input.zeroize();
                    app.setup.recovery_started_at = None;
                    app.setup.recovery_notice = None;
                    app.setup.message = None;
                    app.setup.error = None;
                    app.setup.step = SetupStep::Totp;
                }
                Err(error) => {
                    app.setup.error = Some(match error {
                        AuthError::WeakPassword => {
                            "The master password must have at least 12 characters.".to_owned()
                        }
                        other => other.to_string(),
                    });
                }
            })))
        });
    }

    /// Confirms the first TOTP code and saves the vault settings.
    pub fn setup_confirm(&mut self) {
        if !self.setup.recovery_saved {
            self.setup.error =
                Some("Verify the recovery code from your saved copy before continuing.".to_owned());
            return;
        }
        let Some(mut setup) = self.setup.pending_setup.take() else {
            return;
        };
        let code = Zeroizing::new(self.setup.totp_code.clone());
        let root = self.vault_dir.clone();
        self.begin_job("Saving vault settings", 0, move |progress| {
            progress.check()?;
            let confirmation = setup.confirm_totp_now(&code);
            if let Err(error) = confirmation {
                return Ok(jobs::Output::Apply(Box::new(move |app| {
                    app.setup.error = Some(format!("TOTP confirmation failed: {error}"));
                    app.setup.pending_setup = Some(setup);
                })));
            }
            if let Err(error) = setup.config().save_to_dir(&root) {
                return Ok(jobs::Output::Apply(Box::new(move |app| {
                    app.setup.error = Some(format!("Could not save vault settings: {error}"));
                    app.setup.pending_setup = Some(setup);
                })));
            }
            let mut config = match load_config_with_attempts(&root) {
                Ok(config) => config,
                Err(error) => {
                    return Ok(jobs::Output::Apply(Box::new(move |app| {
                        app.setup.error =
                            Some(format!("Vault saved but could not be reloaded: {error}"));
                        app.setup.pending_setup = Some(setup);
                    })));
                }
            };
            let totp_enabled = config.totp_enabled();
            config.reset_attempts();
            if let Err(error) = config.save_attempts_to_dir(&root) {
                return Ok(jobs::Output::Apply(Box::new(move |app| {
                    app.setup.error = Some(format!(
                        "Vault was saved, but attempts could not be reset: {error}"
                    ));
                    app.setup.pending_setup = Some(setup);
                })));
            }
            Ok(jobs::Output::Apply(Box::new(move |app| {
                app.config = Some(config);
                app.setup.reset();
                app.screen = Screen::Lock;
                app.lock.error = None;
                app.lock.notice = Some(if totp_enabled {
                    "Vault created. Unlock with your password and authenticator.".to_owned()
                } else {
                    "Vault created with TOTP disabled. Unlock with your password.".to_owned()
                });
            })))
        });
    }

    /// Unlocks the vault from the lock screen. The password is tried once,
    /// exactly as typed; leading or trailing whitespace is never stripped.
    pub fn unlock(&mut self) {
        self.lock.error = None;
        self.lock.password_hint = None;
        if !self.capture_protection_ok {
            self.lock.error = Some(
                "Screen-capture protection is not active. Unlocking is blocked until Windows confirms that it is restored."
                    .to_owned(),
            );
            return;
        }
        let whitespace_present = has_outer_whitespace(&self.lock.password);
        let Some(config) = self.config.clone() else {
            self.lock.error = Some("Vault settings are not loaded.".to_owned());
            return;
        };
        let password = self.lock.password.as_str().to_owned();
        let totp = self.lock.totp_code.as_str().to_owned();
        let keyfile = self
            .lock
            .keyfile
            .as_ref()
            .map(|keyfile| Keyfile::from_bytes(*keyfile.expose_secret()));
        let root = self.vault_dir.clone();
        self.begin_job("Unlocking vault", 0, move |progress| {
            progress.check()?;
            let mut config = config;
            let outcome = config.unlock(password.as_bytes(), keyfile.as_ref(), &totp);
            let persist_error = config
                .save_attempts_to_dir(&root)
                .err()
                .map(|error| error.to_string());
            Ok(jobs::Output::Apply(Box::new(move |app| {
                app.finish_unlock(config, outcome, persist_error, whitespace_present);
            })))
        });
    }

    fn finish_unlock(
        &mut self,
        config: VaultConfig,
        outcome: Result<UnlockedVault, AuthError>,
        persist_error: Option<String>,
        whitespace_present: bool,
    ) {
        self.config = Some(config);
        match outcome {
            Ok(unlocked) => {
                self.master_key = Some(Arc::new(unlocked.into_master_key()));
                self.audit_load_after_unlock();
                self.audit_record(audit::AuditCategory::Session, "Vault unlocked");
                self.auto_close_armed = true;
                self.lock.clear_credentials();
                self.lock.error = None;
                self.lock.password_hint = None;
                self.lock.notice = None;
                self.lock_reason = None;
                self.mount_lock_warning = None;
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
                self.entries_refresh_pending = false;
                self.mount_after_entry_load = false;
                let load_started = self.begin_entry_load(true);
                if let Some(error) = persist_error {
                    status.push_str(&format!(
                        " Warning: the attempt counter could not be saved: {error}"
                    ));
                }
                self.status_message = Some(status);
                self.load_daily();
                self.scan_recovery(false);
                if !self.recovery.open && self.daily.mode != daily::Mode::Internal {
                    if load_started {
                        self.mount_after_entry_load = true;
                    } else {
                        self.toggle_mount();
                    }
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

    /// Disables TOTP for the currently unlocked vault after verifying the
    /// current authenticator code.
    pub fn disable_totp(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.totp_settings.error = None;
        let Some(config) = self.config.clone() else {
            return;
        };
        let Some(master_key) = self.master_key.clone() else {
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
        let code = Zeroizing::new(self.totp_settings.code.clone());
        let root = self.vault_dir.clone();
        self.begin_job("Updating TOTP settings", 0, move |progress| {
            progress.check()?;
            let result = match config.disable_totp(&master_key, &code, now) {
                Ok(new_config) => new_config
                    .save_to_dir(&root)
                    .map(|()| new_config)
                    .map_err(|error| format!("Could not save vault settings: {error}")),
                Err(error) => Err(match error {
                    AuthError::InvalidTotpCode => "Invalid or expired TOTP code.".to_owned(),
                    other => other.to_string(),
                }),
            };
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(new_config) => {
                    app.config = Some(new_config);
                    app.totp_settings.code.zeroize();
                    app.totp_settings.error = None;
                    app.status_message =
                        Some("TOTP two-factor authentication disabled for this vault.".to_owned());
                }
                Err(error) => app.totp_settings.error = Some(error),
            })))
        });
    }

    /// Starts enrolling a new TOTP secret for the unlocked vault.
    pub fn begin_enable_totp(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.totp_settings.error = None;
        self.totp_settings.code.zeroize();
        self.totp_settings.confirm_code.zeroize();
        let Some(config) = self.config.clone() else {
            return;
        };
        let Some(master_key) = self.master_key.clone() else {
            self.totp_settings.error = Some("Unlock the vault first.".to_owned());
            return;
        };
        self.begin_job("Preparing TOTP enrollment", 0, move |progress| {
            progress.check()?;
            let result = config
                .prepare_totp_enrollment(&master_key)
                .map_err(|error| error.to_string());
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(enrollment) => app.totp_settings.enrollment = Some(enrollment),
                Err(error) => app.totp_settings.error = Some(error),
            })))
        });
    }

    /// Confirms the first code of a pending TOTP enrollment and saves settings.
    pub fn confirm_enable_totp(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.totp_settings.error = None;
        let Some(enrollment) = self.totp_settings.enrollment.take() else {
            return;
        };
        let code = Zeroizing::new(self.totp_settings.confirm_code.clone());
        let root = self.vault_dir.clone();
        self.begin_job("Updating TOTP settings", 0, move |progress| {
            progress.check()?;
            let result = match enrollment.confirm_now(&code) {
                Ok(new_config) => new_config
                    .save_to_dir(&root)
                    .map(|()| new_config)
                    .map_err(|error| format!("Could not save vault settings: {error}")),
                Err(error) => Err(match error {
                    AuthError::InvalidTotpCode => "Invalid or expired TOTP code.".to_owned(),
                    other => other.to_string(),
                }),
            };
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(new_config) => {
                    app.config = Some(new_config);
                    app.totp_settings.clear();
                    app.status_message =
                        Some("TOTP two-factor authentication enabled for this vault.".to_owned());
                }
                Err(error) => {
                    app.totp_settings.enrollment = Some(enrollment);
                    app.totp_settings.error = Some(error);
                }
            })))
        });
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
        let Some(config) = self.config.clone() else {
            return;
        };
        let totp_enabled = self.lock.reset_totp_enabled;
        let recovery_code = self.lock.recovery_code.as_str().to_owned();
        let new_password = self.lock.new_password.as_str().to_owned();
        let root = self.vault_dir.clone();
        self.begin_job("Recovering vault credentials", 0, move |progress| {
            progress.check()?;
            let mut config = config;
            let outcome = VaultSetup::reset_with_recovery(
                &mut config,
                &recovery_code,
                new_password.as_bytes(),
                None,
                totp_enabled,
            );
            let persist_error = config
                .save_attempts_to_dir(&root)
                .err()
                .map(|error| error.to_string());
            Ok(jobs::Output::Apply(Box::new(move |app| {
                app.config = Some(config);
                app.finish_recovery_start(outcome, persist_error);
            })))
        });
    }

    fn finish_recovery_start(
        &mut self,
        outcome: Result<VaultSetup, AuthError>,
        persist_error: Option<String>,
    ) {
        match outcome {
            Ok(setup) => {
                self.lock.pending_reset = Some(setup);
                self.lock.error = persist_error;
                self.lock.reset_totp_code.zeroize();
                self.lock.reset_recovery_reveal_until = None;
                self.lock.reset_recovery_saved = false;
                self.lock.reset_recovery_input.zeroize();
                self.lock.reset_recovery_started_at = None;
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
            self.lock.error = Some(
                "Verify the new recovery code from your saved copy before continuing.".to_owned(),
            );
            return;
        }
        let Some(mut setup) = self.lock.pending_reset.take() else {
            return;
        };
        let code = Zeroizing::new(self.lock.reset_totp_code.clone());
        let root = self.vault_dir.clone();
        self.begin_job("Saving recovery settings", 0, move |progress| {
            progress.check()?;
            let confirmation = setup.confirm_totp_now(&code);
            if let Err(error) = confirmation {
                return Ok(jobs::Output::Apply(Box::new(move |app| {
                    app.lock.error = Some(format!("TOTP confirmation failed: {error}"));
                    app.lock.pending_reset = Some(setup);
                })));
            }
            if let Err(error) = setup.config().save_to_dir(&root) {
                return Ok(jobs::Output::Apply(Box::new(move |app| {
                    app.lock.error = Some(format!("Could not save settings: {error}"));
                    app.lock.pending_reset = Some(setup);
                })));
            }
            let mut config = match load_config_with_attempts(&root) {
                Ok(config) => config,
                Err(error) => {
                    return Ok(jobs::Output::Apply(Box::new(move |app| {
                        app.lock.error = Some(format!("Settings saved but not reloaded: {error}"));
                        app.lock.pending_reset = Some(setup);
                    })));
                }
            };
            let totp_enabled = config.totp_enabled();
            config.reset_attempts();
            if let Err(error) = config.save_attempts_to_dir(&root) {
                return Ok(jobs::Output::Apply(Box::new(move |app| {
                    app.lock.error = Some(format!("Settings were saved, but attempts could not be reset: {error}"));
                    app.lock.pending_reset = Some(setup);
                })));
            }
            Ok(jobs::Output::Apply(Box::new(move |app| {
                app.config = Some(config);
                app.lock.clear_credentials();
                app.lock.error = None;
                app.lock.notice = Some(if totp_enabled {
                    "Recovery complete. Unlock with the new password, new authenticator and new recovery code."
                        .to_owned()
                } else {
                    "Recovery complete with TOTP disabled. Unlock with the new password and new recovery code."
                        .to_owned()
                });
            })))
        });
    }

    /// Checks a recovery code typed from the copy saved during setup.
    pub fn verify_setup_recovery_copy(&mut self) {
        let matches = self.setup.pending_setup.as_ref().is_some_and(|pending| {
            crate::auth::RecoveryCode::parse(&self.setup.recovery_input)
                .is_ok_and(|entered| entered.as_str() == pending.recovery_code().as_str())
        });
        self.setup.recovery_input.zeroize();
        if matches {
            self.setup.recovery_saved = true;
            self.setup.recovery_reveal_until = None;
            self.setup.error = None;
            self.setup.recovery_notice =
                Some("Recovery code verified from your saved copy.".to_owned());
        } else {
            self.setup.error = Some(
                "The recovery code does not match. Check the saved copy and try again.".to_owned(),
            );
        }
    }

    /// Checks a replacement recovery code typed from its saved copy.
    pub fn verify_reset_recovery_copy(&mut self) {
        let matches = self.lock.pending_reset.as_ref().is_some_and(|pending| {
            crate::auth::RecoveryCode::parse(&self.lock.reset_recovery_input)
                .is_ok_and(|entered| entered.as_str() == pending.recovery_code().as_str())
        });
        self.lock.reset_recovery_input.zeroize();
        if matches {
            self.lock.reset_recovery_saved = true;
            self.lock.reset_recovery_reveal_until = None;
            self.lock.error = None;
            self.lock.reset_recovery_notice =
                Some("New recovery code verified from your saved copy.".to_owned());
        } else {
            self.lock.error = Some(
                "The new recovery code does not match. Check the saved copy and try again."
                    .to_owned(),
            );
        }
    }
}

fn write_recovery_file(path: &Path, code: &str) -> std::io::Result<()> {
    let contents = Zeroizing::new(format!(
        "CipherSneaker recovery code\n\
         ============================\n\n\
         {code}\n\n\
         Keep this file offline and private.\n\
         This file is NOT encrypted. Anyone with this code can recover the vault\n\
         master key and reset the password, authenticator and recovery code.\n"
    ));
    fs::write(path, contents.as_bytes())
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

/// Mutable text storage accepted by [`sanitize_password_field`].
pub trait PasswordBuffer: egui::TextBuffer {
    /// Retains only characters for which `keep` returns `true`.
    fn retain_password_chars(&mut self, keep: impl FnMut(char) -> bool);
}

impl PasswordBuffer for String {
    fn retain_password_chars(&mut self, keep: impl FnMut(char) -> bool) {
        self.retain(keep);
    }
}

impl PasswordBuffer for ProtectedText {
    fn retain_password_chars(&mut self, keep: impl FnMut(char) -> bool) {
        self.retain(keep);
    }
}

/// Removes control and zero-width characters from a password input field.
/// Returns `true` when something was removed.
pub fn sanitize_password_field<T: PasswordBuffer + ?Sized>(value: &mut T) -> bool {
    let before = value.as_str().len();
    value.retain_password_chars(|character| !is_disallowed_password_char(character));
    value.as_str().len() != before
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
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::mount::{MountedVault, VaultFs, VaultLock};

    use super::*;

    struct TestVaultDir(PathBuf);

    impl TestVaultDir {
        fn new(label: &str) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "ciphersneaker-app-lock-{label}-{}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestVaultDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn suspend_events() -> SessionEvents {
        let events = win_security::SessionEvents::new();
        let suspend = windows::Win32::UI::WindowsAndMessaging::MSG {
            message: windows::Win32::UI::WindowsAndMessaging::WM_POWERBROADCAST,
            wParam: windows::Win32::Foundation::WPARAM(
                windows::Win32::UI::WindowsAndMessaging::PBT_APMSUSPEND as usize,
            ),
            ..Default::default()
        };
        // SAFETY: `suspend` is a live MSG for the duration of the call.
        unsafe {
            win_security::observe_window_message(std::ptr::from_ref(&suspend).cast(), &events);
        }
        events
    }

    fn test_app(events: SessionEvents) -> CipherSneakerApp {
        CipherSneakerApp {
            vault_dir: PathBuf::new(),
            config: None,
            screen: Screen::Explorer,
            setup: SetupUiState::default(),
            lock: LockUiState::default(),
            totp_settings: TotpSettingsUiState::default(),
            entries: Vec::new(),
            selected_entry: None,
            pending_delete: None,
            pending_source_delete: None,
            pending_export: None,
            viewer: None,
            editor: None,
            master_key: Some(Arc::new(MasterKey::from_bytes([7; 32]))),
            mount: None,
            session_lock: None,
            monitor: None,
            session_events: events,
            _session_notifications: None,
            session_notification_warning: None,
            power_memory_warning: None,
            power_memory_status_warning: None,
            preferences: preferences::Preferences::default(),
            preferences_warning: None,
            startup_cleanup_warning: None,
            exit_requested: false,
            auto_close_armed: false,
            auto_close_blocked: false,
            security: SecurityState::default(),
            monitor_error: None,
            status_message: Some("Unlocked test vault".to_owned()),
            compress_imports: true,
            import_ttl: String::new(),
            lock_reason: None,
            mount_lock_warning: None,
            recovery: Default::default(),
            daily: Default::default(),
            backups: Default::default(),
            audit: Default::default(),
            doctor: Default::default(),
            range_cache: Default::default(),
            job: None,
            scan_only: false,
            read_errors: 0,
            capture_protection_ok: true,
            capture_warning: None,
            privacy_hotkey_warning: None,
            display_topology: None,
            display_watch_warning: None,
            last_display_check: Instant::now(),
            integrity: IntegrityStatus::Unsealed,
            copied_sequence: 0,
            copy_error: false,
            clipboard_clear_deadline: None,
            hwnd: None,
            last_refresh: Instant::now(),
            entry_load_interval: Duration::from_secs(3),
            entries_refresh_pending: false,
            mount_after_entry_load: false,
        }
    }

    fn test_config() -> VaultConfig {
        let setup = VaultSetup::new_with_totp(
            b"correct horse battery staple",
            KdfParams::new(1024, 1, 1).unwrap(),
            None,
            false,
        )
        .unwrap();
        setup.config().clone()
    }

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

    #[test]
    fn hidden_password_form_is_not_rendered_from_sealed_memory() {
        let mut app = test_app(SessionEvents::new());
        app.daily.test_password_form();
        app.daily.seal_private().unwrap();
        app.security = SecurityState::screenshot_alert_for_test();
        let context = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(900.0, 700.0),
            )),
            ..Default::default()
        };
        let output = context.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                assert!(app.daily_panel(ui));
            });
        });
        output.drop_without_applying_deltas();
        assert!(app.daily.test_password_fields_sealed());
        app.show_again();
        assert_eq!(app.daily.test_old_password(), Some("old password"));
    }

    #[test]
    fn suspend_notification_locks_and_drops_the_master_key_on_tick() {
        let mut app = test_app(suspend_events());

        app.tick();

        assert!(app.master_key.is_none());
        assert_eq!(app.screen, Screen::Lock);
        assert_eq!(
            app.lock_reason.as_deref(),
            Some(win_security::LockTrigger::Suspend.message())
        );
    }

    #[test]
    fn suspend_notification_releases_active_mount_before_returning() {
        let dir = TestVaultDir::new("active-mount");
        let key = Arc::new(MasterKey::from_bytes([7; 32]));
        let fs =
            VaultFs::open_with_delay(Arc::clone(&key), &dir.0, Duration::from_secs(3600)).unwrap();
        let id = fs.create("pending.txt", false).unwrap();
        fs.write(id, Some(0), b"pending data", false).unwrap();
        let fs_ref = Arc::downgrade(&fs);
        let key_ref = Arc::downgrade(&key);
        let lock = Arc::new(VaultLock::acquire(&dir.0).unwrap());
        let mut app = test_app(suspend_events());
        app.vault_dir = dir.0.clone();
        app.config = Some(test_config());
        app.master_key = Some(Arc::clone(&key));
        app.session_lock = Some(Arc::clone(&lock));
        app.mount = Some(MountedVault::from_test_parts(fs, lock));
        drop(key);

        app.tick();

        assert!(app.master_key.is_none());
        assert!(app.session_lock.is_none());
        assert!(app.mount.is_none());
        assert_eq!(app.screen, Screen::Lock);
        assert_eq!(
            app.lock_reason.as_deref(),
            Some(win_security::LockTrigger::Suspend.message())
        );
        assert!(fs_ref.upgrade().is_none());
        assert!(key_ref.upgrade().is_none());
        let reopened = VaultFs::open_with_delay(
            Arc::new(MasterKey::from_bytes([7; 32])),
            &dir.0,
            Duration::from_secs(3600),
        )
        .unwrap();
        let id = reopened.lookup("pending.txt").unwrap();
        assert_eq!(
            reopened.read(id, 0, 100).unwrap().as_slice(),
            b"pending data"
        );
    }

    #[cfg(windows)]
    #[test]
    fn suspend_notification_reports_unsaved_mount_files_and_still_wipes_them() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = TestVaultDir::new("failed-mount-flush");
        let key = Arc::new(MasterKey::from_bytes([7; 32]));
        let fs =
            VaultFs::open_with_delay(Arc::clone(&key), &dir.0, Duration::from_secs(3600)).unwrap();
        let id = fs.create("data.txt", false).unwrap();
        fs.write(id, Some(0), b"old", false).unwrap();
        fs.flush_all().unwrap();
        let path = std::fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .find(|path| path.extension().and_then(|extension| extension.to_str()) == Some("vault"))
            .unwrap();
        let guard = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        fs.write(id, Some(0), b"new", false).unwrap();
        let fs_ref = Arc::downgrade(&fs);
        let key_ref = Arc::downgrade(&key);
        let lock = Arc::new(VaultLock::acquire(&dir.0).unwrap());
        let mut app = test_app(suspend_events());
        app.vault_dir = dir.0.clone();
        app.config = Some(test_config());
        app.master_key = Some(Arc::clone(&key));
        app.session_lock = Some(Arc::clone(&lock));
        app.mount = Some(MountedVault::from_test_parts(fs, lock));
        drop(key);

        app.tick();

        assert!(app.master_key.is_none());
        assert!(app.session_lock.is_none());
        assert!(app.mount.is_none());
        assert_eq!(app.screen, Screen::Lock);
        let reason = app.lock_reason.as_deref().unwrap();
        assert_eq!(reason, win_security::LockTrigger::Suspend.message());
        let warning = app.mount_lock_warning.clone().unwrap();
        assert!(warning.contains("could not save 1 pending file(s)"));
        assert!(warning.contains("discarded"));
        assert!(fs_ref.upgrade().is_none());
        assert!(key_ref.upgrade().is_none());
        drop(guard);
        let resume = windows::Win32::UI::WindowsAndMessaging::MSG {
            message: windows::Win32::UI::WindowsAndMessaging::WM_POWERBROADCAST,
            wParam: windows::Win32::Foundation::WPARAM(
                windows::Win32::UI::WindowsAndMessaging::PBT_APMRESUMEAUTOMATIC as usize,
            ),
            ..Default::default()
        };
        // SAFETY: `resume` is a live MSG for the duration of the call.
        unsafe {
            win_security::observe_window_message(
                std::ptr::from_ref(&resume).cast(),
                &app.session_events,
            );
        }
        app.tick();
        assert_eq!(
            app.lock_reason.as_deref(),
            Some(win_security::LockTrigger::Resume.message())
        );
        assert_eq!(app.mount_lock_warning.as_deref(), Some(warning.as_str()));
        let reopened = VaultFs::open_with_delay(
            Arc::new(MasterKey::from_bytes([7; 32])),
            &dir.0,
            Duration::from_secs(3600),
        )
        .unwrap();
        let id = reopened.lookup("data.txt").unwrap();
        assert_eq!(reopened.read(id, 0, 100).unwrap().as_slice(), b"old");
    }

    #[test]
    fn auto_close_locks_wipes_and_requests_exit_after_configured_idle() {
        let dir = TestVaultDir::new("auto-close");
        let mut app = test_app(SessionEvents::new());
        app.vault_dir = dir.0.clone();
        app.config = Some(test_config());
        app.screen = Screen::Explorer;
        app.auto_close_armed = true;
        app.preferences.auto_close = preferences::AutoCloseDelay::OneMinute;

        assert!(!app.check_auto_close(Duration::from_secs(59)));
        assert!(app.master_key.is_some());
        assert!(!app.exit_requested);

        assert!(app.check_auto_close(Duration::from_secs(60)));
        assert!(app.exit_requested);
        assert_eq!(app.screen, Screen::Lock);
        assert!(app.master_key.is_none());
        assert_eq!(
            app.lock_reason.as_deref(),
            Some("Auto-closed after 1 minute without input.")
        );
    }

    #[test]
    fn auto_close_off_and_unarmed_are_inert() {
        let mut app = test_app(SessionEvents::new());
        app.preferences.auto_close = preferences::AutoCloseDelay::OneMinute;
        assert!(!app.check_auto_close(Duration::from_secs(24 * 60 * 60)));
        assert!(!app.exit_requested);
        assert!(app.master_key.is_some());

        app.auto_close_armed = true;
        app.preferences.auto_close = preferences::AutoCloseDelay::Never;
        assert!(!app.check_auto_close(Duration::from_secs(24 * 60 * 60)));
        assert!(!app.exit_requested);
        assert!(app.master_key.is_some());
    }

    #[test]
    fn auto_close_flushes_and_unmounts_an_active_drive_before_exit() {
        let dir = TestVaultDir::new("auto-close-mount");
        let key = Arc::new(MasterKey::from_bytes([7; 32]));
        let fs =
            VaultFs::open_with_delay(Arc::clone(&key), &dir.0, Duration::from_secs(3600)).unwrap();
        let id = fs.create("auto-close.txt", false).unwrap();
        fs.write(id, Some(0), b"persisted before auto-close", false)
            .unwrap();
        let fs_ref = Arc::downgrade(&fs);
        let key_ref = Arc::downgrade(&key);
        let lock = Arc::new(VaultLock::acquire(&dir.0).unwrap());
        let mut app = test_app(SessionEvents::new());
        app.vault_dir = dir.0.clone();
        app.config = Some(test_config());
        app.master_key = Some(Arc::clone(&key));
        app.session_lock = Some(Arc::clone(&lock));
        app.mount = Some(MountedVault::from_test_parts(fs, lock));
        app.auto_close_armed = true;
        app.preferences.auto_close = preferences::AutoCloseDelay::OneMinute;
        drop(key);

        assert!(app.check_auto_close(Duration::from_secs(60)));
        assert!(app.exit_requested);
        assert!(app.mount.is_none());
        assert!(app.master_key.is_none());
        assert!(app.session_lock.is_none());
        assert!(app.mount_lock_warning.is_none());
        assert!(fs_ref.upgrade().is_none());
        assert!(key_ref.upgrade().is_none());

        let reopened = VaultFs::open_with_delay(
            Arc::new(MasterKey::from_bytes([7; 32])),
            &dir.0,
            Duration::from_secs(3600),
        )
        .unwrap();
        let id = reopened.lookup("auto-close.txt").unwrap();
        assert_eq!(
            reopened.read(id, 0, 100).unwrap().as_slice(),
            b"persisted before auto-close"
        );
    }

    #[cfg(windows)]
    #[test]
    fn capture_loss_locks_wipes_private_state_and_reapplies_affinity() {
        use crate::win_security::SessionNotificationRegistration;

        let dir = TestVaultDir::new("capture-loss");
        let events = SessionEvents::new();
        let registration = SessionNotificationRegistration::new(&events, || {}).unwrap();
        let hwnd = registration.window_handle();
        win_security::set_capture_protection(hwnd).unwrap();
        let mut app = test_app(SessionEvents::new());
        app.vault_dir = dir.0.clone();
        app.config = Some(test_config());
        app.hwnd = Some(hwnd);
        app.capture_protection_ok = true;
        app.capture_warning = None;

        // SAFETY: hwnd belongs to the live test registration in this process.
        unsafe {
            windows::Win32::UI::WindowsAndMessaging::SetWindowDisplayAffinity(
                hwnd,
                windows::Win32::UI::WindowsAndMessaging::WDA_NONE,
            )
        }
        .unwrap();
        assert!(!win_security::capture_protection_active(hwnd).unwrap());

        app.maintain_capture_protection();

        assert_eq!(app.screen, Screen::Lock);
        assert!(app.master_key.is_none());
        assert_eq!(
            app.lock_reason.as_deref(),
            Some("Locked because screen-capture protection was lost.")
        );
        assert!(app
            .capture_warning
            .as_deref()
            .is_some_and(|warning| warning.contains("was lost")));
        assert!(app.capture_protection_ok);
        assert!(win_security::capture_protection_active(hwnd).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn display_configuration_change_locks_and_updates_snapshot() {
        use crate::win_security::SessionNotificationRegistration;

        let dir = TestVaultDir::new("display-change");
        let events = SessionEvents::new();
        let registration = SessionNotificationRegistration::new(&events, || {}).unwrap();
        let mut app = test_app(SessionEvents::new());
        app.vault_dir = dir.0.clone();
        app.config = Some(test_config());
        app.hwnd = Some(registration.window_handle());
        app.display_topology = Some(win_security::DisplayTopology {
            monitor_count: 999,
            mode: win_security::DisplayTopologyMode::Clone,
        });
        app.last_display_check = Instant::now() - Duration::from_secs(2);

        app.refresh_display_topology();

        assert_eq!(app.screen, Screen::Lock);
        assert!(app.master_key.is_none());
        let reason = app.lock_reason.as_deref().unwrap();
        assert!(reason.contains("display configuration changed"));
        let current = app.display_topology.unwrap();
        assert_ne!(current.monitor_count, 999);
        assert!(current.monitor_count >= 1);
        assert!(app.display_watch_warning.is_none());
    }

    #[test]
    fn recovery_confirmation_waits_for_delay_and_cleared_private_clipboard() {
        let now = Instant::now();
        let started = now - RECOVERY_COPY_CONFIRMATION_WAIT;
        assert!(!recovery_confirmation_ready(None, false, now));
        assert!(!recovery_confirmation_ready(
            Some(now - Duration::from_secs(29)),
            false,
            now
        ));
        assert!(!recovery_confirmation_ready(Some(started), true, now));
        assert!(recovery_confirmation_ready(Some(started), false, now));
    }

    #[test]
    fn setup_requires_recovery_code_from_saved_copy_before_creation() {
        let mut app = test_app(SessionEvents::new());
        let setup = VaultSetup::new_with_totp(
            b"correct horse battery staple",
            KdfParams::new(1024, 1, 1).unwrap(),
            None,
            false,
        )
        .unwrap();
        let code = setup.recovery_code().grouped();
        app.setup.pending_setup = Some(setup);
        app.setup.recovery_started_at = Some(Instant::now());
        app.setup.recovery_reveal_until = Some(Instant::now() + Duration::from_secs(30));

        app.setup.recovery_input = "not-the-code".into();
        app.verify_setup_recovery_copy();
        assert!(!app.setup.recovery_saved);
        assert!(app.setup.recovery_input.is_empty());
        assert!(app
            .setup
            .error
            .as_deref()
            .unwrap()
            .contains("does not match"));

        app.setup.recovery_input = code.into();
        app.verify_setup_recovery_copy();
        assert!(app.setup.recovery_saved);
        assert!(app.setup.recovery_input.is_empty());
        assert!(app.setup.recovery_reveal_until.is_none());
        assert!(app.setup.error.is_none());

        app.setup.recovery_saved = false;
        app.setup_confirm();
        assert!(app
            .setup
            .error
            .as_deref()
            .unwrap()
            .contains("Verify the recovery code"));
        assert!(app.setup.pending_setup.is_some());
    }

    #[test]
    fn locking_joins_an_active_deletion_and_never_leaves_partial_work_running() {
        let directory = TestVaultDir::new("background-delete");
        let mut app = test_app(SessionEvents::new());
        app.vault_dir = directory.0.clone();
        let metadata = VaultMetadata::new(
            "large.bin",
            (8 * 1024 * 1024) as u64,
            1,
            "application/octet-stream",
        )
        .unwrap();
        let key = MasterKey::from_bytes([7; 32]);
        let encoded =
            crate::vault_format::encrypt_bytes(&key, &vec![0x4a; 8 * 1024 * 1024], &metadata)
                .unwrap();
        let path = directory.0.join("large.vault");
        fs::write(&path, &encoded).unwrap();
        app.entries.push(VaultEntry {
            disk_path: path.clone(),
            metadata,
        });

        app.delete_entry(&path);
        assert!(app.job.is_some(), "deletion must be scheduled off-thread");
        app.lock_now(None);
        assert!(app.job.is_none());
        assert!(app.master_key.is_none());
        assert_eq!(app.screen, Screen::Lock);
        assert!(
            app.audit.entries().is_empty(),
            "plaintext audit entries must be wiped before the lock screen"
        );
        assert!(directory.0.join(crate::app::audit::AUDIT_FILE).is_file());
        let mut recovered_audit = crate::app::audit::AuditState::default();
        recovered_audit.load(&directory.0, &key);
        assert!(recovered_audit
            .entries()
            .iter()
            .any(|entry| entry.message.contains("Vault locked")));

        let after_lock = fs::read(&path);
        match after_lock {
            Ok(bytes) => {
                assert_eq!(
                    bytes, encoded,
                    "cancelled work must leave the container intact"
                );
                std::thread::sleep(Duration::from_millis(50));
                assert_eq!(fs::read(&path).unwrap(), encoded);
            }
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                std::thread::sleep(Duration::from_millis(50));
                assert!(!path.exists());
            }
        }
    }
}
