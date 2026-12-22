//! Application state and workflows for the CryptoSneaker desktop application.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, TextureHandle};
use eframe::CreationContext;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::HWND;
use zeroize::{Zeroize, Zeroizing};

use crate::auth::{AuthError, EntropyCollector, Keyfile, VaultConfig, VaultSetup};
use crate::crypto::{self, KdfParams, MasterKey, SecretKey};
use crate::integrity::{self, IntegrityStatus};
use crate::mount::{lock_session, MountedVault};
use crate::vault_format::{
    decrypt_file, encrypt_file, metadata_for_path, read_metadata_from_file, secure_delete_file,
    VaultMetadata,
};
use crate::win_security::{self, SecurityEvent, SecurityState, ThreatMonitor};

/// Idle time after which an unlocked vault locks itself.
pub const AUTO_LOCK_IDLE: Duration = Duration::from_secs(5 * 60);

/// Maximum bytes of a text file shown in the Secure Viewer.
const MAX_TEXT_PREVIEW_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of PDF pages rendered in the Secure Viewer.
const MAX_PDF_PAGES: usize = 50;

/// Active screen when no Secure Viewer is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// First-run setup wizard.
    Setup,
    /// Lock screen.
    Lock,
    /// Vault explorer.
    Explorer,
}

/// One valid `.vault` file shown in the explorer.
#[derive(Debug, Clone)]
pub struct VaultEntry {
    /// Physical `.vault` file path.
    pub disk_path: PathBuf,
    /// Decrypted metadata.
    pub metadata: VaultMetadata,
}

/// Content displayed by the Secure Viewer.
pub enum ViewerContent {
    /// Decoded image texture.
    Image {
        /// Texture uploaded from the decrypted image.
        texture: TextureHandle,
        /// Pixel dimensions.
        size: [usize; 2],
    },
    /// Text or source code.
    Text {
        /// Zeroizing UTF-8 text.
        text: Zeroizing<String>,
        /// Whether the preview was truncated.
        truncated: bool,
    },
    /// Rendered PDF pages.
    Pdf {
        /// Page textures in RAM.
        pages: Vec<TextureHandle>,
        /// Zero-based current page.
        page: usize,
        /// Total number of pages in the document.
        total_pages: usize,
    },
}

/// The built-in Secure Viewer.
pub struct SecureViewer {
    /// Original file name.
    pub title: String,
    /// Decrypted content kept in memory.
    pub content: ViewerContent,
    /// `true` while content is hidden because of a screenshot alarm.
    pub hidden: bool,
}

/// Steps of the first-run setup wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SetupStep {
    /// Collect pointer entropy.
    #[default]
    Entropy,
    /// Choose the master password and optional key file.
    Password,
    /// Scan TOTP QR, save recovery code and confirm the first code.
    Totp,
}

/// Setup wizard UI state.
pub struct SetupUiState {
    /// Current wizard step.
    pub step: SetupStep,
    /// Pointer entropy collector.
    pub collector: EntropyCollector,
    /// Derived seed, available at 100% entropy.
    pub seed: Option<SecretKey>,
    /// Timestamp source for pointer events.
    pub started: Instant,
    /// Last normalized pointer position added to the collector.
    pub last_pointer: Option<(f32, f32)>,
    /// Master password.
    pub password: String,
    /// Repeated master password.
    pub confirm_password: String,
    /// Reveal the master password fields.
    pub show_password: bool,
    /// Reveal the repeated password field.
    pub show_confirm_password: bool,
    /// Whether the user wants a key file.
    pub use_keyfile: bool,
    /// Generated key file (not yet written unless saved).
    pub keyfile: Option<Keyfile>,
    /// Destination path chosen for the key file.
    pub keyfile_path: Option<PathBuf>,
    /// Setup waiting for TOTP confirmation.
    pub pending_setup: Option<VaultSetup>,
    /// Code entered to confirm the first TOTP code.
    pub totp_code: String,
    /// Recovery code is temporarily revealed until this instant.
    pub recovery_reveal_until: Option<Instant>,
    /// User confirmed that the recovery code was saved.
    pub recovery_saved: bool,
    /// Recovery code action notice (copied / saved / hidden).
    pub recovery_notice: Option<String>,
    /// Last setup error.
    pub error: Option<String>,
    /// Informational message.
    pub message: Option<String>,
}

impl Default for SetupUiState {
    fn default() -> Self {
        Self {
            step: SetupStep::Entropy,
            collector: EntropyCollector::new(),
            seed: None,
            started: Instant::now(),
            last_pointer: None,
            password: String::new(),
            confirm_password: String::new(),
            show_password: false,
            show_confirm_password: false,
            use_keyfile: false,
            keyfile: None,
            keyfile_path: None,
            pending_setup: None,
            totp_code: String::new(),
            recovery_reveal_until: None,
            recovery_saved: false,
            recovery_notice: None,
            error: None,
            message: None,
        }
    }
}

impl SetupUiState {
    /// Wipes sensitive fields and resets all wizard state.
    pub fn reset(&mut self) {
        self.password.zeroize();
        self.confirm_password.zeroize();
        self.totp_code.zeroize();
        *self = Self::default();
    }
}

/// Lock screen UI state.
#[derive(Default)]
pub struct LockUiState {
    /// Master password input.
    pub password: String,
    /// Reveal the password field.
    pub show_password: bool,
    /// Hint about leading/trailing whitespace after a failed unlock.
    pub password_hint: Option<String>,
    /// TOTP input.
    pub totp_code: String,
    /// Selected key file.
    pub keyfile: Option<Keyfile>,
    /// Display name of the selected key file.
    pub keyfile_name: Option<String>,
    /// Recovery mode toggle.
    pub recovery_open: bool,
    /// Recovery code input.
    pub recovery_code: String,
    /// New password for recovery reset.
    pub new_password: String,
    /// Repeated new password for recovery reset.
    pub confirm_new_password: String,
    /// Pending reset setup waiting for TOTP confirmation.
    pub pending_reset: Option<VaultSetup>,
    /// New TOTP code for reset confirmation.
    pub reset_totp_code: String,
    /// New recovery code is temporarily revealed until this instant.
    pub reset_recovery_reveal_until: Option<Instant>,
    /// User confirmed that the new recovery code was saved.
    pub reset_recovery_saved: bool,
    /// Recovery action notice on the reset screen.
    pub reset_recovery_notice: Option<String>,
    /// Last error on the lock screen.
    pub error: Option<String>,
    /// Informational notice.
    pub notice: Option<String>,
}

impl LockUiState {
    fn clear_credentials(&mut self) {
        self.password.zeroize();
        self.totp_code.zeroize();
        self.recovery_code.zeroize();
        self.new_password.zeroize();
        self.confirm_new_password.zeroize();
        self.reset_totp_code.zeroize();
        self.show_password = false;
        self.password_hint = None;
        self.keyfile = None;
        self.keyfile_name = None;
        self.pending_reset = None;
        self.recovery_open = false;
        self.reset_recovery_reveal_until = None;
        self.reset_recovery_saved = false;
        self.reset_recovery_notice = None;
    }
}

/// The CryptoSneaker application.
pub struct CryptoSneakerApp {
    /// Vault directory (current working directory or CLI path).
    pub vault_dir: PathBuf,
    /// Loaded vault settings.
    pub config: Option<VaultConfig>,
    /// Current screen when no viewer is open.
    pub screen: Screen,
    /// Setup wizard state.
    pub setup: SetupUiState,
    /// Lock screen state.
    pub lock: LockUiState,
    /// Explorer entries.
    pub entries: Vec<VaultEntry>,
    /// Selected explorer entry index.
    pub selected_entry: Option<usize>,
    /// Pending delete confirmation path.
    pub pending_delete: Option<PathBuf>,
    /// Active Secure Viewer.
    pub viewer: Option<SecureViewer>,
    /// Unlocked master key (shared with the mount session while mounted).
    pub master_key: Option<Arc<MasterKey>>,
    /// Active Work Session mount.
    pub mount: Option<MountedVault>,
    /// Background threat monitor.
    pub monitor: Option<ThreatMonitor>,
    /// Latest monitor state snapshot.
    pub security: SecurityState,
    /// Monitor startup error, if any.
    pub monitor_error: Option<String>,
    /// Status message for the explorer.
    pub status_message: Option<String>,
    /// Reason shown on the lock screen.
    pub lock_reason: Option<String>,
    /// Capture protection was successfully enabled.
    pub capture_protection_ok: bool,
    /// Capture protection error text, if any.
    pub capture_warning: Option<String>,
    /// Result of the executable self-integrity check at startup.
    pub integrity: IntegrityStatus,
    /// When a copied recovery code must be cleared from the clipboard.
    pub clipboard_clear_deadline: Option<Instant>,
    /// Native window handle.
    hwnd: Option<HWND>,
    /// Last time we refreshed the explorer automatically.
    last_refresh: Instant,
}

impl CryptoSneakerApp {
    /// Creates the application and loads the vault settings from `vault_dir`.
    #[must_use]
    pub fn new(cc: &CreationContext<'_>, vault_dir: PathBuf) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());

        let hwnd = match cc.window_handle() {
            Ok(handle) => match handle.as_raw() {
                RawWindowHandle::Win32(win32) => {
                    Some(HWND(win32.hwnd.get() as *mut core::ffi::c_void))
                }
                _ => None,
            },
            Err(_) => None,
        };

        let (capture_protection_ok, capture_warning) = match hwnd {
            Some(hwnd) => match win_security::set_capture_protection(hwnd) {
                Ok(()) => (true, None),
                Err(error) => (
                    false,
                    Some(format!("Capture protection could not be enabled: {error}")),
                ),
            },
            None => (
                false,
                Some(
                    "Capture protection could not be enabled: window handle unavailable".to_owned(),
                ),
            ),
        };

        let (monitor, monitor_error) = match ThreatMonitor::start() {
            Ok(monitor) => (Some(monitor), None),
            Err(error) => (
                None,
                Some(format!("Threat monitor could not start: {error}")),
            ),
        };

        let mut app = Self {
            vault_dir,
            config: None,
            screen: Screen::Setup,
            setup: SetupUiState::default(),
            lock: LockUiState::default(),
            entries: Vec::new(),
            selected_entry: None,
            pending_delete: None,
            viewer: None,
            master_key: None,
            mount: None,
            monitor,
            security: SecurityState::default(),
            monitor_error,
            status_message: None,
            lock_reason: None,
            capture_protection_ok,
            capture_warning,
            integrity: integrity::verify_own_executable(),
            clipboard_clear_deadline: None,
            hwnd,
            last_refresh: Instant::now(),
        };

        if VaultConfig::exists_in_dir(&app.vault_dir) {
            match VaultConfig::load_from_dir(&app.vault_dir) {
                Ok(config) => {
                    app.config = Some(config);
                    app.screen = Screen::Lock;
                }
                Err(error) => {
                    app.screen = Screen::Lock;
                    app.lock.error = Some(format!("Could not load vault settings: {error}"));
                }
            }
        }

        app
    }

    /// Called once before every UI pass to process background events and
    /// auto-lock rules.
    pub fn tick(&mut self) {
        if let Some(deadline) = self.clipboard_clear_deadline {
            if Instant::now() >= deadline {
                let _ = win_security::clear_clipboard(win_security::CLIPBOARD_OPEN_RETRIES);
                self.clipboard_clear_deadline = None;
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

        if self.master_key.is_some() && self.screen == Screen::Explorer {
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
            if self.last_refresh.elapsed() >= Duration::from_secs(3) && self.mount.is_none() {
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
                self.status_message =
                    Some("Screenshot attempt detected. The clipboard was cleared.".to_owned());
            }
            SecurityEvent::MonitorError(message) => {
                self.monitor_error = Some(message);
            }
        }
    }

    /// Re-reads the list of valid `.vault` files using header-only reads.
    pub fn refresh_entries(&mut self) {
        let Some(key) = &self.master_key else {
            self.entries.clear();
            return;
        };

        let mut entries = Vec::new();
        if let Ok(directory) = fs::read_dir(&self.vault_dir) {
            for entry in directory.flatten() {
                let path = entry.path();
                if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    continue;
                }
                if !crate::vault_format::has_vault_extension(&path) {
                    continue;
                }
                if let Ok(metadata) = read_metadata_from_file(key, &path) {
                    entries.push(VaultEntry {
                        disk_path: path,
                        metadata,
                    });
                }
            }
        }
        entries.sort_by_key(|entry| entry.metadata.original_name.to_ascii_lowercase());
        self.entries = entries;
        if let Some(selected) = self.selected_entry {
            if selected >= self.entries.len() {
                self.selected_entry = None;
            }
        }
    }

    /// Imports dropped files into the vault using atomic encryption.
    pub fn import_files(&mut self, paths: &[PathBuf]) {
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let mut imported = 0usize;
        let mut errors = Vec::new();

        for source in paths {
            let result = (|| -> Result<(), String> {
                let metadata =
                    metadata_for_path(source, None).map_err(|error| error.to_string())?;
                let destination =
                    unique_vault_path(&self.vault_dir).map_err(|error| error.to_string())?;
                encrypt_file(&key, source, &destination, &metadata)
                    .map_err(|error| error.to_string())
            })();
            match result {
                Ok(()) => imported += 1,
                Err(error) => errors.push(format!("{}: {error}", source.display())),
            }
        }

        self.refresh_entries();
        self.status_message = Some(if errors.is_empty() {
            format!("Imported {imported} file(s).")
        } else {
            format!(
                "Imported {imported} file(s). {} failed: {}",
                errors.len(),
                errors.join("; ")
            )
        });
    }

    /// Opens an explorer entry in the Secure Viewer.
    pub fn open_entry(&mut self, index: usize, ctx: &egui::Context) {
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        let Some(key) = &self.master_key else {
            return;
        };

        // Clear the clipboard before showing decrypted content.
        let _ = win_security::clear_clipboard(win_security::CLIPBOARD_OPEN_RETRIES);

        let decrypted = match decrypt_file(key, &entry.disk_path) {
            Ok(decrypted) => decrypted,
            Err(error) => {
                self.status_message = Some(format!("Could not open file: {error}"));
                return;
            }
        };
        let metadata = decrypted.metadata().clone();
        let title = metadata.original_name.clone();
        let mime = metadata.mime_type.to_ascii_lowercase();
        let bytes = decrypted.plaintext();

        let kind = viewer_kind(&metadata);
        let content = match kind {
            Some("image") => match load_image_texture(bytes, ctx) {
                Ok((texture, size)) => ViewerContent::Image { texture, size },
                Err(error) => {
                    self.status_message = Some(format!("Could not decode image: {error}"));
                    return;
                }
            },
            Some("pdf") => match load_pdf_textures(bytes, ctx) {
                Ok((pages, total_pages)) => ViewerContent::Pdf {
                    pages,
                    page: 0,
                    total_pages,
                },
                Err(error) => {
                    self.status_message = Some(format!("Could not render PDF: {error}"));
                    return;
                }
            },
            Some("text") => {
                let truncated = bytes.len() > MAX_TEXT_PREVIEW_BYTES;
                let slice = &bytes[..bytes.len().min(MAX_TEXT_PREVIEW_BYTES)];
                let text = String::from_utf8_lossy(slice).into_owned();
                ViewerContent::Text {
                    text: Zeroizing::new(text),
                    truncated,
                }
            }
            _ => {
                self.status_message = Some(format!(
                    "Preview is not supported for {} ({mime}). Export it to open it.",
                    title
                ));
                return;
            }
        };

        self.viewer = Some(SecureViewer {
            title,
            content,
            hidden: false,
        });
    }

    /// Exports (decrypts) an entry to a user-selected path.
    pub fn export_entry(&mut self, index: usize) {
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        let Some(key) = &self.master_key else {
            return;
        };
        let Some(target) = rfd::FileDialog::new()
            .set_file_name(&entry.metadata.original_name)
            .save_file()
        else {
            return;
        };
        match decrypt_file(key, &entry.disk_path) {
            Ok(decrypted) => match fs::write(&target, decrypted.plaintext()) {
                Ok(()) => {
                    self.status_message =
                        Some(format!("Exported plaintext copy to {}", target.display()));
                }
                Err(error) => {
                    self.status_message = Some(format!("Export failed: {error}"));
                }
            },
            Err(error) => {
                self.status_message = Some(format!("Export failed: {error}"));
            }
        }
    }

    /// Best-effort secure deletion of an entry.
    pub fn delete_entry(&mut self, disk_path: &Path) {
        match secure_delete_file(disk_path) {
            Ok(()) => {
                self.status_message = Some("File overwritten with zeros and deleted.".to_owned())
            }
            Err(error) => self.status_message = Some(format!("Delete failed: {error}")),
        }
        self.pending_delete = None;
        self.refresh_entries();
    }

    /// Mounts or unmounts the Work Session drive.
    pub fn toggle_mount(&mut self) {
        if let Some(mounted) = self.mount.take() {
            match mounted.normal_unmount() {
                Ok(()) => {
                    self.status_message =
                        Some("Drive unmounted. Pending changes were saved.".to_owned());
                }
                Err(error) => {
                    self.status_message = Some(format!("Unmount finished with an error: {error}"));
                }
            }
            self.refresh_entries();
            return;
        }

        let Some(key) = self.master_key.clone() else {
            return;
        };
        match MountedVault::mount(key, &self.vault_dir, None) {
            Ok(mounted) => {
                self.status_message = Some(format!(
                    "Mounted at {} using {:?}.{}",
                    mounted.info().drive_path,
                    mounted.info().engine,
                    if mounted.info().winfsp_detected {
                        " WinFsp detected; native engine is not implemented yet, using WebDAV."
                    } else {
                        ""
                    }
                ));
                self.mount = Some(mounted);
            }
            Err(error) => {
                self.status_message = Some(format!(
                    "Mount failed: {error}. Windows WebClient (WebDAV) service and drive-letter access may be required."
                ));
            }
        }
    }

    /// Panic Lock: forced unmount and cache wipe strictly before the master key
    /// is erased. Also called for minimize and idle auto-lock.
    pub fn lock_now(&mut self, reason: Option<String>) {
        let _ = win_security::clear_clipboard(win_security::CLIPBOARD_OPEN_RETRIES);
        self.clipboard_clear_deadline = None;
        // There is nothing to lock before the first vault has been created:
        // wipe the in-progress setup and stay on the setup screen.
        if self.config.is_none() && self.master_key.is_none() && self.mount.is_none() {
            self.viewer = None;
            self.lock.clear_credentials();
            self.setup.reset();
            self.screen = Screen::Setup;
            return;
        }
        // Ordering is enforced by lock_session: mount caches are wiped and the
        // mount's key reference is dropped before the application's master key.
        lock_session(&mut self.mount, &mut self.master_key);
        self.viewer = None;
        self.entries.clear();
        self.selected_entry = None;
        self.pending_delete = None;
        self.lock.clear_credentials();
        self.setup.reset();
        self.lock_reason = reason;
        if let Some(monitor) = &self.monitor {
            monitor.acknowledge_screenshot();
        }
        if self.config.is_none() && VaultConfig::exists_in_dir(&self.vault_dir) {
            self.config = VaultConfig::load_from_dir(&self.vault_dir).ok();
        }
        self.screen = Screen::Lock;
    }

    /// Derives the setup entropy seed once the collector reaches 100%.
    pub fn setup_poll_entropy(&mut self) {
        if self.setup.seed.is_none() && self.setup.collector.is_ready() {
            let collector = std::mem::take(&mut self.setup.collector);
            match collector.derive_seed() {
                Ok(seed) => self.setup.seed = Some(seed),
                Err(error) => self.setup.error = Some(error.to_string()),
            }
        }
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
        // The seed is derived exactly once at 100% entropy and the collector
        // is taken (reset) at that moment, so the seed is the authoritative
        // "entropy step completed" marker.
        if self.setup.seed.is_none() {
            self.setup.error = Some("Finish the entropy step first.".to_owned());
            return;
        }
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
        let Some(seed) = &self.setup.seed else {
            return;
        };
        let keyfile = if self.setup.use_keyfile {
            self.setup.keyfile.as_ref()
        } else {
            None
        };
        match VaultSetup::new(
            self.setup.password.as_bytes(),
            KdfParams::default(),
            keyfile,
            seed,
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
            Ok(()) => match VaultConfig::load_from_dir(&self.vault_dir) {
                Ok(config) => {
                    self.config = Some(config);
                    self.setup.reset();
                    self.screen = Screen::Lock;
                    self.lock.error = None;
                    self.lock.notice = Some(
                        "Vault created. Unlock with your password and authenticator.".to_owned(),
                    );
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

    /// Unlocks the vault from the lock screen.
    ///
    /// If the exact password fails and the input has leading or trailing
    /// whitespace, the trimmed password is tried as a fallback. This protects
    /// users from accidental spaces without breaking intentionally padded
    /// passwords, which still succeed through the exact attempt.
    pub fn unlock(&mut self) {
        self.lock.error = None;
        self.lock.password_hint = None;
        let whitespace_present = self.lock.password.trim().len() != self.lock.password.len();

        let outcome = {
            let Some(config) = &self.config else {
                self.lock.error = Some("Vault settings are not loaded.".to_owned());
                return;
            };
            let keyfile = self.lock.keyfile.as_ref();
            let raw = config.unlock(self.lock.password.as_bytes(), keyfile, &self.lock.totp_code);
            match raw {
                Ok(unlocked) => Ok((unlocked, false)),
                Err(AuthError::InvalidPasswordOrKeyfile) if whitespace_present => {
                    let trimmed = self.lock.password.trim();
                    if trimmed.is_empty() {
                        Err(AuthError::InvalidPasswordOrKeyfile)
                    } else {
                        config
                            .unlock(trimmed.as_bytes(), keyfile, &self.lock.totp_code)
                            .map(|unlocked| (unlocked, true))
                    }
                }
                Err(error) => Err(error),
            }
        };

        match outcome {
            Ok((unlocked, whitespace_ignored)) => {
                self.master_key = Some(Arc::new(unlocked.into_master_key()));
                self.lock.clear_credentials();
                self.lock.error = None;
                self.lock.password_hint = None;
                self.lock.notice = None;
                self.lock_reason = None;
                self.screen = Screen::Explorer;
                self.last_refresh = Instant::now();
                self.refresh_entries();
                self.status_message = Some(if whitespace_ignored {
                    "Vault unlocked. Leading/trailing whitespace in the password was ignored."
                        .to_owned()
                } else {
                    "Vault unlocked. Drop files here to encrypt them.".to_owned()
                });
            }
            Err(error) => {
                self.lock.error = Some(match error {
                    AuthError::KeyfileRequired => {
                        "Select the master.key file to unlock.".to_owned()
                    }
                    AuthError::InvalidPasswordOrKeyfile => {
                        "Invalid password or key file.".to_owned()
                    }
                    AuthError::InvalidTotpCode => "Invalid or expired TOTP code.".to_owned(),
                    other => other.to_string(),
                });
                if whitespace_present {
                    self.lock.password_hint = Some(
                        "The password starts or ends with whitespace. The trimmed variant was tried too; remove accidental spaces or check Caps Lock and keyboard layout."
                            .to_owned(),
                    );
                }
            }
        }
    }

    /// Starts a recovery reset using the 24-character recovery code.
    pub fn recovery_start(&mut self) {
        let Some(config) = &self.config else {
            return;
        };
        if let Err(message) =
            validate_new_password_input(&self.lock.new_password, &self.lock.confirm_new_password)
        {
            self.lock.error = Some(message.to_owned());
            return;
        }
        match VaultSetup::reset_with_recovery(
            config,
            &self.lock.recovery_code,
            self.lock.new_password.as_bytes(),
            None,
        ) {
            Ok(setup) => {
                self.lock.pending_reset = Some(setup);
                self.lock.error = None;
                self.lock.reset_totp_code.zeroize();
                self.lock.reset_recovery_reveal_until = None;
                self.lock.reset_recovery_saved = false;
                self.lock.reset_recovery_notice = None;
            }
            Err(error) => {
                self.lock.error = Some(match error {
                    AuthError::InvalidRecoveryCode => "Invalid recovery code.".to_owned(),
                    AuthError::WeakPassword => {
                        "The new password must have at least 12 characters.".to_owned()
                    }
                    other => other.to_string(),
                });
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
            Ok(()) => match VaultConfig::load_from_dir(&self.vault_dir) {
                Ok(config) => {
                    self.config = Some(config);
                    self.lock.clear_credentials();
                    self.lock.error = None;
                    self.lock.notice = Some(
                        "Recovery complete. Unlock with the new password, new authenticator and new recovery code."
                            .to_owned(),
                    );
                }
                Err(error) => {
                    self.lock.error = Some(format!("Settings saved but not reloaded: {error}"))
                }
            },
            Err(error) => self.lock.error = Some(format!("Could not save settings: {error}")),
        }
    }

    /// Handles drag-and-drop of files onto the explorer.
    pub fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Explorer || self.master_key.is_none() {
            return;
        }
        let dropped: Vec<PathBuf> = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .map(|file| file.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() {
            self.import_files(&dropped);
        }
        let hovering: Vec<PathBuf> = ctx.input(|input| {
            input
                .raw
                .hovered_files
                .iter()
                .filter_map(|file| file.path.clone())
                .collect()
        });
        if !hovering.is_empty() {
            self.status_message = Some(format!("Drop to encrypt {} file(s).", hovering.len()));
        }
    }
}

impl Drop for CryptoSneakerApp {
    fn drop(&mut self) {
        if let Some(mut mounted) = self.mount.take() {
            mounted.force_unmount();
        }
        self.master_key = None;
        self.viewer = None;
        self.entries.clear();
        self.lock.clear_credentials();
        self.setup.reset();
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

/// Chooses how a file should be previewed from its authenticated metadata.
pub fn viewer_kind(metadata: &VaultMetadata) -> Option<&'static str> {
    let mime = metadata.mime_type.to_ascii_lowercase();
    if mime.starts_with("image/png")
        || mime.starts_with("image/jpeg")
        || mime.starts_with("image/webp")
    {
        return Some("image");
    }
    if mime.starts_with("application/pdf") {
        return Some("pdf");
    }
    if mime.starts_with("text/") {
        return Some("text");
    }
    let extension = Path::new(&metadata.original_name)
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("png" | "jpg" | "jpeg" | "webp") => Some("image"),
        Some("pdf") => Some("pdf"),
        Some(
            "txt" | "text" | "log" | "md" | "rst" | "ini" | "cfg" | "conf" | "toml" | "yaml"
            | "yml" | "json" | "xml" | "csv" | "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "c"
            | "h" | "cpp" | "hpp" | "cs" | "go" | "java" | "sh" | "ps1" | "bat" | "cmd" | "sql"
            | "html" | "css",
        ) => Some("text"),
        _ => None,
    }
}

fn load_image_texture(
    bytes: &[u8],
    ctx: &egui::Context,
) -> Result<(TextureHandle, [usize; 2]), String> {
    let image = image::load_from_memory(bytes).map_err(|error| error.to_string())?;
    let rgba = image.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_image = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    let texture = ctx.load_texture(
        "cryptosneaker-secure-image",
        color_image,
        egui::TextureOptions::LINEAR,
    );
    Ok((texture, size))
}

fn load_pdf_textures(
    bytes: &[u8],
    ctx: &egui::Context,
) -> Result<(Vec<TextureHandle>, usize), String> {
    use hayro::hayro_interpret::InterpreterSettings;
    use hayro::hayro_syntax::Pdf;
    use hayro::{render_pdf, RenderSettings};

    let pdf = Pdf::new(bytes.to_vec()).map_err(|error| format!("{error:?}"))?;
    let total_pages = pdf.pages().len();
    let pages_to_render = total_pages.min(MAX_PDF_PAGES);
    let mut textures = Vec::with_capacity(pages_to_render);

    for page_index in 0..pages_to_render {
        let rendered = render_pdf(
            &pdf,
            1.25,
            InterpreterSettings::default(),
            &RenderSettings::default(),
            Some(page_index..=page_index),
        )
        .ok_or_else(|| "renderer returned no page".to_owned())?;
        let Some(pixmap) = rendered.into_iter().next() else {
            continue;
        };
        let width = usize::from(pixmap.width());
        let height = usize::from(pixmap.height());
        if width == 0 || height == 0 {
            continue;
        }
        let color_image =
            egui::ColorImage::from_rgba_premultiplied([width, height], pixmap.data_as_u8_slice());
        textures.push(ctx.load_texture(
            format!("cryptosneaker-secure-pdf-{page_index}"),
            color_image,
            egui::TextureOptions::LINEAR,
        ));
    }

    if textures.is_empty() {
        return Err("the PDF has no renderable pages".to_owned());
    }
    Ok((textures, total_pages))
}

fn unique_vault_path(vault_dir: &Path) -> Result<PathBuf, crypto::CryptoError> {
    for _ in 0..32 {
        let mut random = [0u8; 16];
        crypto::fill_random(&mut random)?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut name = String::with_capacity(32 + 6);
        for byte in random {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        name.push_str(".vault");
        let candidate = vault_dir.join(name);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(crypto::CryptoError::AllocationFailed)
}

/// Formats a byte count for display.
#[must_use]
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Formats Unix seconds as `YYYY-MM-DD HH:MM UTC`.
#[must_use]
pub fn format_timestamp(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let time = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        time / 3600,
        (time % 3600) / 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days algorithm.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_formatting_is_human_readable() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1024), "1.0 KiB");
        assert_eq!(format_size(1024 * 1024), "1.0 MiB");
        assert_eq!(format_size(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn timestamp_formatting_handles_epoch_and_known_dates() {
        assert_eq!(format_timestamp(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_timestamp(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(
            format_timestamp(1_700_000_000 + 86_400),
            "2023-11-15 22:13 UTC"
        );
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
    fn viewer_kind_uses_mime_and_extension() {
        let image = VaultMetadata::new("a.png", 0, 0, "image/png").unwrap();
        let pdf = VaultMetadata::new("a.pdf", 0, 0, "application/pdf").unwrap();
        let text = VaultMetadata::new("a.rs", 0, 0, "text/plain").unwrap();
        let binary = VaultMetadata::new("a.bin", 0, 0, "application/octet-stream").unwrap();
        assert_eq!(viewer_kind(&image), Some("image"));
        assert_eq!(viewer_kind(&pdf), Some("pdf"));
        assert_eq!(viewer_kind(&text), Some("text"));
        assert_eq!(viewer_kind(&binary), None);
    }
}
