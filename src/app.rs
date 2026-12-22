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

use crate::auth::{current_unix_time, AuthError, Keyfile, TotpEnrollment, VaultConfig, VaultSetup};
use crate::crypto::{self, KdfParams, MasterKey};
use crate::integrity::{self, IntegrityStatus};
use crate::mount::MountedVault;
use crate::vault_format::{
    decrypt_file, encrypt_bytes_with_options, encrypt_directory_marker,
    metadata_for_path_with_relative, read_metadata_from_file, secure_delete_file,
    unix_timestamp_now, write_atomic_file, CipherSuite, EncryptOptions, EncryptReport, RangeCache,
    VaultMetadata,
};
use crate::win_security::{self, SecurityEvent, SecurityState, ThreatMonitor};

/// Idle time after which an unlocked vault locks itself.
pub const AUTO_LOCK_IDLE: Duration = Duration::from_secs(5 * 60);

/// Text viewer page window. Files of any size are paged through this window
/// using authenticated block range reads instead of being loaded at once.
const TEXT_PAGE_BYTES: usize = 1024 * 1024;

/// Number of leading plaintext bytes inspected to detect text files whose
/// extension/MIME type does not advertise text.
const TEXT_SNIFF_BYTES: u64 = 64 * 1024;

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
    /// Text or source code, loaded one page at a time via range reads.
    Text {
        /// Physical `.vault` file path.
        disk_path: PathBuf,
        /// Plaintext byte offset of the current page.
        offset: u64,
        /// Zeroizing UTF-8 text of the current page.
        page: Zeroizing<String>,
        /// Number of plaintext bytes in the current page.
        page_bytes: u64,
        /// Total plaintext size of the file.
        total_size: u64,
        /// Offsets of previously visited pages for backward navigation.
        history: Vec<u64>,
    },
    /// Lazily rendered PDF document; only the current page texture is kept.
    Pdf {
        /// Parsed PDF with zeroizing backing bytes.
        pdf: Arc<hayro::hayro_syntax::Pdf>,
        /// Zero-based current page.
        page: usize,
        /// Total number of pages in the document.
        total_pages: usize,
        /// Texture of the current page, if it rendered successfully.
        texture: Option<TextureHandle>,
        /// Last rendering error for the current page.
        error: Option<String>,
    },
}

/// Backing bytes for hayro that are wiped when the last reference drops.
struct ZeroizingPdfBytes(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for ZeroizingPdfBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// The built-in Secure Viewer.
pub struct SecureViewer {
    /// Original file name.
    pub title: String,
    /// Decrypted content kept in memory.
    pub content: ViewerContent,
    /// `true` while content is hidden because of a screenshot alarm.
    pub hidden: bool,
    /// Optional expiry timestamp of the opened entry; the viewer closes itself
    /// when the entry expires.
    pub expires_at: Option<u64>,
}

/// In-memory text editor state for creating or editing a vault text file.
/// Plaintext lives only in this zeroizing buffer until saved encrypted.
pub struct TextEditorState {
    /// Existing `.vault` container path; `None` for a new file.
    pub disk_path: Option<PathBuf>,
    /// Existing metadata; `None` for a new file.
    pub metadata: Option<VaultMetadata>,
    /// Virtual path input (editable for new files).
    pub path_input: String,
    /// Editor text buffer, wiped on drop.
    pub text: Zeroizing<String>,
    /// Whether the buffer changed since open/save.
    pub dirty: bool,
    /// Last editor error.
    pub error: Option<String>,
    /// Last editor status.
    pub message: Option<String>,
}

impl TextEditorState {
    fn new_file() -> Self {
        Self {
            disk_path: None,
            metadata: None,
            path_input: "note.txt".to_owned(),
            text: Zeroizing::new(String::new()),
            dirty: false,
            error: None,
            message: None,
        }
    }
}

/// Steps of the first-run setup wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SetupStep {
    /// Choose the master password, optional key file and TOTP option.
    #[default]
    Password,
    /// Scan TOTP QR (when enabled), save recovery code and confirm the first code.
    Totp,
}

/// Setup wizard UI state.
pub struct SetupUiState {
    /// Current wizard step.
    pub step: SetupStep,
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
    /// Whether the new vault requires TOTP two-factor authentication.
    pub totp_enabled: bool,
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
            step: SetupStep::Password,
            password: String::new(),
            confirm_password: String::new(),
            show_password: false,
            show_confirm_password: false,
            use_keyfile: false,
            totp_enabled: true,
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
    /// Whether TOTP should be enabled after the recovery reset.
    pub reset_totp_enabled: bool,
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

impl Default for LockUiState {
    fn default() -> Self {
        Self {
            password: String::new(),
            show_password: false,
            password_hint: None,
            totp_code: String::new(),
            keyfile: None,
            keyfile_name: None,
            recovery_open: false,
            recovery_code: String::new(),
            new_password: String::new(),
            confirm_new_password: String::new(),
            pending_reset: None,
            reset_totp_enabled: true,
            reset_totp_code: String::new(),
            reset_recovery_reveal_until: None,
            reset_recovery_saved: false,
            reset_recovery_notice: None,
            error: None,
            notice: None,
        }
    }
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
        self.reset_totp_enabled = true;
        self.reset_recovery_reveal_until = None;
        self.reset_recovery_saved = false;
        self.reset_recovery_notice = None;
    }
}

/// State for enabling or disabling TOTP on an existing unlocked vault.
#[derive(Default)]
pub struct TotpSettingsUiState {
    /// Code entered to confirm disabling TOTP.
    pub code: String,
    /// Pending enrollment when enabling TOTP.
    pub enrollment: Option<TotpEnrollment>,
    /// Code entered to confirm a new TOTP enrollment.
    pub confirm_code: String,
    /// Last TOTP settings error.
    pub error: Option<String>,
}

impl TotpSettingsUiState {
    fn clear(&mut self) {
        self.code.zeroize();
        self.confirm_code.zeroize();
        self.enrollment = None;
        self.error = None;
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
    /// TOTP enable/disable state for the unlocked vault.
    pub totp_settings: TotpSettingsUiState,
    /// Explorer entries.
    pub entries: Vec<VaultEntry>,
    /// Selected explorer entry index.
    pub selected_entry: Option<usize>,
    /// Pending delete confirmation path.
    pub pending_delete: Option<PathBuf>,
    /// Originals from the last successful import, waiting for the user to
    /// confirm whether they should be securely deleted.
    pub(crate) pending_source_delete: Option<Vec<(PathBuf, SourceSnapshot)>>,
    /// Active Secure Viewer.
    pub viewer: Option<SecureViewer>,
    /// Active internal text editor.
    pub editor: Option<TextEditorState>,
    /// Unlocked master key. Wiped when the vault locks or the application exits.
    pub master_key: Option<Arc<MasterKey>>,
    /// Active Work Session Mount Drive.
    pub mount: Option<MountedVault>,
    session_lock: Option<Arc<crate::mount::VaultLock>>,
    /// Background threat monitor.
    pub monitor: Option<ThreatMonitor>,
    /// Latest monitor state snapshot.
    pub security: SecurityState,
    /// Monitor startup error, if any.
    pub monitor_error: Option<String>,
    /// Status message for the explorer.
    pub status_message: Option<String>,
    /// Whether new imports enable per-block compression when beneficial.
    pub compress_imports: bool,
    /// Optional TTL for new imports, entered as a number of days (empty = never).
    pub import_ttl_days: String,
    /// Reason shown on the lock screen.
    pub lock_reason: Option<String>,
    pub(crate) flush_pending: bool,
    pub(crate) daily: daily::Daily,
    pub(crate) backups: backup::BackupUi,
    pub(crate) doctor: doctor_ui::Doctor,
    range_cache: RangeCache,
    pub(crate) job: Option<jobs::Job>,
    pub(crate) scan_only: bool,
    pub(crate) read_errors: usize,
    /// Capture protection was successfully enabled.
    pub capture_protection_ok: bool,
    /// Capture protection error text, if any.
    pub capture_warning: Option<String>,
    /// Result of the executable self-integrity check at startup.
    pub integrity: IntegrityStatus,
    /// When a copied recovery code must be cleared from the clipboard.
    pub(crate) copied_sequence: u32,
    pub(crate) copy_error: bool,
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
            totp_settings: TotpSettingsUiState::default(),
            entries: Vec::new(),
            selected_entry: None,
            pending_delete: None,
            pending_source_delete: None,
            viewer: None,
            editor: None,
            master_key: None,
            mount: None,
            session_lock: None,
            monitor,
            security: SecurityState::default(),
            monitor_error,
            status_message: None,
            compress_imports: true,
            import_ttl_days: String::new(),
            lock_reason: None,
            flush_pending: false,
            daily: Default::default(),
            backups: Default::default(),
            doctor: Default::default(),
            range_cache: RangeCache::default(),
            job: None,
            scan_only: false,
            read_errors: 0,
            capture_protection_ok,
            capture_warning,
            integrity: integrity::verify_own_executable(),
            copied_sequence: 0,
            copy_error: false,
            clipboard_clear_deadline: None,
            hwnd,
            last_refresh: Instant::now(),
        };

        if VaultConfig::exists_in_dir(&app.vault_dir) {
            match load_config_with_attempts(&app.vault_dir) {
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

    /// Imports dropped files and directories into the vault using atomic
    /// encryption. Directory trees keep their virtual relative paths and
    /// include directory marker entries, so empty folders survive too.
    fn import_files(&mut self, paths: &[PathBuf]) {
        if self.daily.read_only() {
            return;
        }
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let expires_at = match compute_import_expiry(&self.import_ttl_days) {
            Ok(expires_at) => expires_at,
            Err(message) => {
                self.status_message = Some(format!("Import cancelled: {message}"));
                return;
            }
        };
        let options = EncryptOptions {
            suite: CipherSuite::default(),
            compress: self.compress_imports,
        };
        let paths = paths.to_vec();
        let vault_dir = self.vault_dir.clone();
        self.pending_source_delete = None;
        self.begin_job("Importing files", 0, move |progress| {
            let mut stats = ImportTreeStats::default();
            let mut errors = Vec::new();
            // Only originals that were imported without any error may be offered
            // for deletion; a previous unanswered prompt is dropped (originals are
            // kept by default).

            let mut delete_candidates = Vec::new();

            for source in &paths {
                progress.check()?;
                if let Err(error) = verified::check_location(source, &vault_dir) {
                    errors.push(format!("{}: {error}", source.display()));
                    continue;
                }
                let metadata = match fs::symlink_metadata(source) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        errors.push(format!("{}: {error}", source.display()));
                        continue;
                    }
                };
                let file_type = metadata.file_type();
                if file_type.is_symlink() {
                    errors.push(format!(
                        "{}: symbolic links are not imported",
                        source.display()
                    ));
                } else if file_type.is_dir() {
                    let errors_before = errors.len();
                    let directory_stats = import_directory_tree(
                        &key,
                        &vault_dir,
                        source,
                        options,
                        expires_at,
                        &mut errors,
                        progress,
                    );
                    stats.files += directory_stats.files;
                    stats.directories += directory_stats.directories;
                    stats.files_checked_for_compression +=
                        directory_stats.files_checked_for_compression;
                    stats.compression_saved_bytes += directory_stats.compression_saved_bytes;
                    stats.files_without_compression_benefit +=
                        directory_stats.files_without_compression_benefit;
                    if errors.len() == errors_before {
                        delete_candidates.push((source.clone(), directory_stats.sources));
                    }
                } else if file_type.is_file() {
                    match import_file_entry(
                        &key, &vault_dir, source, None, options, expires_at, progress,
                    ) {
                        Ok((report, receipt)) => {
                            stats.files += 1;
                            record_import_report(&mut stats, &report);
                            let mut snapshot = SourceSnapshot::default();
                            snapshot.insert(source.clone(), receipt);
                            delete_candidates.push((source.clone(), snapshot));
                        }
                        Err(error) => errors.push(format!("{}: {error}", source.display())),
                    }
                } else {
                    errors.push(format!(
                        "{}: not a regular file or directory",
                        source.display()
                    ));
                }
            }

            progress.check()?;
            let mut summary = format!(
                "Imported {} file(s) and {} director{}.",
                stats.files,
                stats.directories,
                if stats.directories == 1 { "y" } else { "ies" }
            );
            if stats.files > 0 {
                if options.compress {
                    if stats.compression_saved_bytes > 0 {
                        summary.push_str(&format!(
                            " Compression saved {} bytes.",
                            stats.compression_saved_bytes
                        ));
                    }
                    if stats.files_without_compression_benefit > 0 {
                        summary.push_str(&format!(
                            " {} file(s) would not benefit from compression.",
                            stats.files_without_compression_benefit
                        ));
                    }
                } else {
                    summary.push_str(" Compression disabled for this import.");
                }
            }
            if let Some(expires_at) = expires_at {
                summary.push_str(&format!(" New entries expire at Unix time {expires_at}."));
            }
            if !delete_candidates.is_empty() {
                summary.push_str(
                    " Original file(s) are still on disk; confirm or decline deletion below.",
                );
            }
            let message = if errors.is_empty() {
                summary
            } else {
                format!("{summary} {} failed: {}", errors.len(), errors.join("; "))
            };
            Ok(jobs::Output::Imported(message, delete_candidates))
        });
    }

    /// Securely deletes the original plaintext files/folders from the last
    /// successful import after the user confirmed the prompt.
    pub fn delete_pending_sources(&mut self) {
        if self.daily.read_only() {
            return;
        }
        let Some(paths) = self.pending_source_delete.take() else {
            return;
        };
        let mut deleted_files = 0usize;
        let mut deleted_dirs = 0usize;
        let mut errors = Vec::new();
        let Some(key) = self.master_key.as_deref() else {
            return;
        };
        for (path, snapshot) in &paths {
            secure_delete_source_path(
                key,
                path,
                snapshot,
                &mut deleted_files,
                &mut deleted_dirs,
                &mut errors,
            );
        }
        self.status_message = Some(if errors.is_empty() {
            format!(
                "Deleted original plaintext: {deleted_files} file(s), {deleted_dirs} folder(s) (best-effort overwrite with zeros)."
            )
        } else {
            format!(
                "Deleted original {deleted_files} file(s), {deleted_dirs} folder(s). Errors: {}",
                errors.join("; ")
            )
        });
    }

    /// Keeps the original files from the last import untouched.
    pub fn cancel_pending_source_delete(&mut self) {
        self.pending_source_delete = None;
        self.status_message = Some("Original file(s) kept.".to_owned());
    }

    /// Opens an explorer entry in the Secure Viewer.
    pub fn open_entry(&mut self, index: usize, _ctx: &egui::Context) {
        self.clear_private();
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        if entry.metadata.is_directory {
            self.status_message =
                Some("This is a directory entry. Open a file inside it instead.".to_owned());
            return;
        }
        if entry.metadata.is_expired(unix_timestamp_now().unwrap_or(0)) {
            self.refresh_entries();
            self.status_message = Some("This file has expired.".to_owned());
            return;
        }
        let Some(key) = &self.master_key else {
            return;
        };

        let metadata = entry.metadata.clone();
        let title = metadata.original_name.clone();
        let mime = metadata.mime_type.to_ascii_lowercase();

        let content = match viewer_kind(&metadata) {
            Some(kind @ ("image" | "pdf")) => {
                let key = key.clone();
                self.begin_job(
                    "Opening document",
                    metadata.original_size,
                    move |progress| jobs::preview(key, entry, kind, progress),
                );
                return;
            }
            Some("text") => {
                match open_text_viewer(
                    &mut self.range_cache,
                    key,
                    &entry.disk_path,
                    metadata.original_size,
                    0,
                ) {
                    Ok(content) => content,
                    Err(error) => {
                        self.status_message = Some(format!("Could not open file: {error}"));
                        return;
                    }
                }
            }
            _ => {
                // Unknown extension/MIME: inspect a leading plaintext range
                // instead of loading the whole file, and show it as paged text
                // when it looks like UTF-8 text (for example JSON with a
                // non-standard extension).
                let prefix = if metadata.original_size == 0 {
                    Zeroizing::new(Vec::new())
                } else {
                    let length = metadata.original_size.min(TEXT_SNIFF_BYTES + 4);
                    match self.range_cache.read(key, &entry.disk_path, 0, length) {
                        Ok((_, bytes)) => bytes,
                        Err(error) => {
                            self.status_message = Some(format!("Could not open file: {error}"));
                            return;
                        }
                    }
                };
                if !looks_like_text_prefix(&prefix) {
                    self.status_message = Some(format!(
                        "Preview is not supported for {} ({mime}). Export it to open it.",
                        title
                    ));
                    return;
                }
                match open_text_viewer(
                    &mut self.range_cache,
                    key,
                    &entry.disk_path,
                    metadata.original_size,
                    0,
                ) {
                    Ok(content) => content,
                    Err(error) => {
                        self.status_message = Some(format!("Could not open file: {error}"));
                        return;
                    }
                }
            }
        };

        self.viewer = Some(SecureViewer {
            title,
            content,
            hidden: false,
            expires_at: metadata.expires_at,
        });
    }

    /// Loads the next text page in the Secure Viewer.
    pub fn viewer_text_next(&mut self) {
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let ViewerContent::Text {
            disk_path,
            offset,
            page,
            page_bytes,
            total_size,
            history,
        } = &mut viewer.content
        else {
            return;
        };
        let next = offset.saturating_add(*page_bytes);
        if *page_bytes == 0 || next >= *total_size {
            return;
        }
        match read_text_page(&mut self.range_cache, key, disk_path, *total_size, next) {
            Ok((new_page, new_len)) => {
                history.push(*offset);
                *offset = next;
                *page_bytes = new_len;
                *page = new_page;
            }
            Err(error) => {
                self.status_message = Some(format!("Could not load text page: {error}"));
            }
        }
    }

    /// Loads the previous text page in the Secure Viewer.
    pub fn viewer_text_previous(&mut self) {
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let ViewerContent::Text {
            disk_path,
            offset,
            page,
            page_bytes,
            total_size,
            history,
        } = &mut viewer.content
        else {
            return;
        };
        let Some(&previous) = history.last() else {
            return;
        };
        match read_text_page(&mut self.range_cache, key, disk_path, *total_size, previous) {
            Ok((new_page, new_len)) => {
                history.pop();
                *offset = previous;
                *page_bytes = new_len;
                *page = new_page;
            }
            Err(error) => {
                self.status_message = Some(format!("Could not load text page: {error}"));
            }
        }
    }

    /// Renders a specific PDF page on demand in the Secure Viewer.
    pub fn viewer_pdf_go_to(&mut self, target: usize, _ctx: &egui::Context) {
        let Some(SecureViewer {
            content: ViewerContent::Pdf {
                pdf, total_pages, ..
            },
            ..
        }) = &self.viewer
        else {
            return;
        };
        if target >= *total_pages {
            return;
        }
        let pdf = pdf.clone();
        self.begin_job("Rendering PDF page", 0, move |progress| {
            progress.check()?;
            let texture = render_pdf_page(&pdf, target)?;
            progress.check()?;
            Ok(jobs::Output::Page(target, texture))
        });
    }

    /// Stream one verified file or a complete tree to a new destination.
    pub fn export_entry(&mut self, index: usize) {
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        let Some(key) = self.master_key.clone() else {
            return;
        };
        if entry.metadata.is_directory {
            let Some(parent) = rfd::FileDialog::new().pick_folder() else {
                return;
            };
            let root = entry.metadata.relative_path_str().to_owned();
            let prefix = format!("{root}/");
            let entries: Vec<_> = self
                .entries
                .iter()
                .filter(|e| {
                    let path = e.metadata.relative_path_str();
                    path == root || path.starts_with(&prefix)
                })
                .cloned()
                .collect();
            let total = entries
                .iter()
                .fold(0u64, |sum, e| sum.saturating_add(e.metadata.original_size));
            self.begin_job("Exporting folder", total, move |progress| {
                let stats =
                    jobs::export_directory_entries(&key, &entries, &root, &parent, progress)?;
                Ok(jobs::Output::Message(format!(
                    "Exported {} files and {} folders. Skipped {} expired entries.",
                    stats.files, stats.directories, stats.skipped_expired
                )))
            });
        } else {
            let Some(target) = rfd::FileDialog::new()
                .set_file_name(&entry.metadata.original_name)
                .save_file()
            else {
                return;
            };
            self.begin_job(
                "Exporting file",
                entry.metadata.original_size,
                move |progress| {
                    jobs::export_file(&key, &entry, &target, progress)?;
                    Ok(jobs::Output::Message(format!(
                        "Exported verified file to {}",
                        target.display()
                    )))
                },
            );
        }
    }

    /// Best-effort secure deletion of an entry. Deleting a directory marker
    /// also deletes every entry whose virtual path is inside that directory.
    pub fn delete_entry(&mut self, disk_path: &Path) {
        if self.daily.read_only() {
            return;
        }
        self.range_cache.clear();
        let directory_prefix = self
            .entries
            .iter()
            .find(|entry| entry.disk_path == disk_path && entry.metadata.is_directory)
            .map(|entry| format!("{}/", entry.metadata.relative_path_str()));
        let targets: Vec<PathBuf> = match &directory_prefix {
            Some(prefix) => self
                .entries
                .iter()
                .filter(|entry| {
                    entry.disk_path == disk_path
                        || entry.metadata.relative_path_str().starts_with(prefix)
                })
                .map(|entry| entry.disk_path.clone())
                .collect(),
            None => vec![disk_path.to_path_buf()],
        };

        let mut deleted = 0usize;
        let mut errors = Vec::new();
        for target in &targets {
            match secure_delete_file(target) {
                Ok(()) => deleted += 1,
                Err(error) => errors.push(format!("{}: {error}", target.display())),
            }
        }
        self.status_message = Some(if errors.is_empty() {
            if directory_prefix.is_some() {
                format!("Directory and {deleted} container(s) overwritten with zeros and deleted.")
            } else {
                "File overwritten with zeros and deleted.".to_owned()
            }
        } else {
            format!(
                "Deleted {deleted} of {} container(s). Errors: {}",
                targets.len(),
                errors.join("; ")
            )
        });
        self.pending_delete = None;
        self.refresh_entries();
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
                        if crate::mount::transaction::pending(&self.vault_dir)? {
                            return Err(crate::mount::MountError::InvalidOptions);
                        }
                        return Ok(None);
                    }
                    crate::mount::transaction::recover(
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
                if self.daily.mode != daily::Mode::Internal {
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

    /// Opens the internal editor for a new text file.
    pub fn open_new_editor(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.viewer = None;
        self.editor = Some(TextEditorState::new_file());
    }

    /// Opens a text entry in the internal editor.
    pub fn open_editor_for_entry(&mut self, index: usize) {
        if self.daily.read_only() {
            return;
        }
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        if entry.metadata.is_directory {
            self.status_message = Some("Directory entries cannot be edited as text.".to_owned());
            return;
        }
        if entry.metadata.is_expired(unix_timestamp_now().unwrap_or(0)) {
            self.refresh_entries();
            self.status_message = Some("This file has expired.".to_owned());
            return;
        }
        let Some(key) = &self.master_key else {
            return;
        };
        let decrypted = match decrypt_file(key, &entry.disk_path) {
            Ok(decrypted) => decrypted,
            Err(error) => {
                self.status_message = Some(format!("Could not open file for editing: {error}"));
                return;
            }
        };
        if !looks_like_text(decrypted.plaintext()) {
            self.status_message = Some(
                "File is not UTF-8 text (or contains binary control bytes); binary editing is not supported."
                    .to_owned(),
            );
            return;
        }
        let text = match std::str::from_utf8(decrypted.plaintext()) {
            Ok(text) => text.to_owned(),
            Err(_) => {
                self.status_message =
                    Some("File is not valid UTF-8 text; export it to edit externally.".to_owned());
                return;
            }
        };
        self.viewer = None;
        self.editor = Some(TextEditorState {
            disk_path: Some(entry.disk_path),
            metadata: Some(entry.metadata.clone()),
            path_input: entry.metadata.relative_path_str().to_owned(),
            text: Zeroizing::new(text),
            dirty: false,
            error: None,
            message: None,
        });
    }

    /// Saves the internal editor buffer directly into an encrypted `.vault`.
    pub fn save_editor(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.range_cache.clear();
        let Some(key) = self.master_key.clone() else {
            if let Some(editor) = &mut self.editor {
                editor.error = Some("Vault is locked.".to_owned());
            }
            return;
        };
        let outcome: Result<(PathBuf, VaultMetadata), String> = {
            let Some(editor) = self.editor.as_mut() else {
                return;
            };
            editor.error = None;
            editor.message = None;
            if let Some(disk_path) = editor.disk_path.clone() {
                match editor.metadata.clone() {
                    Some(metadata) => update_text_entry(&key, &disk_path, &metadata, &editor.text)
                        .map(|metadata| (disk_path, metadata)),
                    None => Err("Existing file metadata is missing.".to_owned()),
                }
            } else {
                let normalized = match normalize_editor_path(&editor.path_input) {
                    Ok(path) => path,
                    Err(error) => {
                        editor.error = Some(error);
                        return;
                    }
                };
                let collision = self.entries.iter().any(|entry| {
                    entry
                        .metadata
                        .relative_path_str()
                        .eq_ignore_ascii_case(&normalized)
                });
                if collision {
                    Err(format!(
                        "A file or directory named {normalized} already exists."
                    ))
                } else {
                    create_text_entry(&key, &self.vault_dir, &normalized, &editor.text)
                }
            }
        };
        let Some(editor) = self.editor.as_mut() else {
            return;
        };
        match outcome {
            Ok((disk_path, metadata)) => {
                editor.disk_path = Some(disk_path);
                editor.path_input = metadata.relative_path_str().to_owned();
                editor.metadata = Some(metadata);
                editor.dirty = false;
                editor.error = None;
                editor.message = Some(
                    "Saved directly into the encrypted vault (AEAD and SHA-256 verified)."
                        .to_owned(),
                );
                let message = editor.message.clone();
                self.status_message = message;
                self.refresh_entries();
            }
            Err(error) => editor.error = Some(error),
        }
    }

    /// Closes the internal text editor and wipes its plaintext buffer.
    pub fn close_editor(&mut self) {
        self.editor = None;
    }

    /// Handles drag-and-drop of files onto the explorer.
    pub fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        if self.daily.read_only() {
            return;
        }
        if self.screen != Screen::Explorer
            || self.master_key.is_none()
            || self.job.is_some()
            || self.backups.open
            || self.doctor.open
            || self.mount.is_some()
        {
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
            self.preview_import(dropped);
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
        self.save_daily();
        self.clear_private();
        self.job.take();
        if let Some(mounted) = self.mount.take() {
            if let Err(error) = mounted.normal_unmount() {
                eprintln!("Final vault flush failed: {error}");
            }
        }
        self.viewer = None;
        self.editor = None;
        self.entries.clear();
        self.master_key = None;
        self.session_lock = None;
        self.lock.clear_credentials();
        self.totp_settings.clear();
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

fn is_allowed_text(text: &str) -> bool {
    !text
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
}

/// Returns `true` when the bytes look like UTF-8 text: valid UTF-8, no NUL
/// bytes and no control characters other than tab/CR/LF. Used to decide
/// whether the internal editor can open a file.
#[must_use]
pub fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    is_allowed_text(text)
}

/// Like [`looks_like_text`], but tolerates an incomplete UTF-8 sequence at the
/// very end. Used to sniff a leading range of a large file whose extension or
/// MIME type does not advertise text (for example JSON saved as `.dat`).
#[must_use]
pub fn looks_like_text_prefix(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return false;
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            let Ok(prefix) = std::str::from_utf8(&bytes[..error.valid_up_to()]) else {
                return false;
            };
            prefix
        }
        Err(_) => return false,
    };
    is_allowed_text(text)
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

fn decode_image(bytes: &[u8]) -> Result<egui::ColorImage, String> {
    let rgba = image::load_from_memory(bytes)
        .map_err(|error| error.to_string())?
        .into_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let pixels = Zeroizing::new(rgba.into_raw());
    Ok(egui::ColorImage::from_rgba_unmultiplied(size, &pixels))
}

/// Reads one zeroizing text page with an authenticated block range read.
fn read_text_page(
    cache: &mut RangeCache,
    key: &MasterKey,
    disk_path: &Path,
    total_size: u64,
    offset: u64,
) -> Result<(Zeroizing<String>, u64), String> {
    if total_size == 0 || offset >= total_size {
        return Ok((Zeroizing::new(String::new()), 0));
    }
    let remaining = total_size - offset;
    // Request a few extra bytes so a UTF-8 code point split at the end of the
    // window can be completed instead of being cut in half.
    let request = remaining.min(TEXT_PAGE_BYTES as u64 + 4);
    let (_, bytes) = cache
        .read(key, disk_path, offset, request)
        .map_err(|error| error.to_string())?;
    let valid_bytes = match std::str::from_utf8(&bytes) {
        Ok(_) => bytes.len(),
        Err(error) if error.error_len().is_none() => error.valid_up_to(),
        Err(_) => bytes.len(),
    };
    let take = if valid_bytes == 0 && !bytes.is_empty() {
        bytes.len()
    } else {
        valid_bytes
    };
    let text = String::from_utf8_lossy(&bytes[..take]).into_owned();
    Ok((Zeroizing::new(text), take as u64))
}

fn open_text_viewer(
    cache: &mut RangeCache,
    key: &MasterKey,
    disk_path: &Path,
    total_size: u64,
    offset: u64,
) -> Result<ViewerContent, String> {
    let (page, page_bytes) = read_text_page(cache, key, disk_path, total_size, offset)?;
    Ok(ViewerContent::Text {
        disk_path: disk_path.to_path_buf(),
        offset,
        page,
        page_bytes,
        total_size,
        history: Vec::new(),
    })
}

fn render_pdf_page(
    pdf: &hayro::hayro_syntax::Pdf,
    page_index: usize,
) -> Result<Option<egui::ColorImage>, String> {
    use hayro::hayro_interpret::InterpreterSettings;
    use hayro::{render_pdf, RenderSettings};

    let rendered = render_pdf(
        pdf,
        1.25,
        InterpreterSettings::default(),
        &RenderSettings::default(),
        Some(page_index..=page_index),
    )
    .ok_or_else(|| "renderer returned no page".to_owned())?;
    let Some(pixmap) = rendered.into_iter().next() else {
        return Ok(None);
    };
    let width = usize::from(pixmap.width());
    let height = usize::from(pixmap.height());
    if width == 0 || height == 0 {
        return Ok(None);
    }
    let color_image =
        egui::ColorImage::from_rgba_premultiplied([width, height], pixmap.data_as_u8_slice());
    Ok(Some(color_image))
}

mod backup;
pub(crate) mod daily;
mod doctor_ui;
mod jobs;
mod verified;
use verified::{Receipt, SourceSnapshot};

#[derive(Default)]
struct ImportTreeStats {
    sources: SourceSnapshot,
    files: usize,
    directories: usize,
    files_checked_for_compression: usize,
    compression_saved_bytes: u64,
    files_without_compression_benefit: usize,
}

fn record_import_report(stats: &mut ImportTreeStats, report: &EncryptReport) {
    if !report.compression_enabled {
        return;
    }
    stats.files_checked_for_compression += 1;
    stats.compression_saved_bytes = stats
        .compression_saved_bytes
        .saturating_add(report.saved_bytes);
    if report.blocks > 0 && report.compressed_blocks == 0 {
        stats.files_without_compression_benefit += 1;
    }
}

fn compute_import_expiry(ttl_text: &str) -> Result<Option<u64>, String> {
    let trimmed = ttl_text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let days: u64 = trimmed
        .parse()
        .map_err(|_| "TTL must be a whole number of days.".to_owned())?;
    if days == 0 {
        return Ok(None);
    }
    let seconds = days
        .checked_mul(86_400)
        .ok_or_else(|| "TTL is too large.".to_owned())?;
    let now = unix_timestamp_now().map_err(|error| error.to_string())?;
    let expires_at = now
        .checked_add(seconds)
        .ok_or_else(|| "TTL is too large.".to_owned())?;
    Ok(Some(expires_at))
}

fn import_file_entry(
    key: &MasterKey,
    vault_dir: &Path,
    source: &Path,
    relative_path: Option<&str>,
    options: EncryptOptions,
    expires_at: Option<u64>,
    progress: &jobs::Progress,
) -> Result<(EncryptReport, Receipt), String> {
    let mut metadata = metadata_for_path_with_relative(source, None, relative_path)
        .map_err(|error| error.to_string())?;
    if let Some(expires_at) = expires_at {
        metadata = metadata
            .with_expires_at(expires_at)
            .map_err(|error| error.to_string())?;
    }
    let destination = unique_vault_path(vault_dir).map_err(|error| error.to_string())?;
    let (guard, receipt) =
        Receipt::capture(source, &destination, &metadata).map_err(|e| e.to_string())?;
    let report = crate::vault_format::encrypt_open_file(
        key,
        guard,
        &destination,
        &metadata,
        options,
        &|n| {
            progress.check().map_err(std::io::Error::other)?;
            progress.advance(n);
            Ok(())
        },
    )
    .map_err(|e| e.to_string())?;
    Ok((report, receipt))
}

fn import_directory_marker(
    source: &Path,
    key: &MasterKey,
    vault_dir: &Path,
    relative_path: &str,
    expires_at: Option<u64>,
    stats: &mut ImportTreeStats,
    errors: &mut Vec<String>,
) -> bool {
    let created_at = match unix_timestamp_now() {
        Ok(value) => value,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    let metadata = match VaultMetadata::directory(relative_path, created_at) {
        Ok(metadata) => metadata,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    let metadata = match expires_at {
        Some(expires_at) => match metadata.with_expires_at(expires_at) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("{relative_path}: {error}"));
                return false;
            }
        },
        None => metadata,
    };
    let destination = match unique_vault_path(vault_dir) {
        Ok(path) => path,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    let (_guard, receipt) = match Receipt::capture(source, &destination, &metadata) {
        Ok(pair) => pair,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    match encrypt_directory_marker(key, &destination, &metadata) {
        Ok(()) => {
            stats.sources.insert(source.to_owned(), receipt);
            stats.directories += 1;
            true
        }
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            false
        }
    }
}

struct ImportWalk<'a> {
    progress: &'a jobs::Progress,
    key: &'a MasterKey,
    vault_dir: &'a Path,
    options: EncryptOptions,
    expires_at: Option<u64>,
}

/// Best-effort recursive deletion of original plaintext files, overwriting each
/// file with zeros first. Symlinks are never followed or deleted, and folders
/// are removed only when every entry inside them was deleted.
fn secure_delete_source_path(
    key: &MasterKey,
    path: &Path,
    snapshot: &SourceSnapshot,
    deleted_files: &mut usize,
    deleted_dirs: &mut usize,
    errors: &mut Vec<String>,
) -> bool {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            errors.push(format!("{}: {error}", path.display()));
            return false;
        }
    };
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        errors.push(format!(
            "{}: symbolic links are not deleted",
            path.display()
        ));
        return false;
    }
    let Some(original) = snapshot.get(path) else {
        errors.push(format!("{}: not imported, kept", path.display()));
        return false;
    };
    if file_type.is_file() {
        return match original.erase(key, path) {
            Ok(()) => {
                *deleted_files += 1;
                true
            }
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                false
            }
        };
    }
    if verified::plain_directory(&metadata) {
        let guard = match original.directory(key, path) {
            Ok(guard) => guard,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                return false;
            }
        };
        let read_dir = match fs::read_dir(path) {
            Ok(entries) => entries,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                return false;
            }
        };
        let mut all_ok = true;
        for entry in read_dir {
            match entry {
                Ok(entry) => {
                    if !secure_delete_source_path(
                        key,
                        &entry.path(),
                        snapshot,
                        deleted_files,
                        deleted_dirs,
                        errors,
                    ) {
                        all_ok = false;
                    }
                }
                Err(error) => {
                    errors.push(format!("{}: {error}", path.display()));
                    all_ok = false;
                }
            }
        }
        if !all_ok {
            errors.push(format!(
                "{}: folder kept because some entries could not be deleted",
                path.display()
            ));
            return false;
        }
        return match verified::dispose(&guard) {
            Ok(()) => {
                *deleted_dirs += 1;
                true
            }
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                false
            }
        };
    }
    errors.push(format!(
        "{}: not a regular file or directory",
        path.display()
    ));
    false
}

fn import_directory_tree(
    key: &MasterKey,
    vault_dir: &Path,
    source_dir: &Path,
    options: EncryptOptions,
    expires_at: Option<u64>,
    errors: &mut Vec<String>,
    progress: &jobs::Progress,
) -> ImportTreeStats {
    let mut stats = ImportTreeStats::default();
    let Some(root_name) = source_dir.file_name().and_then(|name| name.to_str()) else {
        errors.push(format!(
            "{}: directory name is missing or not valid Unicode",
            source_dir.display()
        ));
        return stats;
    };
    let relative_root = root_name.to_owned();
    if import_directory_marker(
        source_dir,
        key,
        vault_dir,
        &relative_root,
        expires_at,
        &mut stats,
        errors,
    ) {
        let walk = ImportWalk {
            progress,
            key,
            vault_dir,
            options,
            expires_at,
        };
        import_directory_contents(&walk, source_dir, &relative_root, &mut stats, errors);
    }
    stats
}

fn import_directory_contents(
    walk: &ImportWalk<'_>,
    source_dir: &Path,
    virtual_dir: &str,
    stats: &mut ImportTreeStats,
    errors: &mut Vec<String>,
) {
    match fs::symlink_metadata(source_dir) {
        Ok(metadata) if verified::plain_directory(&metadata) => {}
        Ok(_) => {
            errors.push(format!("{}: expected directory", source_dir.display()));
            return;
        }
        Err(error) => {
            errors.push(format!("{}: {error}", source_dir.display()));
            return;
        }
    }
    let read_dir = match fs::read_dir(source_dir) {
        Ok(entries) => entries,
        Err(error) => {
            errors.push(format!("{}: {error}", source_dir.display()));
            return;
        }
    };
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in read_dir {
        if walk.progress.check().is_err() {
            return;
        }
        match entry {
            Ok(entry) => entries.push(entry),
            Err(error) => errors.push(format!("{}: {error}", source_dir.display())),
        }
    }
    entries.sort_by_key(|entry| entry.file_name().to_string_lossy().to_ascii_lowercase());

    for entry in entries {
        if walk.progress.check().is_err() {
            return;
        }
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            errors.push(format!("{}: name is not valid Unicode", path.display()));
            continue;
        };
        let relative_path = format!("{virtual_dir}/{name}");
        let source_metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        let file_type = source_metadata.file_type();
        if file_type.is_symlink() {
            errors.push(format!(
                "{}: symbolic links are not imported",
                path.display()
            ));
        } else if file_type.is_dir() {
            if import_directory_marker(
                &path,
                walk.key,
                walk.vault_dir,
                &relative_path,
                walk.expires_at,
                stats,
                errors,
            ) {
                import_directory_contents(walk, &path, &relative_path, stats, errors);
            }
        } else if file_type.is_file() {
            match import_file_entry(
                walk.key,
                walk.vault_dir,
                &path,
                Some(&relative_path),
                walk.options,
                walk.expires_at,
                walk.progress,
            ) {
                Ok((report, receipt)) => {
                    stats.files += 1;
                    stats.sources.insert(path, receipt);
                    record_import_report(stats, &report);
                }
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        } else {
            errors.push(format!(
                "{}: not a regular file or directory",
                path.display()
            ));
        }
    }
}

/// Deletes expired entries (and everything under an expired directory marker)
/// on a best-effort basis and removes them from `entries`.
fn purge_expired_entries(entries: &mut Vec<VaultEntry>, read_only: bool) -> (usize, Vec<String>) {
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
        match secure_delete_file(path) {
            Ok(()) => removed_paths.push(path.clone()),
            Err(error) => errors.push(format!("{relative}: {error}")),
        }
    }
    entries.retain(|entry| !removed_paths.contains(&entry.disk_path));
    (removed_paths.len(), errors)
}

fn normalize_editor_path(input: &str) -> Result<String, String> {
    let replaced = input.replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    if trimmed.is_empty() {
        return Err("Enter a virtual path such as note.txt or Docs/note.md.".to_owned());
    }
    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err("Path contains an empty, '.' or '..' component.".to_owned());
        }
        components.push(component);
    }
    Ok(components.join("/"))
}

fn create_text_entry(
    key: &MasterKey,
    vault_dir: &Path,
    relative_path: &str,
    text: &str,
) -> Result<(PathBuf, VaultMetadata), String> {
    let leaf = relative_path.rsplit('/').next().unwrap_or(relative_path);
    let created_at = unix_timestamp_now().map_err(|error| error.to_string())?;
    let base = VaultMetadata::new(leaf, text.len() as u64, created_at, "text/plain")
        .map_err(|error| error.to_string())?;
    let metadata = if relative_path.contains('/') {
        base.with_relative_path(relative_path)
            .map_err(|error| error.to_string())?
    } else {
        base
    };
    let container =
        encrypt_bytes_with_options(key, text.as_bytes(), &metadata, EncryptOptions::default())
            .map_err(|error| error.to_string())?;
    let destination = unique_vault_path(vault_dir).map_err(|error| error.to_string())?;
    write_atomic_file(&destination, &container).map_err(|error| error.to_string())?;
    Ok((destination, metadata))
}

fn update_text_entry(
    key: &MasterKey,
    disk_path: &Path,
    metadata: &VaultMetadata,
    text: &str,
) -> Result<VaultMetadata, String> {
    let mut updated = metadata.clone();
    if updated.is_directory {
        return Err("Directory markers cannot be edited as text.".to_owned());
    }
    updated.original_size = text.len() as u64;
    updated.validate().map_err(|error| error.to_string())?;
    let container =
        encrypt_bytes_with_options(key, text.as_bytes(), &updated, EncryptOptions::default())
            .map_err(|error| error.to_string())?;
    write_atomic_file(disk_path, &container).map_err(|error| error.to_string())?;
    Ok(updated)
}

fn load_config_with_attempts(directory: &Path) -> Result<VaultConfig, AuthError> {
    let mut config = VaultConfig::load_from_dir(directory)?;
    // Attempt state is best effort: a missing or corrupt state file starts
    // from a clean counter instead of blocking the lock screen forever.
    let _ = config.load_attempts_from_dir(directory);
    Ok(config)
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
    fn looks_like_text_detects_json_with_unknown_extension() {
        let json = br#"{ "hello": "world", "items": [1, 2, 3] }"#;
        assert!(looks_like_text(json));
        assert!(looks_like_text(b"line one\r\n\tline two\n"));
        assert!(looks_like_text(b""));
        assert!(looks_like_text("\u{feff}{}".as_bytes()));
        assert!(!looks_like_text(b"\x00\x01\x02"));
        assert!(!looks_like_text(&[0xff, 0xfe, 0x00]));
        assert!(!looks_like_text(b"text with \x07 bell"));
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
    #[test]
    fn recursive_directory_import_preserves_tree_and_empty_folders() {
        let unique = format!(
            "cryptosneaker-import-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        let source = base.join("source").join("Docs");
        let vault_dir = base.join("vault");
        fs::create_dir_all(source.join("Sub")).unwrap();
        fs::create_dir_all(source.join("Empty")).unwrap();
        fs::create_dir_all(&vault_dir).unwrap();
        fs::write(source.join("a.txt"), b"hello directory").unwrap();
        fs::write(source.join("Sub").join("b.bin"), [1u8, 2, 3, 4]).unwrap();

        let key = MasterKey::from_bytes([0x5a; 32]);
        let mut errors = Vec::new();
        let stats = import_directory_tree(
            &key,
            &vault_dir,
            &source,
            EncryptOptions::default(),
            None,
            &mut errors,
            &Default::default(),
        );
        assert!(errors.is_empty(), "unexpected import errors: {errors:?}");
        assert_eq!(stats.directories, 3);
        assert_eq!(stats.files, 2);

        let mut found = std::collections::BTreeMap::new();
        for entry in fs::read_dir(&vault_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("vault") {
                let metadata = read_metadata_from_file(&key, &path).unwrap();
                found.insert(metadata.relative_path_str().to_owned(), (path, metadata));
            }
        }
        assert_eq!(found.len(), 5);
        assert!(found["Docs"].1.is_directory);
        assert!(found["Docs/Sub"].1.is_directory);
        assert!(found["Docs/Empty"].1.is_directory);
        assert!(!found["Docs/a.txt"].1.is_directory);
        assert_eq!(found["Docs/a.txt"].1.original_size, 15);
        assert_eq!(found["Docs/Sub/b.bin"].1.original_size, 4);

        let decrypted = decrypt_file(&key, &found["Docs/a.txt"].0).unwrap();
        assert_eq!(decrypted.plaintext(), b"hello directory");
        let decrypted = decrypt_file(&key, &found["Docs/Sub/b.bin"].0).unwrap();
        assert_eq!(decrypted.plaintext(), [1u8, 2, 3, 4]);

        // Export the whole directory tree into a fresh folder.
        let entries: Vec<VaultEntry> = found
            .values()
            .map(|(path, metadata)| VaultEntry {
                disk_path: path.clone(),
                metadata: metadata.clone(),
            })
            .collect();
        let export_dir = base.join("export");
        fs::create_dir_all(&export_dir).unwrap();
        let export_stats = jobs::export_directory_entries(
            &key,
            &entries,
            "Docs",
            &export_dir,
            &Default::default(),
        )
        .expect("complete tree exported without errors");
        assert_eq!(export_stats.files, 2);
        assert_eq!(export_stats.directories, 3);
        assert_eq!(
            fs::read(export_dir.join("Docs").join("a.txt")).unwrap(),
            b"hello directory"
        );
        assert_eq!(
            fs::read(export_dir.join("Docs").join("Sub").join("b.bin")).unwrap(),
            [1u8, 2, 3, 4]
        );
        assert!(export_dir.join("Docs").join("Empty").is_dir());

        // The confirmation may arrive after the source tree has changed.
        let added = source.join("Sub/new.txt");
        let changed = source.join("a.txt");
        fs::write(&added, b"new").unwrap();
        fs::write(&changed, b"changed").unwrap();
        let (mut files, mut dirs) = (0, 0);
        assert!(!secure_delete_source_path(
            &key,
            &source,
            &stats.sources,
            &mut files,
            &mut dirs,
            &mut errors
        ));
        assert_eq!(fs::read(added).unwrap(), b"new");
        assert_eq!(fs::read(changed).unwrap(), b"changed");
        assert!(!source.join("Sub/b.bin").exists());
        assert_eq!((files, dirs), (1, 1));
        assert!(!errors.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn import_options_ttl_expiry_and_purge_work() {
        let unique = format!(
            "cryptosneaker-options-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        let source = base.join("source").join("Temp");
        let vault_dir = base.join("vault");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&vault_dir).unwrap();
        fs::write(source.join("repeat.txt"), vec![b'A'; 100_000]).unwrap();

        assert_eq!(compute_import_expiry("").unwrap(), None);
        assert_eq!(compute_import_expiry("0").unwrap(), None);
        assert!(compute_import_expiry("abc").is_err());
        let now = unix_timestamp_now().unwrap();
        let expires_at = now + 3_600;
        assert!(compute_import_expiry("1").unwrap().unwrap() > now);

        let key = MasterKey::from_bytes([0x6b; 32]);
        let options = EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            compress: true,
        };
        let mut errors = Vec::new();
        let stats = import_directory_tree(
            &key,
            &vault_dir,
            &source,
            options,
            Some(expires_at),
            &mut errors,
            &Default::default(),
        );
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(stats.files, 1);
        assert_eq!(stats.directories, 1);
        assert!(stats.compression_saved_bytes > 50_000);

        let mut entries = Vec::new();
        for entry in fs::read_dir(&vault_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("vault") {
                let metadata = read_metadata_from_file(&key, &path).unwrap();
                assert_eq!(metadata.expires_at, Some(expires_at));
                entries.push(VaultEntry {
                    disk_path: path,
                    metadata,
                });
            }
        }
        assert_eq!(entries.len(), 2);

        // Import an already-expired file and verify that purge removes it.
        let expired_source = base.join("old.txt");
        fs::write(&expired_source, b"old").unwrap();
        let past = now.saturating_sub(10);
        let expired_meta = metadata_for_path_with_relative(&expired_source, None, None)
            .unwrap()
            .with_expires_at(past)
            .unwrap();
        let expired_path = unique_vault_path(&vault_dir).unwrap();
        crate::vault_format::encrypt_file_with_options(
            &key,
            &expired_source,
            &expired_path,
            &expired_meta,
            options,
        )
        .unwrap();
        let expired_entry = VaultEntry {
            disk_path: expired_path.clone(),
            metadata: read_metadata_from_file(&key, &expired_path).unwrap(),
        };
        entries.push(expired_entry);
        let (removed, purge_errors) = purge_expired_entries(&mut entries, false);
        assert_eq!(removed, 1);
        assert!(purge_errors.is_empty());
        assert!(!expired_path.exists(), "expired container must be deleted");
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .all(|entry| entry.metadata.expires_at == Some(expires_at)));

        let _ = fs::remove_dir_all(&base);
    }
    #[test]
    fn editor_backend_creates_and_updates_encrypted_text_files() {
        assert_eq!(
            normalize_editor_path("\\Docs\\note.md").unwrap(),
            "Docs/note.md"
        );
        assert_eq!(normalize_editor_path("/note.txt/").unwrap(), "note.txt");
        for invalid in ["", "/", "Docs/../x", "Docs//x"] {
            assert!(normalize_editor_path(invalid).is_err());
        }

        let unique = format!(
            "cryptosneaker-editor-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        fs::create_dir_all(&base).unwrap();
        let key = MasterKey::from_bytes([0x7c; 32]);
        let (disk_path, metadata) =
            create_text_entry(&key, &base, "Docs/note.md", "hello editor").unwrap();
        assert!(disk_path.is_file());
        assert_eq!(metadata.relative_path_str(), "Docs/note.md");
        assert_eq!(metadata.original_size, 12);
        assert_eq!(metadata.mime_type, "text/plain");
        assert_eq!(read_metadata_from_file(&key, &disk_path).unwrap(), metadata);
        let decrypted = decrypt_file(&key, &disk_path).unwrap();
        assert_eq!(decrypted.plaintext(), b"hello editor");

        let updated = update_text_entry(&key, &disk_path, &metadata, "changed text").unwrap();
        assert_eq!(updated.original_size, 12);
        assert_eq!(updated.relative_path_str(), "Docs/note.md");
        assert_eq!(read_metadata_from_file(&key, &disk_path).unwrap(), updated);
        assert_eq!(
            decrypt_file(&key, &disk_path).unwrap().plaintext(),
            b"changed text"
        );
        assert!(fs::read_dir(&base).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".cryptosneaker-")));

        // Only UTF-8-valid text is accepted by the editor loader path.
        let binary_path = base.join("bin.vault");
        let bin_meta = VaultMetadata::new("bin.bin", 2, 1, "application/octet-stream").unwrap();
        let container =
            encrypt_bytes_with_options(&key, &[0xff, 0xfe], &bin_meta, EncryptOptions::default())
                .unwrap();
        write_atomic_file(&binary_path, &container).unwrap();
        let binary = decrypt_file(&key, &binary_path).unwrap();
        assert!(std::str::from_utf8(binary.plaintext()).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verified_import_rejects_damaged_container_changed_contents_and_links() {
        let base = std::env::temp_dir().join(format!(
            "verified-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let vault = base.join("vault");
        fs::create_dir_all(&vault).unwrap();
        let source = base.join("a");
        fs::write(&source, b"first").unwrap();
        let time = source.metadata().unwrap().modified().unwrap();
        let key = MasterKey::from_bytes([32; 32]);
        let import = || {
            import_file_entry(
                &key,
                &vault,
                &source,
                None,
                EncryptOptions::default(),
                None,
                &Default::default(),
            )
        };
        let (_, receipt) = import().unwrap();
        assert!(verified::check_location(&base, &vault).is_err());
        assert!(verified::check_location(&vault.join("."), &vault).is_err());
        let held = base.join("held");
        fs::rename(&source, &held).unwrap();
        fs::write(&source, b"first").unwrap();
        fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(time)
            .unwrap();
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"first");
        fs::remove_file(&source).unwrap();
        fs::rename(held, &source).unwrap();
        let alias = base.join("alias");
        fs::hard_link(&source, &alias).unwrap();
        assert!(import().is_err());
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&alias).unwrap(), b"first");
        fs::remove_file(alias).unwrap();
        fs::write(&source, b"other").unwrap();
        fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(time)
            .unwrap();
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"other");
        fs::write(&source, b"first").unwrap();
        fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(time)
            .unwrap();
        let container = fs::read_dir(&vault)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let len = container.metadata().unwrap().len();
        fs::File::options()
            .write(true)
            .open(container)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"first");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn confirmed_source_deletion_overwrites_files_and_removes_folders() {
        let unique = format!(
            "cryptosneaker-source-delete-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        let source = base.join("source");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("a.txt"), b"secret a").unwrap();
        let nested = source.join("sub").join("b.txt");
        fs::write(&nested, b"secret b").unwrap();
        let mut permissions = fs::metadata(&nested).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&nested, permissions).unwrap();

        let mut files = 0usize;
        let mut dirs = 0usize;
        let mut errors = Vec::new();
        let vault = base.join("vault");
        fs::create_dir(&vault).unwrap();
        let key = MasterKey::from_bytes([32; 32]);
        let snapshot = import_directory_tree(
            &key,
            &vault,
            &source,
            EncryptOptions::default(),
            None,
            &mut errors,
            &Default::default(),
        )
        .sources;
        assert!(secure_delete_source_path(
            &key,
            &source,
            &snapshot,
            &mut files,
            &mut dirs,
            &mut errors
        ));
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(files, 2);
        assert_eq!(dirs, 2);
        assert!(!source.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn text_viewer_pages_large_files_and_sniffs_unknown_extensions() {
        let unique = format!(
            "cryptosneaker-pages-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        fs::create_dir_all(&base).unwrap();
        let key = MasterKey::from_bytes([0x7d; 32]);

        let mut text = String::new();
        while text.len() < TEXT_PAGE_BYTES * 2 + 123 {
            text.push_str("{\"value\":\"текст €\"}\n");
        }
        let path = base.join("large.vault");
        let metadata =
            VaultMetadata::new("data.dat", text.len() as u64, 1, "application/octet-stream")
                .unwrap();
        let container =
            encrypt_bytes_with_options(&key, text.as_bytes(), &metadata, EncryptOptions::default())
                .unwrap();
        write_atomic_file(&path, &container).unwrap();

        // Unknown MIME/extension is recognized as text from a leading range.
        let prefix = crate::vault_format::decrypt_file_range(&key, &path, 0, 64 * 1024)
            .unwrap()
            .1;
        assert!(looks_like_text_prefix(&prefix));
        let split = "hello €";
        let partial = &split.as_bytes()[..split.len() - 1];
        assert!(looks_like_text_prefix(partial));
        assert!(!looks_like_text(partial));

        let mut offset = 0;
        let mut cache = RangeCache::default();
        let mut collected = String::new();
        let mut pages = 0;
        while offset < metadata.original_size {
            let (page, page_bytes) =
                read_text_page(&mut cache, &key, &path, metadata.original_size, offset).unwrap();
            assert!(page_bytes > 0);
            collected.push_str(&page);
            offset += page_bytes;
            pages += 1;
        }
        assert!(pages >= 3);
        assert_eq!(offset, metadata.original_size);
        assert_eq!(collected, text);
        let _ = fs::remove_dir_all(&base);
    }
}
