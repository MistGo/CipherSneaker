//! Application state and workflows for the CipherSneaker desktop application.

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
use crate::protected::ProtectedBuffer;
#[cfg(test)]
use crate::vault_format::CipherSuite;
use crate::vault_format::{
    decrypt_file, encrypt_bytes_with_options, metadata_for_path_with_relative,
    read_metadata_from_file, unix_timestamp_now, EncryptOptions, EncryptReport, RangeCache,
    VaultMetadata,
};
use crate::win_security::{self, SecurityEvent, SecurityState, SessionEvents, ThreatMonitor};

mod audit;
mod backup;
pub(crate) mod daily;
mod doctor_ui;
mod editor;
mod export;
pub(crate) mod import;
mod jobs;
pub(crate) mod preferences;
mod protected_text;
mod recovery;
mod session;
mod text_encoding;

use crate::storage::verified::{self, Receipt, SourceSnapshot};
pub use editor::TextEditorState;
pub use protected_text::ProtectedText;
use session::load_config_with_attempts;
pub use session::{
    has_outer_whitespace, is_disallowed_password_char, recovery_confirmation_ready,
    sanitize_password_field, validate_new_password_input,
};
pub use text_encoding::TextEncoding;

/// Idle time after which an unlocked vault locks itself.
pub const AUTO_LOCK_IDLE: Duration = Duration::from_secs(5 * 60);
/// Minimum delay before a recovery code can be confirmed from its saved copy.
pub const RECOVERY_COPY_CONFIRMATION_WAIT: Duration = Duration::from_secs(30);

/// Text viewer page window. Files of any size are paged through this window
/// using authenticated block range reads instead of being loaded at once.
const TEXT_PAGE_BYTES: usize = 1024 * 1024;
/// Raw bytes represented by one hexadecimal viewer page.
pub(crate) const HEX_PAGE_BYTES: usize = 4096;
/// Bytes per hexadecimal dump row.
const HEX_ROW_BYTES: usize = 16;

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
        /// Current page with right-aligned IDE-style line numbers, pinned
        /// against paging when Windows accepts `VirtualLock`.
        display: ViewerText,
        /// Concrete encoding used to decode this page.
        encoding: TextEncoding,
        /// Menu selection that produced the concrete `encoding`; may be
        /// [`TextEncoding::Auto`].
        encoding_selection: TextEncoding,
        /// Number of plaintext bytes in the current page.
        page_bytes: u64,
        /// Total plaintext size of the file.
        total_size: u64,
        /// First logical line number shown on this page.
        first_line: u64,
        /// Number of newline bytes in the raw page, used for line numbering.
        page_newlines: u64,
        /// Number of display lines on this page.
        line_count: usize,
        /// Current vertical scroll position and maximum for keyboard scrolling.
        scroll_y: f32,
        scroll_max_y: f32,
        /// Previously visited (byte offset, first line) pairs.
        history: Vec<(u64, u64)>,
    },
    /// Read-only hexadecimal and printable-ASCII dump, loaded one page at a
    /// time through authenticated range reads. Used for arbitrary binary
    /// files and available explicitly for any file.
    Hex {
        /// Physical `.vault` file path.
        disk_path: PathBuf,
        /// Plaintext byte offset of the first byte shown on this page.
        offset: u64,
        /// Formatted offset / hexadecimal / ASCII rows for this page.
        display: ViewerText,
        /// Number of plaintext bytes represented on this page.
        page_bytes: u64,
        /// Total plaintext size of the file.
        total_size: u64,
        /// Previously visited byte offsets.
        history: Vec<u64>,
        /// Current vertical scroll position and maximum for keyboard scrolling.
        scroll_y: f32,
        scroll_max_y: f32,
        /// Text of the "jump to byte offset" field.
        goto_input: String,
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

/// Plaintext prepared for display. Tries to keep the page in a locked buffer
/// and falls back to a zeroizing heap string if `VirtualLock` is refused.
pub struct ViewerText {
    text: ProtectedText,
}

impl ViewerText {
    fn new(text: Zeroizing<String>) -> Self {
        Self {
            text: ProtectedText::from_text(&text),
        }
    }

    /// Text to render in the viewer.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }

    /// Whether the displayed text is pinned against paging.
    #[must_use]
    pub fn is_memory_locked(&self) -> bool {
        self.text.is_memory_locked()
    }

    /// Returns whether the displayed text is temporarily DPAPI-encrypted.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.text.is_sealed()
    }

    #[cfg(windows)]
    pub(crate) fn seal(&mut self) -> Result<(), win_security::SecurityError> {
        self.text.seal()
    }

    #[cfg(windows)]
    pub(crate) fn unseal(&mut self) -> Result<(), win_security::SecurityError> {
        self.text.unseal()
    }
}

/// Backing bytes for hayro that are wiped when the last reference drops.
struct PinnedPdfBytes(ProtectedBuffer);

impl AsRef<[u8]> for PinnedPdfBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Decoded RGBA pixels kept in pinned memory until they are uploaded.
pub(super) struct ProtectedImage {
    size: [usize; 2],
    pixels: ProtectedBuffer,
    premultiplied: bool,
}

impl ProtectedImage {
    /// Logical image dimensions in pixels.
    pub(super) fn resolution(&self) -> [usize; 2] {
        self.size
    }

    /// Creates the egui upload staging image.
    ///
    /// egui and the graphics backend own this short-lived copy. The application
    /// keeps the authoritative decoded pixels only in `ProtectedBuffer`; the
    /// GPU texture and driver caches are outside application memory control.
    fn to_color_image(&self) -> egui::ColorImage {
        if self.premultiplied {
            egui::ColorImage::from_rgba_premultiplied(self.size, &self.pixels)
        } else {
            egui::ColorImage::from_rgba_unmultiplied(self.size, &self.pixels)
        }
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
    pub password: ProtectedText,
    /// Repeated master password.
    pub confirm_password: ProtectedText,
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
    pub totp_code: ProtectedText,
    /// Recovery code is temporarily revealed until this instant.
    pub recovery_reveal_until: Option<Instant>,
    /// User confirmed that the recovery code was saved.
    pub recovery_saved: bool,
    /// The first-run wizard is on the verification-only screen: the code is
    /// no longer displayed and cannot be reopened; only the saved code can be
    /// typed back.
    pub recovery_verify_only: bool,
    /// Recovery code typed back from the saved copy.
    pub recovery_input: ProtectedText,
    /// When the user first revealed, copied or successfully saved the code.
    pub recovery_started_at: Option<Instant>,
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
            password: ProtectedText::new(),
            confirm_password: ProtectedText::new(),
            show_password: false,
            show_confirm_password: false,
            use_keyfile: false,
            totp_enabled: true,
            keyfile: None,
            keyfile_path: None,
            pending_setup: None,
            totp_code: ProtectedText::new(),
            recovery_reveal_until: None,
            recovery_saved: false,
            recovery_verify_only: false,
            recovery_input: ProtectedText::new(),
            recovery_started_at: None,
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
        self.recovery_input.zeroize();
        *self = Self::default();
    }
}

/// Lock screen UI state.
pub struct LockUiState {
    /// Master password input.
    pub password: ProtectedText,
    /// Reveal the password field.
    pub show_password: bool,
    /// Hint about leading/trailing whitespace after a failed unlock.
    pub password_hint: Option<String>,
    /// TOTP input.
    pub totp_code: ProtectedText,
    /// Selected key file.
    pub keyfile: Option<Keyfile>,
    /// Display name of the selected key file.
    pub keyfile_name: Option<String>,
    /// Recovery mode toggle.
    pub recovery_open: bool,
    /// Recovery code input.
    pub recovery_code: ProtectedText,
    /// New password for recovery reset.
    pub new_password: ProtectedText,
    /// Repeated new password for recovery reset.
    pub confirm_new_password: ProtectedText,
    /// Pending reset setup waiting for TOTP confirmation.
    pub pending_reset: Option<VaultSetup>,
    /// Whether TOTP should be enabled after the recovery reset.
    pub reset_totp_enabled: bool,
    /// New TOTP code for reset confirmation.
    pub reset_totp_code: ProtectedText,
    /// New recovery code is temporarily revealed until this instant.
    pub reset_recovery_reveal_until: Option<Instant>,
    /// User confirmed that the new recovery code was saved.
    pub reset_recovery_saved: bool,
    /// New recovery code typed back from the saved copy.
    pub reset_recovery_input: ProtectedText,
    /// When the user first acted on the generated replacement code.
    pub reset_recovery_started_at: Option<Instant>,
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
            password: ProtectedText::new(),
            show_password: false,
            password_hint: None,
            totp_code: ProtectedText::new(),
            keyfile: None,
            keyfile_name: None,
            recovery_open: false,
            recovery_code: ProtectedText::new(),
            new_password: ProtectedText::new(),
            confirm_new_password: ProtectedText::new(),
            pending_reset: None,
            reset_totp_enabled: true,
            reset_totp_code: ProtectedText::new(),
            reset_recovery_reveal_until: None,
            reset_recovery_saved: false,
            reset_recovery_input: ProtectedText::new(),
            reset_recovery_started_at: None,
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
        self.reset_recovery_input.zeroize();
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
    pub code: ProtectedText,
    /// Pending enrollment when enabling TOTP.
    pub enrollment: Option<TotpEnrollment>,
    /// Code entered to confirm a new TOTP enrollment.
    pub confirm_code: ProtectedText,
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

/// The CipherSneaker application.
pub struct CipherSneakerApp {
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
    /// Explorer index whose export awaits the plaintext warning confirmation.
    pub(crate) pending_export: Option<usize>,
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
    /// Power, session and display lock requests consumed on the next UI tick.
    session_events: SessionEvents,
    /// Dedicated hidden window with registered notifications, kept alive for
    /// the application lifetime.
    _session_notifications: Option<win_security::SessionNotificationRegistration>,
    /// Non-fatal failure while enabling power/session notifications.
    pub(crate) session_notification_warning: Option<String>,
    /// Persistent warning about memory images that Windows controls.
    pub power_memory_warning: Option<String>,
    /// Failure while checking whether hibernation can write memory images.
    pub power_memory_status_warning: Option<String>,
    /// Non-secret user preferences such as the auto-close delay.
    pub preferences: preferences::Preferences,
    /// Warning shown when the preferences file could not be loaded or saved.
    pub preferences_warning: Option<String>,
    /// Warning about plaintext export staging that could not be removed.
    pub startup_cleanup_warning: Option<String>,
    /// A clean auto-close has been prepared and the window should now exit.
    pub(crate) exit_requested: bool,
    /// Auto-close only applies after this process has unlocked a vault.
    auto_close_armed: bool,
    /// Avoid looping after a failed auto-close until the user becomes active.
    auto_close_blocked: bool,
    /// Latest monitor state snapshot.
    pub security: SecurityState,
    /// Monitor startup error, if any.
    pub monitor_error: Option<String>,
    /// Status message for the explorer.
    pub status_message: Option<String>,
    /// Whether new imports enable per-block compression when beneficial.
    pub compress_imports: bool,
    /// Default TTL expression for new imports: compound duration, local date,
    /// or empty/0/never. Files in the import preview can override it.
    pub(crate) import_ttl: String,
    /// Reason shown on the lock screen.
    pub lock_reason: Option<String>,
    /// Warning about pending mounted files discarded during locking. Kept on
    /// the lock screen across repeated lock requests until the next unlock.
    pub(crate) mount_lock_warning: Option<String>,
    pub(crate) recovery: recovery::Panel,
    pub(crate) daily: daily::Daily,
    pub(crate) backups: backup::BackupUi,
    pub(crate) audit: audit::AuditState,
    pub(crate) doctor: doctor_ui::Doctor,
    range_cache: RangeCache,
    pub(crate) job: Option<jobs::Job>,
    pub(crate) scan_only: bool,
    pub(crate) read_errors: usize,
    /// Capture protection was successfully enabled.
    pub capture_protection_ok: bool,
    /// Capture protection error text, if any.
    pub capture_warning: Option<String>,
    /// Failure while registering the global privacy-curtain hotkey.
    pub privacy_hotkey_warning: Option<String>,
    /// Last observed active display arrangement.
    pub display_topology: Option<win_security::DisplayTopology>,
    /// Error from the periodic display-configuration check.
    pub display_watch_warning: Option<String>,
    /// Last time the display configuration was sampled.
    last_display_check: Instant,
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
    /// Minimum interval between automatic explorer refreshes. It grows when a
    /// scan takes long, avoiding repeated work on very large vaults.
    entry_load_interval: Duration,
    /// A refresh was requested while another background job was running.
    entries_refresh_pending: bool,
    /// Initial unlock must mount the remembered Work/Read mode after the
    /// background entry scan completes.
    mount_after_entry_load: bool,
}

impl CipherSneakerApp {
    /// Creates the application and loads the vault settings from `vault_dir`.
    ///
    /// Power and session notifications are registered for a hidden notification
    /// window on the UI thread; any registration failure is exposed in the
    /// security bar.
    #[must_use]
    pub fn new(
        cc: &CreationContext<'_>,
        vault_dir: PathBuf,
        session_events: SessionEvents,
    ) -> Self {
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

        let (session_notifications, session_notification_warning) =
            match win_security::SessionNotificationRegistration::new(&session_events, {
                let context = cc.egui_ctx.clone();
                move || context.request_repaint()
            }) {
                Ok(registration) => (Some(registration), None),
                Err(error) => (
                    None,
                    Some(format!(
                        "Power and session notifications could not be enabled: {error}"
                    )),
                ),
            };
        let privacy_hotkey_warning = session_notifications
            .as_ref()
            .filter(|registration| !registration.privacy_hotkey_registered())
            .map(|_| {
                format!(
                    "Privacy curtain hotkey {} is unavailable; another program may already own it. Power and session lock notifications are unaffected.",
                    win_security::PRIVACY_CURTAIN_HOTKEY
                )
            });

        let (preferences, preferences_warning) = preferences::load(&vault_dir);
        crate::ui::apply_theme(&cc.egui_ctx, preferences.theme);
        let mut cleanup_warnings = Vec::new();
        let pending_cleanup = crate::storage::pending_cleanup_directory();
        if let Some(directory) = &pending_cleanup {
            cleanup_warnings.extend(export::cleanup_stale_export_staging(directory));
        }
        if pending_cleanup.as_deref() != Some(vault_dir.as_path()) {
            // Legacy journals from earlier builds were written in the vault
            // folder; still clean them on launch with that vault.
            cleanup_warnings.extend(export::cleanup_stale_export_staging(&vault_dir));
        }
        let startup_cleanup_warning = (!cleanup_warnings.is_empty()).then(|| {
            format!(
                "Leftover export staging cleanup: {}",
                cleanup_warnings.join("; ")
            )
        });

        let (power_memory_warning, power_memory_status_warning) =
            match win_security::hibernation_file_present() {
                Ok(present) => (
                    win_security::hibernation_memory_warning(present).map(str::to_owned),
                    None,
                ),
                Err(error) => (
                    None,
                    Some(format!(
                        "Power protection status unavailable: {error}. CipherSneaker cannot tell whether Windows may write unlocked memory to hiberfil.sys."
                    )),
                ),
            };

        let repaint_context = cc.egui_ctx.clone();
        let (monitor, monitor_error) =
            match ThreatMonitor::start_with_wake(move || repaint_context.request_repaint()) {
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
            pending_export: None,
            viewer: None,
            editor: None,
            master_key: None,
            mount: None,
            session_lock: None,
            monitor,
            session_events,
            _session_notifications: session_notifications,
            session_notification_warning,
            power_memory_warning,
            power_memory_status_warning,
            preferences,
            preferences_warning,
            startup_cleanup_warning,
            exit_requested: false,
            auto_close_armed: false,
            auto_close_blocked: false,
            security: SecurityState::default(),
            monitor_error,
            status_message: None,
            compress_imports: true,
            import_ttl: String::new(),
            lock_reason: None,
            mount_lock_warning: None,
            recovery: Default::default(),
            daily: Default::default(),
            backups: Default::default(),
            audit: Default::default(),
            doctor: Default::default(),
            range_cache: RangeCache::default(),
            job: None,
            scan_only: false,
            read_errors: 0,
            capture_protection_ok,
            capture_warning,
            privacy_hotkey_warning,
            display_topology: None,
            display_watch_warning: None,
            last_display_check: Instant::now(),
            integrity: integrity::verify_own_executable(),
            copied_sequence: 0,
            copy_error: false,
            clipboard_clear_deadline: None,
            hwnd,
            last_refresh: Instant::now(),
            entry_load_interval: Duration::from_secs(3),
            entries_refresh_pending: false,
            mount_after_entry_load: false,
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
                    TextEncoding::Auto,
                    true,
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
                    ProtectedBuffer::empty()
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
                let utf16_bom = (prefix.starts_with(&[0xff, 0xfe])
                    && !prefix.starts_with(&[0xff, 0xfe, 0x00, 0x00]))
                    || prefix.starts_with(&[0xfe, 0xff]);
                if looks_like_text_prefix(&prefix) || utf16_bom {
                    match open_text_viewer(
                        &mut self.range_cache,
                        key,
                        &entry.disk_path,
                        metadata.original_size,
                        0,
                        TextEncoding::Auto,
                        false,
                    ) {
                        Ok(content) => content,
                        Err(error) => {
                            self.status_message = Some(format!("Could not open file: {error}"));
                            return;
                        }
                    }
                } else {
                    match open_hex_viewer(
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
            }
        };

        self.viewer = Some(SecureViewer {
            title,
            content,
            hidden: false,
            expires_at: metadata.expires_at,
        });
    }

    /// Opens any explorer file in the read-only hexadecimal viewer.
    pub(crate) fn open_hex_entry(&mut self, index: usize) {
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
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        match open_hex_viewer(
            &mut self.range_cache,
            key,
            &entry.disk_path,
            entry.metadata.original_size,
            0,
        ) {
            Ok(content) => {
                self.viewer = Some(SecureViewer {
                    title: entry.metadata.original_name.clone(),
                    content,
                    hidden: false,
                    expires_at: entry.metadata.expires_at,
                });
            }
            Err(error) => self.status_message = Some(format!("Could not open HEX view: {error}")),
        }
    }

    /// Re-decodes the open text viewer from the beginning using a manually
    /// selected or re-detected character encoding.
    pub(crate) fn viewer_text_set_encoding(&mut self, selection: TextEncoding) {
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let ViewerContent::Text {
            disk_path,
            offset,
            display,
            encoding,
            encoding_selection,
            page_bytes,
            total_size,
            first_line,
            page_newlines,
            line_count,
            scroll_y,
            scroll_max_y,
            history,
            ..
        } = &mut viewer.content
        else {
            return;
        };
        if selection == *encoding_selection {
            return;
        }
        let resolved = if selection == TextEncoding::Auto {
            match detect_viewer_encoding(&mut self.range_cache, key, disk_path, *total_size, true) {
                Ok(encoding) => encoding,
                Err(error) => {
                    self.status_message = Some(format!("Could not detect text encoding: {error}"));
                    return;
                }
            }
        } else {
            selection
        };
        if resolved == *encoding {
            *encoding_selection = selection;
            return;
        }
        match read_text_page(
            &mut self.range_cache,
            key,
            disk_path,
            *total_size,
            0,
            resolved,
        ) {
            Ok((page, new_len)) => {
                let (new_display, new_newlines, new_lines) = number_text_page(&page, 1);
                *offset = 0;
                *page_bytes = new_len;
                *display = ViewerText::new(new_display);
                *encoding = resolved;
                *encoding_selection = selection;
                *first_line = 1;
                *page_newlines = new_newlines;
                *line_count = new_lines;
                *scroll_y = 0.0;
                *scroll_max_y = 0.0;
                history.clear();
                self.status_message = Some(format!("Text re-decoded as {}.", resolved.label()));
            }
            Err(error) => {
                self.status_message = Some(format!("Could not change text encoding: {error}"));
            }
        }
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
            page_bytes,
            display,
            first_line,
            page_newlines,
            line_count,
            scroll_y,
            scroll_max_y,
            total_size,
            history,
            encoding,
            ..
        } = &mut viewer.content
        else {
            return;
        };
        let next = offset.saturating_add(*page_bytes);
        if *page_bytes == 0 || next >= *total_size {
            return;
        }
        match read_text_page(
            &mut self.range_cache,
            key,
            disk_path,
            *total_size,
            next,
            *encoding,
        ) {
            Ok((new_page, new_len)) => {
                let next_first_line = first_line.saturating_add(*page_newlines);
                let (next_display, next_newlines, next_lines) =
                    number_text_page(&new_page, next_first_line);
                history.push((*offset, *first_line));
                *offset = next;
                *page_bytes = new_len;
                *display = ViewerText::new(next_display);
                *first_line = next_first_line;
                *page_newlines = next_newlines;
                *line_count = next_lines;
                *scroll_y = 0.0;
                *scroll_max_y = 0.0;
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
            page_bytes,
            display,
            first_line,
            page_newlines,
            line_count,
            scroll_y,
            scroll_max_y,
            total_size,
            history,
            encoding,
            ..
        } = &mut viewer.content
        else {
            return;
        };
        let Some(&(previous, previous_first_line)) = history.last() else {
            return;
        };
        match read_text_page(
            &mut self.range_cache,
            key,
            disk_path,
            *total_size,
            previous,
            *encoding,
        ) {
            Ok((new_page, new_len)) => {
                history.pop();
                *offset = previous;
                *page_bytes = new_len;
                let (previous_display, previous_newlines, previous_lines) =
                    number_text_page(&new_page, previous_first_line);
                *display = ViewerText::new(previous_display);
                *first_line = previous_first_line;
                *page_newlines = previous_newlines;
                *line_count = previous_lines;
                *scroll_y = 0.0;
                *scroll_max_y = 0.0;
            }
            Err(error) => {
                self.status_message = Some(format!("Could not load text page: {error}"));
            }
        }
    }

    /// Loads the next hexadecimal page in the Secure Viewer.
    pub fn viewer_hex_next(&mut self) {
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let ViewerContent::Hex {
            disk_path,
            offset,
            display,
            page_bytes,
            total_size,
            history,
            scroll_y,
            scroll_max_y,
            goto_input,
            ..
        } = &mut viewer.content
        else {
            return;
        };
        let next = offset.saturating_add(*page_bytes);
        if *page_bytes == 0 || next >= *total_size {
            return;
        }
        match read_hex_page(&mut self.range_cache, key, disk_path, *total_size, next) {
            Ok((new_display, new_len)) => {
                history.push(*offset);
                *offset = next;
                *page_bytes = new_len;
                *display = ViewerText::new(new_display);
                *scroll_y = 0.0;
                *scroll_max_y = 0.0;
                *goto_input = format!("{next:#X}");
            }
            Err(error) => {
                self.status_message = Some(format!("Could not load HEX page: {error}"));
            }
        }
    }

    /// Loads the previous hexadecimal page in the Secure Viewer.
    pub fn viewer_hex_previous(&mut self) {
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let ViewerContent::Hex {
            disk_path,
            offset,
            display,
            page_bytes,
            total_size,
            history,
            scroll_y,
            scroll_max_y,
            goto_input,
            ..
        } = &mut viewer.content
        else {
            return;
        };
        let Some(&previous) = history.last() else {
            return;
        };
        match read_hex_page(&mut self.range_cache, key, disk_path, *total_size, previous) {
            Ok((new_display, new_len)) => {
                history.pop();
                *offset = previous;
                *page_bytes = new_len;
                *display = ViewerText::new(new_display);
                *scroll_y = 0.0;
                *scroll_max_y = 0.0;
                *goto_input = format!("{previous:#X}");
            }
            Err(error) => {
                self.status_message = Some(format!("Could not load HEX page: {error}"));
            }
        }
    }

    /// Jumps the hexadecimal viewer to a row-aligned plaintext byte offset.
    pub fn viewer_hex_go_to(&mut self, target: u64) {
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let ViewerContent::Hex {
            disk_path,
            offset,
            display,
            page_bytes,
            total_size,
            history,
            scroll_y,
            scroll_max_y,
            goto_input,
            ..
        } = &mut viewer.content
        else {
            return;
        };
        if *total_size == 0 {
            return;
        }
        let aligned =
            target.min(total_size.saturating_sub(1)) & !((HEX_ROW_BYTES as u64).saturating_sub(1));
        if aligned == *offset {
            *goto_input = format!("{aligned:#X}");
            return;
        }
        match read_hex_page(&mut self.range_cache, key, disk_path, *total_size, aligned) {
            Ok((new_display, new_len)) => {
                history.push(*offset);
                *offset = aligned;
                *page_bytes = new_len;
                *display = ViewerText::new(new_display);
                *scroll_y = 0.0;
                *scroll_max_y = 0.0;
                *goto_input = format!("{aligned:#X}");
            }
            Err(error) => {
                self.status_message = Some(format!("Could not jump in HEX view: {error}"));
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

    /// Schedules best-effort secure deletion of an entry on a background worker.
    /// Deleting a directory marker also selects every entry whose virtual path
    /// is inside that directory. Progress reports bytes of live containers that
    /// were overwritten; cancellation is honoured only before each next
    /// container. History sidecars are unlinked by the same operation.
    pub fn delete_entry(&mut self, disk_path: &Path) {
        if self.daily.read_only() {
            return;
        }
        if self.job.is_some() {
            self.pending_delete = None;
            self.status_message =
                Some("Another background operation is active. Wait for it to finish.".into());
            return;
        }
        if self.mount.is_some() {
            self.pending_delete = None;
            self.status_message =
                Some("Unmount the Work Session drive before deleting vault files.".into());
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

        self.pending_delete = None;
        if targets.is_empty() {
            self.status_message =
                Some("Nothing was deleted: the entry is no longer present.".into());
            return;
        }
        let targets = targets
            .into_iter()
            .map(|path| {
                let bytes = fs::symlink_metadata(&path).map_or(0, |metadata| {
                    if metadata.file_type().is_file() {
                        metadata.len()
                    } else {
                        0
                    }
                });
                jobs::DeleteTarget { path, bytes }
            })
            .collect::<Vec<_>>();
        self.audit_record(
            audit::AuditCategory::Operation,
            format!("Deletion scheduled: {} container(s).", targets.len()),
        );
        self.begin_deletion_job(targets);
    }
}

impl Drop for CipherSneakerApp {
    fn drop(&mut self) {
        self.save_daily();
        if !self.clear_private_on_exit(20) {
            eprintln!("A private clipboard copy could not be cleared before exit");
        }
        self.job.take();
        if self.master_key.is_some() {
            self.audit_record(
                audit::AuditCategory::Session,
                "Application closed while the vault was unlocked.",
            );
            self.audit.clear_after_lock();
        }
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

fn decode_image(bytes: &[u8]) -> Result<ProtectedImage, String> {
    let rgba = image::load_from_memory(bytes)
        .map_err(|error| error.to_string())?
        .into_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let pixels = Zeroizing::new(rgba.into_raw());
    Ok(ProtectedImage {
        size,
        pixels: ProtectedBuffer::try_from_slice(&pixels).map_err(|error| error.to_string())?,
        premultiplied: false,
    })
}

/// Reads one zeroizing text page with an authenticated block range read.
fn read_text_page(
    cache: &mut RangeCache,
    key: &MasterKey,
    disk_path: &Path,
    total_size: u64,
    offset: u64,
    encoding: TextEncoding,
) -> Result<(Zeroizing<String>, u64), String> {
    if total_size == 0 || offset >= total_size {
        return Ok((Zeroizing::new(String::new()), 0));
    }
    let remaining = total_size - offset;
    // Request a few extra bytes so a UTF-8 code point or UTF-16 surrogate
    // split at the end of the window can be completed or deferred safely.
    let request = remaining.min(TEXT_PAGE_BYTES as u64 + 4);
    let (_, bytes) = cache
        .read(key, disk_path, offset, request)
        .map_err(|error| error.to_string())?;
    text_encoding::decode_text_page(&bytes, encoding, offset, total_size)
}

/// Reads a leading plaintext sample and chooses a text encoding for it.
fn detect_viewer_encoding(
    cache: &mut RangeCache,
    key: &MasterKey,
    disk_path: &Path,
    total_size: u64,
    allow_legacy: bool,
) -> Result<TextEncoding, String> {
    if total_size == 0 {
        return Ok(TextEncoding::Utf8);
    }
    let request = total_size.min(TEXT_SNIFF_BYTES);
    let (_, sample) = cache
        .read(key, disk_path, 0, request)
        .map_err(|error| error.to_string())?;
    Ok(text_encoding::detect_encoding(
        &sample,
        total_size,
        allow_legacy,
    ))
}

fn open_text_viewer(
    cache: &mut RangeCache,
    key: &MasterKey,
    disk_path: &Path,
    total_size: u64,
    offset: u64,
    selection: TextEncoding,
    allow_legacy: bool,
) -> Result<ViewerContent, String> {
    let encoding = if selection == TextEncoding::Auto {
        detect_viewer_encoding(cache, key, disk_path, total_size, allow_legacy)?
    } else {
        selection
    };
    let (page, page_bytes) = read_text_page(cache, key, disk_path, total_size, offset, encoding)?;
    let first_line = 1;
    let (display, page_newlines, line_count) = number_text_page(&page, first_line);
    Ok(ViewerContent::Text {
        disk_path: disk_path.to_path_buf(),
        offset,
        display: ViewerText::new(display),
        encoding,
        encoding_selection: selection,
        page_bytes,
        first_line,
        page_newlines,
        line_count,
        scroll_y: 0.0,
        scroll_max_y: 0.0,
        total_size,
        history: Vec::new(),
    })
}

/// Reads and formats one hexadecimal page through authenticated range reads.
fn read_hex_page(
    cache: &mut RangeCache,
    key: &MasterKey,
    disk_path: &Path,
    total_size: u64,
    offset: u64,
) -> Result<(Zeroizing<String>, u64), String> {
    if total_size == 0 || offset >= total_size {
        return Ok((Zeroizing::new(String::new()), 0));
    }
    let request = total_size.saturating_sub(offset).min(HEX_PAGE_BYTES as u64);
    let (_, bytes) = cache
        .read(key, disk_path, offset, request)
        .map_err(|error| error.to_string())?;
    let consumed = u64::try_from(bytes.len()).map_err(|_| "HEX page is too large.".to_owned())?;
    Ok((format_hex_page(&bytes, offset, total_size), consumed))
}

fn open_hex_viewer(
    cache: &mut RangeCache,
    key: &MasterKey,
    disk_path: &Path,
    total_size: u64,
    offset: u64,
) -> Result<ViewerContent, String> {
    let (display, page_bytes) = read_hex_page(cache, key, disk_path, total_size, offset)?;
    Ok(ViewerContent::Hex {
        disk_path: disk_path.to_path_buf(),
        offset,
        display: ViewerText::new(display),
        page_bytes,
        total_size,
        history: Vec::new(),
        scroll_y: 0.0,
        scroll_max_y: 0.0,
        goto_input: format!("{offset:#X}"),
    })
}

/// Formats raw bytes as fixed-width offset, hexadecimal and ASCII columns.
/// Non-printable and non-ASCII bytes appear as `.` in the ASCII column.
fn format_hex_page(bytes: &[u8], base_offset: u64, total_size: u64) -> Zeroizing<String> {
    if bytes.is_empty() {
        return Zeroizing::new(String::new());
    }
    let width = format!("{:X}", total_size.saturating_sub(1)).len().max(8);
    let rows = bytes.len().div_ceil(HEX_ROW_BYTES);
    let mut display = Zeroizing::new(String::with_capacity(
        rows.saturating_mul(width.saturating_add(64)),
    ));
    use std::fmt::Write as _;
    for (row_index, row) in bytes.chunks(HEX_ROW_BYTES).enumerate() {
        if row_index > 0 {
            display.push('\n');
        }
        let offset = base_offset.saturating_add((row_index * HEX_ROW_BYTES) as u64);
        // Writing to a String is infallible.
        let _ = write!(&mut *display, "{offset:0width$X}  ");
        for column in 0..HEX_ROW_BYTES {
            if column == HEX_ROW_BYTES / 2 {
                display.push(' ');
            }
            if let Some(byte) = row.get(column) {
                let _ = write!(&mut *display, "{byte:02X} ");
            } else {
                display.push_str("   ");
            }
        }
        display.push_str(" |");
        for column in 0..HEX_ROW_BYTES {
            let byte = row.get(column).copied();
            display.push(match byte {
                Some(value) if (0x20..=0x7e).contains(&value) => char::from(value),
                Some(_) => '.',
                None => ' ',
            });
        }
        display.push('|');
    }
    display
}

/// Parses a byte offset entered as decimal or `0x`-prefixed hexadecimal.
pub(crate) fn parse_hex_offset(text: &str, total_size: u64) -> Result<u64, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Enter a byte offset.".to_owned());
    }
    let value = if let Some(hexadecimal) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hexadecimal.is_empty() {
            return Err("Enter hexadecimal digits after 0x.".to_owned());
        }
        u64::from_str_radix(hexadecimal, 16)
    } else {
        trimmed.parse()
    }
    .map_err(|_| "Offset must be decimal (4096) or hexadecimal (0x1000).".to_owned())?;
    if total_size == 0 {
        return Err("The file is empty.".to_owned());
    }
    if value >= total_size {
        return Err(format!(
            "Offset {value:#X} is outside the file ({} bytes).",
            total_size
        ));
    }
    Ok(value)
}

/// Adds IDE-style line numbers to a page. Line numbers continue from
/// `first_line`; a page boundary in the middle of a line keeps the same number
/// on both fragments.
fn number_text_page(page: &str, first_line: u64) -> (Zeroizing<String>, u64, usize) {
    if page.is_empty() {
        return (Zeroizing::new(String::new()), 0, 0);
    }
    let newlines = page.bytes().filter(|byte| *byte == b'\n').count() as u64;
    let lines: Vec<&str> = page.lines().collect();
    let line_count = lines.len();
    let last_line = first_line.saturating_add(line_count.saturating_sub(1) as u64);
    let width = last_line.to_string().len().max(2);
    let capacity = page
        .len()
        .saturating_add(line_count.saturating_mul(width + 2));
    let mut display = Zeroizing::new(String::with_capacity(capacity));
    use std::fmt::Write as _;
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            display.push('\n');
        }
        // Writing to a String is infallible.
        let _ = write!(
            &mut *display,
            "{:>width$}  {line}",
            first_line.saturating_add(index as u64),
            width = width
        );
    }
    (display, newlines, line_count)
}

fn render_pdf_page(
    pdf: &hayro::hayro_syntax::Pdf,
    page_index: usize,
) -> Result<Option<ProtectedImage>, String> {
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
    let Some(mut pixmap) = rendered.into_iter().next() else {
        return Ok(None);
    };
    let width = usize::from(pixmap.width());
    let height = usize::from(pixmap.height());
    if width == 0 || height == 0 {
        return Ok(None);
    }
    let pixels = ProtectedBuffer::try_from_slice(pixmap.data_as_u8_slice())
        .map_err(|error| error.to_string())?;
    pixmap.data_as_u8_slice_mut().zeroize();
    Ok(Some(ProtectedImage {
        size: [width, height],
        pixels,
        premultiplied: true,
    }))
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
    fn text_viewer_pages_large_files_and_sniffs_unknown_extensions() {
        let unique = format!(
            "ciphersneaker-pages-test-{}-{}",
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
        crate::vault_format::write_atomic_file(&path, &container).unwrap();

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
            let (page, page_bytes) = read_text_page(
                &mut cache,
                &key,
                &path,
                metadata.original_size,
                offset,
                TextEncoding::Utf8,
            )
            .unwrap();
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

    #[test]
    fn numbered_text_page_aligns_and_continues_across_page_boundaries() {
        let (display, newlines, lines) = number_text_page("alpha\nbeta\n", 1);
        assert_eq!(&*display, " 1  alpha\n 2  beta");
        assert_eq!(newlines, 2);
        assert_eq!(lines, 2);

        let (display, newlines, lines) = number_text_page("beta tail\ngamma", 2);
        assert_eq!(&*display, " 2  beta tail\n 3  gamma");
        assert_eq!(newlines, 1);
        assert_eq!(lines, 2);

        let (display, _, lines) = number_text_page("line 98\nline 99\nline 100", 98);
        assert_eq!(&*display, " 98  line 98\n 99  line 99\n100  line 100");
        assert_eq!(lines, 3);

        let (display, newlines, lines) = number_text_page("", 1);
        assert!(display.is_empty());
        assert_eq!(newlines, 0);
        assert_eq!(lines, 0);
    }

    #[test]
    fn viewer_text_roundtrips_and_uses_locked_storage_when_available() {
        let source = Zeroizing::new(" 1  secret page text\n 2  second line".to_owned());
        let displayed = ViewerText::new(source);
        assert_eq!(displayed.as_str(), " 1  secret page text\n 2  second line");
        assert!(displayed.is_memory_locked());

        let empty = ViewerText::new(Zeroizing::new(String::new()));
        assert_eq!(empty.as_str(), "");
    }

    #[test]
    fn hex_dump_formats_offsets_hex_gaps_and_printable_ascii() {
        let bytes = [0x00, 0x41, 0x7e, 0x7f, 0xff, 0x0a];
        let dump = format_hex_page(&bytes, 0x100, 0x200);
        assert_eq!(
            dump.as_str(),
            "00000100  00 41 7E 7F FF 0A                                 |.A~...          |"
        );
        let row = [b'X'; 16];
        let mut two_rows = row.to_vec();
        two_rows.extend_from_slice(&row[..2]);
        let dump = format_hex_page(&two_rows, 0xffff_fff0, 0x1_0000_0002);
        let lines: Vec<&str> = dump.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with("0FFFFFFF0  58 58 58 58 58 58 58 58  58 58 58 58 58 58 58 58  |")
        );
        assert!(lines[0].ends_with("|XXXXXXXXXXXXXXXX|"));
        assert!(lines[1].starts_with("100000000  58 58 "));
        assert!(lines[1].ends_with("|XX              |"));
        assert!(format_hex_page(&[], 0, 0).is_empty());
    }

    #[test]
    fn hex_offset_input_accepts_decimal_and_hex_and_rejects_out_of_range_values() {
        assert_eq!(parse_hex_offset("0", 16).unwrap(), 0);
        assert_eq!(parse_hex_offset("15", 16).unwrap(), 15);
        assert_eq!(parse_hex_offset("0x0a", 16).unwrap(), 10);
        assert_eq!(parse_hex_offset(" 0XFF ", 256).unwrap(), 255);
        assert!(parse_hex_offset("", 16).is_err());
        assert!(parse_hex_offset("0x", 16).is_err());
        assert!(parse_hex_offset("-1", 16).is_err());
        assert!(parse_hex_offset("xyz", 16).is_err());
        assert!(parse_hex_offset("16", 16).is_err());
        assert!(parse_hex_offset("0", 0).is_err());
    }

    #[test]
    fn hex_viewer_pages_encrypted_binary_files_without_losing_bytes() {
        let base = std::env::temp_dir().join(format!(
            "ciphersneaker-hex-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("binary.vault");
        let key = MasterKey::from_bytes([0x3c; 32]);
        let bytes: Vec<u8> = (0..HEX_PAGE_BYTES * 2 + 37)
            .map(|index| (index % 251) as u8)
            .collect();
        let metadata = VaultMetadata::new(
            "blob.bin",
            bytes.len() as u64,
            1,
            "application/octet-stream",
        )
        .unwrap();
        let container =
            encrypt_bytes_with_options(&key, &bytes, &metadata, EncryptOptions::default()).unwrap();
        crate::vault_format::write_atomic_file(&path, &container).unwrap();
        let mut cache = RangeCache::default();
        let mut offset = 0u64;
        let mut pages = 0;
        while offset < bytes.len() as u64 {
            let (display, consumed) =
                read_hex_page(&mut cache, &key, &path, bytes.len() as u64, offset).unwrap();
            assert!(consumed > 0);
            assert!(consumed <= HEX_PAGE_BYTES as u64);
            assert_eq!(
                display.lines().count(),
                consumed.div_ceil(HEX_ROW_BYTES as u64) as usize
            );
            assert!(display
                .lines()
                .next()
                .unwrap()
                .starts_with(&format!("{offset:08X}  ")));
            offset += consumed;
            pages += 1;
        }
        assert_eq!(offset, bytes.len() as u64);
        assert_eq!(pages, 3);
        let opened = open_hex_viewer(&mut cache, &key, &path, bytes.len() as u64, 0).unwrap();
        let ViewerContent::Hex {
            display,
            page_bytes,
            total_size,
            ..
        } = opened
        else {
            panic!("expected a HEX viewer");
        };
        assert_eq!(
            display.as_str().lines().count(),
            (HEX_PAGE_BYTES / HEX_ROW_BYTES)
        );
        assert_eq!(page_bytes, HEX_PAGE_BYTES as u64);
        assert_eq!(total_size, bytes.len() as u64);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn legacy_encoded_text_is_detected_and_decoded_from_an_encrypted_container() {
        let base = std::env::temp_dir().join(format!(
            "ciphersneaker-encoding-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("legacy.vault");
        let key = MasterKey::from_bytes([0x4d; 32]);
        let source = "Съешь же ещё этих мягких французских булок, да выпей чаю.\r\n\
                      Широкая электрификация южных губерний даст мощный толчок подъёму сельского хозяйства.\r\n";
        let (bytes, _, had_errors) = encoding_rs::WINDOWS_1251.encode(source);
        assert!(!had_errors);
        let metadata =
            VaultMetadata::new("legacy.txt", bytes.len() as u64, 1, "text/plain").unwrap();
        let container =
            encrypt_bytes_with_options(&key, &bytes, &metadata, EncryptOptions::default()).unwrap();
        crate::vault_format::write_atomic_file(&path, &container).unwrap();
        let mut cache = RangeCache::default();
        let opened = open_text_viewer(
            &mut cache,
            &key,
            &path,
            metadata.original_size,
            0,
            TextEncoding::Auto,
            true,
        )
        .unwrap();
        let ViewerContent::Text {
            display,
            encoding,
            encoding_selection,
            page_bytes,
            total_size,
            ..
        } = opened
        else {
            panic!("expected a text viewer");
        };
        assert_eq!(encoding, TextEncoding::Windows1251);
        assert_eq!(encoding_selection, TextEncoding::Auto);
        assert_eq!(page_bytes, metadata.original_size);
        assert_eq!(total_size, metadata.original_size);
        assert!(display.as_str().contains("Съешь же ещё"));
        let _ = fs::remove_dir_all(&base);
    }
}
