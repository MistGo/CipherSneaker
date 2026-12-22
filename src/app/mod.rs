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
use crate::vault_format::{
    decrypt_file, encrypt_bytes_with_options, encrypt_directory_marker,
    metadata_for_path_with_relative, read_metadata_from_file, unix_timestamp_now, CipherSuite,
    EncryptOptions, EncryptReport, RangeCache, VaultMetadata,
};
use crate::win_security::{self, SecurityEvent, SecurityState, ThreatMonitor};

mod backup;
pub(crate) mod daily;
mod doctor_ui;
mod editor;
mod export;
mod import;
mod jobs;
mod recovery;
mod session;

use crate::storage::verified::{self, Receipt, SourceSnapshot};
pub use editor::TextEditorState;
use session::load_config_with_attempts;
pub use session::{
    has_outer_whitespace, is_disallowed_password_char, sanitize_password_field,
    validate_new_password_input,
};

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
    pub(crate) recovery: recovery::Panel,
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

impl CipherSneakerApp {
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
            recovery: Default::default(),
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
            match crate::versions::delete(target) {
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
}

impl Drop for CipherSneakerApp {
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
