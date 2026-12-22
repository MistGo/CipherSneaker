//! Windows-specific security helpers and the background threat monitor.
//!
//! The module implements:
//!
//! * `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so the CipherSneaker window
//!   appears black in screenshots and screen recordings;
//! * DPAPI `CryptProtectMemory` / `CryptUnprotectMemory` helpers for idle
//!   in-memory encryption of key material;
//! * a page-aligned [`LockedBuffer`] pinned with `VirtualLock` so decrypted
//!   data is not written to the page file;
//! * `SetProcessMitigationPolicy` hardening (dynamic code generation and
//!   legacy extension points);
//! * idle-time, minimized-window and capture shortcuts helpers;
//! * a polling threat monitor that looks for `PrintScreen` presses and bitmap
//!   images in the Windows clipboard every 100 ms, scans for known screen
//!   capture programs every 1.5 seconds, clears the clipboard and reports
//!   events to the UI immediately.
//!
//! # Honest limitations
//!
//! Windows has no supported `SetProcessMitigationPolicy` mode that forbids a
//! debugger from attaching to, or a same-user process from dumping, the
//! current process. The mitigation policies applied here reduce the attack
//! surface, but they are not an anti-debug guarantee.
//!
//! Process names are easy to spoof and the built-in list of capture programs
//! is not exhaustive. The monitor is a warning system; the primary screen
//! protection is `WDA_EXCLUDEFROMCAPTURE` on the CipherSneaker window itself.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use windows::core::{w, Error as WindowsError, BOOL};
use windows::Win32::Foundation::{HWND, LPARAM};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows::Win32::Security::Cryptography::{
    CryptProtectMemory, CryptUnprotectMemory, CRYPTPROTECTMEMORY_BLOCK_SIZE,
    CRYPTPROTECTMEMORY_SAME_PROCESS,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW,
};
use windows::Win32::System::Memory::{VirtualLock, VirtualUnlock};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::SystemServices::{
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0,
};
use windows::Win32::System::Threading::{
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, SetProcessMitigationPolicy,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, GetKeyboardLayout, GetLastInputInfo, LASTINPUTINFO, VK_CAPITAL,
    VK_SNAPSHOT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetWindowDisplayAffinity,
    WDA_EXCLUDEFROMCAPTURE,
};
use zeroize::Zeroize;

/// Fast poll interval of the background threat monitor for `PrintScreen` and
/// clipboard image checks.
pub const MONITOR_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Interval between process-list scans of the background threat monitor.
pub const MONITOR_PROCESS_INTERVAL: Duration = Duration::from_millis(1500);

/// Clipboard format `CF_BITMAP`.
pub const CLIPBOARD_FORMAT_BITMAP: u32 = 2;

/// Clipboard format `CF_DIB`.
pub const CLIPBOARD_FORMAT_DIB: u32 = 8;

/// Clipboard format `CF_DIBV5`.
pub const CLIPBOARD_FORMAT_DIBV5: u32 = 17;

/// Number of attempts to open the clipboard before giving up.
pub const CLIPBOARD_OPEN_RETRIES: u32 = 5;

/// Process name stems (lowercase, without `.exe`) that are dedicated screen
/// capture or recording tools. They are reported as dangerous whenever they
/// are running, even if their window is hidden in the notification area,
/// because they can capture the screen through global hotkeys.
pub const DANGEROUS_CAPTURE_STEMS: &[&str] = &[
    "obs",
    "obs32",
    "obs64",
    "streamlabs",
    "sharex",
    "lightshot",
    "greenshot",
    "bdcam",
    "bdcam64",
    "bandicam",
    "fraps",
    "dxtory",
    "snagitcapture",
    "snagit32",
    "snagiteditor",
    "camstudio",
    "ocam",
    "picpick",
    "faststonecapture",
    "icecreamscreenrecorder",
    "loom",
    "screenrecorder",
];

/// Windows built-in capture components. Some of them (notably
/// `SnippingTool.exe` and `ScreenClippingHost.exe` on Windows 11) stay
/// resident in the background after use and do not capture anything by
/// themselves. They are reported only when they own a visible, non-cloaked
/// top-level window (the Snipping Tool window or the screen clipping overlay).
pub const MEDIUM_CAPTURE_STEMS: &[&str] = &[
    "snippingtool",
    "snippingtoolwin",
    "screenclippinghost",
    "screensnippingtool",
    "gamebar",
    "gamebarftserver",
    "xboxgamebarwidgets",
];

/// Risk category of a running process for screen-capture purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProcessRisk {
    /// Not a capture-related process, or a passive built-in component running
    /// in the background without a visible window.
    Harmless,
    /// A Windows capture component with a visible window (for example, the
    /// Snipping Tool or Game Bar overlay is open).
    Medium,
    /// A dedicated third-party capture or recording program.
    Dangerous,
}

/// A running process detected by the threat monitor, with its risk category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedCaptureApp {
    /// Process file name as reported by Windows.
    pub name: String,
    /// Risk category.
    pub risk: ProcessRisk,
}

const WINDOWS_PAGE_SIZE: usize = 4096;

/// Errors returned by Windows security helpers.
#[derive(Debug)]
pub enum SecurityError {
    /// A Win32 API call failed.
    Windows(WindowsError),
    /// A standard I/O or thread-spawn error.
    Io(io::Error),
    /// A DPAPI buffer length is not a non-zero multiple of the required block
    /// size.
    InvalidBufferLength {
        /// Supplied length in bytes.
        length: usize,
        /// Required alignment in bytes.
        block_size: usize,
    },
    /// A requested allocation is too large for a single buffer.
    AllocationFailed,
}

impl fmt::Display for SecurityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Windows(error) => write!(formatter, "Windows API error: {error}"),
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::InvalidBufferLength { length, block_size } => write!(
                formatter,
                "buffer length {length} is not a non-zero multiple of {block_size}"
            ),
            Self::AllocationFailed => formatter.write_str("memory allocation failed"),
        }
    }
}

impl std::error::Error for SecurityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Windows(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<WindowsError> for SecurityError {
    fn from(error: WindowsError) -> Self {
        Self::Windows(error)
    }
}

impl From<io::Error> for SecurityError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Hides the window from screenshots, screen recorders and screen-sharing
/// tools that use the Windows capture pipeline (`WDA_EXCLUDEFROMCAPTURE`).
///
/// `hwnd` must identify a top-level window created by the current process.
/// Set the affinity again if the window is recreated.
///
/// # Errors
///
/// Returns [`SecurityError::Windows`] if Windows rejects the call (for
/// example, on a system older than Windows 10 version 2004).
pub fn set_capture_protection(hwnd: HWND) -> Result<(), SecurityError> {
    // SAFETY: `hwnd` is supplied by the caller as the top-level window handle
    // created by this process; SetWindowDisplayAffinity only reads the handle.
    unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) }
        .map_err(SecurityError::Windows)
}

/// Returns `true` if the window is minimized (`IsIconic`).
///
/// `hwnd` must identify a window created by the current process.
#[must_use]
pub fn is_window_minimized(hwnd: HWND) -> bool {
    // SAFETY: IsIconic only reads the window handle and has no pointer
    // arguments or lifetime requirements.
    unsafe { IsIconic(hwnd) }.as_bool()
}

/// Returns how long the current interactive session has been idle, based on
/// the last keyboard or mouse input (`GetLastInputInfo`).
///
/// # Errors
///
/// Returns [`SecurityError::Windows`] if `GetLastInputInfo` fails.
pub fn idle_duration() -> Result<Duration, SecurityError> {
    let mut info = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };

    // SAFETY: `info` is a valid, writable LASTINPUTINFO with `cbSize` set to
    // its own size.
    let succeeded = unsafe { GetLastInputInfo(&mut info) }.as_bool();
    if !succeeded {
        return Err(SecurityError::Windows(WindowsError::from_thread()));
    }

    // SAFETY: GetTickCount takes no arguments and always succeeds.
    let now = unsafe { GetTickCount() };
    let idle_millis = now.wrapping_sub(info.dwTime);
    Ok(Duration::from_millis(u64::from(idle_millis)))
}

/// Returns `true` when `GetAsyncKeyState(VK_SNAPSHOT)` reports that
/// `PrintScreen` is down (high bit) or was pressed since the previous call
/// (low bit).
///
/// Some systems or tools (for example, the Snipping Tool) consume the key
/// before this polling function sees it. Clipboard image detection is the
/// fallback for those cases.
#[must_use]
pub fn print_screen_pressed() -> bool {
    // SAFETY: GetAsyncKeyState takes a virtual-key code and reads global key
    // state without pointers.
    key_state_pressed(unsafe { GetAsyncKeyState(i32::from(VK_SNAPSHOT.0)) })
}

fn key_state_pressed(state: i16) -> bool {
    (state as u16 & 0x8001) != 0
}

/// Returns `true` when Caps Lock is currently toggled on.
#[must_use]
pub fn caps_lock_on() -> bool {
    // SAFETY: GetKeyState takes a virtual-key code and reads the calling
    // thread's key state; the low bit is the Caps Lock toggle state.
    let state = unsafe { GetKeyState(i32::from(VK_CAPITAL.0)) };
    (state as u16 & 0x0001) != 0
}

/// Returns a short code for the active keyboard layout language, for example
/// `"EN"`, `"RU"` or `"DE"`. Returns `None` for layouts not in the small
/// built-in table or when Windows reports no layout.
#[must_use]
pub fn keyboard_layout_code() -> Option<&'static str> {
    // SAFETY: GetKeyboardLayout(0) queries the calling thread's active input
    // locale and takes no pointers.
    let hkl = unsafe { GetKeyboardLayout(0) };
    let language_id = (hkl.0 as usize & 0x03ff) as u16;
    match language_id {
        0x01 => Some("AR"),
        0x05 => Some("CS"),
        0x06 => Some("DA"),
        0x07 => Some("DE"),
        0x09 => Some("EN"),
        0x0a => Some("ES"),
        0x0b => Some("FI"),
        0x0c => Some("FR"),
        0x0d => Some("HE"),
        0x0e => Some("HU"),
        0x10 => Some("IT"),
        0x11 => Some("JA"),
        0x12 => Some("KO"),
        0x13 => Some("NL"),
        0x14 => Some("NO"),
        0x15 => Some("PL"),
        0x16 => Some("PT"),
        0x18 => Some("RO"),
        0x19 => Some("RU"),
        0x1b => Some("SK"),
        0x1c => Some("SQ"),
        0x1d => Some("SV"),
        0x1e => Some("TH"),
        0x1f => Some("TR"),
        0x22 => Some("UK"),
        0x23 => Some("BE"),
        0x24 => Some("SL"),
        0x25 => Some("ET"),
        0x26 => Some("LV"),
        0x27 => Some("LT"),
        0x2a => Some("VI"),
        0x39 => Some("HI"),
        _ => None,
    }
}

/// Image formats that the clipboard detector treats as a screenshot attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardImageKind {
    /// `CF_BITMAP`.
    Bitmap,
    /// `CF_DIB` (device-independent bitmap, used by `PrintScreen`).
    Dib,
    /// `CF_DIBV5` (device-independent bitmap with alpha).
    DibV5,
    /// Registered `"PNG"` clipboard format (used by Snipping Tool and browsers).
    Png,
}

/// Checks the Windows clipboard for bitmap-like image formats without opening
/// or modifying it.
///
/// Returns the first matching format in the order `CF_BITMAP`, `CF_DIB`,
/// `CF_DIBV5`, `PNG`.
#[must_use]
pub fn clipboard_image_kind() -> Option<ClipboardImageKind> {
    let checks = [
        (CLIPBOARD_FORMAT_BITMAP, ClipboardImageKind::Bitmap),
        (CLIPBOARD_FORMAT_DIB, ClipboardImageKind::Dib),
        (CLIPBOARD_FORMAT_DIBV5, ClipboardImageKind::DibV5),
    ];
    for (format, kind) in checks {
        // SAFETY: IsClipboardFormatAvailable only reads the clipboard format
        // list and takes an integer format identifier.
        if unsafe { IsClipboardFormatAvailable(format) }.is_ok() {
            return Some(kind);
        }
    }

    // SAFETY: w!("PNG") is a valid NUL-terminated UTF-16 literal.
    let png_format = unsafe { RegisterClipboardFormatW(w!("PNG")) };
    if png_format != 0 {
        // SAFETY: same as above; png_format is a registered format identifier.
        if unsafe { IsClipboardFormatAvailable(png_format) }.is_ok() {
            return Some(ClipboardImageKind::Png);
        }
    }
    None
}

/// Clears every format from the clipboard, retrying briefly if another
/// application currently has the clipboard open.
///
/// `CloseClipboard` is called whenever `OpenClipboard` succeeded, even if
/// `EmptyClipboard` failed.
///
/// # Errors
///
/// Returns [`SecurityError::Windows`] if the clipboard stays busy or cannot be
/// cleared.
pub fn clear_clipboard(retries: u32) -> Result<(), SecurityError> {
    let attempts = retries.max(1);
    let mut last_error: Option<WindowsError> = None;

    for attempt in 0..attempts {
        // SAFETY: OpenClipboard(NULL) associates the clipboard with the
        // current task; no pointers are passed.
        match unsafe { OpenClipboard(None) } {
            Ok(()) => {
                // SAFETY: the clipboard is open for this task, so
                // EmptyClipboard may be called. CloseClipboard is always
                // called afterwards while the clipboard is still open.
                let clear_result = unsafe { EmptyClipboard() };
                // SAFETY: the clipboard was opened by OpenClipboard above and
                // has not been closed yet.
                let close_result = unsafe { CloseClipboard() };
                clear_result.map_err(SecurityError::Windows)?;
                close_result.map_err(SecurityError::Windows)?;
                return Ok(());
            }
            Err(error) => {
                last_error = Some(error);
                if attempt + 1 < attempts {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    Err(SecurityError::Windows(
        last_error.unwrap_or_else(WindowsError::from_thread),
    ))
}

/// Encrypts a buffer in place with DPAPI `CryptProtectMemory`
/// (`CRYPTPROTECTMEMORY_SAME_PROCESS`).
///
/// The buffer length must be a non-zero multiple of
/// `CRYPTPROTECTMEMORY_BLOCK_SIZE`. The protection is tied to the current
/// logon session; it is an extra layer for idle in-memory keys, not a KDF.
///
/// # Errors
///
/// Returns [`SecurityError::InvalidBufferLength`] for a bad length and
/// [`SecurityError::Windows`] if DPAPI fails.
pub fn dpapi_protect_in_place(buffer: &mut [u8]) -> Result<(), SecurityError> {
    validate_dpapi_length(buffer.len())?;
    let length = u32::try_from(buffer.len()).map_err(|_| SecurityError::AllocationFailed)?;

    // SAFETY: `buffer` is a valid mutable slice of `length` bytes, and DPAPI
    // only reads/writes that range in place.
    unsafe {
        CryptProtectMemory(
            buffer.as_mut_ptr().cast(),
            length,
            CRYPTPROTECTMEMORY_SAME_PROCESS,
        )
    }
    .map_err(SecurityError::Windows)
}

/// Reverses [`dpapi_protect_in_place`] in the same process and logon session.
///
/// # Errors
///
/// Returns [`SecurityError::InvalidBufferLength`] for a bad length and
/// [`SecurityError::Windows`] if DPAPI fails.
pub fn dpapi_unprotect_in_place(buffer: &mut [u8]) -> Result<(), SecurityError> {
    validate_dpapi_length(buffer.len())?;
    let length = u32::try_from(buffer.len()).map_err(|_| SecurityError::AllocationFailed)?;

    // SAFETY: `buffer` is a valid mutable slice of `length` bytes, and DPAPI
    // only reads/writes that range in place.
    unsafe {
        CryptUnprotectMemory(
            buffer.as_mut_ptr().cast(),
            length,
            CRYPTPROTECTMEMORY_SAME_PROCESS,
        )
    }
    .map_err(SecurityError::Windows)
}

fn validate_dpapi_length(length: usize) -> Result<(), SecurityError> {
    let block_size = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;
    if length == 0 || !length.is_multiple_of(block_size) {
        return Err(SecurityError::InvalidBufferLength { length, block_size });
    }
    Ok(())
}

/// A page-aligned memory buffer whose pages are pinned with `VirtualLock` so
/// Windows does not write them to the page file.
///
/// The bytes are overwritten with zeros and unlocked on drop. `Debug` does not
/// print the contents. Locking fails cleanly if the process working-set quota
/// does not allow it.
pub struct LockedBuffer {
    storage: Vec<u8>,
    offset: usize,
    length: usize,
    locked: bool,
}

impl LockedBuffer {
    /// Allocates a zero-filled locked buffer of `length` bytes.
    ///
    /// A zero-length buffer succeeds without calling `VirtualLock`.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::AllocationFailed`] if the aligned backing
    /// allocation fails, or [`SecurityError::Windows`] if `VirtualLock` fails.
    pub fn new(length: usize) -> Result<Self, SecurityError> {
        if length == 0 {
            return Ok(Self {
                storage: Vec::new(),
                offset: 0,
                length: 0,
                locked: false,
            });
        }

        let total = length
            .checked_add(WINDOWS_PAGE_SIZE)
            .ok_or(SecurityError::AllocationFailed)?;
        let mut storage = Vec::new();
        storage
            .try_reserve_exact(total)
            .map_err(|_| SecurityError::AllocationFailed)?;
        storage.resize(total, 0u8);

        let base = storage.as_ptr() as usize;
        let offset = (WINDOWS_PAGE_SIZE - (base % WINDOWS_PAGE_SIZE)) % WINDOWS_PAGE_SIZE;
        let end = offset
            .checked_add(length)
            .ok_or(SecurityError::AllocationFailed)?;
        let region = storage
            .get(offset..end)
            .ok_or(SecurityError::AllocationFailed)?;

        // SAFETY: `region` points to `length` committed, writable bytes that
        // remain at a stable address because `storage` is not resized while
        // this value is alive.
        unsafe { VirtualLock(region.as_ptr().cast(), region.len()) }
            .map_err(SecurityError::Windows)?;

        Ok(Self {
            storage,
            offset,
            length,
            locked: true,
        })
    }

    /// Length of the buffer in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.length
    }

    /// Returns `true` when the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Borrows the locked bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        if self.length == 0 {
            return &[];
        }
        &self.storage[self.offset..self.offset + self.length]
    }

    /// Mutably borrows the locked bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.length == 0 {
            return &mut [];
        }
        &mut self.storage[self.offset..self.offset + self.length]
    }
}

impl fmt::Debug for LockedBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LockedBuffer")
            .field("length", &self.length)
            .field("locked", &self.locked)
            .finish_non_exhaustive()
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        if self.length > 0 {
            self.storage[self.offset..self.offset + self.length].zeroize();
            if self.locked {
                // SAFETY: the same region was successfully locked in `new`
                // and `storage` has not been reallocated since. Unlock errors
                // cannot be reported from Drop; the process is exiting this
                // buffer's lifetime and the memory is zeroed first.
                let _ = unsafe {
                    VirtualUnlock(self.storage[self.offset..].as_ptr().cast(), self.length)
                };
            }
        }
        self.storage.zeroize();
    }
}

/// Result of applying best-effort process mitigation policies to the current
/// process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessMitigationReport {
    /// `ProcessDynamicCodePolicy` with dynamic code generation prohibited.
    pub dynamic_code_blocked: bool,
    /// `ProcessExtensionPointDisablePolicy` (legacy AppInit-style extension
    /// points disabled).
    pub extension_points_disabled: bool,
}

impl ProcessMitigationReport {
    /// Returns `true` when every requested mitigation was applied.
    #[must_use]
    pub fn all_applied(self) -> bool {
        self.dynamic_code_blocked && self.extension_points_disabled
    }
}

/// Applies supported process mitigation policies to the current process.
///
/// * `ProcessDynamicCodePolicy` prohibits allocating executable memory and
///   changing executable protection for the CipherSneaker process.
/// * `ProcessExtensionPointDisablePolicy` disables legacy extension points
///   inherited from the parent environment.
///
/// Each policy is applied independently; unsupported policies simply leave
/// their field `false` in the returned report. As documented at module level,
/// Windows offers no mitigation policy that forbids debugger attachment or
/// same-user memory dumps.
#[must_use]
pub fn apply_process_mitigations() -> ProcessMitigationReport {
    let dynamic_policy = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
        Anonymous: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0 { Flags: 1 },
    };
    // SAFETY: the pointer and size describe a valid initialized policy
    // structure of the type required by ProcessDynamicCodePolicy.
    let dynamic_code_blocked = unsafe {
        SetProcessMitigationPolicy(
            ProcessDynamicCodePolicy,
            std::ptr::from_ref(&dynamic_policy).cast(),
            size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
        )
    }
    .is_ok();

    let extension_policy = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
        Anonymous: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 { Flags: 1 },
    };
    // SAFETY: the pointer and size describe a valid initialized policy
    // structure of the type required by ProcessExtensionPointDisablePolicy.
    let extension_points_disabled = unsafe {
        SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            std::ptr::from_ref(&extension_policy).cast(),
            size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
        )
    }
    .is_ok();

    ProcessMitigationReport {
        dynamic_code_blocked,
        extension_points_disabled,
    }
}

fn process_stem(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    Some(lower.strip_suffix(".exe").unwrap_or(&lower).to_owned())
}

/// Classifies a process name into the harmless / medium / dangerous
/// categories.
///
/// Matching is ASCII case-insensitive, accepts an optional `.exe` suffix, and
/// ignores any directory prefix. `has_visible_window` matters only for the
/// medium category: a background `SnippingTool.exe` or `ScreenClippingHost.exe`
/// without a visible window is considered harmless.
#[must_use]
pub fn classify_process_name(name: &str, has_visible_window: bool) -> ProcessRisk {
    let Some(stem) = process_stem(name) else {
        return ProcessRisk::Harmless;
    };
    if DANGEROUS_CAPTURE_STEMS.contains(&stem.as_str()) {
        return ProcessRisk::Dangerous;
    }
    if MEDIUM_CAPTURE_STEMS.contains(&stem.as_str()) && has_visible_window {
        return ProcessRisk::Medium;
    }
    ProcessRisk::Harmless
}

/// Returns `true` when `name` is a capture-related process with a visible
/// window (dangerous tools always match, medium tools match as if visible).
#[must_use]
pub fn is_capture_process_name(name: &str) -> bool {
    classify_process_name(name, true) != ProcessRisk::Harmless
}

/// Enumerates process IDs that own a visible, non-cloaked top-level window.
///
/// Used to distinguish passive background Windows capture components from an
/// actually opened Snipping Tool or Game Bar overlay.
fn visible_window_process_ids() -> HashSet<u32> {
    // SAFETY: `pids` lives on this stack frame for the duration of the
    // synchronous EnumWindows call; the callback only inserts into it.
    unsafe extern "system" fn enum_window(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: hwnd is provided by EnumWindows.
        if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
            return BOOL(1);
        }
        let mut cloaked = 0u32;
        // SAFETY: `cloaked` is a valid writable u32 and the size matches.
        let _ = unsafe {
            DwmGetWindowAttribute(
                hwnd,
                DWMWA_CLOAKED,
                (&raw mut cloaked).cast(),
                size_of::<u32>() as u32,
            )
        };
        if cloaked != 0 {
            return BOOL(1);
        }
        let mut pid = 0u32;
        // SAFETY: `pid` is a valid writable u32.
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
        if pid != 0 {
            // SAFETY: lparam is the pointer to the HashSet passed by
            // `visible_window_process_ids` below.
            let pids = unsafe { &mut *(lparam.0 as *mut HashSet<u32>) };
            pids.insert(pid);
        }
        BOOL(1)
    }

    let mut pids: HashSet<u32> = HashSet::new();
    // SAFETY: the callback receives a pointer to `pids`, which outlives the
    // call, and EnumWindows invokes it synchronously.
    let _ = unsafe { EnumWindows(Some(enum_window), LPARAM((&raw mut pids) as isize)) };
    pids
}

/// Refreshes the process list and returns detected capture processes sorted
/// by risk (dangerous first) and name.
///
/// `visible_pids` contains process IDs with a visible top-level window, as
/// returned by the monitor's window enumeration. Pass an empty set to treat
/// passive Windows capture components as harmless background processes.
/// Only minimal process information is refreshed, keeping the periodic scan
/// cheap.
pub fn detect_capture_processes(
    system: &mut System,
    visible_pids: &HashSet<u32>,
) -> Vec<DetectedCaptureApp> {
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());

    let mut found: Vec<DetectedCaptureApp> = system
        .processes()
        .values()
        .filter_map(|process| {
            let name = process.name().to_string_lossy().into_owned();
            let visible = visible_pids.contains(&process.pid().as_u32());
            let risk = classify_process_name(&name, visible);
            (risk != ProcessRisk::Harmless).then_some(DetectedCaptureApp { name, risk })
        })
        .collect();

    found.sort_by(|left, right| {
        right.risk.cmp(&left.risk).then_with(|| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
        })
    });
    found.dedup_by(|left, right| {
        left.risk == right.risk && left.name.eq_ignore_ascii_case(&right.name)
    });
    found
}

/// What triggered a screenshot alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenshotSource {
    /// `PrintScreen` (`VK_SNAPSHOT`) was pressed.
    PrintScreenKey,
    /// A bitmap-like image appeared in the clipboard.
    ClipboardImage(ClipboardImageKind),
}

/// Events sent from the background threat monitor to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityEvent {
    /// The set of detected capture programs changed.
    CaptureAppsChanged(Vec<DetectedCaptureApp>),
    /// A screenshot attempt was detected and an attempt was made to clear the
    /// clipboard.
    ScreenshotDetected {
        /// What triggered the alarm.
        source: ScreenshotSource,
        /// `true` if the clipboard was successfully emptied.
        clipboard_cleared: bool,
    },
    /// A non-fatal monitor error (for example, the clipboard stayed busy).
    MonitorError(String),
}

/// Snapshot of the current threat-monitor state for the security status bar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityState {
    capture_apps: Vec<DetectedCaptureApp>,
    screenshot_alert: Option<ScreenshotSource>,
    last_error: Option<String>,
}

impl SecurityState {
    /// Capture-related processes detected during the last poll, sorted by
    /// risk (dangerous first). Empty when only harmless background components
    /// are running.
    #[must_use]
    pub fn capture_threats(&self) -> &[DetectedCaptureApp] {
        &self.capture_apps
    }

    /// Unacknowledged screenshot alarm, if any. Red status has priority over
    /// yellow capture warnings.
    #[must_use]
    pub fn screenshot_alert(&self) -> Option<ScreenshotSource> {
        self.screenshot_alert
    }

    /// Most recent non-fatal monitor error, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }
}

/// Background threat monitor. Checks `PrintScreen` and the clipboard every
/// [`MONITOR_POLL_INTERVAL`] and scans processes every
/// [`MONITOR_PROCESS_INTERVAL`].
///
/// Events are delivered through a channel; the latest state is also available
/// through [`ThreatMonitor::snapshot`] for rendering.
pub struct ThreatMonitor {
    events: Receiver<SecurityEvent>,
    state: Arc<Mutex<SecurityState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ThreatMonitor {
    /// Starts the background monitor thread.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::Io`] if the thread cannot be spawned.
    pub fn start() -> Result<Self, SecurityError> {
        Self::start_with_wake(|| {})
    }

    /// Starts the background monitor thread and invokes `wake` after every
    /// state change or event so a UI event loop can repaint immediately.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::Io`] if the thread cannot be spawned.
    pub fn start_with_wake(wake: impl Fn() + Send + 'static) -> Result<Self, SecurityError> {
        let (sender, events) = mpsc::channel();
        let state = Arc::new(Mutex::new(SecurityState::default()));
        let stop = Arc::new(AtomicBool::new(false));

        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("ciphersneaker-threat-monitor".to_owned())
            .spawn(move || monitor_loop(&sender, &thread_state, &thread_stop, &wake))?;

        Ok(Self {
            events,
            state,
            stop,
            thread: Some(thread),
        })
    }

    /// Non-blocking receive of the next monitor event.
    ///
    /// # Errors
    ///
    /// Returns [`TryRecvError::Empty`] when no event is pending or
    /// [`TryRecvError::Disconnected`] if the monitor thread stopped.
    pub fn try_recv(&self) -> Result<SecurityEvent, TryRecvError> {
        self.events.try_recv()
    }

    /// Returns a copy of the latest monitor state.
    #[must_use]
    pub fn snapshot(&self) -> SecurityState {
        lock_state(&self.state).clone()
    }

    /// Clears the screenshot alarm after the user has acknowledged it (for
    /// example, by pressing "Show again" in the viewer).
    pub fn acknowledge_screenshot(&self) {
        lock_state(&self.state).screenshot_alert = None;
    }

    /// Stops the monitor thread and waits for it to exit. Idempotent.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ThreatMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

impl fmt::Debug for ThreatMonitor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ThreatMonitor")
            .field("state", &self.snapshot())
            .finish_non_exhaustive()
    }
}

fn lock_state(state: &Mutex<SecurityState>) -> MutexGuard<'_, SecurityState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn monitor_loop(
    sender: &Sender<SecurityEvent>,
    state: &Mutex<SecurityState>,
    stop: &AtomicBool,
    wake: &(dyn Fn() + Send),
) {
    let mut system = match System::new() {
        Ok(system) => system,
        Err(error) => {
            let message = format!("process monitor could not start: {error}");
            lock_state(state).last_error = Some(message.clone());
            let _ = sender.send(SecurityEvent::MonitorError(message));
            wake();
            return;
        }
    };
    let mut known_apps: Vec<DetectedCaptureApp> = Vec::new();
    let mut last_process_scan: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if last_process_scan
            .is_none_or(|last| now.saturating_duration_since(last) >= MONITOR_PROCESS_INTERVAL)
        {
            last_process_scan = Some(now);
            let visible_pids = visible_window_process_ids();
            let apps = detect_capture_processes(&mut system, &visible_pids);
            if apps != known_apps {
                known_apps = apps.clone();
                lock_state(state).capture_apps = apps.clone();
                let _ = sender.send(SecurityEvent::CaptureAppsChanged(apps));
                wake();
            }
        }

        let print_screen = print_screen_pressed();
        let sequence = clipboard_sequence();
        let clipboard_kind = clipboard_image_kind();

        if print_screen || clipboard_kind.is_some() {
            let source = match clipboard_kind {
                Some(kind) => ScreenshotSource::ClipboardImage(kind),
                None => ScreenshotSource::PrintScreenKey,
            };

            let clear_result = if clipboard_kind.is_some() {
                clear_matching(sequence)
            } else {
                Ok(false)
            };
            let clipboard_cleared = matches!(clear_result, Ok(true));
            if let Err(error) = clear_result {
                let message = format!("clipboard could not be cleared: {error}");
                lock_state(state).last_error = Some(message.clone());
                let _ = sender.send(SecurityEvent::MonitorError(message));
                wake();
            }

            lock_state(state).screenshot_alert = Some(source);
            let _ = sender.send(SecurityEvent::ScreenshotDetected {
                source,
                clipboard_cleared,
            });
            wake();
        }

        sleep_interruptible(stop, MONITOR_POLL_INTERVAL);
    }
}

fn sleep_interruptible(stop: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(100)));
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct FileVersion {
    pub(crate) volume: u32,
    pub(crate) id: u64,
    size: u64,
    changed: i64,
    written: i64,
}

#[cfg(windows)]
pub(crate) fn file_version(file: &std::fs::File) -> Option<FileVersion> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::*};
    let handle = HANDLE(file.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: the live file owns the handle and both output buffers have the requested layout.
    unsafe {
        GetFileInformationByHandle(handle, &mut info).ok()?;
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            std::ptr::from_mut(&mut basic).cast(),
            std::mem::size_of_val(&basic) as u32,
        )
        .ok()?;
    }
    let id = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if id == 0 || basic.ChangeTime == 0 {
        return None;
    }
    Some(FileVersion {
        volume: info.dwVolumeSerialNumber,
        id,
        size: file.metadata().ok()?.len(),
        changed: basic.ChangeTime,
        written: basic.LastWriteTime,
    })
}

pub(crate) fn clipboard_sequence() -> u32 {
    // SAFETY: this query has no pointer arguments.
    unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() }
}

fn with_clipboard<T>(
    owner: Option<HWND>,
    work: impl FnOnce() -> windows::core::Result<T>,
) -> windows::core::Result<T> {
    // SAFETY: caller provides the app window or no owner for clearing.
    unsafe {
        OpenClipboard(owner)?;
    }
    let result = work();
    // SAFETY: paired with the successful open on this thread.
    unsafe {
        CloseClipboard()?;
    }
    result
}

pub(crate) fn clear_matching(sequence: u32) -> windows::core::Result<bool> {
    with_clipboard(None, || {
        if sequence == 0 || sequence != clipboard_sequence() {
            return Ok(false);
        }
        // SAFETY: sequence was checked while holding the clipboard open.
        unsafe {
            EmptyClipboard()?;
        }
        Ok(true)
    })
}

pub(crate) fn copy_private(owner: HWND, text: &str) -> windows::core::Result<u32> {
    use windows::Win32::{
        Foundation::{GlobalFree, HANDLE},
        System::{
            DataExchange::SetClipboardData,
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        },
    };
    fn put(format: u32, data: &[u16]) -> windows::core::Result<()> {
        // SAFETY: allocate exactly the slice size. Windows takes ownership only
        // after successful publication. Unlock before transferring the handle.
        unsafe {
            let mem = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(data))?;
            let dest = GlobalLock(mem).cast::<u16>();
            if dest.is_null() {
                let e = windows::core::Error::from_thread();
                let _ = GlobalFree(Some(mem));
                return Err(e);
            }
            dest.copy_from_nonoverlapping(data.as_ptr(), data.len());
            let _ = GlobalUnlock(mem);
            if let Err(e) = SetClipboardData(format, Some(HANDLE(mem.0))) {
                let _ = GlobalFree(Some(mem));
                return Err(e);
            }
        }
        Ok(())
    }
    let data = zeroize::Zeroizing::new(text.encode_utf16().chain([0]).collect::<Vec<_>>());
    with_clipboard(Some(owner), || {
        // SAFETY: the clipboard is open and the format name is NUL terminated.
        let exclude =
            unsafe { RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")) };
        if exclude == 0 {
            return Err(windows::core::Error::from_thread());
        }
        // SAFETY: this thread holds the clipboard.
        unsafe {
            EmptyClipboard()?;
        }
        put(exclude, &[0, 0])?;
        put(13, &data)?; // CF_UNICODETEXT
        let seq = clipboard_sequence();
        if seq == 0 {
            // SAFETY: fail closed while we still hold the clipboard.
            unsafe {
                EmptyClipboard()?;
            }
            return Err(windows::core::Error::empty());
        }
        Ok(seq)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_classification_separates_dangerous_medium_and_harmless() {
        for name in [
            "obs64.exe",
            "OBS64",
            "OBS64.EXE",
            r"C:\Program Files\obs-studio\bin\64bit\obs64.exe",
            "ShareX.exe",
            "Lightshot.exe",
            "Greenshot.exe",
            "bdcam.exe",
            "/usr/bin/sharex.exe",
        ] {
            assert_eq!(
                classify_process_name(name, false),
                ProcessRisk::Dangerous,
                "{name} is dangerous even without a visible window"
            );
            assert_eq!(classify_process_name(name, true), ProcessRisk::Dangerous);
        }

        for name in ["SnippingTool.exe", "ScreenClippingHost.exe", "GameBar.exe"] {
            assert_eq!(
                classify_process_name(name, false),
                ProcessRisk::Harmless,
                "background {name} must not raise a warning"
            );
            assert_eq!(
                classify_process_name(name, true),
                ProcessRisk::Medium,
                "visible {name} must be reported as medium"
            );
        }

        for name in [
            "",
            "notepad.exe",
            "explorer.exe",
            "discord.exe",
            "zoom.exe",
            "chrome.exe",
            "obs64.exe.bak",
            "myobs64.exe",
        ] {
            assert_eq!(classify_process_name(name, true), ProcessRisk::Harmless);
            assert!(!is_capture_process_name(name), "{name} must not match");
        }
    }

    #[test]
    fn dpapi_memory_roundtrip() {
        let original = [0x5au8; 32];
        let mut buffer = original;
        dpapi_protect_in_place(&mut buffer).unwrap();
        assert_ne!(buffer, original, "protected buffer must differ");
        dpapi_unprotect_in_place(&mut buffer).unwrap();
        assert_eq!(buffer, original);
    }

    #[test]
    fn dpapi_rejects_bad_lengths() {
        let mut empty: [u8; 0] = [];
        assert!(matches!(
            dpapi_protect_in_place(&mut empty),
            Err(SecurityError::InvalidBufferLength { .. })
        ));
        let mut odd = [0u8; 7];
        assert!(matches!(
            dpapi_unprotect_in_place(&mut odd),
            Err(SecurityError::InvalidBufferLength { .. })
        ));
    }

    #[test]
    fn locked_buffer_roundtrip_and_redacted_debug() {
        let mut buffer = LockedBuffer::new(96).unwrap();
        assert_eq!(buffer.len(), 96);
        assert!(!buffer.is_empty());
        buffer.as_mut_slice().fill(0x7b);
        assert!(buffer.as_slice().iter().all(|&byte| byte == 0x7b));
        let debug = format!("{buffer:?}");
        assert!(debug.contains("length: 96"));
        assert!(!debug.contains("123"));
        drop(buffer);

        let empty = LockedBuffer::new(0).unwrap();
        assert!(empty.is_empty());
        assert!(empty.as_slice().is_empty());
    }

    #[test]
    fn idle_duration_is_available() {
        let idle = idle_duration().unwrap();
        assert!(idle <= Duration::from_secs(60 * 60 * 24 * 365));
    }

    #[test]
    fn process_scan_returns_sorted_unique_names() {
        let mut system = System::new().unwrap();
        let visible = HashSet::new();
        let threats = detect_capture_processes(&mut system, &visible);
        for pair in threats.windows(2) {
            assert!(pair[0].risk >= pair[1].risk, "higher risk must sort first");
            if pair[0].risk == pair[1].risk {
                assert!(
                    pair[0].name.to_ascii_lowercase() <= pair[1].name.to_ascii_lowercase(),
                    "process names must be sorted within a risk category"
                );
                assert_ne!(
                    pair[0].name.to_ascii_lowercase(),
                    pair[1].name.to_ascii_lowercase(),
                    "process names must be deduplicated"
                );
            }
        }
        for threat in &threats {
            assert_eq!(threat.risk, ProcessRisk::Dangerous);
            assert!(classify_process_name(&threat.name, false) == ProcessRisk::Dangerous);
        }
    }

    #[test]
    fn screenshot_key_state_checks_down_and_pressed_since_last_call() {
        assert!(key_state_pressed(0x8000u16 as i16));
        assert!(key_state_pressed(0x0001));
        assert!(key_state_pressed((0x8001u16) as i16));
        assert!(!key_state_pressed(0));
        assert!(!key_state_pressed(0x0002));
        assert!(!key_state_pressed(!0x8001u16 as i16));
    }

    #[test]
    fn keyboard_helpers_are_callable() {
        let _ = caps_lock_on();
        let _ = keyboard_layout_code();
        let _ = visible_window_process_ids();
    }

    #[test]
    fn mitigation_struct_is_well_formed() {
        let report = ProcessMitigationReport {
            dynamic_code_blocked: true,
            extension_points_disabled: true,
        };
        assert!(report.all_applied());
        assert!(!ProcessMitigationReport::default().all_applied());
    }
}
