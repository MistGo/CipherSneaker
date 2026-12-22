//! Windows-specific security helpers and the background threat monitor.
//!
//! The module implements:
//!
//! * `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so the CryptoSneaker window
//!   appears black in screenshots and screen recordings;
//! * DPAPI `CryptProtectMemory` / `CryptUnprotectMemory` helpers for idle
//!   in-memory encryption of key material;
//! * a page-aligned [`LockedBuffer`] pinned with `VirtualLock` so decrypted
//!   data is not written to the page file;
//! * `SetProcessMitigationPolicy` hardening (dynamic code generation and
//!   legacy extension points);
//! * idle-time, minimized-window and capture shortcuts helpers;
//! * a polling threat monitor (every 1.5 seconds) that looks for known screen
//!   capture programs, `PrintScreen` presses and bitmap images in the Windows
//!   clipboard, clears the clipboard and reports events to the UI.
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
//! protection is `WDA_EXCLUDEFROMCAPTURE` on the CryptoSneaker window itself.

use std::fmt;
use std::io;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use windows::core::{w, Error as WindowsError};
use windows::Win32::Foundation::HWND;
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
    GetAsyncKeyState, GetLastInputInfo, LASTINPUTINFO, VK_SNAPSHOT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    IsIconic, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
};
use zeroize::Zeroize;

/// Poll interval of the background threat monitor.
pub const MONITOR_POLL_INTERVAL: Duration = Duration::from_millis(1500);

/// Clipboard format `CF_BITMAP`.
pub const CLIPBOARD_FORMAT_BITMAP: u32 = 2;

/// Clipboard format `CF_DIB`.
pub const CLIPBOARD_FORMAT_DIB: u32 = 8;

/// Clipboard format `CF_DIBV5`.
pub const CLIPBOARD_FORMAT_DIBV5: u32 = 17;

/// Number of attempts to open the clipboard before giving up.
pub const CLIPBOARD_OPEN_RETRIES: u32 = 5;

/// Process name stems (lowercase, without `.exe`) treated as screen capture
/// tools by the threat monitor.
///
/// The list is deliberately conservative: general-purpose chat or meeting
/// applications are not included because they are not capture tools by
/// themselves.
pub const CAPTURE_PROCESS_STEMS: &[&str] = &[
    "obs",
    "obs32",
    "obs64",
    "streamlabs",
    "snippingtool",
    "screenclippinghost",
    "sharex",
    "lightshot",
    "greenshot",
    "bdcam",
    "bdcam64",
    "bandicam",
    "gamebar",
    "gamebarftserver",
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
];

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

/// Returns `true` when the high bit of `GetAsyncKeyState(VK_SNAPSHOT)` says
/// that `PrintScreen` was pressed since the previous call.
///
/// Some systems or tools (for example, the Snipping Tool) consume the key
/// before this polling function sees it. Clipboard image detection is the
/// fallback for those cases.
#[must_use]
pub fn print_screen_pressed() -> bool {
    // SAFETY: GetAsyncKeyState takes a virtual-key code and reads global key
    // state without pointers.
    unsafe { GetAsyncKeyState(i32::from(VK_SNAPSHOT.0)) < 0 }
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
///   changing executable protection for the CryptoSneaker process.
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

/// Returns `true` when `name` belongs to the built-in capture-tool list.
///
/// Matching is ASCII case-insensitive, accepts an optional `.exe` suffix, and
/// ignores any directory prefix.
#[must_use]
pub fn is_capture_process_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    CAPTURE_PROCESS_STEMS.contains(&stem)
}

/// Refreshes the process list and returns the sorted, deduplicated names of
/// running capture tools.
///
/// Only minimal process information is refreshed, keeping the 1.5-second poll
/// cheap.
pub fn detect_capture_processes(system: &mut System) -> Vec<String> {
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());

    let mut found: Vec<String> = system
        .processes()
        .values()
        .filter_map(|process| {
            let name = process.name().to_string_lossy();
            if is_capture_process_name(&name) {
                Some(name.into_owned())
            } else {
                None
            }
        })
        .collect();

    found.sort_by_key(|name| name.to_ascii_lowercase());
    found.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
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
    CaptureAppsChanged(Vec<String>),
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
    capture_apps: Vec<String>,
    screenshot_alert: Option<ScreenshotSource>,
    last_error: Option<String>,
}

impl SecurityState {
    /// Running capture programs as of the last poll.
    #[must_use]
    pub fn capture_apps(&self) -> &[String] {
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

/// Background threat monitor. Polls every [`MONITOR_POLL_INTERVAL`].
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
        let (sender, events) = mpsc::channel();
        let state = Arc::new(Mutex::new(SecurityState::default()));
        let stop = Arc::new(AtomicBool::new(false));

        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("cryptosneaker-threat-monitor".to_owned())
            .spawn(move || monitor_loop(&sender, &thread_state, &thread_stop))?;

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

fn monitor_loop(sender: &Sender<SecurityEvent>, state: &Mutex<SecurityState>, stop: &AtomicBool) {
    let mut system = match System::new() {
        Ok(system) => system,
        Err(error) => {
            let message = format!("process monitor could not start: {error}");
            lock_state(state).last_error = Some(message.clone());
            let _ = sender.send(SecurityEvent::MonitorError(message));
            return;
        }
    };
    let mut known_apps: Vec<String> = Vec::new();

    while !stop.load(Ordering::Relaxed) {
        let apps = detect_capture_processes(&mut system);
        if apps != known_apps {
            known_apps = apps.clone();
            lock_state(state).capture_apps = apps.clone();
            let _ = sender.send(SecurityEvent::CaptureAppsChanged(apps));
        }

        let print_screen = print_screen_pressed();
        let clipboard_kind = clipboard_image_kind();

        if print_screen || clipboard_kind.is_some() {
            let source = match clipboard_kind {
                Some(kind) => ScreenshotSource::ClipboardImage(kind),
                None => ScreenshotSource::PrintScreenKey,
            };

            let clear_result = clear_clipboard(CLIPBOARD_OPEN_RETRIES);
            let clipboard_cleared = clear_result.is_ok();
            if let Err(error) = clear_result {
                let message = format!("clipboard could not be cleared: {error}");
                lock_state(state).last_error = Some(message.clone());
                let _ = sender.send(SecurityEvent::MonitorError(message));
            }

            lock_state(state).screenshot_alert = Some(source);
            let _ = sender.send(SecurityEvent::ScreenshotDetected {
                source,
                clipboard_cleared,
            });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_process_matching_is_case_insensitive_and_path_aware() {
        for name in [
            "obs64.exe",
            "OBS64",
            "OBS64.EXE",
            r"C:\Program Files\obs-studio\bin\64bit\obs64.exe",
            "SnippingTool.exe",
            "ScreenClippingHost.exe",
            "ShareX.exe",
            "Lightshot.exe",
            "Greenshot.exe",
            "bdcam.exe",
            "GameBar.exe",
            "/usr/bin/sharex.exe",
        ] {
            assert!(is_capture_process_name(name), "{name} must match");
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
        let names = detect_capture_processes(&mut system);
        for pair in names.windows(2) {
            let left = pair[0].to_ascii_lowercase();
            let right = pair[1].to_ascii_lowercase();
            assert!(left <= right, "process names must be sorted");
            assert_ne!(left, right, "process names must be deduplicated");
        }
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
