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
//! * power, session and console-display notifications that request an
//!   immediate vault lock;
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

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::io;
use std::mem::size_of;

#[cfg(windows)]
pub(crate) fn delete_file_handle(file: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the handle belongs to `file`, the disposition structure is
    // initialized, and its size matches the selected information class.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle() as _),
            FileDispositionInfo,
            std::ptr::from_ref(&disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(io::Error::other)
}
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use windows::core::{w, Error as WindowsError, BOOL};
use windows::Win32::Devices::Display::{
    GetDisplayConfigBufferSizes, QueryDisplayConfig, DISPLAYCONFIG_MODE_INFO,
    DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL,
    DISPLAYCONFIG_PATH_INFO, QDC_ONLY_ACTIVE_PATHS,
};
use windows::Win32::Foundation::{
    LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, HLOCAL, HWND, LPARAM, WPARAM,
};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows::Win32::Graphics::Gdi::InvalidateRect;
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptProtectMemory, CryptUnprotectData, CryptUnprotectMemory,
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, SetProcessWorkingSetSizeEx, VirtualLock, VirtualUnlock,
    SETPROCESSWORKINGSETSIZEEX_FLAGS,
};
use windows::Win32::System::Power::{
    GetPwrCapabilities, RegisterPowerSettingNotification, UnregisterPowerSettingNotification,
    HPOWERNOTIFY, POWERBROADCAST_SETTING, SYSTEM_POWER_CAPABILITIES,
};
use windows::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::SystemServices::{
    GUID_CONSOLE_DISPLAY_STATE, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY,
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0, PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy,
    SetProcessMitigationPolicy,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, GetKeyboardLayout, GetLastInputInfo, RegisterHotKey,
    UnregisterHotKey, LASTINPUTINFO, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_CAPITAL,
    VK_L, VK_SNAPSHOT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, EnumWindows, GetForegroundWindow,
    GetWindowDisplayAffinity, GetWindowLongPtrW, GetWindowThreadProcessId, IsIconic,
    IsWindowVisible, RegisterClassW, SetWindowDisplayAffinity, SetWindowLongPtrW, CREATESTRUCTW,
    DEVICE_NOTIFY_WINDOW_HANDLE, GWLP_USERDATA, MSG, PBT_APMQUERYSUSPEND, PBT_APMRESUMEAUTOMATIC,
    PBT_APMRESUMECRITICAL, PBT_APMRESUMESTANDBY, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
    PBT_POWERSETTINGCHANGE, WDA_EXCLUDEFROMCAPTURE, WM_DISPLAYCHANGE, WM_ENDSESSION, WM_HOTKEY,
    WM_NCCREATE, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_POPUP,
    WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
};
use zeroize::{Zeroize, Zeroizing};

/// Fast poll interval of the background threat monitor for `PrintScreen` and
/// clipboard image checks.
pub const MONITOR_POLL_INTERVAL: Duration = Duration::from_millis(100);
static PRIVATE_CLIPBOARD_SEQUENCE: AtomicU32 = AtomicU32::new(0);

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
    /// Windows could not report the active display configuration.
    DisplayConfig(u32),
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
            Self::DisplayConfig(code) => {
                write!(
                    formatter,
                    "display configuration query failed (Win32 error {code})"
                )
            }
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

/// Returns whether `hwnd` currently has `WDA_EXCLUDEFROMCAPTURE` applied.
///
/// This reads the live affinity from Windows instead of trusting the fact that
/// an earlier call succeeded. Private UI is locked when this check fails.
///
/// # Errors
///
/// Returns [`SecurityError::Windows`] if Windows cannot read the affinity.
pub fn capture_protection_active(hwnd: HWND) -> Result<bool, SecurityError> {
    let mut affinity = 0u32;
    // SAFETY: `affinity` is a valid writable u32 and `hwnd` is owned by this
    // process; GetWindowDisplayAffinity only writes the output value.
    unsafe { GetWindowDisplayAffinity(hwnd, &raw mut affinity) }.map_err(SecurityError::Windows)?;
    Ok(affinity == WDA_EXCLUDEFROMCAPTURE.0)
}

/// How Windows currently maps active displays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayTopologyMode {
    /// Several outputs mirror the same desktop.
    Clone,
    /// Different outputs form an extended desktop.
    Extend,
    /// Only the internal display is active.
    Internal,
    /// Only external display outputs are active.
    External,
    /// A topology unknown to this build of CipherSneaker.
    Other(i32),
}

impl DisplayTopologyMode {
    fn from_active_paths(paths: &[DISPLAYCONFIG_PATH_INFO]) -> Self {
        if paths.is_empty() {
            return Self::Other(0);
        }
        if paths.len() == 1 {
            let technology = paths[0].targetInfo.outputTechnology;
            return if technology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL
                || technology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED
            {
                Self::Internal
            } else {
                Self::External
            };
        }
        let mut sources = Vec::with_capacity(paths.len());
        for path in paths {
            let source = (
                path.sourceInfo.adapterId.HighPart,
                path.sourceInfo.adapterId.LowPart,
                path.sourceInfo.id,
            );
            if sources.contains(&source) {
                return Self::Clone;
            }
            sources.push(source);
        }
        Self::Extend
    }

    /// Plain-language description for the protection status line.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Clone => "clone/mirror",
            Self::Extend => "extend",
            Self::Internal => "internal only",
            Self::External => "external only",
            Self::Other(_) => "other mode",
        }
    }
}

/// Snapshot of the active display arrangement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayTopology {
    /// Number of active display paths (physical or virtual outputs).
    pub monitor_count: u32,
    /// Current Windows display topology.
    pub mode: DisplayTopologyMode,
}

impl DisplayTopology {
    /// Short status text shown by the security bar.
    #[must_use]
    pub fn summary(self) -> String {
        format!(
            "{} active display(s), {}",
            self.monitor_count,
            self.mode.label()
        )
    }
}

/// Queries the active display topology from Windows display configuration.
///
/// CipherSneaker samples this when checking capture protection: a changed
/// monitor count or clone/extend mode locks the vault and requires a fresh
/// affinity verification.
///
/// # Errors
///
/// Returns [`SecurityError::DisplayConfig`] when Windows cannot report the
/// active display paths.
pub fn display_topology() -> Result<DisplayTopology, SecurityError> {
    let mut last_status = ERROR_INSUFFICIENT_BUFFER.0;
    for _ in 0..2 {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        // SAFETY: both counters are valid writable outputs; the call only
        // returns required array sizes for active paths.
        let status = unsafe {
            GetDisplayConfigBufferSizes(
                QDC_ONLY_ACTIVE_PATHS,
                &raw mut path_count,
                &raw mut mode_count,
            )
        };
        if status != ERROR_SUCCESS {
            last_status = status.0;
            if status != ERROR_INSUFFICIENT_BUFFER {
                return Err(SecurityError::DisplayConfig(status.0));
            }
            continue;
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        let mut returned_paths = path_count;
        let mut returned_modes = mode_count;
        // SAFETY: the vectors expose the exact capacities reported above; the
        // counters are valid writable values for the call.
        let status = unsafe {
            QueryDisplayConfig(
                QDC_ONLY_ACTIVE_PATHS,
                &raw mut returned_paths,
                paths.as_mut_ptr(),
                &raw mut returned_modes,
                modes.as_mut_ptr(),
                None,
            )
        };
        if status == ERROR_SUCCESS {
            return Ok(DisplayTopology {
                monitor_count: returned_paths,
                mode: DisplayTopologyMode::from_active_paths(
                    &paths[..returned_paths.min(path_count) as usize],
                ),
            });
        }
        last_status = status.0;
        if status != ERROR_INSUFFICIENT_BUFFER {
            return Err(SecurityError::DisplayConfig(status.0));
        }
    }
    Err(SecurityError::DisplayConfig(last_status))
}

const REQUEST_SUSPEND: u32 = 1 << 0;
const REQUEST_RESUME: u32 = 1 << 1;
const REQUEST_SESSION_LOCK: u32 = 1 << 2;
const REQUEST_SESSION_DISCONNECT: u32 = 1 << 3;
const REQUEST_DISPLAY_OFF: u32 = 1 << 4;
const REQUEST_PRIVACY_CURTAIN: u32 = 1 << 5;
const REQUEST_DISPLAY_CHANGED: u32 = 1 << 6;

/// Global privacy-curtain hotkey documented in the access bar.
pub const PRIVACY_CURTAIN_HOTKEY: &str = "Ctrl+Alt+Shift+L";
const PRIVACY_CURTAIN_HOTKEY_ID: i32 = 0x4353;
const PRIVACY_CURTAIN_MODIFIERS: windows::Win32::UI::Input::KeyboardAndMouse::HOT_KEY_MODIFIERS =
    windows::Win32::UI::Input::KeyboardAndMouse::HOT_KEY_MODIFIERS(
        MOD_CONTROL.0 | MOD_ALT.0 | MOD_SHIFT.0 | MOD_NOREPEAT.0,
    );

const CONSOLE_DISPLAY_ON: u32 = 1;

/// The explanation shown while Windows keeps a hibernation image on disk.
///
/// A lock request stops CipherSneaker before Windows writes the image, but it
/// cannot remove data that Windows may already have written or will write to
/// `hiberfil.sys` and the pagefile. The text names that limit directly instead
/// of implying that locking erases those system files.
pub const HIBERNATION_MEMORY_WARNING: &str = "Windows hibernation is enabled. CipherSneaker locks before hibernation, but Windows can write memory that contains keys or open documents to hiberfil.sys and the pagefile, and CipherSneaker cannot erase those files. Disable hibernation or shut down for stronger protection.";

/// Returns whether Windows currently has a hibernation image file enabled.
///
/// The status is read from [`GetPwrCapabilities`]'s `HiberFilePresent` field.
/// It describes the system setting, not what pages have already been written.
///
/// # Errors
///
/// Returns [`SecurityError::Windows`] if Windows cannot report its power
/// capabilities.
pub fn hibernation_file_present() -> Result<bool, SecurityError> {
    let mut capabilities = SYSTEM_POWER_CAPABILITIES::default();
    // SAFETY: `capabilities` is a valid, writable SYSTEM_POWER_CAPABILITIES
    // for the duration of this call; the API initializes the whole structure.
    let succeeded = unsafe { GetPwrCapabilities(&raw mut capabilities) } != 0;
    if !succeeded {
        return Err(SecurityError::Windows(WindowsError::from_thread()));
    }
    Ok(capabilities.HiberFilePresent != 0)
}

/// Returns the hibernation memory warning when an image file is present.
///
/// A disabled or unsupported hibernation state needs no warning. An initial
/// check that failed is reported separately by the application; absence of a
/// warning from this function is not proof that hibernation is disabled.
#[must_use]
pub fn hibernation_memory_warning(hibernation_file_present: bool) -> Option<&'static str> {
    hibernation_file_present.then_some(HIBERNATION_MEMORY_WARNING)
}

/// Why the application must lock its vault immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockTrigger {
    /// Windows is about to suspend or hibernate.
    Suspend,
    /// Windows resumed from suspend or hibernation.
    Resume,
    /// The interactive session was locked or logged off.
    SessionLock,
    /// The console or remote session was disconnected.
    SessionDisconnect,
    /// The display was switched off or dimmed.
    DisplayOff,
    /// The global privacy-curtain hotkey was pressed.
    PrivacyCurtain,
    /// Windows reported a change to the active display arrangement.
    DisplayChanged,
}

impl LockTrigger {
    fn from_request_mask(mask: u32) -> Option<Self> {
        if mask & REQUEST_SUSPEND != 0 {
            Some(Self::Suspend)
        } else if mask & REQUEST_PRIVACY_CURTAIN != 0 {
            Some(Self::PrivacyCurtain)
        } else if mask & REQUEST_SESSION_LOCK != 0 {
            Some(Self::SessionLock)
        } else if mask & REQUEST_SESSION_DISCONNECT != 0 {
            Some(Self::SessionDisconnect)
        } else if mask & REQUEST_DISPLAY_OFF != 0 {
            Some(Self::DisplayOff)
        } else if mask & REQUEST_DISPLAY_CHANGED != 0 {
            Some(Self::DisplayChanged)
        } else if mask & REQUEST_RESUME != 0 {
            Some(Self::Resume)
        } else {
            None
        }
    }

    /// A user-facing lock-screen message for this trigger.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Suspend => "Locked because Windows is going to sleep or hibernate.",
            Self::Resume => "Locked because Windows resumed from sleep or hibernation.",
            Self::SessionLock => "Locked because the Windows session was locked.",
            Self::SessionDisconnect => "Locked because the Windows session was disconnected.",
            Self::DisplayOff => "Locked because the display was turned off or dimmed.",
            Self::PrivacyCurtain => "Locked by the privacy curtain hotkey.",
            Self::DisplayChanged => "Locked because the display configuration changed.",
        }
    }
}

/// Lock requests raised by Windows notifications and consumed by the UI thread
/// on its next tick.
#[derive(Clone, Debug, Default)]
pub struct SessionEvents {
    pending: Arc<AtomicU32>,
}

impl SessionEvents {
    /// Creates an empty request queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes all pending notifications and returns the most urgent reason.
    ///
    /// A suspend request wins over a session lock or display change. A plain
    /// resume still locks, which covers a suspend notification missed before
    /// the machine went to sleep.
    #[must_use]
    pub fn take_lock_trigger(&self) -> Option<LockTrigger> {
        LockTrigger::from_request_mask(self.pending.swap(0, Ordering::AcqRel))
    }

    fn record(&self, request: u32) {
        self.pending.fetch_or(request, Ordering::Release);
    }
}

/// Interprets one Windows message for the power/session lock watcher.
///
/// # Safety
///
/// `message` must be null or point to a valid [`MSG`] supplied by the native
/// message loop for the duration of this call. For
/// `WM_POWERBROADCAST`/`PBT_POWERSETTINGCHANGE`, `lParam` must have the
/// documented `POWERBROADCAST_SETTING` layout and readable payload.
pub unsafe fn observe_window_message(message: *const core::ffi::c_void, events: &SessionEvents) {
    if message.is_null() {
        return;
    }
    // SAFETY: the caller guarantees a valid MSG pointer for this call.
    let message = unsafe { &*message.cast::<MSG>() };
    if let Some(request) = request_for_message(message) {
        events.record(request);
        if !message.hwnd.0.is_null() {
            // SAFETY: the message loop supplied an HWND owned by this thread.
            // Invalidating its client area queues a paint so the UI consumes
            // the request now; the regular 250 ms repaint stays as fallback.
            let _repaint_queued = unsafe { InvalidateRect(Some(message.hwnd), None, false) };
        }
    }
}

fn request_for_message(message: &MSG) -> Option<u32> {
    let code = u32::try_from(message.wParam.0).ok()?;
    match message.message {
        WM_POWERBROADCAST => match code {
            PBT_APMQUERYSUSPEND | PBT_APMSUSPEND => Some(REQUEST_SUSPEND),
            PBT_APMRESUMEAUTOMATIC
            | PBT_APMRESUMECRITICAL
            | PBT_APMRESUMESUSPEND
            | PBT_APMRESUMESTANDBY => Some(REQUEST_RESUME),
            PBT_POWERSETTINGCHANGE => {
                // SAFETY: Windows documents this payload for
                // WM_POWERBROADCAST/PBT_POWERSETTINGCHANGE; registered
                // notifications provide a readable POWERBROADCAST_SETTING.
                let state = unsafe { display_power_state(message.lParam) }?;
                (state != CONSOLE_DISPLAY_ON).then_some(REQUEST_DISPLAY_OFF)
            }
            _ => None,
        },
        WM_WTSSESSION_CHANGE => match code {
            WTS_SESSION_LOCK | WTS_SESSION_LOGOFF => Some(REQUEST_SESSION_LOCK),
            WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => Some(REQUEST_SESSION_DISCONNECT),
            _ => None,
        },
        WM_HOTKEY => (code == PRIVACY_CURTAIN_HOTKEY_ID as u32).then_some(REQUEST_PRIVACY_CURTAIN),
        WM_DISPLAYCHANGE => Some(REQUEST_DISPLAY_CHANGED),
        _ => None,
    }
}

unsafe fn display_power_state(lparam: LPARAM) -> Option<u32> {
    if lparam.0 == 0 {
        return None;
    }
    let setting = lparam.0 as *const POWERBROADCAST_SETTING;
    // SAFETY: the caller guarantees a valid POWERBROADCAST_SETTING header.
    let power_setting =
        unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*setting).PowerSetting)) };
    if power_setting != GUID_CONSOLE_DISPLAY_STATE {
        return None;
    }
    // SAFETY: the header of a valid POWERBROADCAST_SETTING contains DataLength.
    let data_length =
        unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*setting).DataLength)) };
    if data_length != size_of::<u32>() as u32 {
        return None;
    }
    let data = std::ptr::addr_of!((*setting).Data).cast::<u32>();
    // SAFETY: DataLength is four, so four bytes starting at Data are readable.
    Some(unsafe { std::ptr::read_unaligned(data) })
}

/// Hidden native window that receives power-setting and session notifications
/// for the calling UI thread.
///
/// Power notifications are delivered by a synchronous window message. A
/// message-loop hook only sees queued messages, so it misses that delivery.
/// This dedicated window receives them in its own window procedure until the
/// registration is dropped. Dropping it unregisters both notifications and
/// destroys the window.
pub(crate) struct SessionNotificationRegistration {
    hwnd: HWND,
    power_notification: HPOWERNOTIFY,
    privacy_hotkey_registered: bool,
    _context: Box<SessionNotificationContext>,
}

struct SessionNotificationContext {
    events: SessionEvents,
    wake: Box<dyn Fn() + Send + Sync>,
}

unsafe extern "system" fn session_notification_window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    let deny_transition = message == WM_QUERYENDSESSION
        || (message == WM_POWERBROADCAST && wparam.0 == PBT_APMQUERYSUSPEND as usize);
    if message == WM_NCCREATE {
        // SAFETY: Windows supplies a valid CREATESTRUCTW as lParam for
        // WM_NCCREATE. `lpCreateParams` points to the session events' inner
        // atomic, kept alive by the registration's cloned Arc.
        let create = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        // SAFETY: the pointer was created by `CreateWindowExW` below and the
        // cloned events in `SessionNotificationRegistration` outlive the window.
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize) };
    } else if matches!(
        message,
        WM_POWERBROADCAST
            | WM_WTSSESSION_CHANGE
            | WM_HOTKEY
            | WM_DISPLAYCHANGE
            | WM_QUERYENDSESSION
            | WM_ENDSESSION
    ) {
        // SAFETY: GWLP_USERDATA points to the Box stored in the registration,
        // which outlives the window and is never moved or changed.
        let context =
            unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const SessionNotificationContext;
        if !context.is_null() {
            // SAFETY: see above; the pointer remains valid throughout the call.
            let context = unsafe { &*context };
            let queued = MSG {
                hwnd,
                message,
                wParam: wparam,
                lParam: lparam,
                ..Default::default()
            };
            let request = if matches!(message, WM_QUERYENDSESSION | WM_ENDSESSION) {
                Some(REQUEST_SESSION_LOCK)
            } else {
                request_for_message(&queued)
            };
            if let Some(request) = request {
                context.events.record(request);
                // Wake the UI event loop immediately instead of waiting for
                // the next periodic 250 ms repaint during logoff.
                (context.wake)();
            }
        }
    }
    // SAFETY: `hwnd`, `message`, `wparam` and `lparam` are the values supplied
    // by Windows for this window procedure invocation.
    if deny_transition {
        // A query is denied until the next UI tick has stopped workers,
        // unmounted WinFsp and wiped private state. Windows can retry the
        // transition after the application has locked successfully.
        windows::Win32::Foundation::LRESULT(0)
    } else {
        // SAFETY: `hwnd`, `message`, `wparam` and `lparam` are the values
        // supplied by Windows for this window procedure invocation.
        unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
    }
}

impl SessionNotificationRegistration {
    /// Creates a hidden window on the current UI thread and registers power and
    /// session notifications for it.
    ///
    /// The thread must keep pumping messages for the lifetime of the returned
    /// registration; the application's event loop does this.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::Windows`] if the hidden window or either
    /// notification registration cannot be created.
    pub(crate) fn new(
        events: &SessionEvents,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, SecurityError> {
        // SAFETY: a null module name requests the handle of the current
        // executable, which stays loaded for the process lifetime.
        let module = unsafe { GetModuleHandleW(None) }?;
        let class = WNDCLASSW {
            style: Default::default(),
            lpfnWndProc: Some(session_notification_window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: windows::Win32::Foundation::HINSTANCE(module.0),
            hIcon: Default::default(),
            hCursor: Default::default(),
            hbrBackground: Default::default(),
            lpszMenuName: Default::default(),
            lpszClassName: w!("CipherSneakerSessionNotifications"),
        };
        // SAFETY: `class` is a valid WNDCLASSW whose class name and procedure
        // remain valid for the process lifetime. A second registration in the
        // same process fails with ERROR_CLASS_ALREADY_EXISTS; the existing
        // class already has these properties.
        let _atom = unsafe { RegisterClassW(&class) };

        let context = Box::new(SessionNotificationContext {
            events: events.clone(),
            wake: Box::new(wake),
        });
        let context_pointer = Box::into_raw(context);
        // SAFETY: the class name is valid and context_pointer stays allocated
        // until it is either reclaimed on failure or stored in the registration.
        let hwnd = unsafe {
            CreateWindowExW(
                Default::default(),
                w!("CipherSneakerSessionNotifications"),
                w!("CipherSneaker session notifications"),
                WS_POPUP,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(windows::Win32::Foundation::HINSTANCE(module.0)),
                Some(context_pointer.cast()),
            )
        };
        let hwnd = match hwnd {
            Ok(hwnd) => hwnd,
            Err(error) => {
                // SAFETY: CreateWindowExW failed and did not retain the pointer.
                drop(unsafe { Box::from_raw(context_pointer) });
                return Err(SecurityError::Windows(error));
            }
        };
        // SAFETY: the pointer is the unique Box allocation made above.
        let context = unsafe { Box::from_raw(context_pointer) };

        // SAFETY: `hwnd` is a hidden top-level window on this UI thread and is
        // kept alive by the returned registration while the notification is
        // registered.
        let wts_result = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) };
        if let Err(error) = wts_result {
            // SAFETY: `hwnd` was created above and no registration succeeded.
            let _ = unsafe { DestroyWindow(hwnd) };
            drop(context);
            return Err(SecurityError::Windows(error));
        }

        // SAFETY: `hwnd` is a valid top-level window and the GUID is a static
        // constant; the handle is unregistered by Drop below.
        let power_notification = match unsafe {
            RegisterPowerSettingNotification(
                HANDLE(hwnd.0),
                &GUID_CONSOLE_DISPLAY_STATE,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        } {
            Ok(handle) => handle,
            Err(error) => {
                // SAFETY: this undoes the WTS registration made above.
                if let Err(cleanup) = unsafe { WTSUnRegisterSessionNotification(hwnd) } {
                    eprintln!(
                        "Could not undo session notification registration after a power-setting error: {cleanup}"
                    );
                }
                // SAFETY: no registrations remain and the window was created
                // above, so no further messages are expected for its data.
                let _ = unsafe { DestroyWindow(hwnd) };
                drop(context);
                return Err(SecurityError::Windows(error));
            }
        };

        // SAFETY: `hwnd` is a live top-level window on this UI thread and the
        // hotkey id is unique to this window. Registration failure is reported
        // separately from the power/session watcher.
        let privacy_hotkey_registered = match unsafe {
            RegisterHotKey(
                Some(hwnd),
                PRIVACY_CURTAIN_HOTKEY_ID,
                PRIVACY_CURTAIN_MODIFIERS,
                u32::from(VK_L.0),
            )
        } {
            Ok(()) => true,
            Err(error) => {
                eprintln!("Could not register the privacy curtain hotkey: {error}");
                false
            }
        };

        Ok(Self {
            hwnd,
            power_notification,
            privacy_hotkey_registered,
            _context: context,
        })
    }

    /// Returns whether the global privacy-curtain hotkey was registered.
    pub(crate) fn privacy_hotkey_registered(&self) -> bool {
        self.privacy_hotkey_registered
    }

    /// Native handle of the dedicated hidden notification window.
    #[cfg(test)]
    pub(crate) fn window_handle(&self) -> HWND {
        self.hwnd
    }
}

impl Drop for SessionNotificationRegistration {
    fn drop(&mut self) {
        if self.privacy_hotkey_registered {
            // SAFETY: this registration successfully called RegisterHotKey for
            // the same window and id; it is unregistered exactly once here.
            if let Err(error) =
                unsafe { UnregisterHotKey(Some(self.hwnd), PRIVACY_CURTAIN_HOTKEY_ID) }
            {
                eprintln!("Could not unregister the privacy curtain hotkey: {error}");
            }
        }
        // SAFETY: the handle was returned by RegisterPowerSettingNotification
        // and is unregistered exactly once here.
        if let Err(error) = unsafe { UnregisterPowerSettingNotification(self.power_notification) } {
            eprintln!("Could not unregister power-setting notifications: {error}");
        }
        // SAFETY: this registration succeeded for `hwnd` and is removed once.
        if let Err(error) = unsafe { WTSUnRegisterSessionNotification(self.hwnd) } {
            eprintln!("Could not unregister session notifications: {error}");
        }
        // SAFETY: `hwnd` was created by this registration on the UI thread and
        // both notifications have been unregistered before destruction.
        if let Err(error) = unsafe { DestroyWindow(self.hwnd) } {
            eprintln!("Could not destroy the notification window: {error}");
        }
    }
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

/// Returns `true` when both Windows keys, either Shift key and `S` were
/// pressed since this function was last polled. `Win+Shift+S` is reserved by
/// Windows for the snipping overlay, so it cannot be registered as an ordinary
/// hotkey; polling its three components distinguishes it from plain
/// `PrintScreen`. The low "pressed since last call" bits let a quick chord be
/// noticed even if it was released between two 100 ms monitor ticks.
#[must_use]
pub fn win_shift_s_pressed() -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        VK_LSHIFT, VK_LWIN, VK_RSHIFT, VK_RWIN, VK_S,
    };

    let pressed = |key: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY| {
        // SAFETY: GetAsyncKeyState reads global key state for the given
        // virtual-key code and takes no pointers.
        key_state_pressed(unsafe { GetAsyncKeyState(i32::from(key.0)) })
    };
    // Query every key on every tick so a low "pressed since last call" bit
    // cannot remain stale because an earlier `||` short-circuited it.
    let left_win = pressed(VK_LWIN);
    let right_win = pressed(VK_RWIN);
    let left_shift = pressed(VK_LSHIFT);
    let right_shift = pressed(VK_RSHIFT);
    let s_pressed = pressed(VK_S);
    (left_win || right_win) && (left_shift || right_shift) && s_pressed
}

/// Returns `true` when the foreground top-level window belongs to the current
/// process. Screenshot alarms and clipboard-image clearing use this context so
/// screenshots taken while CipherSneaker is in the background are left alone.
#[must_use]
pub fn foreground_window_is_current_process() -> bool {
    // SAFETY: GetForegroundWindow takes no pointers and may return a null
    // handle when no window is foreground.
    let window = unsafe { GetForegroundWindow() };
    if window.0.is_null() {
        return false;
    }
    let mut process_id = 0u32;
    // SAFETY: window is a valid handle returned above and process_id is a
    // writable output for the duration of the call.
    unsafe { GetWindowThreadProcessId(window, Some(&mut process_id)) };
    process_id == std::process::id()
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

fn dpapi_blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, SecurityError> {
    let length = u32::try_from(data.len()).map_err(|_| SecurityError::AllocationFailed)?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: length,
        pbData: data.as_ptr().cast_mut(),
    })
}

fn copy_dpapi_output(output: &CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    let bytes = if output.pbData.is_null() {
        &[][..]
    } else {
        // SAFETY: a successful DPAPI call returns a readable allocation of
        // `cbData` bytes.
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }
    };
    Zeroizing::new(bytes.to_vec())
}

/// Protects a byte buffer with Windows DPAPI user-scope encryption
/// (`CryptProtectData`) so it can be kept on disk and decrypted only in the
/// same user context.
///
/// Used for non-vault metadata such as export cleanup paths, not as a
/// replacement for vault encryption.
///
/// # Errors
///
/// Returns [`SecurityError::AllocationFailed`] for a buffer larger than `u32`
/// and [`SecurityError::Windows`] when DPAPI fails.
pub fn dpapi_protect_bytes(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecurityError> {
    let input = dpapi_blob(plaintext)?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` points to `plaintext` for this call, `output` is
    // writable, optional pointers are null, and the returned allocation is
    // copied and freed below.
    unsafe {
        CryptProtectData(
            &raw const input,
            w!("CipherSneaker export cleanup journal"),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output,
        )
    }
    .map_err(SecurityError::Windows)?;
    let result = copy_dpapi_output(&output);
    // SAFETY: `output.pbData` was allocated by CryptProtectData and is freed
    // exactly once after copying it.
    let _ = unsafe { LocalFree(Some(HLOCAL(output.pbData.cast()))) };
    Ok(result)
}

/// Reverses [`dpapi_protect_bytes`] in the same user context.
///
/// # Errors
///
/// Returns [`SecurityError::AllocationFailed`] for a buffer larger than `u32`
/// and [`SecurityError::Windows`] when DPAPI fails or the blob was altered.
pub fn dpapi_unprotect_bytes(protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecurityError> {
    let input = dpapi_blob(protected)?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` points to `protected` for this call, `output` is
    // writable, optional pointers are null, and the returned allocation is
    // copied and freed below.
    unsafe {
        CryptUnprotectData(
            &raw const input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output,
        )
    }
    .map_err(SecurityError::Windows)?;
    let result = copy_dpapi_output(&output);
    // SAFETY: `output.pbData` was allocated by CryptUnprotectData and is freed
    // exactly once after copying it.
    let _ = unsafe { LocalFree(Some(HLOCAL(output.pbData.cast()))) };
    Ok(result)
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

/// Raises this process's working-set quota so `VirtualLock` can cover a
/// protected working memory budget rather than only a few dozen pages.
///
/// Windows ties the number of pages a process may lock to its minimum working
/// set size (by default only a few hundred KiB). The quota is a ceiling, not
/// an allocation: memory is still committed only when a buffer is created.
/// Failures are returned to the caller, which uses the zeroizing fallback.
fn ensure_locked_memory_quota(length: usize) -> Result<(), SecurityError> {
    const BASE_BUDGET: usize = 256 * 1024 * 1024;
    const HEADROOM: usize = 8 * 1024 * 1024;
    let needed = length
        .checked_add(HEADROOM)
        .ok_or(SecurityError::AllocationFailed)?;
    let desired_minimum = BASE_BUDGET.max(needed);
    let (mut current_minimum, mut current_maximum, mut flags) = (0usize, 0usize, 0u32);
    // SAFETY: GetCurrentProcess returns a valid pseudo handle for this
    // process; the three output pointers are writable for this call.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the process handle is valid and all output pointers are valid.
    unsafe {
        GetProcessWorkingSetSizeEx(
            process,
            &raw mut current_minimum,
            &raw mut current_maximum,
            &raw mut flags,
        )
    }
    .ok()
    .map_err(SecurityError::Windows)?;
    if current_minimum >= desired_minimum {
        return Ok(());
    }
    let desired_maximum = current_maximum.max(
        desired_minimum
            .checked_add(BASE_BUDGET)
            .ok_or(SecurityError::AllocationFailed)?,
    );
    // SAFETY: the current-process pseudo handle needs no closing and the
    // requested limits are valid for this process.
    unsafe {
        SetProcessWorkingSetSizeEx(
            process,
            desired_minimum,
            desired_maximum,
            SETPROCESSWORKINGSETSIZEEX_FLAGS(0),
        )
    }
    .map_err(SecurityError::Windows)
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
        ensure_locked_memory_quota(length)?;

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

    /// Borrows the locked bytes as a fixed-size array when the length matches.
    #[must_use]
    pub fn as_array<const N: usize>(&self) -> Option<&[u8; N]> {
        self.as_slice().try_into().ok()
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
    scan_processes(system, visible_pids).capture
}

/// Process inventory used by the guardian status. `capture` keeps the risk-
/// sorted subset; `running` is the sorted unique set of all process names.
pub(crate) struct ProcessScan {
    pub(crate) running: Vec<String>,
    pub(crate) capture: Vec<DetectedCaptureApp>,
}

fn scan_processes(system: &mut System, visible_pids: &HashSet<u32>) -> ProcessScan {
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());

    let mut running = BTreeSet::new();
    let mut found = Vec::new();
    for process in system.processes().values() {
        let name = process.name().to_string_lossy().into_owned();
        if name.is_empty() {
            continue;
        }
        running.insert(name.clone());
        let visible = visible_pids.contains(&process.pid().as_u32());
        let risk = classify_process_name(&name, visible);
        if risk != ProcessRisk::Harmless {
            found.push(DetectedCaptureApp { name, risk });
        }
    }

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
    ProcessScan {
        running: running.into_iter().collect(),
        capture: found,
    }
}

/// What triggered a screenshot alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenshotSource {
    /// `PrintScreen` (`VK_SNAPSHOT`) was pressed.
    PrintScreenKey,
    /// The Windows `Win+Shift+S` screen-snipping shortcut was pressed while
    /// CipherSneaker (or its just-opened capture flow) had foreground context.
    WinShiftSKey,
    /// A bitmap-like image appeared in the clipboard.
    ClipboardImage(ClipboardImageKind),
}

/// What the guardian did about a screenshot-like observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureDisposition {
    /// CipherSneaker was foreground: private UI was hidden and a clipboard
    /// image was cleared when present.
    Alerted {
        /// Whether the clipboard image that triggered the alarm was cleared.
        clipboard_cleared: bool,
    },
    /// CipherSneaker was not foreground: the observation was only recorded,
    /// and the clipboard was left untouched.
    IgnoredOutside,
}

/// Most recent screenshot-like observation made by the guardian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureObservation {
    /// Observation time as Unix seconds when the system clock was available.
    pub at_unix: Option<u64>,
    /// What looked like a screenshot.
    pub source: ScreenshotSource,
    /// Whether the guardian reacted or deliberately left it alone.
    pub disposition: CaptureDisposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureResponse {
    Alert(ScreenshotSource),
    IgnoredOutside(ScreenshotSource),
}

/// Decides whether a newly observed capture event belongs to CipherSneaker.
/// Clipboard images are only new events on a clipboard sequence change; an
/// image that merely already exists when the user returns to the app is not a
/// new alarm.
fn capture_response(
    print_screen: bool,
    win_shift_s: bool,
    new_clipboard_image: Option<ClipboardImageKind>,
    foreground_is_app: bool,
    clipboard_belongs_to_app: bool,
) -> Option<CaptureResponse> {
    if !print_screen && !win_shift_s && new_clipboard_image.is_none() {
        return None;
    }
    let (source, belongs) = if win_shift_s {
        (
            ScreenshotSource::WinShiftSKey,
            foreground_is_app || clipboard_belongs_to_app,
        )
    } else if let Some(kind) = new_clipboard_image {
        (
            ScreenshotSource::ClipboardImage(kind),
            foreground_is_app || clipboard_belongs_to_app,
        )
    } else {
        (ScreenshotSource::PrintScreenKey, foreground_is_app)
    };
    Some(if belongs {
        CaptureResponse::Alert(source)
    } else {
        CaptureResponse::IgnoredOutside(source)
    })
}

fn unix_seconds_now() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

/// Events sent from the background threat monitor to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityEvent {
    /// The set of detected capture programs changed.
    CaptureAppsChanged(Vec<DetectedCaptureApp>),
    /// A screenshot attempt involving foreground CipherSneaker was detected
    /// and an attempt was made to clear a clipboard image.
    ScreenshotDetected {
        /// What triggered the alarm.
        source: ScreenshotSource,
        /// `true` if the clipboard was successfully emptied.
        clipboard_cleared: bool,
    },
    /// A screenshot-like action happened while another window was foreground.
    /// No clipboard content was cleared and no private UI was hidden.
    CaptureIgnoredOutside {
        /// What looked like a screenshot.
        source: ScreenshotSource,
    },
    /// A non-fatal monitor error (for example, the clipboard stayed busy).
    MonitorError(String),
}

/// Snapshot of the current threat-monitor state for the security status bar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityState {
    capture_apps: Vec<DetectedCaptureApp>,
    running_processes: Vec<String>,
    last_process_scan_at: Option<u64>,
    screenshot_alert: Option<ScreenshotSource>,
    last_capture: Option<CaptureObservation>,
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

    /// Every unique process name from the last inventory, sorted for stable
    /// display. This is local session state and is never written to disk.
    #[must_use]
    pub fn running_processes(&self) -> &[String] {
        &self.running_processes
    }

    /// Unix time of the most recent process inventory.
    #[must_use]
    pub fn last_process_scan_at(&self) -> Option<u64> {
        self.last_process_scan_at
    }

    /// Most recent screenshot-like event, including deliberately ignored
    /// background screenshots, or `None` before any observation this session.
    #[must_use]
    pub fn last_capture_observation(&self) -> Option<CaptureObservation> {
        self.last_capture
    }

    /// Most recent non-fatal monitor error, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn screenshot_alert_for_test() -> Self {
        Self {
            screenshot_alert: Some(ScreenshotSource::PrintScreenKey),
            ..Self::default()
        }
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
    let mut known_running: Vec<String> = Vec::new();
    let mut last_clipboard_sequence = clipboard_sequence();
    let mut last_process_scan: Option<Instant> = None;
    let mut last_app_foreground_at: Option<Instant> = None;
    let mut pending_capture_for_app: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if last_process_scan
            .is_none_or(|last| now.saturating_duration_since(last) >= MONITOR_PROCESS_INTERVAL)
        {
            last_process_scan = Some(now);
            let visible_pids = visible_window_process_ids();
            let scan = scan_processes(&mut system, &visible_pids);
            let apps_changed = scan.capture != known_apps;
            let running_changed = scan.running != known_running;
            if apps_changed || running_changed {
                known_apps = scan.capture.clone();
                known_running = scan.running.clone();
                let mut current = lock_state(state);
                current.capture_apps = scan.capture;
                current.running_processes = scan.running;
                current.last_process_scan_at = unix_seconds_now();
                drop(current);
                if apps_changed {
                    let _ = sender.send(SecurityEvent::CaptureAppsChanged(known_apps.clone()));
                }
                wake();
            } else {
                lock_state(state).last_process_scan_at = unix_seconds_now();
            }
        }

        let foreground_is_app = foreground_window_is_current_process();
        if foreground_is_app {
            last_app_foreground_at = Some(now);
        }
        let print_screen = print_screen_pressed();
        let win_shift_s = win_shift_s_pressed();
        let hotkey_has_app_context = win_shift_s
            && (foreground_is_app
                || last_app_foreground_at.is_some_and(|at| {
                    now.saturating_duration_since(at) <= Duration::from_millis(300)
                }));
        if hotkey_has_app_context {
            pending_capture_for_app = Some(now);
        }
        if pending_capture_for_app
            .is_some_and(|at| now.saturating_duration_since(at) > Duration::from_secs(60))
        {
            pending_capture_for_app = None;
        }
        let sequence = clipboard_sequence();
        let app_clipboard_sequence = PRIVATE_CLIPBOARD_SEQUENCE.load(Ordering::Acquire);
        let clipboard_kind = clipboard_image_kind();
        let private_image_copy = sequence != 0 && sequence == app_clipboard_sequence;
        if private_image_copy {
            PRIVATE_CLIPBOARD_SEQUENCE.store(0, Ordering::Release);
        }
        let new_clipboard_image = (!private_image_copy && sequence != last_clipboard_sequence)
            .then_some(clipboard_kind)
            .flatten();
        last_clipboard_sequence = sequence;
        let clipboard_belongs_to_app =
            new_clipboard_image.is_some() && pending_capture_for_app.is_some();
        if new_clipboard_image.is_some() {
            pending_capture_for_app = None;
        }

        if let Some(response) = capture_response(
            print_screen,
            win_shift_s,
            new_clipboard_image,
            foreground_is_app,
            clipboard_belongs_to_app,
        ) {
            let at_unix = unix_seconds_now();
            match response {
                CaptureResponse::Alert(source) => {
                    let clear_result = if new_clipboard_image.is_some() {
                        clear_matching(sequence)
                    } else {
                        Ok(false)
                    };
                    let clipboard_cleared = matches!(clear_result, Ok(true));
                    if let Err(error) = clear_result {
                        let message = format!("clipboard could not be cleared: {error}");
                        lock_state(state).last_error = Some(message.clone());
                        let _ = sender.send(SecurityEvent::MonitorError(message));
                    }

                    let mut current = lock_state(state);
                    current.screenshot_alert = Some(source);
                    current.last_capture = Some(CaptureObservation {
                        at_unix,
                        source,
                        disposition: CaptureDisposition::Alerted { clipboard_cleared },
                    });
                    drop(current);
                    let _ = sender.send(SecurityEvent::ScreenshotDetected {
                        source,
                        clipboard_cleared,
                    });
                    wake();
                }
                CaptureResponse::IgnoredOutside(source) => {
                    lock_state(state).last_capture = Some(CaptureObservation {
                        at_unix,
                        source,
                        disposition: CaptureDisposition::IgnoredOutside,
                    });
                    let _ = sender.send(SecurityEvent::CaptureIgnoredOutside { source });
                    wake();
                }
            }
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
/// Rewrites creation, last-access and last-write times to one fixed UTC value.
///
/// The caller passes a path that has already been closed and will be renamed
/// into place without further reads, so no ordinary filesystem operation
/// replaces the normalised timestamps afterwards.
///
/// # Errors
///
/// Returns an error if the attribute handle cannot be opened or Windows
/// rejects the timestamp update.
pub(crate) fn normalize_file_timestamps(
    path: &std::path::Path,
    unix_seconds: u64,
) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;

    use windows::Win32::Foundation::{FILETIME, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        SetFileTime, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    };

    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .open(path)?;
    let ticks = unix_seconds
        .checked_add(11_644_473_600)
        .and_then(|seconds| seconds.checked_mul(10_000_000))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timestamp out of range"))?;
    let time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `file` owns a live handle opened with FILE_WRITE_ATTRIBUTES and
    // `time` is a valid FILETIME for the entire call. Windows accepts an
    // attribute-only handle for SetFileTime.
    unsafe { SetFileTime(handle, Some(&time), Some(&time), Some(&time)) }.map_err(io::Error::other)
}

/// Converts validated local wall-clock components to Unix seconds using the
/// current Windows time-zone rules (including daylight-saving transitions).
///
/// # Errors
///
/// Returns a message if Windows rejects the local time or it predates the Unix
/// epoch.
pub(crate) fn local_datetime_to_unix(
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
) -> Result<u64, String> {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{SystemTimeToFileTime, TzSpecificLocalTimeToSystemTime};

    let local = SYSTEMTIME {
        wYear: year,
        wMonth: month,
        wDayOfWeek: 0,
        wDay: day,
        wHour: hour,
        wMinute: minute,
        wSecond: second,
        wMilliseconds: 0,
    };
    let mut utc = SYSTEMTIME::default();
    let mut file_time = FILETIME::default();
    // SAFETY: both times are valid initialized SYSTEMTIME values and the
    // output pointers refer to live local variables. Passing None uses the
    // current system time-zone information.
    unsafe { TzSpecificLocalTimeToSystemTime(None, &local, &mut utc) }
        .map_err(|error| format!("Windows rejected this local date/time: {error}"))?;
    // SAFETY: utc is a valid SYSTEMTIME returned above and file_time is a
    // writable FILETIME output.
    unsafe { SystemTimeToFileTime(&utc, &mut file_time) }
        .map_err(|error| format!("Could not convert the local date/time: {error}"))?;
    let ticks = (u64::from(file_time.dwHighDateTime) << 32) | u64::from(file_time.dwLowDateTime);
    let unix_ticks = ticks
        .checked_sub(116_444_736_000_000_000)
        .ok_or_else(|| "The date must be on or after 1970-01-01.".to_owned())?;
    Ok(unix_ticks / 10_000_000)
}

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
    let published = with_clipboard(Some(owner), || {
        // SAFETY: the clipboard is open and each format name is a NUL-terminated
        // UTF-16 literal. These Windows 10+ opt-out formats are ignored by
        // systems or clipboard consumers that do not support them.
        let exclude =
            unsafe { RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")) };
        // SAFETY: as above; a zero DWORD opts out of clipboard history.
        let history = unsafe { RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory")) };
        // SAFETY: as above; a zero DWORD opts out of cloud clipboard upload.
        let cloud = unsafe { RegisterClipboardFormatW(w!("CanUploadToCloudClipboard")) };
        if exclude == 0 || history == 0 || cloud == 0 {
            return Err(windows::core::Error::from_thread());
        }
        // SAFETY: this thread holds the clipboard.
        unsafe {
            EmptyClipboard()?;
        }
        let publish = (|| {
            // Each zero DWORD opts out of the corresponding Windows feature.
            // Metadata formats are published before the text so the secret is
            // never present without the requested exclusions.
            put(exclude, &[0, 0])?;
            put(history, &[0, 0])?;
            put(cloud, &[0, 0])?;
            put(13, &data)?; // CF_UNICODETEXT
            Ok(())
        })();
        match publish {
            Ok(()) => Ok(()),
            Err(error) => {
                // SAFETY: this thread still holds the clipboard. Remove any
                // partial copy so a secret is never left without its exclusions.
                if let Err(cleanup) = unsafe { EmptyClipboard() } {
                    eprintln!("Could not remove an incomplete private clipboard copy: {cleanup}");
                }
                Err(error)
            }
        }
    });
    published?;
    // `CloseClipboard` advances the clipboard sequence number. Read it only
    // after the clipboard is closed, otherwise the guard sees a different
    // sequence immediately and releases without clearing the secret.
    let sequence = clipboard_sequence();
    if sequence == 0 {
        if let Err(error) = clear_clipboard(CLIPBOARD_OPEN_RETRIES) {
            eprintln!("Could not clear a private clipboard copy with no sequence number: {error}");
        }
        return Err(windows::core::Error::empty());
    }
    PRIVATE_CLIPBOARD_SEQUENCE.store(sequence, Ordering::Release);
    Ok(sequence)
}

/// Publishes PNG bytes to the Windows clipboard with the same private-copy
/// exclusions and timeout handling as protected text copies.
pub(crate) fn copy_private_png(owner: HWND, png: &[u8]) -> windows::core::Result<u32> {
    use windows::Win32::{
        Foundation::{GlobalFree, HANDLE},
        System::{
            DataExchange::{RegisterClipboardFormatW, SetClipboardData},
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        },
    };
    fn put_bytes(format: u32, data: &[u8]) -> windows::core::Result<()> {
        unsafe {
            let mem = GlobalAlloc(GMEM_MOVEABLE, data.len())?;
            let dest = GlobalLock(mem).cast::<u8>();
            if dest.is_null() {
                let error = windows::core::Error::from_thread();
                let _ = GlobalFree(Some(mem));
                return Err(error);
            }
            dest.copy_from_nonoverlapping(data.as_ptr(), data.len());
            let _ = GlobalUnlock(mem);
            if let Err(error) = SetClipboardData(format, Some(HANDLE(mem.0))) {
                let _ = GlobalFree(Some(mem));
                return Err(error);
            }
        }
        Ok(())
    }
    if png.is_empty() {
        return Err(windows::core::Error::new(
            windows::core::HRESULT(0x8007_0057u32 as i32),
            "PNG clipboard data is empty",
        ));
    }
    let published = with_clipboard(Some(owner), || {
        let exclude =
            unsafe { RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")) };
        let history = unsafe { RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory")) };
        let cloud = unsafe { RegisterClipboardFormatW(w!("CanUploadToCloudClipboard")) };
        let png_format = unsafe { RegisterClipboardFormatW(w!("PNG")) };
        if exclude == 0 || history == 0 || cloud == 0 || png_format == 0 {
            return Err(windows::core::Error::from_thread());
        }
        unsafe {
            EmptyClipboard()?;
        }
        let publish = (|| {
            put_bytes(exclude, &[0, 0])?;
            put_bytes(history, &[0, 0])?;
            put_bytes(cloud, &[0, 0])?;
            put_bytes(png_format, png)?;
            Ok(())
        })();
        match publish {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = unsafe { EmptyClipboard() };
                Err(error)
            }
        }
    });
    published?;
    let sequence = clipboard_sequence();
    if sequence == 0 {
        let _ = clear_clipboard(CLIPBOARD_OPEN_RETRIES);
        return Err(windows::core::Error::empty());
    }
    PRIVATE_CLIPBOARD_SEQUENCE.store(sequence, Ordering::Release);
    Ok(sequence)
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
    fn dpapi_file_blob_roundtrips_and_rejects_tampering() {
        let plaintext = b"private export destination path";
        let protected = dpapi_protect_bytes(plaintext).unwrap();
        assert_ne!(&*protected, plaintext);
        assert_eq!(&*dpapi_unprotect_bytes(&protected).unwrap(), plaintext);

        let mut tampered = protected.to_vec();
        tampered[0] ^= 0x40;
        assert!(dpapi_unprotect_bytes(&tampered).is_err());
    }

    #[test]
    fn hibernation_warning_names_the_system_files_and_its_limit() {
        assert_eq!(hibernation_memory_warning(false), None);
        let warning = hibernation_memory_warning(true).unwrap();
        assert_eq!(warning, HIBERNATION_MEMORY_WARNING);
        assert!(warning.contains("hiberfil.sys"));
        assert!(warning.contains("pagefile"));
        assert!(warning.contains("cannot erase"));
    }

    #[cfg(windows)]
    #[test]
    fn power_capabilities_are_readable() {
        let present = hibernation_file_present().unwrap();
        assert_eq!(hibernation_memory_warning(present).is_some(), present);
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
    fn screenshot_events_require_foreground_context_for_an_alarm() {
        assert_eq!(capture_response(false, false, None, true, false), None);
        assert_eq!(capture_response(false, false, None, false, false), None);
        assert_eq!(
            capture_response(true, false, None, true, false),
            Some(CaptureResponse::Alert(ScreenshotSource::PrintScreenKey))
        );
        assert_eq!(
            capture_response(true, false, None, false, false),
            Some(CaptureResponse::IgnoredOutside(
                ScreenshotSource::PrintScreenKey
            ))
        );
        assert_eq!(
            capture_response(false, false, Some(ClipboardImageKind::Png), true, false),
            Some(CaptureResponse::Alert(ScreenshotSource::ClipboardImage(
                ClipboardImageKind::Png
            )))
        );
        assert_eq!(
            capture_response(false, false, Some(ClipboardImageKind::Dib), false, false),
            Some(CaptureResponse::IgnoredOutside(
                ScreenshotSource::ClipboardImage(ClipboardImageKind::Dib)
            ))
        );
        assert_eq!(
            capture_response(false, false, Some(ClipboardImageKind::Png), false, true),
            Some(CaptureResponse::Alert(ScreenshotSource::ClipboardImage(
                ClipboardImageKind::Png
            )))
        );
        assert_eq!(
            capture_response(false, true, None, true, false),
            Some(CaptureResponse::Alert(ScreenshotSource::WinShiftSKey))
        );
        assert_eq!(
            capture_response(false, true, None, false, false),
            Some(CaptureResponse::IgnoredOutside(
                ScreenshotSource::WinShiftSKey
            ))
        );
        assert_eq!(
            capture_response(false, true, None, false, true),
            Some(CaptureResponse::Alert(ScreenshotSource::WinShiftSKey))
        );
        let _ = foreground_window_is_current_process();
        let _ = win_shift_s_pressed();
    }

    #[test]
    fn process_inventory_contains_all_unique_names_and_capture_subset() {
        let mut system = System::new().unwrap();
        let scan = scan_processes(&mut system, &HashSet::new());
        assert!(
            !scan.running.is_empty(),
            "the current process must be present"
        );
        let mut sorted = scan.running.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, scan.running);
        for app in &scan.capture {
            assert!(scan.running.contains(&app.name));
        }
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

    fn message(code: u32, wparam: usize, lparam: isize) -> MSG {
        MSG {
            message: code,
            wParam: windows::Win32::Foundation::WPARAM(wparam),
            lParam: LPARAM(lparam),
            ..Default::default()
        }
    }

    #[repr(C)]
    struct DisplayPowerSetting {
        guid: windows::core::GUID,
        data_length: u32,
        state: u32,
    }

    fn display_message(setting: &DisplayPowerSetting) -> MSG {
        let lparam = std::ptr::from_ref(setting).cast::<core::ffi::c_void>() as isize;
        message(WM_POWERBROADCAST, PBT_POWERSETTINGCHANGE as usize, lparam)
    }

    #[test]
    fn power_and_session_messages_map_to_lock_requests() {
        assert_eq!(std::mem::offset_of!(POWERBROADCAST_SETTING, Data), 20);
        assert_eq!(
            std::mem::offset_of!(DisplayPowerSetting, state),
            std::mem::offset_of!(POWERBROADCAST_SETTING, Data)
        );

        let suspend = message(WM_POWERBROADCAST, PBT_APMSUSPEND as usize, 0);
        assert_eq!(request_for_message(&suspend), Some(REQUEST_SUSPEND));
        let suspend_query = message(WM_POWERBROADCAST, PBT_APMQUERYSUSPEND as usize, 0);
        assert_eq!(request_for_message(&suspend_query), Some(REQUEST_SUSPEND));

        for resume in [
            PBT_APMRESUMEAUTOMATIC,
            PBT_APMRESUMECRITICAL,
            PBT_APMRESUMESUSPEND,
            PBT_APMRESUMESTANDBY,
        ] {
            let resume = message(WM_POWERBROADCAST, resume as usize, 0);
            assert_eq!(request_for_message(&resume), Some(REQUEST_RESUME));
        }

        let lock = message(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize, 0);
        assert_eq!(request_for_message(&lock), Some(REQUEST_SESSION_LOCK));
        let logoff = message(WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF as usize, 0);
        assert_eq!(request_for_message(&logoff), Some(REQUEST_SESSION_LOCK));
        for disconnect in [WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT] {
            let disconnect = message(WM_WTSSESSION_CHANGE, disconnect as usize, 0);
            assert_eq!(
                request_for_message(&disconnect),
                Some(REQUEST_SESSION_DISCONNECT)
            );
        }

        let unrelated = message(WM_WTSSESSION_CHANGE, 5, 0);
        assert_eq!(request_for_message(&unrelated), None);
        let unrelated = message(WM_POWERBROADCAST, 99, 0);
        assert_eq!(request_for_message(&unrelated), None);
    }

    #[test]
    fn console_display_state_only_locks_when_not_on() {
        let setting = DisplayPowerSetting {
            guid: GUID_CONSOLE_DISPLAY_STATE,
            data_length: 4,
            state: 0,
        };
        let off = display_message(&setting);
        assert_eq!(request_for_message(&off), Some(REQUEST_DISPLAY_OFF));
        let setting = DisplayPowerSetting {
            state: 2,
            ..setting
        };
        let dimmed = display_message(&setting);
        assert_eq!(request_for_message(&dimmed), Some(REQUEST_DISPLAY_OFF));
        let setting = DisplayPowerSetting {
            state: CONSOLE_DISPLAY_ON,
            ..setting
        };
        let on = display_message(&setting);
        assert_eq!(request_for_message(&on), None);

        let setting = DisplayPowerSetting {
            guid: windows::core::GUID::from_u128(1),
            data_length: 4,
            state: 0,
        };
        let other_setting = display_message(&setting);
        assert_eq!(request_for_message(&other_setting), None);
        let setting = DisplayPowerSetting {
            guid: GUID_CONSOLE_DISPLAY_STATE,
            data_length: 8,
            state: 0,
        };
        let short_payload = display_message(&setting);
        assert_eq!(request_for_message(&short_payload), None);
        let missing_payload = message(WM_POWERBROADCAST, PBT_POWERSETTINGCHANGE as usize, 0);
        assert_eq!(request_for_message(&missing_payload), None);
    }

    #[test]
    fn privacy_hotkey_and_display_change_map_to_lock_requests() {
        let hotkey = message(WM_HOTKEY, PRIVACY_CURTAIN_HOTKEY_ID as usize, 0);
        assert_eq!(request_for_message(&hotkey), Some(REQUEST_PRIVACY_CURTAIN));
        let other_hotkey = message(WM_HOTKEY, PRIVACY_CURTAIN_HOTKEY_ID as usize + 1, 0);
        assert_eq!(request_for_message(&other_hotkey), None);
        let display = message(WM_DISPLAYCHANGE, 0, 0);
        assert_eq!(request_for_message(&display), Some(REQUEST_DISPLAY_CHANGED));
        assert_eq!(
            LockTrigger::from_request_mask(REQUEST_PRIVACY_CURTAIN),
            Some(LockTrigger::PrivacyCurtain)
        );
        assert_eq!(
            LockTrigger::from_request_mask(REQUEST_DISPLAY_CHANGED),
            Some(LockTrigger::DisplayChanged)
        );
        let mut internal = DISPLAYCONFIG_PATH_INFO::default();
        internal.targetInfo.outputTechnology = DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL;
        assert_eq!(
            DisplayTopologyMode::from_active_paths(&[internal]),
            DisplayTopologyMode::Internal
        );
        let mut external = DISPLAYCONFIG_PATH_INFO::default();
        external.targetInfo.outputTechnology =
            windows::Win32::Devices::Display::DISPLAYCONFIG_OUTPUT_TECHNOLOGY_HDMI;
        assert_eq!(
            DisplayTopologyMode::from_active_paths(&[external]),
            DisplayTopologyMode::External
        );
        assert_eq!(
            DisplayTopologyMode::from_active_paths(&[]),
            DisplayTopologyMode::Other(0)
        );
        let mut second_mirror = internal;
        second_mirror.sourceInfo.id = 0;
        assert_eq!(
            DisplayTopologyMode::from_active_paths(&[internal, second_mirror]),
            DisplayTopologyMode::Clone
        );
        let mut second_screen = internal;
        second_screen.sourceInfo.id = 1;
        assert_eq!(
            DisplayTopologyMode::from_active_paths(&[internal, second_screen]),
            DisplayTopologyMode::Extend
        );
    }

    #[cfg(windows)]
    #[test]
    fn dedicated_notification_window_receives_synchronous_messages() {
        use windows::Win32::UI::WindowsAndMessaging::SendMessageW;

        let events = SessionEvents::new();
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wake_counter = wakes.clone();
        let registration = SessionNotificationRegistration::new(&events, move || {
            wake_counter.fetch_add(1, Ordering::Relaxed);
        })
        .unwrap();
        let hwnd = registration.hwnd;
        assert!(!hwnd.0.is_null());

        let off = DisplayPowerSetting {
            guid: GUID_CONSOLE_DISPLAY_STATE,
            data_length: 4,
            state: 0,
        };
        // SAFETY: `hwnd` is the live notification window owned by
        // `registration`, and `off` is a readable POWERBROADCAST_SETTING
        // payload for the duration of the synchronous call.
        unsafe {
            SendMessageW(
                hwnd,
                WM_POWERBROADCAST,
                Some(WPARAM(PBT_POWERSETTINGCHANGE as usize)),
                Some(LPARAM(std::ptr::from_ref(&off) as isize)),
            );
        }
        assert_eq!(events.take_lock_trigger(), Some(LockTrigger::DisplayOff));
        assert!(wakes.load(Ordering::Relaxed) >= 1);

        // These messages are sent directly into the window procedure, not
        // posted to a message-loop hook. Real registered power notifications
        // use this path.
        // SAFETY: `hwnd` is live and these notifications carry no pointers.
        unsafe {
            SendMessageW(
                hwnd,
                WM_WTSSESSION_CHANGE,
                Some(WPARAM(WTS_SESSION_LOCK as usize)),
                Some(LPARAM(0)),
            );
            SendMessageW(
                hwnd,
                WM_POWERBROADCAST,
                Some(WPARAM(PBT_APMSUSPEND as usize)),
                Some(LPARAM(0)),
            );
        }
        assert_eq!(events.take_lock_trigger(), Some(LockTrigger::Suspend));
        // SAFETY: `hwnd` is live and these messages carry no pointers.
        unsafe {
            SendMessageW(
                hwnd,
                WM_HOTKEY,
                Some(WPARAM(PRIVACY_CURTAIN_HOTKEY_ID as usize)),
                Some(LPARAM(0)),
            );
        }
        assert_eq!(
            events.take_lock_trigger(),
            Some(LockTrigger::PrivacyCurtain)
        );
        // SAFETY: `hwnd` is live and WM_DISPLAYCHANGE has no pointer payload.
        unsafe {
            SendMessageW(hwnd, WM_DISPLAYCHANGE, Some(WPARAM(0)), Some(LPARAM(0)));
        }
        assert_eq!(
            events.take_lock_trigger(),
            Some(LockTrigger::DisplayChanged)
        );
        let wakes_before_shutdown = wakes.load(Ordering::Relaxed);
        // SAFETY: `hwnd` is live and these shutdown notifications carry no
        // pointer payloads. They are delivered synchronously to the dedicated
        // window procedure exactly like the WM_QUERYENDSESSION sent during a
        // normal Windows logoff.
        unsafe {
            SendMessageW(hwnd, WM_QUERYENDSESSION, Some(WPARAM(0)), Some(LPARAM(0)));
        }
        assert_eq!(events.take_lock_trigger(), Some(LockTrigger::SessionLock));
        assert!(wakes.load(Ordering::Relaxed) > wakes_before_shutdown);
        assert_eq!(events.take_lock_trigger(), None);
        drop(registration);
        assert!(events.take_lock_trigger().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn capture_affinity_can_be_verified_lost_and_restored() {
        use windows::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_NONE};

        let events = SessionEvents::new();
        let registration = SessionNotificationRegistration::new(&events, || {}).unwrap();
        let hwnd = registration.hwnd;
        set_capture_protection(hwnd).unwrap();
        assert!(capture_protection_active(hwnd).unwrap());
        // SAFETY: `hwnd` is a live top-level window owned by this process.
        unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) }.unwrap();
        assert!(!capture_protection_active(hwnd).unwrap());
        set_capture_protection(hwnd).unwrap();
        assert!(capture_protection_active(hwnd).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn active_display_topology_is_queryable() {
        let topology = display_topology().unwrap();
        assert!(topology.monitor_count >= 1);
        let summary = topology.summary();
        assert!(summary.contains("active display(s)"));
        assert!(summary.contains(topology.mode.label()));
    }

    #[test]
    fn observed_messages_are_drained_by_priority() {
        let events = SessionEvents::new();
        for handoff in [&events, &events.clone()] {
            events.record(REQUEST_RESUME);
            events.record(REQUEST_DISPLAY_OFF);
            assert_eq!(handoff.take_lock_trigger(), Some(LockTrigger::DisplayOff));
            assert_eq!(events.take_lock_trigger(), None);
        }

        events.record(REQUEST_SESSION_LOCK);
        events.record(REQUEST_DISPLAY_OFF);
        assert_eq!(events.take_lock_trigger(), Some(LockTrigger::SessionLock));

        events.record(REQUEST_RESUME);
        events.record(REQUEST_SESSION_DISCONNECT);
        assert_eq!(
            events.take_lock_trigger(),
            Some(LockTrigger::SessionDisconnect)
        );

        events.record(REQUEST_RESUME);
        events.record(REQUEST_SUSPEND);
        assert_eq!(events.take_lock_trigger(), Some(LockTrigger::Suspend));
        assert_eq!(events.take_lock_trigger(), None);

        events.record(REQUEST_RESUME);
        let suspend = message(WM_POWERBROADCAST, PBT_APMSUSPEND as usize, 0);
        // SAFETY: `suspend` is a live MSG for the duration of the call.
        unsafe { observe_window_message(std::ptr::from_ref(&suspend).cast(), &events) };
        assert_eq!(events.take_lock_trigger(), Some(LockTrigger::Suspend));
        assert_eq!(events.take_lock_trigger(), None);
    }
}
