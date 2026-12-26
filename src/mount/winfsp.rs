//! Native WinFsp adapter (Windows only).
//!
//! The WinFsp C API is loaded dynamically from `winfsp-x64.dll` with
//! `libloading`, so the portable executable still starts when WinFsp is not
//! installed; Mount Drive then returns [`MountError::WinFspMissing`].
//!
//! The FFI declarations mirror WinFsp 2.x (`winfsp/winfsp.h`, `fsctl.h`) for
//! x64 Windows. Callbacks are `extern "system"` and the operation guard
//! strategy is set to COARSE, so WinFsp serializes callback entry; the core
//! `VaultFs` also uses a mutex because its debounce worker runs on a separate
//! thread.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use libloading::os::windows::{
    Library as WindowsLibrary, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};
use libloading::Library;

use super::{MountError, NodeAttr, NodeId, VaultFs};

type NTSTATUS = i32;
type PWSTR = *mut u16;
type PVOID = *mut c_void;
type BOOLEAN = u8;
type ULONG = u32;
type UINT32 = u32;
type UINT16 = u16;
type UINT64 = u64;
type SIZE_T = usize;
type PULONG = *mut u32;
type PUINT32 = *mut u32;
type PSECURITY_DESCRIPTOR = PVOID;

const STATUS_SUCCESS: NTSTATUS = 0;
const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005u32 as i32;
const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001u32 as i32;
const STATUS_NOT_IMPLEMENTED: NTSTATUS = 0xC000_0002u32 as i32;
const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000Du32 as i32;
const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022u32 as i32;
const STATUS_OBJECT_NAME_INVALID: NTSTATUS = 0xC000_0033u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: NTSTATUS = 0xC000_0035u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = 0xC000_003Au32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = 0xC000_00BAu32 as i32;
const STATUS_DIRECTORY_NOT_EMPTY: NTSTATUS = 0xC000_0101u32 as i32;
const STATUS_NOT_A_DIRECTORY: NTSTATUS = 0xC000_0103u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BBu32 as i32;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FSP_CLEANUP_DELETE: u32 = 0x01;
const GUARD_STRATEGY_COARSE: i32 = 1;

#[repr(C)]
struct FspFileSystem {
    _private: [u8; 0],
}

/// `FSP_FSCTL_FILE_INFO` (72 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FspFsctlFileInfo {
    FileAttributes: UINT32,
    ReparseTag: UINT32,
    AllocationSize: UINT64,
    FileSize: UINT64,
    CreationTime: UINT64,
    LastAccessTime: UINT64,
    LastWriteTime: UINT64,
    ChangeTime: UINT64,
    IndexNumber: UINT64,
    HardLinks: UINT32,
    EaSize: UINT32,
}

const _: () = assert!(std::mem::size_of::<FspFsctlFileInfo>() == 72);

/// `FSP_FSCTL_VOLUME_INFO` (88 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FspFsctlVolumeInfo {
    TotalSize: UINT64,
    FreeSize: UINT64,
    VolumeLabelLength: UINT16,
    VolumeLabel: [UINT16; 32],
}

const _: () = assert!(std::mem::size_of::<FspFsctlVolumeInfo>() == 88);

/// `FSP_FSCTL_VOLUME_PARAMS` (504 bytes). Bitfields are stored as raw `u32`
/// words, matching the C compiler layout on x64 Windows.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FspFsctlVolumeParams {
    Version: UINT16,
    SectorSize: UINT16,
    SectorsPerAllocationUnit: UINT16,
    MaxComponentLength: UINT16,
    VolumeCreationTime: UINT64,
    VolumeSerialNumber: UINT32,
    TransactTimeout: UINT32,
    IrpTimeout: UINT32,
    IrpCapacity: UINT32,
    FileInfoTimeout: UINT32,
    Bitfield1: UINT32,
    Prefix: [UINT16; 192],
    FileSystemName: [UINT16; 16],
    Bitfield2: UINT32,
    VolumeInfoTimeout: UINT32,
    DirInfoTimeout: UINT32,
    SecurityTimeout: UINT32,
    StreamInfoTimeout: UINT32,
    EaTimeout: UINT32,
    FsextControlCode: UINT32,
    Reserved32: [UINT32; 1],
    Reserved64: [UINT64; 2],
}

const _: () = assert!(std::mem::size_of::<FspFsctlVolumeParams>() == 504);

/// Header part of `FSP_FSCTL_DIR_INFO` before `FileNameBuf` (104 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FspFsctlDirInfo {
    Size: UINT16,
    FileInfo: FspFsctlFileInfo,
    NextOffsetOrPadding: [u8; 24],
}

const _: () = assert!(std::mem::size_of::<FspFsctlDirInfo>() == 104);

type CallbackGetVolumeInfo =
    unsafe extern "system" fn(*mut FspFileSystem, *mut FspFsctlVolumeInfo) -> NTSTATUS;
type CallbackSetVolumeLabel =
    unsafe extern "system" fn(*mut FspFileSystem, PWSTR, *mut FspFsctlVolumeInfo) -> NTSTATUS;
type CallbackGetSecurityByName = unsafe extern "system" fn(
    *mut FspFileSystem,
    PWSTR,
    PUINT32,
    PSECURITY_DESCRIPTOR,
    *mut SIZE_T,
) -> NTSTATUS;
type CallbackCreate = unsafe extern "system" fn(
    *mut FspFileSystem,
    PWSTR,
    UINT32,
    UINT32,
    UINT32,
    PSECURITY_DESCRIPTOR,
    UINT64,
    *mut PVOID,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackOpen = unsafe extern "system" fn(
    *mut FspFileSystem,
    PWSTR,
    UINT32,
    UINT32,
    *mut PVOID,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackOverwrite = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    UINT32,
    BOOLEAN,
    UINT64,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackCleanup = unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR, ULONG);
type CallbackClose = unsafe extern "system" fn(*mut FspFileSystem, PVOID);
type CallbackRead =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PVOID, UINT64, ULONG, PULONG) -> NTSTATUS;
type CallbackWrite = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    PVOID,
    UINT64,
    ULONG,
    BOOLEAN,
    BOOLEAN,
    PULONG,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackFlush =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, *mut FspFsctlFileInfo) -> NTSTATUS;
type CallbackGetFileInfo =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, *mut FspFsctlFileInfo) -> NTSTATUS;
type CallbackSetBasicInfo = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    UINT32,
    UINT64,
    UINT64,
    UINT64,
    UINT64,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackSetFileSize = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    UINT64,
    BOOLEAN,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackCanDelete = unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR) -> NTSTATUS;
type CallbackRename =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR, PWSTR, BOOLEAN) -> NTSTATUS;
type CallbackGetSecurity = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    PSECURITY_DESCRIPTOR,
    *mut SIZE_T,
) -> NTSTATUS;
type CallbackSetSecurity =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, UINT32, PSECURITY_DESCRIPTOR) -> NTSTATUS;
type CallbackReadDirectory = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    PWSTR,
    PWSTR,
    PVOID,
    ULONG,
    PULONG,
) -> NTSTATUS;
type CallbackReparse =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR, PVOID, *mut SIZE_T) -> NTSTATUS;
type CallbackGetReparse =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR, PVOID, *mut SIZE_T) -> NTSTATUS;
type CallbackDeleteReparse =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR, PVOID, SIZE_T) -> NTSTATUS;
type CallbackGetStreamInfo =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PVOID, ULONG, PULONG) -> NTSTATUS;
type CallbackGetDirInfoByName =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR, PVOID) -> NTSTATUS;
type CallbackControl = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    UINT32,
    PVOID,
    ULONG,
    PVOID,
    ULONG,
    PULONG,
) -> NTSTATUS;
type CallbackSetDelete =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PWSTR, BOOLEAN) -> NTSTATUS;
type CallbackCreateEx = unsafe extern "system" fn(
    *mut FspFileSystem,
    PWSTR,
    UINT32,
    UINT32,
    UINT32,
    PSECURITY_DESCRIPTOR,
    UINT64,
    PVOID,
    ULONG,
    BOOLEAN,
    *mut PVOID,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackOverwriteEx = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    UINT32,
    BOOLEAN,
    UINT64,
    PVOID,
    ULONG,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackGetEa =
    unsafe extern "system" fn(*mut FspFileSystem, PVOID, PVOID, ULONG, PULONG) -> NTSTATUS;
type CallbackSetEa = unsafe extern "system" fn(
    *mut FspFileSystem,
    PVOID,
    PVOID,
    ULONG,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CallbackObsolete = unsafe extern "system" fn() -> NTSTATUS;
type CallbackDispatcherStopped = unsafe extern "system" fn(*mut FspFileSystem, BOOLEAN);

/// `FSP_FILE_SYSTEM_INTERFACE` (64 pointers / 512 bytes).
#[repr(C)]
struct FspFileSystemInterface {
    GetVolumeInfo: Option<CallbackGetVolumeInfo>,
    SetVolumeLabelW: Option<CallbackSetVolumeLabel>,
    GetSecurityByName: Option<CallbackGetSecurityByName>,
    Create: Option<CallbackCreate>,
    Open: Option<CallbackOpen>,
    Overwrite: Option<CallbackOverwrite>,
    Cleanup: Option<CallbackCleanup>,
    Close: Option<CallbackClose>,
    Read: Option<CallbackRead>,
    Write: Option<CallbackWrite>,
    Flush: Option<CallbackFlush>,
    GetFileInfo: Option<CallbackGetFileInfo>,
    SetBasicInfo: Option<CallbackSetBasicInfo>,
    SetFileSize: Option<CallbackSetFileSize>,
    CanDelete: Option<CallbackCanDelete>,
    Rename: Option<CallbackRename>,
    GetSecurity: Option<CallbackGetSecurity>,
    SetSecurity: Option<CallbackSetSecurity>,
    ReadDirectory: Option<CallbackReadDirectory>,
    ResolveReparsePoints: Option<CallbackReparse>,
    GetReparsePoint: Option<CallbackGetReparse>,
    SetReparsePoint: Option<CallbackReparse>,
    DeleteReparsePoint: Option<CallbackDeleteReparse>,
    GetStreamInfo: Option<CallbackGetStreamInfo>,
    GetDirInfoByName: Option<CallbackGetDirInfoByName>,
    Control: Option<CallbackControl>,
    SetDelete: Option<CallbackSetDelete>,
    CreateEx: Option<CallbackCreateEx>,
    OverwriteEx: Option<CallbackOverwriteEx>,
    GetEa: Option<CallbackGetEa>,
    SetEa: Option<CallbackSetEa>,
    Obsolete0: Option<CallbackObsolete>,
    DispatcherStopped: Option<CallbackDispatcherStopped>,
    Reserved: [Option<CallbackObsolete>; 31],
}

const _: () = assert!(std::mem::size_of::<FspFileSystemInterface>() == 512);

struct WinFspApi {
    _library: Library,
    create: unsafe extern "system" fn(
        PWSTR,
        *const FspFsctlVolumeParams,
        *const FspFileSystemInterface,
        *mut *mut FspFileSystem,
    ) -> NTSTATUS,
    delete: unsafe extern "system" fn(*mut FspFileSystem),
    set_mount_point: unsafe extern "system" fn(*mut FspFileSystem, PWSTR) -> NTSTATUS,
    remove_mount_point: unsafe extern "system" fn(*mut FspFileSystem),
    start_dispatcher: unsafe extern "system" fn(*mut FspFileSystem, ULONG) -> NTSTATUS,
    stop_dispatcher: unsafe extern "system" fn(*mut FspFileSystem),
    set_guard_strategy: unsafe extern "system" fn(*mut FspFileSystem, i32),
    add_dir_info: unsafe extern "system" fn(*mut FspFsctlDirInfo, PVOID, ULONG, PULONG) -> BOOLEAN,
}

impl WinFspApi {
    fn load() -> Result<Self, MountError> {
        let library = load_winfsp_library()?;
        // SAFETY: symbol names and signatures match the WinFsp 2.x C ABI; the
        // library stays loaded in `_library` for the lifetime of these copies.
        unsafe {
            macro_rules! load_fn {
                ($name:literal, $ty:ty) => {{
                    let symbol: libloading::Symbol<'_, $ty> = library
                        .get(concat!($name, "\0").as_bytes())
                        .map_err(|_| MountError::WinFspMissing)?;
                    *symbol
                }};
            }
            let api = Self {
                create: load_fn!(
                    "FspFileSystemCreate",
                    unsafe extern "system" fn(
                        PWSTR,
                        *const FspFsctlVolumeParams,
                        *const FspFileSystemInterface,
                        *mut *mut FspFileSystem,
                    ) -> NTSTATUS
                ),
                delete: load_fn!(
                    "FspFileSystemDelete",
                    unsafe extern "system" fn(*mut FspFileSystem)
                ),
                set_mount_point: load_fn!(
                    "FspFileSystemSetMountPoint",
                    unsafe extern "system" fn(*mut FspFileSystem, PWSTR) -> NTSTATUS
                ),
                remove_mount_point: load_fn!(
                    "FspFileSystemRemoveMountPoint",
                    unsafe extern "system" fn(*mut FspFileSystem)
                ),
                start_dispatcher: load_fn!(
                    "FspFileSystemStartDispatcher",
                    unsafe extern "system" fn(*mut FspFileSystem, ULONG) -> NTSTATUS
                ),
                stop_dispatcher: load_fn!(
                    "FspFileSystemStopDispatcher",
                    unsafe extern "system" fn(*mut FspFileSystem)
                ),
                set_guard_strategy: load_fn!(
                    "FspFileSystemSetOperationGuardStrategyF",
                    unsafe extern "system" fn(*mut FspFileSystem, i32)
                ),
                add_dir_info: load_fn!(
                    "FspFileSystemAddDirInfo",
                    unsafe extern "system" fn(
                        *mut FspFsctlDirInfo,
                        PVOID,
                        ULONG,
                        PULONG,
                    ) -> BOOLEAN
                ),
                _library: library,
            };
            Ok(api)
        }
    }
}

fn winfsp_library_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    for variable in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(base) = std::env::var(variable) {
            let candidate = Path::new(&base)
                .join("WinFsp")
                .join("bin")
                .join("winfsp-x64.dll");
            if candidate.is_absolute() {
                candidates.push(candidate);
            }
        }
    }
    candidates
}

fn load_winfsp_library() -> Result<Library, MountError> {
    for candidate in winfsp_library_candidates() {
        // SAFETY: the candidate is an absolute installation path and the
        // restricted search flags prevent the current working directory from
        // supplying a DLL or a dependency. WinFsp's initializers are trusted
        // because the path is under the configured Program Files directory.
        let result = unsafe {
            WindowsLibrary::load_with_flags(
                &candidate,
                LOAD_LIBRARY_SEARCH_DEFAULT_DIRS | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            )
        };
        if let Ok(library) = result {
            return Ok(library.into());
        }
    }
    Err(MountError::WinFspMissing)
}

fn contexts() -> &'static Mutex<HashMap<usize, Arc<VaultFs>>> {
    static CONTEXTS: OnceLock<Mutex<HashMap<usize, Arc<VaultFs>>>> = OnceLock::new();
    CONTEXTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn context_for(file_system: *mut FspFileSystem) -> Option<Arc<VaultFs>> {
    contexts()
        .lock()
        .ok()
        .and_then(|map| map.get(&(file_system as usize)).cloned())
}

fn status_for(error: &MountError) -> NTSTATUS {
    match error {
        MountError::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        MountError::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
        MountError::IsDirectory => STATUS_FILE_IS_A_DIRECTORY,
        MountError::NotDirectory => STATUS_NOT_A_DIRECTORY,
        MountError::DirectoryNotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        MountError::InvalidPath => STATUS_OBJECT_NAME_INVALID,
        MountError::Expired => STATUS_ACCESS_DENIED,
        MountError::Unsupported => STATUS_NOT_SUPPORTED,
        MountError::InvalidOptions => STATUS_INVALID_PARAMETER,
        MountError::Io(error) => match error.kind() {
            std::io::ErrorKind::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
            std::io::ErrorKind::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
            std::io::ErrorKind::PermissionDenied => STATUS_ACCESS_DENIED,
            _ => STATUS_UNSUCCESSFUL,
        },
        MountError::Vault(_)
        | MountError::Locked
        | MountError::WinFsp(_)
        | MountError::WinFspMissing => STATUS_ACCESS_DENIED,
    }
}

fn wide_to_string(pointer: PWSTR) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    let mut length = 0usize;
    // SAFETY: WinFsp passes NUL-terminated UTF-16 strings.
    while length < 32_768 {
        if unsafe { *pointer.add(length) } == 0 {
            let slice = unsafe { std::slice::from_raw_parts(pointer, length) };
            return Some(String::from_utf16_lossy(slice));
        }
        length += 1;
    }
    None
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

fn filetime_from_unix(seconds: u64) -> u64 {
    seconds
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
}

/// Builds a self-relative security descriptor owned by the current user with
/// full control for that user (and SYSTEM/Administrators). Returning an empty
/// descriptor made Windows report error 1338 and made Git reject the mounted
/// drive as "dubious ownership".
fn build_default_security_descriptor() -> Result<Vec<u8>, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: Win32 calls use correctly sized buffers and valid handles; all
    // allocated pointers are freed on every success path below.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|error| format!("OpenProcessToken: {error}"))?;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return Err("GetTokenInformation size query failed".to_owned());
        }
        let word_count = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut user_buffer = vec![0u64; word_count];
        let user_bytes = std::slice::from_raw_parts_mut(
            user_buffer.as_mut_ptr().cast::<u8>(),
            word_count * std::mem::size_of::<u64>(),
        );
        let result = GetTokenInformation(
            token,
            TokenUser,
            Some(user_bytes.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        result.map_err(|error| format!("GetTokenInformation: {error}"))?;

        // `Vec<u64>` gives the variable-length token buffer at least the
        // alignment required by TOKEN_USER while retaining room for the SID.
        let token_user = &*user_buffer.as_ptr().cast::<TOKEN_USER>();
        let mut sid_pointer = windows::core::PWSTR::null();
        ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pointer)
            .map_err(|error| format!("ConvertSidToStringSidW: {error}"))?;
        let mut sid_len = 0usize;
        while *sid_pointer.0.add(sid_len) != 0 {
            sid_len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_pointer.0, sid_len));
        let _ = LocalFree(Some(HLOCAL(sid_pointer.0.cast())));

        let sddl = format!("O:{sid}G:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)");
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        let mut size = 0u32;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            Some(&mut size),
        )
        .map_err(|error| {
            format!("ConvertStringSecurityDescriptorToSecurityDescriptorW: {error}")
        })?;
        if descriptor.0.is_null() || size == 0 {
            return Err("empty security descriptor".to_owned());
        }
        let bytes = std::slice::from_raw_parts(descriptor.0.cast::<u8>(), size as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(bytes)
    }
}

fn default_security_descriptor() -> Option<&'static [u8]> {
    static DESCRIPTOR: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    DESCRIPTOR
        .get_or_init(|| build_default_security_descriptor().ok())
        .as_deref()
}

fn write_security_descriptor(
    security_descriptor: PSECURITY_DESCRIPTOR,
    security_descriptor_size: *mut SIZE_T,
) -> NTSTATUS {
    let Some(bytes) = default_security_descriptor() else {
        return STATUS_ACCESS_DENIED;
    };
    if security_descriptor_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let available = unsafe { *security_descriptor_size };
    let required = bytes.len();
    unsafe {
        *security_descriptor_size = required;
    }
    if security_descriptor.is_null() {
        return STATUS_SUCCESS;
    }
    if available < required {
        return STATUS_BUFFER_OVERFLOW;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), security_descriptor.cast::<u8>(), required);
    }
    STATUS_SUCCESS
}

fn attr_file_info(attr: &NodeAttr) -> FspFsctlFileInfo {
    let time = filetime_from_unix(attr.created_at);
    let allocation = if attr.is_directory {
        0
    } else {
        (attr.size.saturating_add(4095)) & !4095
    };
    FspFsctlFileInfo {
        FileAttributes: if attr.is_directory {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_NORMAL
        },
        ReparseTag: 0,
        AllocationSize: allocation,
        FileSize: if attr.is_directory { 0 } else { attr.size },
        CreationTime: time,
        LastAccessTime: time,
        LastWriteTime: time,
        ChangeTime: time,
        IndexNumber: attr.id,
        HardLinks: 0,
        EaSize: 0,
    }
}

unsafe fn write_file_info(out: *mut FspFsctlFileInfo, attr: &NodeAttr) {
    if !out.is_null() {
        // SAFETY: caller guarantees a writable FSP_FSCTL_FILE_INFO pointer or
        // the larger FSP_FSCTL_OPEN_FILE_INFO whose prefix has this layout.
        unsafe {
            *out = attr_file_info(attr);
        }
    }
}

fn node_id_from_context(context: PVOID) -> Option<NodeId> {
    if context.is_null() {
        return None;
    }
    let id = context as usize as NodeId;
    (id != 0).then_some(id)
}

fn context_from_node_id(id: NodeId) -> PVOID {
    id as usize as PVOID
}

fn get_attr(file_system: *mut FspFileSystem, context: PVOID) -> Result<NodeAttr, NTSTATUS> {
    let fs = context_for(file_system).ok_or(STATUS_UNSUCCESSFUL)?;
    let id = node_id_from_context(context).ok_or(STATUS_INVALID_PARAMETER)?;
    fs.attr(id).map_err(|error| status_for(&error))
}

unsafe extern "system" fn cb_get_volume_info(
    _file_system: *mut FspFileSystem,
    volume_info: *mut FspFsctlVolumeInfo,
) -> NTSTATUS {
    if volume_info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut info = FspFsctlVolumeInfo {
        TotalSize: 1u64 << 40,
        FreeSize: 1u64 << 39,
        VolumeLabelLength: 0,
        VolumeLabel: [0u16; 32],
    };
    let label = to_wide("CipherSneaker");
    let length = label.len().min(32);
    info.VolumeLabel[..length].copy_from_slice(&label[..length]);
    info.VolumeLabelLength = (length * 2) as u16;
    // SAFETY: volume_info is non-null and points to writable WinFsp memory.
    unsafe {
        *volume_info = info;
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn cb_get_security_by_name(
    file_system: *mut FspFileSystem,
    file_name: PWSTR,
    file_attributes: PUINT32,
    security_descriptor: PSECURITY_DESCRIPTOR,
    security_descriptor_size: *mut SIZE_T,
) -> NTSTATUS {
    let Some(path) = wide_to_string(file_name) else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    match fs.lookup(&path) {
        Ok(id) => match fs.attr(id) {
            Ok(attr) => {
                if !file_attributes.is_null() {
                    unsafe {
                        *file_attributes = if attr.is_directory {
                            FILE_ATTRIBUTE_DIRECTORY
                        } else {
                            FILE_ATTRIBUTE_NORMAL
                        };
                    }
                }
                write_security_descriptor(security_descriptor, security_descriptor_size)
            }
            Err(error) => status_for(&error),
        },
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_create(
    file_system: *mut FspFileSystem,
    file_name: PWSTR,
    create_options: UINT32,
    _granted_access: UINT32,
    _file_attributes: UINT32,
    _security_descriptor: PSECURITY_DESCRIPTOR,
    _allocation_size: UINT64,
    file_context: *mut PVOID,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    let Some(path) = wide_to_string(file_name) else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let is_directory = create_options & FILE_DIRECTORY_FILE != 0;
    match fs.create(&path, is_directory) {
        Ok(id) => {
            if !file_context.is_null() {
                unsafe {
                    *file_context = context_from_node_id(id);
                }
            }
            if let Ok(attr) = fs.attr(id) {
                unsafe {
                    write_file_info(file_info, &attr);
                }
            }
            STATUS_SUCCESS
        }
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_open(
    file_system: *mut FspFileSystem,
    file_name: PWSTR,
    create_options: UINT32,
    _granted_access: UINT32,
    file_context: *mut PVOID,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    let Some(path) = wide_to_string(file_name) else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let id = match fs.lookup(&path) {
        Ok(id) => id,
        Err(error) => return status_for(&error),
    };
    let attr = match fs.attr(id) {
        Ok(attr) => attr,
        Err(error) => return status_for(&error),
    };
    if create_options & FILE_DIRECTORY_FILE != 0 && !attr.is_directory {
        return STATUS_NOT_A_DIRECTORY;
    }
    if create_options & FILE_NON_DIRECTORY_FILE != 0 && attr.is_directory {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if !file_context.is_null() {
        unsafe {
            *file_context = context_from_node_id(id);
        }
    }
    unsafe {
        write_file_info(file_info, &attr);
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn cb_overwrite(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    _file_attributes: UINT32,
    _replace_file_attributes: BOOLEAN,
    _allocation_size: UINT64,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    match fs.set_len(id, 0) {
        Ok(()) => {
            if let Ok(attr) = fs.attr(id) {
                unsafe {
                    write_file_info(file_info, &attr);
                }
            }
            STATUS_SUCCESS
        }
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_cleanup(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    _file_name: PWSTR,
    flags: ULONG,
) {
    if flags & FSP_CLEANUP_DELETE == 0 {
        return;
    }
    let Some(fs) = context_for(file_system) else {
        return;
    };
    if let Some(id) = node_id_from_context(file_context) {
        let _ = fs.delete(id);
    }
}

unsafe extern "system" fn cb_close(_file_system: *mut FspFileSystem, _file_context: PVOID) {}

unsafe extern "system" fn cb_read(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    buffer: PVOID,
    offset: UINT64,
    length: ULONG,
    bytes_transferred: PULONG,
) -> NTSTATUS {
    if !bytes_transferred.is_null() {
        unsafe {
            *bytes_transferred = 0;
        }
    }
    if buffer.is_null() && length > 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    match fs.read(id, offset, length as usize) {
        Ok(data) => {
            let count = data.len().min(length as usize);
            if count > 0 {
                unsafe {
                    std::ptr::copy_nonoverlapping(data.as_ptr(), buffer.cast::<u8>(), count);
                }
            }
            if !bytes_transferred.is_null() {
                unsafe {
                    *bytes_transferred = count as u32;
                }
            }
            STATUS_SUCCESS
        }
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_write(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    buffer: PVOID,
    offset: UINT64,
    length: ULONG,
    write_to_end_of_file: BOOLEAN,
    constrained_io: BOOLEAN,
    bytes_transferred: PULONG,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    if !bytes_transferred.is_null() {
        unsafe {
            *bytes_transferred = 0;
        }
    }
    if buffer.is_null() && length > 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    let bytes = if length == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length as usize) }
    };
    let offset_arg = if write_to_end_of_file != 0 {
        None
    } else {
        Some(offset)
    };
    match fs.write(id, offset_arg, bytes, constrained_io != 0) {
        Ok(written) => {
            if !bytes_transferred.is_null() {
                unsafe {
                    *bytes_transferred = written as u32;
                }
            }
            if let Ok(attr) = fs.attr(id) {
                unsafe {
                    write_file_info(file_info, &attr);
                }
            }
            STATUS_SUCCESS
        }
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_flush(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    if file_context.is_null() {
        return match fs.flush_all() {
            Ok(_) => STATUS_SUCCESS,
            Err(error) => status_for(&error),
        };
    }
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    match fs.flush_node(id) {
        Ok(()) => {
            if let Ok(attr) = fs.attr(id) {
                unsafe {
                    write_file_info(file_info, &attr);
                }
            }
            STATUS_SUCCESS
        }
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_get_file_info(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    if file_info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match get_attr(file_system, file_context) {
        Ok(attr) => {
            unsafe {
                write_file_info(file_info, &attr);
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe extern "system" fn cb_set_basic_info(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    _file_attributes: UINT32,
    _creation_time: UINT64,
    _last_access_time: UINT64,
    _last_write_time: UINT64,
    _change_time: UINT64,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    match get_attr(file_system, file_context) {
        Ok(attr) => {
            unsafe {
                write_file_info(file_info, &attr);
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe extern "system" fn cb_set_file_size(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    new_size: UINT64,
    set_allocation_size: BOOLEAN,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    let current = match fs.attr(id) {
        Ok(attr) => attr.size,
        Err(error) => return status_for(&error),
    };
    if set_allocation_size != 0 {
        if new_size < current {
            if let Err(error) = fs.set_len(id, new_size) {
                return status_for(&error);
            }
        }
    } else if let Err(error) = fs.set_len(id, new_size) {
        return status_for(&error);
    }
    if let Ok(attr) = fs.attr(id) {
        unsafe {
            write_file_info(file_info, &attr);
        }
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn cb_can_delete(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    _file_name: PWSTR,
) -> NTSTATUS {
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    match fs.can_delete(id) {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_rename(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    _file_name: PWSTR,
    new_file_name: PWSTR,
    replace_if_exists: BOOLEAN,
) -> NTSTATUS {
    let Some(new_path) = wide_to_string(new_file_name) else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    match fs.rename(id, &new_path, replace_if_exists != 0) {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => status_for(&error),
    }
}

unsafe extern "system" fn cb_get_security(
    _file_system: *mut FspFileSystem,
    _file_context: PVOID,
    security_descriptor: PSECURITY_DESCRIPTOR,
    security_descriptor_size: *mut SIZE_T,
) -> NTSTATUS {
    write_security_descriptor(security_descriptor, security_descriptor_size)
}

unsafe extern "system" fn cb_set_security(
    _file_system: *mut FspFileSystem,
    _file_context: PVOID,
    _security_information: UINT32,
    _modification_descriptor: PSECURITY_DESCRIPTOR,
) -> NTSTATUS {
    STATUS_SUCCESS
}

struct DirEntry {
    name: String,
    info: FspFsctlFileInfo,
}

unsafe extern "system" fn cb_read_directory(
    file_system: *mut FspFileSystem,
    file_context: PVOID,
    _pattern: PWSTR,
    marker: PWSTR,
    buffer: PVOID,
    length: ULONG,
    bytes_transferred: PULONG,
) -> NTSTATUS {
    if !bytes_transferred.is_null() {
        unsafe {
            *bytes_transferred = 0;
        }
    }
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fs) = context_for(file_system) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(id) = node_id_from_context(file_context) else {
        return STATUS_INVALID_PARAMETER;
    };
    let directory = match fs.attr(id) {
        Ok(attr) if attr.is_directory => attr,
        Ok(_) => return STATUS_NOT_A_DIRECTORY,
        Err(error) => return status_for(&error),
    };
    let children = match fs.list_dir(id) {
        Ok(children) => children,
        Err(error) => return status_for(&error),
    };
    let dir_info = attr_file_info(&directory);
    let parent_info = if directory.relative_path.is_empty() {
        dir_info
    } else {
        let parent_path = directory
            .relative_path
            .rsplit_once('/')
            .map_or("", |(parent, _)| parent);
        fs.lookup(parent_path)
            .ok()
            .and_then(|parent_id| fs.attr(parent_id).ok())
            .map_or(dir_info, |parent| attr_file_info(&parent))
    };
    let mut entries = Vec::with_capacity(children.len() + 2);
    entries.push(DirEntry {
        name: ".".to_owned(),
        info: dir_info,
    });
    entries.push(DirEntry {
        name: "..".to_owned(),
        info: parent_info,
    });
    for child in children {
        entries.push(DirEntry {
            name: child.name.clone(),
            info: attr_file_info(&child),
        });
    }
    let marker_text = wide_to_string(marker).unwrap_or_default().to_lowercase();
    let start = if marker_text.is_empty() {
        0
    } else {
        entries
            .iter()
            .position(|entry| entry.name.to_lowercase() > marker_text)
            .unwrap_or(entries.len())
    };

    let mut cursor: ULONG = 0;
    let mut wrote_any = false;
    let mut blocked = false;
    for entry in entries.iter().skip(start) {
        let name = to_wide(&entry.name);
        if name.len() > 255 {
            continue;
        }
        let size = std::mem::size_of::<FspFsctlDirInfo>() + name.len() * 2;
        let Ok(size_u16) = u16::try_from(size) else {
            continue;
        };
        let word_count = size.div_ceil(std::mem::size_of::<u64>());
        let mut storage = vec![0u64; word_count];
        let raw = std::slice::from_raw_parts_mut(
            storage.as_mut_ptr().cast::<u8>(),
            word_count * std::mem::size_of::<u64>(),
        );
        let header = FspFsctlDirInfo {
            Size: size_u16,
            FileInfo: entry.info,
            NextOffsetOrPadding: [0u8; 24],
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&header as *const FspFsctlDirInfo).cast::<u8>(),
                raw.as_mut_ptr(),
                std::mem::size_of::<FspFsctlDirInfo>(),
            );
        }
        for (index, unit) in name.iter().enumerate() {
            let offset = std::mem::size_of::<FspFsctlDirInfo>() + index * 2;
            raw[offset..offset + 2].copy_from_slice(&unit.to_ne_bytes());
        }
        let added = unsafe {
            add_dir_info_from_global(
                raw.as_mut_ptr().cast::<FspFsctlDirInfo>(),
                buffer,
                length,
                &mut cursor,
            )
        };
        if !added {
            blocked = true;
            break;
        }
        wrote_any = true;
    }
    // Finalize the directory buffer (AddDirInfo with a null entry).
    let _ = unsafe { add_dir_info_from_global(std::ptr::null_mut(), buffer, length, &mut cursor) };
    if !bytes_transferred.is_null() {
        unsafe {
            *bytes_transferred = cursor;
        }
    }
    if !wrote_any && blocked {
        STATUS_BUFFER_OVERFLOW
    } else {
        STATUS_SUCCESS
    }
}

/// Adapter around the dynamically loaded `FspFileSystemAddDirInfo`.
unsafe fn add_dir_info_from_global(
    info: *mut FspFsctlDirInfo,
    buffer: PVOID,
    length: ULONG,
    cursor: PULONG,
) -> bool {
    let Some(api) = active_api() else {
        return false;
    };
    // SAFETY: pointer arguments come directly from the active WinFsp callback.
    unsafe { (api.add_dir_info)(info, buffer, length, cursor) != 0 }
}

static ACTIVE_API: OnceLock<Mutex<Option<Arc<WinFspApi>>>> = OnceLock::new();

fn active_api() -> Option<Arc<WinFspApi>> {
    ACTIVE_API
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

fn set_active_api(api: Option<Arc<WinFspApi>>) {
    if let Ok(mut slot) = ACTIVE_API.get_or_init(|| Mutex::new(None)).lock() {
        *slot = api;
    }
}

fn choose_free_drive() -> Result<String, MountError> {
    for letter in (b'D'..=b'Z').rev() {
        let drive = format!("{}:", letter as char);
        if !Path::new(&format!("{drive}\\")).exists() {
            return Ok(drive);
        }
    }
    Err(MountError::WinFsp("no free drive letter".to_owned()))
}

fn make_volume_params(now_unix: u64) -> FspFsctlVolumeParams {
    let mut params = FspFsctlVolumeParams {
        Version: std::mem::size_of::<FspFsctlVolumeParams>() as u16,
        SectorSize: 512,
        SectorsPerAllocationUnit: 1,
        MaxComponentLength: 255,
        VolumeCreationTime: filetime_from_unix(now_unix),
        VolumeSerialNumber: 0x4353_4E4B,
        TransactTimeout: 0,
        IrpTimeout: 60_000,
        IrpCapacity: 1000,
        FileInfoTimeout: 1000,
        // CasePreservedNames (1), UnicodeOnDisk (2), PostCleanupWhenModifiedOnly (10),
        // AlwaysUseDoubleBuffering (12), FlushAndPurgeOnCleanup (14),
        // UmFileContextIsUserContext2 (16).
        Bitfield1: (1 << 1) | (1 << 2) | (1 << 10) | (1 << 12) | (1 << 14) | (1 << 16),
        Prefix: [0u16; 192],
        FileSystemName: [0u16; 16],
        Bitfield2: 0,
        VolumeInfoTimeout: 0,
        DirInfoTimeout: 0,
        SecurityTimeout: 0,
        StreamInfoTimeout: 0,
        EaTimeout: 0,
        FsextControlCode: 0,
        Reserved32: [0; 1],
        Reserved64: [0; 2],
    };
    let name = to_wide("CipherSneaker");
    let length = name.len().min(params.FileSystemName.len());
    params.FileSystemName[..length].copy_from_slice(&name[..length]);
    params
}

fn make_interface() -> FspFileSystemInterface {
    // SAFETY: FspFileSystemInterface consists only of function-pointer fields;
    // all-zero represents `None` and is valid for that representation.
    let mut interface: FspFileSystemInterface = unsafe { std::mem::zeroed() };
    interface.GetVolumeInfo = Some(cb_get_volume_info);
    interface.GetSecurityByName = Some(cb_get_security_by_name);
    interface.Create = Some(cb_create);
    interface.Open = Some(cb_open);
    interface.Overwrite = Some(cb_overwrite);
    interface.Cleanup = Some(cb_cleanup);
    interface.Close = Some(cb_close);
    interface.Read = Some(cb_read);
    interface.Write = Some(cb_write);
    interface.Flush = Some(cb_flush);
    interface.GetFileInfo = Some(cb_get_file_info);
    interface.SetBasicInfo = Some(cb_set_basic_info);
    interface.SetFileSize = Some(cb_set_file_size);
    interface.CanDelete = Some(cb_can_delete);
    interface.Rename = Some(cb_rename);
    interface.GetSecurity = Some(cb_get_security);
    interface.SetSecurity = Some(cb_set_security);
    interface.ReadDirectory = Some(cb_read_directory);
    interface
}

/// WinFsp-backed driver handle.
pub struct WinFspDriver {
    api: Arc<WinFspApi>,
    file_system: *mut FspFileSystem,
    _interface: Box<FspFileSystemInterface>,
    context_key: usize,
    drive: String,
    active: bool,
}

// SAFETY: the WinFsp file system pointer is only used by the WinFsp
// dispatcher and by shutdown/unmount protected by ownership of this value.
unsafe impl Send for WinFspDriver {}

impl WinFspDriver {
    pub(super) fn mount(fs: Arc<VaultFs>) -> Result<(Self, String), MountError> {
        let api = Arc::new(WinFspApi::load()?);
        let drive = choose_free_drive()?;
        set_active_api(Some(Arc::clone(&api)));
        let now = crate::vault_format::unix_timestamp_now().unwrap_or(0);
        let mut params = make_volume_params(now);
        if fs.read_only {
            params.Bitfield1 |= 1 << 9; // FSP_FSCTL_VOLUME_PARAMS.ReadOnlyVolume
        }
        let interface = Box::new(make_interface());
        let device = to_wide("WinFsp.Disk");
        let mut file_system: *mut FspFileSystem = std::ptr::null_mut();
        // SAFETY: strings are NUL-terminated; FFI struct layouts are asserted.
        let status = unsafe {
            let mut device_nul = device.clone();
            device_nul.push(0);
            (api.create)(
                device_nul.as_mut_ptr(),
                &params,
                &*interface,
                &mut file_system,
            )
        };
        if status != STATUS_SUCCESS || file_system.is_null() {
            set_active_api(None);
            return Err(MountError::WinFsp(format!(
                "FspFileSystemCreate failed with status 0x{:08x}",
                status as u32
            )));
        }
        let context_key = file_system as usize;
        match contexts().lock() {
            Ok(mut map) => {
                map.insert(context_key, fs);
            }
            Err(_) => {
                // SAFETY: the filesystem was created successfully and has
                // not been exposed to a dispatcher yet.
                unsafe { (api.delete)(file_system) };
                set_active_api(None);
                return Err(MountError::Unsupported);
            }
        }
        // SAFETY: valid file_system pointer; coarse guard serializes callbacks.
        unsafe {
            (api.set_guard_strategy)(file_system, GUARD_STRATEGY_COARSE);
        }
        let mut mount_point = to_wide(&drive);
        mount_point.push(0);
        // SAFETY: valid pointers during mount.
        let status = unsafe { (api.set_mount_point)(file_system, mount_point.as_mut_ptr()) };
        if status != STATUS_SUCCESS {
            unsafe {
                (api.delete)(file_system);
            }
            if let Ok(mut map) = contexts().lock() {
                map.remove(&context_key);
            }
            set_active_api(None);
            return Err(MountError::WinFsp(format!(
                "could not mount at {drive} (status 0x{:08x}); the drive letter may be in use",
                status as u32
            )));
        }
        // SAFETY: valid pointers during startup.
        let status = unsafe { (api.start_dispatcher)(file_system, 0) };
        if status != STATUS_SUCCESS {
            unsafe {
                (api.remove_mount_point)(file_system);
                (api.delete)(file_system);
            }
            if let Ok(mut map) = contexts().lock() {
                map.remove(&context_key);
            }
            set_active_api(None);
            return Err(MountError::WinFsp(format!(
                "FspFileSystemStartDispatcher failed with status 0x{:08x}",
                status as u32
            )));
        }
        Ok((
            Self {
                api,
                file_system,
                _interface: interface,
                context_key,
                drive: drive.clone(),
                active: true,
            },
            drive,
        ))
    }

    fn shutdown(&mut self) {
        if !self.active || self.file_system.is_null() {
            return;
        }
        self.active = false;
        // SAFETY: dispatcher stops callbacks; then mount point and filesystem
        // object are removed. Context stays registered until dispatcher stops.
        unsafe {
            (self.api.stop_dispatcher)(self.file_system);
            (self.api.remove_mount_point)(self.file_system);
            (self.api.delete)(self.file_system);
        }
        self.file_system = std::ptr::null_mut();
        if let Ok(mut map) = contexts().lock() {
            map.remove(&self.context_key);
        }
        set_active_api(None);
    }
}

impl super::DriverHandle for WinFspDriver {
    fn unmount(&mut self) {
        self.shutdown();
    }
}

impl Drop for WinFspDriver {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl std::fmt::Debug for WinFspDriver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WinFspDriver")
            .field("drive", &self.drive)
            .finish_non_exhaustive()
    }
}

// Keep the unused status constant referenced for clarity on platforms where
// Windows error mapping is reviewed.
#[allow(dead_code)]
const _: NTSTATUS = STATUS_OBJECT_PATH_NOT_FOUND;
#[allow(dead_code)]
const _: NTSTATUS = STATUS_NOT_IMPLEMENTED;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winfsp_loader_never_considers_a_working_directory_dll() {
        assert!(winfsp_library_candidates()
            .iter()
            .all(|candidate| candidate.is_absolute()));
        assert!(!winfsp_library_candidates()
            .iter()
            .any(|candidate| candidate == Path::new("winfsp-x64.dll")));
    }

    #[test]
    fn wide_string_parser_checks_the_bound_before_dereferencing() {
        let mut valid = vec![b'x' as u16; 32_767];
        valid.push(0);
        assert_eq!(wide_to_string(valid.as_mut_ptr()).unwrap().len(), 32_767);

        let mut too_long = vec![b'x' as u16; 32_768];
        too_long.push(0);
        assert!(wide_to_string(too_long.as_mut_ptr()).is_none());
    }
}
