//! Storage services: transactions, encrypted backups, vault health checks and
//! verified source tracking.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
pub(crate) mod backup;
pub mod health;
pub(crate) mod transactions;
#[cfg(windows)]
pub(crate) mod verified;

/// Cooperative progress state shared by background jobs and storage services.
#[derive(Default)]
pub(crate) struct Progress {
    pub(crate) cancel: AtomicBool,
    pub(crate) cleanup_failed: AtomicBool,
    pub(crate) done: AtomicU64,
    pub(crate) total: AtomicU64,
    journal: Mutex<Option<PathBuf>>,
    temp_paths: Mutex<Vec<TrackedTemp>>,
}

/// Identity of a staging object captured immediately after its creation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct TempIdentity {
    /// NTFS volume serial number reported by the file handle.
    pub(crate) volume: u32,
    /// File index on that volume.
    pub(crate) index: u64,
}

/// One plaintext staging object recorded in the crash-recovery journal.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct TrackedTemp {
    /// Absolute staging path.
    pub(crate) path: PathBuf,
    /// Expected object identity; absent only in legacy journals.
    pub(crate) identity: Option<TempIdentity>,
}

/// Versioned per-process cleanup journal. Its serialized form is encrypted
/// with Windows DPAPI before it reaches disk.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CleanupRecord {
    /// Journal format version.
    pub(crate) version: u8,
    /// Owning process ID.
    pub(crate) pid: u32,
    /// Owning process creation FILETIME, when available.
    pub(crate) process_started: Option<u64>,
    /// Staging objects that may contain plaintext.
    pub(crate) paths: Vec<TrackedTemp>,
}

/// Returns the per-user directory for cleanup journals.
pub(crate) fn pending_cleanup_directory() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|root| {
        PathBuf::from(root)
            .join("CipherSneaker")
            .join("pending-cleanup")
    })
}

impl TrackedTemp {
    /// Records the current staging object's identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the object is a reparse point or its identity cannot
    /// be read.
    pub(crate) fn capture(path: &Path) -> Result<Self, String> {
        #[cfg(windows)]
        {
            let (volume, index, _) = identify_object(path).map_err(|error| error.to_string())?;
            Ok(Self {
                path: path.to_path_buf(),
                identity: Some(TempIdentity { volume, index }),
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                path: path.to_path_buf(),
                identity: None,
            })
        }
    }
}

#[cfg(windows)]
fn current_process_started() -> Option<u64> {
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let mut creation = windows::Win32::Foundation::FILETIME::default();
    let mut exit = windows::Win32::Foundation::FILETIME::default();
    let mut kernel = windows::Win32::Foundation::FILETIME::default();
    let mut user = windows::Win32::Foundation::FILETIME::default();
    // SAFETY: GetCurrentProcess returns a valid pseudo handle and the four
    // FILETIME outputs are valid and writable for this call.
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    }
    .ok()?;
    Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// Opens an object without following reparse points and returns its NTFS
/// volume serial, file index and directory flag.
///
/// # Errors
///
/// Returns an I/O error when the object cannot be opened or identified, or a
/// custom error for a reparse point.
#[cfg(windows)]
pub(crate) fn identify_object(path: &Path) -> std::io::Result<(u32, u64, bool)> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).0)
        .open(path)?;
    let is_dir = file.metadata()?.is_dir();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the opened file owns a valid handle and info is writable.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &raw mut info) }
        .map_err(std::io::Error::other)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(std::io::Error::other("staging object is a reparse point"));
    }
    Ok((
        info.dwVolumeSerialNumber,
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        is_dir,
    ))
}

impl Progress {
    pub(crate) fn new(total: u64) -> Self {
        Self {
            total: AtomicU64::new(total),
            ..Default::default()
        }
    }
    pub(crate) fn cancel(&self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(crate) fn check(&self) -> Result<(), String> {
        if self.cancel.load(std::sync::atomic::Ordering::Acquire) {
            Err("Operation cancelled.".into())
        } else {
            Ok(())
        }
    }
    pub(crate) fn advance(&self, len: usize) {
        self.done
            .fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
    }

    /// Associates this job with its per-process cleanup journal.
    pub(crate) fn set_cleanup_journal(&self, journal: PathBuf) {
        *self
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(journal);
    }

    /// Persists an already-created, still-empty staging object before any
    /// plaintext is written into it. The journal update is flushed and made
    /// durable before this method returns.
    pub(crate) fn track_temp(&self, path: &Path) -> Result<(), String> {
        let tracked = TrackedTemp::capture(path)?;
        let mut paths = self
            .temp_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        paths.push(tracked);
        if let Err(error) = self.persist_temp_paths(&paths) {
            paths.pop();
            return Err(error);
        }
        Ok(())
    }

    /// Removes a completed or already-cleaned staging path from the journal.
    pub(crate) fn untrack_temp(&self, path: &Path) {
        let mut paths = self
            .temp_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        paths.retain(|candidate| candidate.path != path);
        if let Err(error) = self.persist_temp_paths(&paths) {
            // The stale entry points at a path that no longer exists after a
            // successful rename. Startup cleanup will discard it harmlessly.
            eprintln!("Could not update the plaintext cleanup journal: {error}");
        }
    }

    fn persist_temp_paths(&self, paths: &[TrackedTemp]) -> Result<(), String> {
        let journal = self
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| "no cleanup journal configured for this job".to_owned())?;
        if paths.is_empty() {
            return match std::fs::remove_file(&journal) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.to_string()),
            };
        }
        let parent = journal
            .parent()
            .ok_or_else(|| "cleanup journal has no parent directory".to_owned())?;
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        let record = CleanupRecord {
            version: 1,
            pid: std::process::id(),
            #[cfg(windows)]
            process_started: current_process_started(),
            #[cfg(not(windows))]
            process_started: None,
            paths: paths.to_vec(),
        };
        let bytes = serde_json::to_vec(&record).map_err(|error| error.to_string())?;
        #[cfg(windows)]
        let bytes =
            crate::win_security::dpapi_protect_bytes(&bytes).map_err(|error| error.to_string())?;
        let mut nonce = [0u8; 8];
        crate::crypto::fill_random(&mut nonce).map_err(|error| error.to_string())?;
        let staging = journal.with_extension(format!("tmp-{}", u64::from_le_bytes(nonce)));
        let result = (|| -> Result<(), String> {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staging)
                .map_err(|error| error.to_string())?;
            file.write_all(&bytes).map_err(|error| error.to_string())?;
            file.flush().map_err(|error| error.to_string())?;
            file.sync_all().map_err(|error| error.to_string())?;
            drop(file);
            std::fs::rename(&staging, &journal).map_err(|error| error.to_string())?;
            sync_directory(parent).map_err(|error| error.to_string())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&staging);
        }
        result
    }
}

#[cfg(windows)]
fn sync_directory(directory: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let directory = std::fs::OpenOptions::new()
        .access_mode(FILE_GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(directory)?;
    directory.sync_all()
}

#[cfg(not(windows))]
fn sync_directory(_directory: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Free and total space on a volume.
#[cfg(windows)]
#[derive(Clone, Copy)]
pub(crate) struct Space {
    pub(crate) available: u64,
    pub(crate) total: u64,
}

#[cfg(windows)]
impl Space {
    pub(crate) fn warning_level(self) -> u64 {
        // Five percent of the caller's quota, capped on large volumes.
        (self.total / 20).min(10 * 1024 * 1024 * 1024)
    }
    pub(crate) fn low(self) -> bool {
        self.available <= self.warning_level()
    }

    pub(crate) fn query(root: &std::path::Path) -> windows::core::Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        use windows::{core::PCWSTR, Win32::Storage::FileSystem::GetDiskFreeSpaceExW};
        let path: Vec<u16> = root.as_os_str().encode_wide().chain([0]).collect();
        let (mut available, mut total) = (0, 0);
        // SAFETY: path is terminated and the output pointers live through the call.
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(path.as_ptr()),
                Some(&mut available),
                Some(&mut total),
                None,
            )?;
        }
        Ok(Self { available, total })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn tracked_temp_journal_is_dpapi_protected_and_removed_on_untrack() {
        let unique = format!(
            "ciphersneaker-journal-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let directory = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&directory).unwrap();
        let journal = directory.join(".ciphersneaker-cleanup-test.dat");
        let staging = directory.join(".ciphersneaker-export-file-test.tmp");
        let progress = Progress::default();
        progress.set_cleanup_journal(journal.clone());
        std::fs::write(&staging, b"empty until tracked").unwrap();
        progress.track_temp(&staging).unwrap();

        let raw = std::fs::read(&journal).unwrap();
        let path_text = staging.to_string_lossy();
        assert!(!raw
            .windows(path_text.len())
            .any(|window| window == path_text.as_bytes()));
        let decrypted =
            crate::win_security::dpapi_unprotect_bytes(&raw).expect("user-scope DPAPI decrypt");
        let recorded: CleanupRecord = serde_json::from_slice(&decrypted).unwrap();
        assert_eq!(recorded.version, 1);
        assert_eq!(recorded.pid, std::process::id());
        assert!(recorded.process_started.is_some());
        assert_eq!(recorded.paths.len(), 1);
        assert_eq!(recorded.paths[0].path, staging);
        assert!(recorded.paths[0].identity.is_some());

        progress.untrack_temp(&staging);
        assert!(!journal.exists());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
