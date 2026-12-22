//! Storage services: transactions, encrypted backups, vault health checks and
//! verified source tracking.
use std::sync::atomic::{AtomicBool, AtomicU64};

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
    pub(crate) total: u64,
}

impl Progress {
    pub(crate) fn new(total: u64) -> Self {
        Self {
            total,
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
