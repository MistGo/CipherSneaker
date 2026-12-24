//! Length padding and filesystem timestamp normalisation for encrypted
//! artifacts.

use std::path::Path;

use super::VaultError;

/// Smallest externally visible container size class.
pub const MIN_CONTAINER_CLASS: u64 = 4 * 1024;
/// Largest container size class that grows by powers of two.
pub const POWER_OF_TWO_CLASS_LIMIT: u64 = 1024 * 1024;
/// Linear class step above [`POWER_OF_TWO_CLASS_LIMIT`].
pub const LINEAR_CLASS_STEP: u64 = 256 * 1024;
/// Upper bound on authenticated footer padding for the documented class
/// schedule.
pub const MAX_FOOTER_PADDING_LEN: usize = 512 * 1024;

/// Fixed external timestamp written to protected application files:
/// 2000-01-01 00:00:00 UTC.
pub const NORMALIZED_FILESYSTEM_UNIX_SECONDS: u64 = 946_684_800;

/// Externally visible size class for an unpadded container length.
///
/// Up to one MiB, classes are powers of two starting at four KiB. Larger
/// containers are rounded up to the next 256 KiB boundary. The largest
/// possible padding is below 512 KiB.
///
/// # Errors
///
/// Returns [`VaultError::FileTooLarge`] if rounding the length overflows.
pub fn padded_container_len(unpadded: u64) -> Result<u64, VaultError> {
    if unpadded < MIN_CONTAINER_CLASS {
        return Ok(MIN_CONTAINER_CLASS);
    }
    if unpadded <= POWER_OF_TWO_CLASS_LIMIT {
        return unpadded
            .checked_next_power_of_two()
            .ok_or(VaultError::FileTooLarge(unpadded));
    }
    let classes = unpadded.div_ceil(LINEAR_CLASS_STEP);
    classes
        .checked_mul(LINEAR_CLASS_STEP)
        .ok_or(VaultError::FileTooLarge(u64::MAX))
}

/// Writes the fixed timestamp to an unpublished file before it is renamed into
/// place. The caller must not read or modify the file afterwards before that
/// rename; reading can update last-access time on some systems.
///
/// # Errors
///
/// Returns I/O or platform errors from opening the file or setting its times.
#[cfg(windows)]
pub(crate) fn normalize_file_timestamps(path: &Path) -> Result<(), VaultError> {
    crate::win_security::normalize_file_timestamps(path, NORMALIZED_FILESYSTEM_UNIX_SECONDS)
        .map_err(VaultError::Io)
}

/// Non-Windows fallback for the library's cross-platform tests: normalises
/// access and modification timestamps, while creation time remains outside
/// the standard API. The shipping application targets Windows.
#[cfg(not(windows))]
pub(crate) fn normalize_file_timestamps(path: &Path) -> Result<(), VaultError> {
    use std::fs::{FileTimes, OpenOptions};
    use std::time::{Duration, UNIX_EPOCH};

    let file = OpenOptions::new().write(true).open(path)?;
    let time = UNIX_EPOCH + Duration::from_secs(NORMALIZED_FILESYSTEM_UNIX_SECONDS);
    file.set_times(FileTimes::new().set_accessed(time).set_modified(time))?;
    Ok(())
}
