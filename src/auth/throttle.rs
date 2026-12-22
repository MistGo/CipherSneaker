use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{
    atomic_write, AuthError, MAX_ATTEMPT_DELAY_SECS, MAX_STATE_FILE_BYTES, VAULT_STATE_FILE,
};

/// Delay in seconds applied after `failed_attempts` consecutive failures.
///
/// The first [`FREE_FAILED_ATTEMPTS`](super::FREE_FAILED_ATTEMPTS) failures
/// are free; after that the delay follows a phone-like schedule: 30 s, 1 min,
/// 2 min, 5 min, 15 min, 30 min, then one hour.
#[must_use]
pub fn attempt_delay_secs(failed_attempts: u32) -> u64 {
    match failed_attempts {
        0..=4 => 0,
        5 => 30,
        6 => 60,
        7 => 120,
        8 => 300,
        9 => 900,
        10 => 1_800,
        _ => MAX_ATTEMPT_DELAY_SECS,
    }
}

/// Runtime failed-attempt state, stored separately from the cryptographic
/// vault settings in `.vault-state.json`.
///
/// This is a best-effort UI throttle: deleting or editing the state file can
/// reset it, and offline attacks on `.vault-config.json` are not limited by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptState {
    #[serde(default)]
    failed_attempts: u32,
    #[serde(default)]
    last_failed_at: u64,
}

impl AttemptState {
    /// Creates a clean attempt state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            failed_attempts: 0,
            last_failed_at: 0,
        }
    }

    /// Full path of `.vault-state.json` inside `directory`.
    #[must_use]
    pub fn path_in_dir(directory: &Path) -> PathBuf {
        directory.join(VAULT_STATE_FILE)
    }

    /// Number of consecutive failed unlock/recovery attempts.
    #[must_use]
    pub const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Seconds left until the next unlock or recovery attempt is allowed.
    #[must_use]
    pub fn retry_after_seconds(&self, unix_time: u64) -> u64 {
        let delay = attempt_delay_secs(self.failed_attempts);
        if delay == 0 || self.last_failed_at == 0 {
            return 0;
        }
        let elapsed = unix_time.saturating_sub(self.last_failed_at);
        delay.saturating_sub(elapsed)
    }

    pub(super) fn check_throttle(&self, unix_time: u64) -> Result<(), AuthError> {
        let remaining = self.retry_after_seconds(unix_time);
        if remaining > 0 {
            Err(AuthError::TooManyAttempts {
                retry_after_secs: remaining,
            })
        } else {
            Ok(())
        }
    }

    pub(super) fn record_failure(&mut self, unix_time: u64) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        self.last_failed_at = unix_time;
    }

    pub(super) fn reset(&mut self) {
        self.failed_attempts = 0;
        self.last_failed_at = 0;
    }

    /// Loads `.vault-state.json` from `directory`. A missing file returns a
    /// clean state; malformed files return [`AuthError::CorruptConfig`].
    ///
    /// # Errors
    ///
    /// Returns I/O errors or [`AuthError::CorruptConfig`].
    pub fn load_from_dir(directory: &Path) -> Result<Self, AuthError> {
        let path = Self::path_in_dir(directory);
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::new()),
            Err(error) => return Err(AuthError::Io(error)),
        };
        if !metadata.is_file() || metadata.len() > MAX_STATE_FILE_BYTES {
            return Err(AuthError::CorruptConfig("invalid attempt state file"));
        }
        let bytes = fs::read(&path)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| AuthError::CorruptConfig("attempt state is not valid UTF-8"))?;
        serde_json::from_str(text)
            .map_err(|_| AuthError::CorruptConfig("attempt state is not valid JSON"))
    }

    /// Atomically saves the attempt state to `directory/.vault-state.json`.
    ///
    /// # Errors
    ///
    /// Returns I/O, encoding or temporary-file errors.
    pub fn save_to_dir(&self, directory: &Path) -> Result<(), AuthError> {
        let path = Self::path_in_dir(directory);
        let serialized = serde_json::to_vec(self).map_err(|_| AuthError::ConfigEncodingFailed)?;
        if serialized.len() as u64 > MAX_STATE_FILE_BYTES {
            return Err(AuthError::ConfigEncodingFailed);
        }
        atomic_write(&path, &serialized, ".ciphersneaker-state-")
    }
}
