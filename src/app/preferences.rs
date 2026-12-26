//! Non-secret desktop preferences persisted beside the vault.
//!
//! The file contains only the auto-close choice and the cipher suite for new
//! files. Damage or an unknown value falls back to the secure default instead
//! of disabling a protection.

use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::vault_format::CipherSuite;

/// File holding non-secret application preferences.
pub const PREFERENCES_FILE: &str = ".ciphersneaker-preferences.json";

/// Maximum accepted size of the plaintext preferences file.
const MAX_PREFERENCES_BYTES: u64 = 64 * 1024;

/// Idle time after which CipherSneaker fully exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutoCloseDelay {
    /// Exit after one minute without keyboard or mouse input.
    OneMinute,
    /// Exit after five minutes without input.
    FiveMinutes,
    /// Exit after fifteen minutes without input.
    FifteenMinutes,
    /// Exit after thirty minutes without input (default).
    #[default]
    ThirtyMinutes,
    /// Exit after one hour without input.
    OneHour,
    /// Keep the application open on its lock screen.
    Never,
}

/// Theme preference stored in the plaintext app preferences file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeChoice {
    /// Follow the Windows app theme and react to live system theme changes.
    #[default]
    System,
    /// Always use light visuals.
    Light,
    /// Always use dark visuals.
    Dark,
}

impl ThemeChoice {
    pub(crate) const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::System => "Follow Windows",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

impl AutoCloseDelay {
    /// Choices shown in the interface, in increasing order of delay.
    pub const ALL: [Self; 6] = [
        Self::OneMinute,
        Self::FiveMinutes,
        Self::FifteenMinutes,
        Self::ThirtyMinutes,
        Self::OneHour,
        Self::Never,
    ];

    /// Human-readable label for the current choice.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::OneMinute => "1 minute",
            Self::FiveMinutes => "5 minutes",
            Self::FifteenMinutes => "15 minutes",
            Self::ThirtyMinutes => "30 minutes",
            Self::OneHour => "1 hour",
            Self::Never => "Off",
        }
    }

    /// Idle duration that triggers a full exit, or `None` when disabled.
    #[must_use]
    pub fn duration(self) -> Option<Duration> {
        match self {
            Self::OneMinute => Some(Duration::from_secs(60)),
            Self::FiveMinutes => Some(Duration::from_secs(5 * 60)),
            Self::FifteenMinutes => Some(Duration::from_secs(15 * 60)),
            Self::ThirtyMinutes => Some(Duration::from_secs(30 * 60)),
            Self::OneHour => Some(Duration::from_secs(60 * 60)),
            Self::Never => None,
        }
    }
}

/// Non-secret preferences loaded from the vault folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    /// Idle timeout for the full application exit.
    pub auto_close: AutoCloseDelay,
    /// AEAD suite selected for newly created containers; existing files remain
    /// readable regardless of this preference.
    pub new_file_suite: CipherSuite,
    /// Window/control theme. `System` follows Windows and updates live.
    pub theme: ThemeChoice,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            auto_close: AutoCloseDelay::ThirtyMinutes,
            new_file_suite: CipherSuite::XChaCha20Poly1305,
            theme: ThemeChoice::System,
        }
    }
}

/// Loads preferences, falling back to the default on a missing or invalid file.
#[must_use]
pub fn load(directory: &Path) -> (Preferences, Option<String>) {
    let path = directory.join(PREFERENCES_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (Preferences::default(), None);
        }
        Err(error) => {
            return (
                Preferences::default(),
                Some(format!(
                    "Could not read app preferences ({}). Auto-close uses {} and new files use the default cipher: {error}",
                    path.display(),
                    Preferences::default().auto_close.label()
                )),
            );
        }
    };
    if u64::try_from(bytes.len()).is_ok_and(|length| length > MAX_PREFERENCES_BYTES) {
        return (
            Preferences::default(),
            Some(format!(
                "App preferences are larger than {} bytes. Auto-close uses the {} default.",
                MAX_PREFERENCES_BYTES,
                Preferences::default().auto_close.label()
            )),
        );
    }
    match serde_json::from_slice(&bytes) {
        Ok(preferences) => (preferences, None),
        Err(error) => (
            Preferences::default(),
            Some(format!(
                "App preferences are invalid; auto-close uses {} and new files use the default cipher. {error}",
                Preferences::default().auto_close.label()
            )),
        ),
    }
}

/// Saves the non-secret preferences in the vault folder.
///
/// # Errors
///
/// Returns a message when serialization or the file write fails.
pub fn save(directory: &Path, preferences: &Preferences) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(preferences).map_err(|error| error.to_string())?;
    fs::write(directory.join(PREFERENCES_FILE), bytes).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Directory(std::path::PathBuf);

    impl Directory {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "ciphersneaker-preferences-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn missing_preferences_use_the_thirty_minute_default() {
        let directory = Directory::new("missing");
        let (loaded, warning) = load(&directory.0);
        assert_eq!(loaded, Preferences::default());
        assert_eq!(loaded.auto_close, AutoCloseDelay::ThirtyMinutes);
        assert_eq!(loaded.new_file_suite, CipherSuite::XChaCha20Poly1305);
        assert_eq!(loaded.theme, ThemeChoice::System);
        assert!(warning.is_none());
    }

    #[test]
    fn every_auto_close_choice_roundtrips() {
        let directory = Directory::new("roundtrip");
        for choice in AutoCloseDelay::ALL {
            let preferences = Preferences {
                auto_close: choice,
                ..Preferences::default()
            };
            save(&directory.0, &preferences).unwrap();
            let (loaded, warning) = load(&directory.0);
            assert_eq!(loaded, preferences);
            assert!(warning.is_none());
        }
        assert_eq!(AutoCloseDelay::Never.duration(), None);
        assert_eq!(
            AutoCloseDelay::OneMinute.duration(),
            Some(Duration::from_secs(60))
        );
    }

    #[test]
    fn both_cipher_choices_roundtrip_and_old_preferences_keep_the_default() {
        let directory = Directory::new("suite-roundtrip");
        for choice in [
            CipherSuite::XChaCha20Poly1305,
            CipherSuite::Aes256Gcm,
            CipherSuite::KuznyechikMgm,
        ] {
            let preferences = Preferences {
                new_file_suite: choice,
                ..Preferences::default()
            };
            save(&directory.0, &preferences).unwrap();
            let (loaded, warning) = load(&directory.0);
            assert_eq!(loaded, preferences);
            assert!(warning.is_none());
        }

        fs::write(
            directory.0.join(PREFERENCES_FILE),
            br#"{"auto_close":"one_minute"}"#,
        )
        .unwrap();
        let (loaded, warning) = load(&directory.0);
        assert_eq!(loaded.auto_close, AutoCloseDelay::OneMinute);
        assert_eq!(loaded.new_file_suite, CipherSuite::XChaCha20Poly1305);
        assert_eq!(loaded.theme, ThemeChoice::System);
        assert!(warning.is_none());
    }

    #[test]
    fn every_theme_choice_roundtrips() {
        let directory = Directory::new("theme-roundtrip");
        for theme in ThemeChoice::ALL {
            let preferences = Preferences {
                theme,
                ..Preferences::default()
            };
            save(&directory.0, &preferences).unwrap();
            let (loaded, warning) = load(&directory.0);
            assert_eq!(loaded, preferences);
            assert!(warning.is_none());
        }
    }

    #[test]
    fn invalid_or_oversized_preferences_fall_back_to_auto_close() {
        let directory = Directory::new("invalid");
        let path = directory.0.join(PREFERENCES_FILE);
        fs::write(&path, b"{\"auto_close\":\"forever\"}").unwrap();
        let (loaded, warning) = load(&directory.0);
        assert_eq!(loaded, Preferences::default());
        assert!(warning.unwrap().contains("invalid"));

        fs::write(&path, vec![b' '; (MAX_PREFERENCES_BYTES + 1) as usize]).unwrap();
        let (loaded, warning) = load(&directory.0);
        assert_eq!(loaded, Preferences::default());
        assert!(warning.unwrap().contains("larger"));
    }
}
