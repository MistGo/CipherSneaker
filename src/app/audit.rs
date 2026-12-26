//! Local, encrypted, bounded audit history of actions performed while the
//! vault is unlocked. The log is not a tamper-evident record: a process with
//! the unlocked master key can rewrite or delete it.

use super::*;
use crate::vault_format::{encrypt_bytes, write_atomic_file};
use eframe::egui::{self, Align, Layout, RichText};
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use zeroize::Zeroize;

/// Encrypted audit history stored beside the vault containers.
pub(crate) const AUDIT_FILE: &str = ".ciphersneaker-audit-log";
/// Number of most recent entries kept.
pub(crate) const MAX_AUDIT_ENTRIES: usize = 500;
const MAX_AUDIT_FILE_BYTES: u64 = 4 * 1024 * 1024;
const AUDIT_KEY_LABEL: &[u8] = b"CipherSneaker/audit-log/v1";

/// Broad class of an audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditCategory {
    Session,
    Operation,
    Security,
    Setting,
}

impl AuditCategory {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Session => "SESSION",
            Self::Operation => "OPERATION",
            Self::Security => "SECURITY",
            Self::Setting => "SETTING",
        }
    }
}

/// One activity record. Messages are written only by explicit call sites and
/// must not contain passwords, recovery codes, key material or file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuditEntry {
    /// Unix seconds when the action was recorded.
    pub(crate) time: u64,
    /// Broad action class.
    pub(crate) category: AuditCategory,
    /// Short human-readable description.
    pub(crate) message: String,
}

#[derive(Serialize)]
struct AuditArchiveRef<'a> {
    version: u8,
    entries: &'a [AuditEntry],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditArchive {
    version: u8,
    entries: Vec<AuditEntry>,
}

/// In-memory view of the encrypted audit history while the vault is unlocked.
#[derive(Default)]
pub(crate) struct AuditState {
    entries: Vec<AuditEntry>,
    pub(crate) open: bool,
    confirm_clear: bool,
    /// A damaged log is not overwritten automatically; the user must reset it.
    blocked: bool,
    pub(crate) warning: Option<String>,
    loading: bool,
    pending: Vec<(AuditCategory, String)>,
}

impl Drop for AuditState {
    fn drop(&mut self) {
        self.clear_memory();
    }
}

impl AuditState {
    pub(crate) fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    fn clear_memory(&mut self) {
        for entry in &mut self.entries {
            entry.message.zeroize();
        }
        self.entries.clear();
        for (_, message) in &mut self.pending {
            message.zeroize();
        }
        self.pending.clear();
        self.confirm_clear = false;
    }

    fn append(&mut self, category: AuditCategory, message: String) -> Option<Vec<AuditEntry>> {
        if self.blocked || self.loading {
            return None;
        }
        let time = unix_timestamp_now().unwrap_or(0);
        self.entries.push(AuditEntry {
            time,
            category,
            message,
        });
        if self.entries.len() > MAX_AUDIT_ENTRIES {
            let excess = self.entries.len() - MAX_AUDIT_ENTRIES;
            for mut entry in self.entries.drain(..excess) {
                entry.message.zeroize();
            }
        }
        Some(self.entries.clone())
    }

    fn queue_pending(&mut self, category: AuditCategory, message: String) {
        self.pending.push((category, message));
        if self.pending.len() > MAX_AUDIT_ENTRIES {
            let excess = self.pending.len() - MAX_AUDIT_ENTRIES;
            for (_, mut message) in self.pending.drain(..excess) {
                message.zeroize();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn load(&mut self, vault_dir: &Path, master: &MasterKey) {
        self.clear_memory();
        match read_audit_entries(vault_dir, master) {
            Ok(entries) => {
                self.entries = entries;
                self.blocked = false;
                self.warning = None;
            }
            Err(error) => {
                self.blocked = true;
                self.warning = Some(format!(
                    "Audit log could not be loaded: {error}. It will not be overwritten automatically; you can reset it from the Audit log panel."
                ));
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn record(
        &mut self,
        vault_dir: &Path,
        master: &MasterKey,
        category: AuditCategory,
        message: String,
    ) {
        if self.blocked {
            return;
        }
        let time = unix_timestamp_now().unwrap_or(0);
        self.entries.push(AuditEntry {
            time,
            category,
            message,
        });
        if self.entries.len() > MAX_AUDIT_ENTRIES {
            let excess = self.entries.len() - MAX_AUDIT_ENTRIES;
            for mut entry in self.entries.drain(..excess) {
                entry.message.zeroize();
            }
        }
        match write_audit_entries(vault_dir, master, &self.entries) {
            Ok(()) => self.warning = None,
            Err(error) => {
                self.warning = Some(format!(
                    "Audit log could not be saved: {error}. Recent entries remain in memory until lock and may be lost."
                ));
            }
        }
    }

    pub(crate) fn clear_after_lock(&mut self) {
        self.clear_memory();
        self.confirm_clear = false;
        self.loading = false;
    }
}

fn audit_key(master: &MasterKey) -> Result<MasterKey, String> {
    master
        .derive_subkey(None, AUDIT_KEY_LABEL)
        .map(MasterKey::from_secret)
        .map_err(|error| error.to_string())
}

fn read_audit_entries(vault_dir: &Path, master: &MasterKey) -> Result<Vec<AuditEntry>, String> {
    let path = vault_dir.join(AUDIT_FILE);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_AUDIT_FILE_BYTES {
        return Err("the audit file is not a small regular file".to_owned());
    }
    let key = audit_key(master)?;
    let header = read_metadata_from_file(&key, &path).map_err(|error| error.to_string())?;
    if header.original_size > MAX_AUDIT_FILE_BYTES {
        return Err("the encrypted audit payload is too large".to_owned());
    }
    let decoded = decrypt_file(&key, &path).map_err(|error| error.to_string())?;
    let archive: AuditArchive = serde_json::from_slice(decoded.plaintext())
        .map_err(|error| format!("invalid audit archive: {error}"))?;
    if archive.version != 1 || archive.entries.len() > MAX_AUDIT_ENTRIES {
        return Err("unsupported or oversized audit archive".to_owned());
    }
    for entry in &archive.entries {
        if entry.message.len() > 1024 || entry.message.chars().any(char::is_control) {
            return Err("invalid audit entry text".to_owned());
        }
    }
    Ok(archive.entries)
}

fn write_audit_entries(
    vault_dir: &Path,
    master: &MasterKey,
    entries: &[AuditEntry],
) -> Result<(), String> {
    let key = audit_key(master)?;
    let archive = AuditArchiveRef {
        version: 1,
        entries,
    };
    let json = Zeroizing::new(serde_json::to_vec(&archive).map_err(|error| error.to_string())?);
    if u64::try_from(json.len()).map_or(true, |length| length > MAX_AUDIT_FILE_BYTES) {
        return Err("audit archive is too large".to_owned());
    }
    let metadata = VaultMetadata::new(
        "audit-log.json",
        json.len() as u64,
        unix_timestamp_now().map_err(|error| error.to_string())?,
        "application/json",
    )
    .map_err(|error| error.to_string())?;
    let encoded = encrypt_bytes(&key, &json, &metadata).map_err(|error| error.to_string())?;
    write_atomic_file(&vault_dir.join(AUDIT_FILE), &encoded).map_err(|error| error.to_string())
}

impl CipherSneakerApp {
    pub(crate) fn audit_load_after_unlock(&mut self) {
        if !self.vault_dir.is_dir() {
            return;
        }
        let Some(key) = self.master_key.as_ref().map(Arc::clone) else {
            return;
        };
        let directory = self.vault_dir.clone();
        self.audit.loading = true;
        self.begin_job("Loading audit log", 0, move |progress| {
            progress.check()?;
            let result = read_audit_entries(&directory, &key);
            Ok(jobs::Output::Apply(Box::new(move |app| {
                app.audit.loading = false;
                match result {
                    Ok(entries) => {
                        app.audit.entries = entries;
                        app.audit.blocked = false;
                        app.audit.warning = None;
                    }
                    Err(error) => {
                        app.audit.blocked = true;
                        app.audit.warning = Some(format!(
                            "Audit log could not be loaded: {error}. It will not be overwritten automatically; you can reset it from the Audit log panel."
                        ));
                    }
                }
                let pending = std::mem::take(&mut app.audit.pending);
                for (category, message) in pending {
                    app.audit_record(category, message);
                }
            })))
        });
    }

    pub(crate) fn audit_record(&mut self, category: AuditCategory, message: impl Into<String>) {
        if !self.vault_dir.is_dir() {
            return;
        }
        let Some(key) = self.master_key.as_ref().map(Arc::clone) else {
            return;
        };
        let message = message.into();
        if self.audit.loading {
            self.audit.queue_pending(category, message);
            return;
        }
        let Some(entries) = self.audit.append(category, message) else {
            return;
        };
        let directory = self.vault_dir.clone();
        self.begin_job("Saving audit log", 0, move |progress| {
            progress.check()?;
            let result = write_audit_entries(&directory, &key, &entries);
            Ok(jobs::Output::Apply(Box::new(move |app| match result {
                Ok(()) => app.audit.warning = None,
                Err(error) => {
                    app.audit.warning = Some(format!(
                        "Audit log could not be saved: {error}. Recent entries remain in memory until lock and may be lost."
                    ));
                }
            })))
        });
    }

    pub(crate) fn audit_before_lock(&mut self, reason: Option<&str>) {
        let Some(key) = self.master_key.as_ref().map(Arc::clone) else {
            return;
        };
        let message = format!(
            "Vault locked: {}",
            reason.unwrap_or("manual lock or window close")
        );
        // Any active loading job has already been joined by `lock_now`.
        // Publish the final marker from the in-memory entries that remain.
        self.audit.loading = false;
        if let Some(entries) = self.audit.append(AuditCategory::Session, message) {
            // Locking immediately wipes the master key and joins all workers.
            // Flush this final marker at the security boundary so it cannot be
            // lost with a queued background write.
            if let Err(error) = write_audit_entries(&self.vault_dir, &key, &entries) {
                self.audit.warning = Some(format!(
                    "Audit log could not be saved: {error}. Recent entries remain in memory until lock and may be lost."
                ));
            } else {
                self.audit.warning = None;
            }
        }
        self.audit.clear_after_lock();
    }

    pub(crate) fn audit_panel(&mut self, ui: &mut egui::Ui) {
        let mut close = false;
        let mut ask_clear = false;
        let mut confirm_clear = false;
        let mut cancel_clear = false;
        let mut reset_damaged = false;

        ui.horizontal(|ui| {
            ui.heading("Audit log");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Close audit log").clicked() {
                    close = true;
                }
            });
        });
        ui.label(
            "Encrypted local history of selected actions in this vault folder. It records successful unlocks, locks, background operations, document saves, setting changes and directed screenshot alarms. It never records keystrokes, passwords, recovery codes, key material, clipboard content or file contents; background screenshots observed by the guardian are not logged.",
        );
        ui.label("The history is capped at 500 newest entries. It is replaced atomically, is not included in backups, and any process that can unlock your vault can also alter or delete it. Treat it as a journal for yourself, not as tamper-proof evidence.");
        ui.separator();
        if let Some(warning) = &self.audit.warning {
            ui.colored_label(crate::ui::warning_color(ui), warning);
        }
        if self.audit.blocked {
            ui.colored_label(
                crate::ui::warning_color(ui),
                "The damaged audit log is preserved until you explicitly reset it.",
            );
            if ui.button("Reset damaged audit log").clicked() {
                reset_damaged = true;
            }
        } else if self.audit.confirm_clear {
            ui.colored_label(
                crate::ui::error_color(ui),
                "Erase all previous audit entries? A single 'cleared' marker will remain. This cannot be undone.",
            );
            ui.horizontal(|ui| {
                if ui.button("Erase audit log").clicked() {
                    confirm_clear = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel_clear = true;
                }
            });
        } else if ui.button("Clear audit log...").clicked() {
            ask_clear = true;
        }

        ui.separator();
        if self.audit.entries.is_empty() {
            ui.label("The audit log is empty.");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("audit-log-list")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for entry in self.audit.entries.iter().rev() {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format_timestamp(entry.time))
                                    .monospace()
                                    .color(ui.visuals().weak_text_color()),
                            );
                            ui.label(
                                RichText::new(format!("[{}]", entry.category.label()))
                                    .strong()
                                    .color(crate::ui::info_color(ui)),
                            );
                            ui.label(&entry.message);
                        });
                    }
                });
        }

        if ask_clear {
            self.audit.confirm_clear = true;
        }
        if cancel_clear {
            self.audit.confirm_clear = false;
        }
        if confirm_clear {
            self.audit.clear_memory();
            self.audit.warning = None;
            self.audit_record(
                AuditCategory::Session,
                "Audit log cleared by the user.".to_owned(),
            );
        }
        if reset_damaged {
            let path = self.vault_dir.join(AUDIT_FILE);
            self.begin_job("Resetting audit log", 0, move |progress| {
                progress.check()?;
                let result = match fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.to_string()),
                };
                Ok(jobs::Output::Apply(Box::new(move |app| match result {
                    Ok(()) => {
                        app.audit.blocked = false;
                        app.audit.clear_memory();
                        app.audit.warning = None;
                        app.audit_record(
                            AuditCategory::Security,
                            "Damaged audit log was reset by the user.".to_owned(),
                        );
                    }
                    Err(error) => {
                        app.audit.warning = Some(format!("Audit log could not be reset: {error}"));
                    }
                })))
            });
        }
        if close {
            self.audit.open = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Directory(PathBuf);
    impl Directory {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "ciphersneaker-audit-{label}-{}-{}",
                std::process::id(),
                unix_timestamp_now().unwrap_or(0)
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
    fn audit_log_roundtrips_encrypted_and_is_bounded() {
        let directory = Directory::new("roundtrip");
        let key = MasterKey::from_bytes([0x7a; 32]);
        let wrong = MasterKey::from_bytes([0x7b; 32]);
        let mut state = AuditState::default();
        state.load(&directory.0, &key);
        assert!(state.entries().is_empty());
        assert!(state.warning.is_none());
        state.record(
            &directory.0,
            &key,
            AuditCategory::Session,
            "Vault unlocked".to_owned(),
        );
        state.record(
            &directory.0,
            &key,
            AuditCategory::Operation,
            "Started: Importing files".to_owned(),
        );
        let raw = fs::read(directory.0.join(AUDIT_FILE)).unwrap();
        let marker = b"Vault unlocked";
        assert!(!raw.windows(marker.len()).any(|window| window == marker));
        assert_eq!(&raw[..8], &crate::vault_format::MAGIC);
        let mut loaded = AuditState::default();
        loaded.load(&directory.0, &key);
        assert_eq!(loaded.entries().len(), 2);
        assert_eq!(loaded.entries()[1].message, "Started: Importing files");
        let mut wrong_state = AuditState::default();
        wrong_state.load(&directory.0, &wrong);
        assert!(wrong_state.warning.is_some());
        assert!(wrong_state.entries().is_empty());

        for index in 0..(MAX_AUDIT_ENTRIES + 7) {
            state.record(
                &directory.0,
                &key,
                AuditCategory::Operation,
                format!("event {index}"),
            );
        }
        assert_eq!(state.entries().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(
            state.entries().last().unwrap().message,
            format!("event {}", MAX_AUDIT_ENTRIES + 6)
        );
        let mut reloaded = AuditState::default();
        reloaded.load(&directory.0, &key);
        assert_eq!(reloaded.entries().len(), MAX_AUDIT_ENTRIES);
    }
}
