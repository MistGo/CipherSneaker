//! Read-only vault inspection. An encrypted comparison baseline is written
//! only by an explicit user action after a full scan.
use super::transactions as transaction;
use crate::{
    crypto::MasterKey,
    mount::MountError,
    vault_format::{self as vf, VaultError, VaultMetadata},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Seek, Write},
    path::Path,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

const BASELINE: &str = ".ciphersneaker-inventory";

#[derive(Serialize, Deserialize)]
struct Inventory {
    time: u64,
    files: BTreeSet<String>,
    #[serde(default)]
    container_bytes: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Progress {
    pub done: AtomicUsize,
    pub cancel: AtomicBool,
}

#[derive(Default, Serialize)]
pub(crate) struct Statistics {
    pub files: usize,
    pub directories: usize,
    pub original_bytes: u64,
    pub container_bytes: u64,
    pub compression_saved_bytes: u64,
    pub change_since_inventory: Option<i128>,
}

#[derive(Eq, PartialEq, Ord, PartialOrd, zeroize::ZeroizeOnDrop)]
struct Fingerprint([u8; 32]);

pub(crate) struct DuplicateGroup {
    pub size: u64,
    pub names: Vec<Zeroizing<String>>,
}

pub(crate) struct Report {
    pub full: bool,
    pub stats: Statistics,
    pub groups: Vec<DuplicateGroup>,
    pub checked: usize,
    pub good: usize,
    pub expired: usize,
    pub unreadable: usize,
    pub invalid: usize,
    pub duplicates: usize,
    pub missing: usize,
    pub previous: Option<u64>,
    pub issues: Vec<String>,
    inventory: Inventory,
}

pub(crate) fn inventory_key(key: &MasterKey) -> Result<MasterKey, MountError> {
    Ok(MasterKey::from_secret(
        key.derive_subkey(None, b"CipherSneaker/inventory/v1")?,
    ))
}

impl Report {
    // Whitelist only aggregate fields. Never serialize Report, Inventory,
    // paths, free-form diagnostics, or content fingerprints.
    pub fn portable_json(&self, low_space: Option<bool>) -> String {
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": 1,
            "application_version": env!("CARGO_PKG_VERSION"),
            "scan": if self.full { "full" } else { "quick" },
            "containers": self.checked,
            "passed": self.good,
            "expired": self.expired,
            "unreadable": self.unreadable,
            "invalid": self.invalid,
            "path_conflicts": self.duplicates,
            "missing": self.previous.filter(|_| self.unreadable == 0).map(|_| self.missing),
            "duplicate_groups": self.full.then_some(self.groups.len()),
            "low_space": low_space,
            "storage": self.stats,
        }))
        .expect("aggregate JSON is serializable")
    }

    pub fn time(&self) -> u64 {
        self.inventory.time
    }
    pub fn can_save(&self) -> bool {
        self.full
            && self.checked > 0
            && self.good == self.checked
            && self.duplicates == 0
            && self.unreadable == 0
            && self.invalid == 0
    }

    pub fn save(&self, root: &Path, key: &MasterKey) -> Result<(), MountError> {
        if !self.can_save() || transaction::pending(root)? || crate::versions::pending(root)? {
            return Err(MountError::InvalidOptions);
        }
        let plain = Zeroizing::new(serde_json::to_vec(&self.inventory).map_err(io::Error::other)?);
        if plain.len() > 64 * 1024 * 1024 {
            return Err(MountError::InvalidOptions);
        }
        let meta = VaultMetadata::new(
            "inventory.json",
            plain.len() as u64,
            self.time(),
            "application/json",
        )?;
        let bytes = vf::encrypt_bytes(&inventory_key(key)?, &plain, &meta)?;
        vf::write_atomic_file(&root.join(BASELINE), &bytes)?;
        Ok(())
    }

    fn problem(&mut self, name: &str, error: VaultError) {
        if matches!(error, VaultError::Io(_)) {
            self.unreadable += 1;
        } else {
            self.invalid += 1;
        }
        self.issues.push(format!("{name}: {error}"));
    }
}

fn baseline(root: &Path, key: &MasterKey) -> Result<Option<Inventory>, MountError> {
    let path = root.join(BASELINE);
    if !path.try_exists()? {
        return Ok(None);
    }
    let key = inventory_key(key)?;
    if !fs::symlink_metadata(&path)?.is_file()
        || vf::read_metadata_from_file(&key, &path)?.original_size > 64 * 1024 * 1024
    {
        return Err(MountError::InvalidOptions);
    }
    let data = vf::decrypt_file(&key, &path)?;
    Ok(Some(
        serde_json::from_slice(data.plaintext()).map_err(io::Error::other)?,
    ))
}

pub(crate) fn scan(
    root: &Path,
    key: &MasterKey,
    full: bool,
    progress: &Progress,
) -> Result<Report, MountError> {
    let now = vf::unix_timestamp_now()?;
    let mut report = Report {
        full,
        stats: Statistics::default(),
        groups: Vec::new(),
        checked: 0,
        good: 0,
        expired: 0,
        unreadable: 0,
        invalid: 0,
        duplicates: 0,
        missing: 0,
        previous: None,
        issues: Vec::new(),
        inventory: Inventory {
            time: now,
            files: BTreeSet::new(),
            container_bytes: None,
        },
    };
    match crate::versions::scan(root, key) {
        Ok(rows) => {
            if !rows.is_empty() {
                report.invalid += 1;
            }
            for row in rows {
                report
                    .issues
                    .push(format!("Document save • {:?} • {}", row.status, row.path));
            }
        }
        Err(e) => {
            report.invalid += 1;
            report
                .issues
                .push(format!("Cannot inspect save journal: {e}"));
        }
    }
    if transaction::pending(root)? {
        report.invalid += 1;
        report.issues.push(match transaction::plan(root, key) {
            Ok(plan) => format!(
                "Interrupted move of {} entries. Normal unlock will {}.",
                plan.count,
                if plan.complete {
                    "finish cleanup"
                } else {
                    "roll back the incomplete move"
                }
            ),
            Err(error) => format!("Recovery blocked: {error}"),
        });
    }
    let previous = match baseline(root, key) {
        Ok(value) => value,
        Err(e) => {
            report.invalid += 1;
            report.issues.push(format!("Cannot verify inventory: {e}"));
            None
        }
    };
    let mut paths = BTreeMap::new();
    let mut contents = BTreeMap::<(u64, Fingerprint), Vec<Zeroizing<String>>>::new();
    for entry in fs::read_dir(root)? {
        if progress.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("Scan cancelled").into());
        }
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                report.problem("Directory", VaultError::Io(e));
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !vf::has_vault_extension(&entry.path()) {
            if name.starts_with(".ciphersneaker-") && name.ends_with(".tmp") {
                report
                    .issues
                    .push(format!("Temporary file left in place: {name}"));
            }
            continue;
        }
        report.inventory.files.insert(name.clone());
        report.checked += 1;
        progress.done.store(report.checked, Ordering::Relaxed);
        let result = (|| -> Result<(), VaultError> {
            if !entry.file_type()?.is_file() {
                return Err(VaultError::NotRegularFile(entry.path()));
            }
            let mut file = fs::File::open(entry.path())?;
            report.stats.container_bytes = report
                .stats
                .container_bytes
                .saturating_add(file.metadata()?.len());
            let (meta, saved) = vf::inspect_structure(key, &mut file)?;
            if let Some(first) = paths.insert(meta.relative_path_str().to_lowercase(), name.clone())
            {
                report.duplicates += 1;
                report
                    .issues
                    .push(format!("Duplicate virtual path: {first} and {name}"));
            }
            if meta.is_expired(now) {
                report.expired += 1;
                report.issues.push(format!("{name}: expired, body skipped"));
                return Ok(());
            }
            if full {
                file.rewind()?;
                let (verified, digest) = vf::decrypt_stream(key, file, |bytes| {
                    if progress.cancel.load(Ordering::Relaxed) {
                        return Err(io::Error::other("Scan cancelled").into());
                    }
                    io::sink().write_all(bytes)?;
                    Ok(())
                })?;
                if verified != meta {
                    return Err(io::Error::other("Container changed during verification").into());
                }
                if !meta.is_directory {
                    contents
                        .entry((meta.original_size, Fingerprint(digest)))
                        .or_default()
                        .push(Zeroizing::new(meta.relative_path_str().to_owned()));
                }
            }
            if meta.is_directory {
                report.stats.directories += 1;
            } else {
                report.stats.files += 1;
                report.stats.original_bytes = report
                    .stats
                    .original_bytes
                    .saturating_add(meta.original_size);
                report.stats.compression_saved_bytes =
                    report.stats.compression_saved_bytes.saturating_add(saved);
            }
            report.good += 1;
            Ok(())
        })();
        if let Err(e) = result {
            report.problem(&name, e);
        }
    }
    if progress.cancel.load(Ordering::Relaxed) {
        return Err(io::Error::other("Scan cancelled").into());
    }
    for ((size, _), mut names) in contents {
        if names.len() > 1 {
            names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
            report.groups.push(DuplicateGroup { size, names });
        }
    }
    report.groups.reverse();
    report.inventory.container_bytes = Some(report.stats.container_bytes);
    if let Some(previous) = previous {
        if report.unreadable == 0 && report.invalid == 0 {
            report.stats.change_since_inventory = previous
                .container_bytes
                .map(|old| i128::from(report.stats.container_bytes) - i128::from(old));
        }
        report.previous = Some(previous.time);
        if report.unreadable == 0 {
            for name in previous.files.difference(&report.inventory.files) {
                report.missing += 1;
                report
                    .issues
                    .push(format!("Missing since saved inventory: {name}"));
            }
        } else {
            report
                .issues
                .push("Inventory comparison incomplete due to read errors.".into());
        }
    }
    report.inventory.time = vf::unix_timestamp_now()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    #[test]
    fn legacy_inventory_keeps_names_without_inventing_growth() {
        let old: super::Inventory =
            serde_json::from_str(r#"{"time":123,"files":["old.vault"]}"#).unwrap();
        assert!(old.files.contains("old.vault"));
        assert_eq!(old.container_bytes, None);
    }
}
