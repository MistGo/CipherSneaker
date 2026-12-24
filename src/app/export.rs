use std::io;
use std::sync::atomic::Ordering;

use super::jobs::stream;
use super::*;
use crate::storage::{CleanupRecord, Progress, TrackedTemp};

impl CipherSneakerApp {
    /// Requests an export. The destination picker opens only after the user
    /// confirms the plaintext warning.
    pub fn export_entry(&mut self, index: usize) {
        if self.entries.get(index).is_some() {
            self.pending_export = Some(index);
        }
    }

    /// Shows the explicit warning that exported data is outside the vault.
    pub(crate) fn export_confirmation(&mut self, ui: &mut egui::Ui, index: usize) {
        let Some(entry) = self.entries.get(index) else {
            self.pending_export = None;
            return;
        };
        let name = entry.metadata.original_name.clone();
        let is_directory = entry.metadata.is_directory;
        ui.heading("Export an unencrypted copy?");
        ui.label(
            egui::RichText::new(
                "Export writes plaintext outside the vault. CipherSneaker cannot encrypt it afterwards, protect it from screenshots or other programs, or delete copies kept by the destination, backups or file history.",
            )
            .strong(),
        );
        ui.add_space(6.0);
        ui.label(format!(
            "Selected {}: {name}",
            if is_directory { "folder" } else { "file" }
        ));
        ui.label(
            "A temporary plaintext staging file is created next to the destination and removed after success, cancellation or a normal exit. Windows can leave that staging file behind after a crash until a later cleanup.",
        );
        ui.add_space(8.0);
        let mut confirm = false;
        let mut cancel = false;
        ui.horizontal(|ui| {
            if ui
                .button(egui::RichText::new("Choose destination and export plaintext").strong())
                .clicked()
            {
                confirm = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
        if cancel {
            self.pending_export = None;
        } else if confirm {
            self.pending_export = None;
            self.export_entry_confirmed(index);
        }
    }

    /// Stream one verified file or a complete tree to a new destination.
    fn export_entry_confirmed(&mut self, index: usize) {
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        let Some(key) = self.master_key.clone() else {
            return;
        };
        if entry.metadata.is_directory {
            let Some(parent) = rfd::FileDialog::new().pick_folder() else {
                return;
            };
            let root = entry.metadata.relative_path_str().to_owned();
            let prefix = format!("{root}/");
            let entries: Vec<_> = self
                .entries
                .iter()
                .filter(|e| {
                    let path = e.metadata.relative_path_str();
                    path == root || path.starts_with(&prefix)
                })
                .cloned()
                .collect();
            let total = entries
                .iter()
                .fold(0u64, |sum, e| sum.saturating_add(e.metadata.original_size));
            self.audit_record(
                audit::AuditCategory::Operation,
                format!(
                    "Export started: folder {} ({} entries).",
                    entry.metadata.relative_path_str(),
                    entries.len()
                ),
            );
            self.begin_job("Exporting folder", total, move |progress| {
                let stats = export_directory_entries(&key, &entries, &root, &parent, progress)?;
                Ok(jobs::Output::Message(format!(
                    "Exported {} files and {} folders. Skipped {} expired entries.",
                    stats.files, stats.directories, stats.skipped_expired
                )))
            });
        } else {
            let Some(target) = rfd::FileDialog::new()
                .set_file_name(&entry.metadata.original_name)
                .save_file()
            else {
                return;
            };
            self.audit_record(
                audit::AuditCategory::Operation,
                format!(
                    "Export started: file {}.",
                    entry.metadata.relative_path_str()
                ),
            );
            self.begin_job(
                "Exporting file",
                entry.metadata.original_size,
                move |progress| {
                    export_file(&key, &entry, &target, progress)?;
                    Ok(jobs::Output::Message(format!(
                        "Exported verified file to {}",
                        target.display()
                    )))
                },
            );
        }
    }
}

#[derive(Default)]
pub(super) struct ExportStats {
    pub files: usize,
    pub directories: usize,
    pub skipped_expired: usize,
}

fn check_space(parent: &Path, bytes: u64) -> Result<(), String> {
    let available = crate::storage::Space::query(parent)
        .map_err(|e| format!("Cannot check destination space: {e}"))?
        .available;
    if available < bytes {
        return Err(format!(
            "Insufficient space. Need {}, available {}.",
            format_size(bytes),
            format_size(available)
        ));
    }
    Ok(())
}

fn check_expiry(entry: &VaultEntry) -> Result<(), String> {
    if entry
        .metadata
        .is_expired(unix_timestamp_now().map_err(|e| e.to_string())?)
    {
        return Err("Entry expired during export.".into());
    }
    Ok(())
}

pub(super) fn export_file(
    key: &MasterKey,
    entry: &VaultEntry,
    target: &Path,
    progress: &Progress,
) -> Result<(), String> {
    progress.check()?;
    let parent = target.parent().ok_or("Missing destination folder")?;
    check_space(parent, entry.metadata.original_size)?;
    if target.try_exists().map_err(|e| e.to_string())?
        && target.canonicalize().map_err(|e| e.to_string())?
            == entry.disk_path.canonicalize().map_err(|e| e.to_string())?
    {
        return Err("Cannot overwrite the source container.".into());
    }
    let path = export_temp_path(parent, "file")?;
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) => return Err(error.to_string()),
    };
    if let Err(error) = progress.track_temp(&path) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    let result = (|| {
        stream(key, entry, &mut file, progress)?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        check_expiry(entry)?;
        progress.check()?;
        fs::rename(&path, target).map_err(|e| e.to_string())
    })();
    if let Err(error) = result {
        if let Err(cleanup) = fs::remove_file(&path) {
            progress.cleanup_failed.store(true, Ordering::Release);
            return Err(format!(
                "{error}. Temporary plaintext remains at {} ({cleanup})",
                path.display()
            ));
        }
        progress.untrack_temp(&path);
        return Err(error);
    }
    progress.untrack_temp(&path);
    Ok(())
}

fn export_temp_path(parent: &Path, kind: &str) -> Result<PathBuf, String> {
    let mut random = [0u8; 16];
    crypto::fill_random(&mut random).map_err(|error| error.to_string())?;
    Ok(parent.join(format!(
        ".ciphersneaker-export-{kind}-{:032x}.tmp",
        u128::from_le_bytes(random)
    )))
}

pub(super) fn export_directory_entries(
    key: &MasterKey,
    entries: &[VaultEntry],
    root: &str,
    parent: &Path,
    progress: &Progress,
) -> Result<ExportStats, String> {
    progress.check()?;
    let now = unix_timestamp_now().map_err(|e| e.to_string())?;
    let root = Path::new(root);
    let expired: Vec<_> = entries
        .iter()
        .filter(|e| e.metadata.is_directory && e.metadata.is_expired(now))
        .map(|e| Path::new(e.metadata.relative_path_str()))
        .collect();
    let mut stats = ExportStats::default();
    let mut selected = Vec::new();
    let mut total = 0u64;
    for entry in entries {
        let path = Path::new(entry.metadata.relative_path_str());
        let Ok(suffix) = path.strip_prefix(root) else {
            continue;
        };
        if entry.metadata.is_expired(now) || expired.iter().any(|e| path.starts_with(e)) {
            stats.skipped_expired += 1;
            continue;
        }
        total = total
            .checked_add(entry.metadata.original_size)
            .ok_or("Export too large")?;
        selected.push((entry, suffix));
    }
    if !selected
        .iter()
        .any(|(e, s)| s.as_os_str().is_empty() && e.metadata.is_directory)
    {
        return Err("Directory missing or expired.".into());
    }
    check_space(parent, total)?;
    // Stage from the first missing path component. This also keeps missing
    // ancestors out of the destination if a nested export fails.
    let mut target = parent.to_path_buf();
    let mut remaining = root.components();
    loop {
        let Some(std::path::Component::Normal(component)) = remaining.next() else {
            return Err("Destination folder already exists. Choose another location.".into());
        };
        target.push(component);
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Ok(meta) if verified::plain_directory(&meta) => {}
            Ok(_) => return Err("Destination contains a file or reparse point.".into()),
            Err(e) => return Err(e.to_string()),
        }
    }
    let stage_parent = target.parent().ok_or("Missing destination parent")?;
    let stage = export_temp_path(stage_parent, "tree")?;
    if let Err(error) = fs::create_dir(&stage) {
        return Err(error.to_string());
    }
    if let Err(error) = progress.track_temp(&stage) {
        let _ = fs::remove_dir(&stage);
        return Err(error);
    }
    let staged_root = stage.join(remaining.as_path());
    let result = (|| {
        for (entry, suffix) in &selected {
            progress.check()?;
            let path = staged_root.join(suffix);
            if entry.metadata.is_directory {
                stream(key, entry, &mut io::sink(), progress)?;
                fs::create_dir_all(&path).map_err(|e| e.to_string())?;
                stats.directories += 1;
            } else {
                fs::create_dir_all(path.parent().ok_or("Missing parent")?)
                    .map_err(|e| e.to_string())?;
                let mut file = fs::File::create_new(&path).map_err(|e| e.to_string())?;
                stream(key, entry, &mut file, progress)?;
                file.sync_all().map_err(|e| e.to_string())?;
                stats.files += 1;
            }
        }
        for (entry, _) in &selected {
            check_expiry(entry)?;
        }
        progress.check()?;
        fs::rename(&stage, &target).map_err(|e| e.to_string())
    })();
    if let Err(error) = result {
        if let Err(cleanup) = fs::remove_dir_all(&stage) {
            progress.cleanup_failed.store(true, Ordering::Release);
            return Err(format!(
                "{error}. Temporary plaintext remains at {} ({cleanup})",
                stage.display()
            ));
        }
        progress.untrack_temp(&stage);
        return Err(error);
    }
    progress.untrack_temp(&stage);
    Ok(stats)
}

const CLEANUP_PREFIX: &str = ".ciphersneaker-cleanup-";
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
const MAX_JOURNAL_ENTRIES: usize = 4096;

enum JournalContents {
    Current(CleanupRecord),
    Legacy(Vec<PathBuf>, Option<u32>),
}

fn parse_journal_name(name: &str) -> Option<(bool, Option<u32>)> {
    let rest = name.strip_prefix(CLEANUP_PREFIX)?;
    let (stem, legacy_plaintext) = if let Some(stem) = rest.strip_suffix(".dat") {
        (stem, false)
    } else {
        (rest.strip_suffix(".json")?, true)
    };
    let pid = stem.split('-').next()?.parse::<u32>().ok();
    Some((legacy_plaintext, pid))
}

fn decode_journal(
    payload: &[u8],
    legacy_plaintext: bool,
    file_pid: Option<u32>,
) -> Result<JournalContents, String> {
    if let Ok(decrypted) = win_security::dpapi_unprotect_bytes(payload) {
        if let Ok(record) = serde_json::from_slice::<CleanupRecord>(&decrypted) {
            if record.version != 1 || record.paths.len() > MAX_JOURNAL_ENTRIES {
                return Err("unsupported cleanup journal version or entry count".into());
            }
            return Ok(JournalContents::Current(record));
        }
        if let Ok(paths) = serde_json::from_slice::<Vec<PathBuf>>(&decrypted) {
            if paths.len() > MAX_JOURNAL_ENTRIES {
                return Err("cleanup journal has too many entries".into());
            }
            return Ok(JournalContents::Legacy(paths, file_pid));
        }
        return Err("decrypted cleanup journal is malformed".into());
    }
    // Earlier builds wrote plaintext JSON journals with the .json suffix. A
    // .dat file is never accepted as plaintext, so a forged file cannot turn
    // the startup cleaner into a delete-any-prefixed-path primitive.
    if legacy_plaintext {
        let paths: Vec<PathBuf> = serde_json::from_slice(payload)
            .map_err(|error| format!("legacy cleanup journal is malformed: {error}"))?;
        if paths.len() <= MAX_JOURNAL_ENTRIES {
            return Ok(JournalContents::Legacy(paths, file_pid));
        }
    }
    Err("cleanup journal could not be decrypted for this Windows user".into())
}

/// Removes plaintext export staging recorded by a process that is no longer
/// running. New journals live under the per-user pending-cleanup directory and
/// carry the owner's creation time and each staging object's file identity.
#[must_use]
pub(crate) fn cleanup_stale_export_staging(journal_dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let entries = match fs::read_dir(journal_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            return vec![format!(
                "Could not inspect leftover export staging files: {error}"
            )];
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                warnings.push(format!("Could not read a cleanup directory entry: {error}"));
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((legacy_plaintext, file_pid)) = parse_journal_name(&name) else {
            continue;
        };
        let journal = entry.path();
        let metadata = match fs::symlink_metadata(&journal) {
            Ok(metadata)
                if metadata.is_file()
                    && metadata.file_type().is_symlink().eq(&false)
                    && metadata.len() <= MAX_JOURNAL_BYTES =>
            {
                metadata
            }
            Ok(metadata) if metadata.len() > MAX_JOURNAL_BYTES => {
                warnings.push("An oversized cleanup journal was left in place.".into());
                continue;
            }
            Ok(_) => continue,
            Err(error) => {
                warnings.push(format!("Could not inspect an old cleanup journal: {error}"));
                continue;
            }
        };
        let _ = metadata.file_type();
        let payload = match fs::read(&journal) {
            Ok(payload) => payload,
            Err(error) => {
                warnings.push(format!(
                    "Could not read an old cleanup journal for export staging files: {error}"
                ));
                continue;
            }
        };
        let parsed = match decode_journal(&payload, legacy_plaintext, file_pid) {
            Ok(parsed) => parsed,
            Err(error) => {
                warnings.push(format!(
                    "An export cleanup journal was left in place: {error}"
                ));
                continue;
            }
        };
        let (pid, started, tracked) = match parsed {
            JournalContents::Current(record) => (record.pid, record.process_started, record.paths),
            JournalContents::Legacy(paths, pid) => (
                pid.unwrap_or(0),
                None,
                paths
                    .into_iter()
                    .map(|path| TrackedTemp {
                        path,
                        identity: None,
                    })
                    .collect(),
            ),
        };
        match process_status(pid, started) {
            Ok(true) => continue,
            Err(error) => {
                warnings.push(format!(
                    "Could not determine whether an export cleanup journal is still owned by a live process; left in place: {error}"
                ));
                continue;
            }
            Ok(false) => {}
        }
        let mut failed = false;
        for tracked in tracked {
            match remove_tracked_staging(&tracked) {
                Ok(()) => {}
                Err(error) => {
                    failed = true;
                    warnings.push(error);
                }
            }
        }
        if !failed {
            if let Err(error) = fs::remove_file(&journal) {
                if error.kind() != io::ErrorKind::NotFound {
                    warnings.push(format!(
                        "Could not remove an old export cleanup journal: {error}"
                    ));
                }
            }
        }
    }
    warnings
}

fn remove_tracked_staging(tracked: &TrackedTemp) -> Result<(), String> {
    let path = &tracked.path;
    let owned_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(".ciphersneaker-export-") && name.ends_with(".tmp"));
    if !path.is_absolute() || !owned_name {
        return Err(
            "An old cleanup journal contained an unrecognised path; it was ignored.".into(),
        );
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "Could not inspect leftover plaintext staging {}: {error}",
                path.display()
            ));
        }
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if metadata.file_type().is_symlink() {
            return Err(
                "A leftover export staging path was a reparse point and was not followed.".into(),
            );
        }
        if metadata.file_attributes()
            & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0
            != 0
        {
            return Err(
                "A leftover export staging path was a reparse point and was not followed.".into(),
            );
        }
        if let Some(expected) = &tracked.identity {
            let (volume, index, _) = match crate::storage::identify_object(path) {
                Ok(identity) => identity,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => {
                    return Err(format!(
                        "Could not verify leftover plaintext staging {} ({error}); it was left untouched.",
                        path.display()
                    ));
                }
            };
            if volume != expected.volume || index != expected.index {
                return Err(format!(
                    "A leftover export staging path {} was replaced by another object; it was left untouched.",
                    path.display()
                ));
            }
        }
    }
    if metadata.is_dir() {
        fs::remove_dir_all(path).map_err(|error| {
            format!(
                "Could not remove leftover plaintext staging folder {}: {error}",
                path.display()
            )
        })
    } else if metadata.is_file() {
        fs::remove_file(path).map_err(|error| {
            format!(
                "Could not remove leftover plaintext staging file {}: {error}",
                path.display()
            )
        })
    } else {
        Err(
            "A leftover export staging path was not a regular file or folder; it was not touched."
                .into(),
        )
    }
}

/// Returns `true` when the recorded process still exists and matches the
/// journal's creation timestamp.
fn process_status(pid: u32, expected_started: Option<u64>) -> Result<bool, String> {
    use windows::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return Ok(false);
    }
    // SAFETY: OpenProcess has no pointer arguments and the returned handle is
    // always closed before returning.
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => handle,
        Err(error) if error.code().0 == 0x8007_0005u32 as i32 => {
            return Err(format!("access denied opening process {pid}: {error}"));
        }
        Err(_) => return Ok(false),
    };
    let mut exit_code = 0u32;
    let mut creation = windows::Win32::Foundation::FILETIME::default();
    let mut exit = windows::Win32::Foundation::FILETIME::default();
    let mut kernel = windows::Win32::Foundation::FILETIME::default();
    let mut user = windows::Win32::Foundation::FILETIME::default();
    // SAFETY: the opened handle is valid and all outputs are writable.
    let queried = unsafe {
        GetExitCodeProcess(handle, &raw mut exit_code).and_then(|()| {
            GetProcessTimes(
                handle,
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        })
    };
    // SAFETY: this handle was returned by OpenProcess and is closed once.
    let closed = unsafe { CloseHandle(handle) };
    queried.map_err(|error| format!("process query for {pid}: {error}"))?;
    closed.map_err(|error| format!("CloseHandle({pid}): {error}"))?;
    if exit_code != STILL_ACTIVE.0 as u32 {
        return Ok(false);
    }
    let created = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    Ok(expected_started.is_none_or(|expected| expected == created))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_format::{encrypt_bytes, BLOCK_PLAIN_SIZE};
    use std::io::Write;
    struct Fixture {
        dir: PathBuf,
        key: MasterKey,
    }
    impl Fixture {
        fn new() -> Self {
            let mut random = [0; 16];
            crypto::fill_random(&mut random).unwrap();
            let dir =
                std::env::temp_dir().join(format!("export-{:032x}", u128::from_le_bytes(random)));
            fs::create_dir(&dir).unwrap();
            Self {
                dir,
                key: MasterKey::from_bytes([7; 32]),
            }
        }
        fn entry(&self, meta: VaultMetadata, data: &[u8]) -> VaultEntry {
            let disk_path = self.dir.join(format!("{}.vault", meta.original_name));
            fs::write(&disk_path, encrypt_bytes(&self.key, data, &meta).unwrap()).unwrap();
            VaultEntry {
                disk_path,
                metadata: meta,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).unwrap();
        }
    }

    fn test_progress(fixture: &Fixture) -> Progress {
        let progress = Progress::default();
        progress.set_cleanup_journal(fixture.dir.join(".ciphersneaker-cleanup-test.json"));
        progress
    }

    #[test]
    fn stream_verifies_before_replacing_and_cleans_up_late_failure() {
        let f = Fixture::new();
        let data = vec![43; BLOCK_PLAIN_SIZE * 4 + 7];
        let entry = f.entry(
            VaultMetadata::new("source", data.len() as u64, 1, "text/plain").unwrap(),
            &data,
        );
        let target = f.dir.join("result");
        fs::write(&target, b"previous").unwrap();
        let original = fs::read(&entry.disk_path).unwrap();
        fs::write(&entry.disk_path, &original[..original.len() - 1]).unwrap();
        let progress = test_progress(&f);
        assert!(export_file(&f.key, &entry, &target, &progress).is_err());
        assert_eq!(progress.done.load(Ordering::Relaxed), data.len() as u64);
        assert_eq!(fs::read(&target).unwrap(), b"previous");
        assert_eq!(fs::read_dir(&f.dir).unwrap().count(), 2);
        fs::write(&entry.disk_path, original).unwrap();
        export_file(&f.key, &entry, &target, &test_progress(&f)).unwrap();
        assert_eq!(fs::read(&target).unwrap(), data);
        assert!(check_space(&f.dir, u64::MAX).is_err());
    }

    #[test]
    fn failed_tree_is_not_published_and_existing_tree_is_preserved() {
        let f = Fixture::new();
        let folder = f.entry(VaultMetadata::directory("Parent/Docs", 1).unwrap(), &[]);
        let make = |name: &str| {
            f.entry(
                VaultMetadata::new(name, 3, 1, "text/plain")
                    .unwrap()
                    .with_relative_path(format!("Parent/Docs/{name}"))
                    .unwrap(),
                b"abc",
            )
        };
        let entries = [folder, make("first"), make("last")];
        let last = &entries[2].disk_path;
        let original = fs::read(last).unwrap();
        fs::write(last, &original[..original.len() - 1]).unwrap();
        let run = || {
            export_directory_entries(&f.key, &entries, "Parent/Docs", &f.dir, &test_progress(&f))
        };
        assert!(run().is_err());
        assert_eq!(fs::read_dir(&f.dir).unwrap().count(), 3);
        fs::write(last, original).unwrap();
        assert_eq!(run().unwrap().files, 2);
        let path = f.dir.join("Parent/Docs/first");
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        fs::write(&path, b"keep").unwrap();
        assert!(run().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
    }

    #[test]
    fn cancellation_stops_at_block_boundary() {
        struct Cancel<'a>(&'a Progress);
        impl Write for Cancel<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.cancel.store(true, Ordering::Release);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let f = Fixture::new();
        let data = vec![9; BLOCK_PLAIN_SIZE * 3];
        let entry = f.entry(
            VaultMetadata::new("data", data.len() as u64, 1, "text/plain").unwrap(),
            &data,
        );
        let progress = test_progress(&f);
        assert!(stream(&f.key, &entry, &mut Cancel(&progress), &progress).is_err());
        assert_eq!(
            progress.done.load(Ordering::Relaxed),
            BLOCK_PLAIN_SIZE as u64
        );
        let target = f.dir.join("cancelled");
        assert!(export_file(&f.key, &entry, &target, &progress).is_err());
        assert!(!target.exists());
    }

    #[test]
    fn stale_plaintext_export_staging_is_removed_but_unrelated_paths_are_not() {
        let f = Fixture::new();
        let stale_file = f.dir.join(".ciphersneaker-export-file-dead.tmp");
        fs::write(&stale_file, b"plaintext staging secret").unwrap();
        let stale_tree = f.dir.join(".ciphersneaker-export-tree-dead.tmp");
        fs::create_dir(&stale_tree).unwrap();
        fs::write(stale_tree.join("nested.txt"), b"plaintext tree secret").unwrap();
        let keep = f.dir.join("keep.txt");
        fs::write(&keep, b"unrelated user data").unwrap();
        let dead_pid = 0xffff_fff0u32;
        let journal = f.dir.join(format!(".ciphersneaker-cleanup-{dead_pid}.dat"));
        let recorded = vec![stale_file.clone(), stale_tree.clone()];
        let encoded =
            win_security::dpapi_protect_bytes(&serde_json::to_vec(&recorded).unwrap()).unwrap();
        assert!(!encoded
            .windows(stale_file.to_string_lossy().len())
            .any(|window| window == stale_file.to_string_lossy().as_bytes()));
        fs::write(&journal, &*encoded).unwrap();

        let warnings = cleanup_stale_export_staging(&f.dir);

        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!stale_file.exists());
        assert!(!stale_tree.exists());
        assert!(!journal.exists());
        assert_eq!(fs::read(&keep).unwrap(), b"unrelated user data");

        let hostile_journal = f
            .dir
            .join(format!(".ciphersneaker-cleanup-{}.json", dead_pid + 1));
        fs::write(
            &hostile_journal,
            serde_json::to_vec(&vec![keep.clone()]).unwrap(),
        )
        .unwrap();
        let warnings = cleanup_stale_export_staging(&f.dir);
        assert!(warnings.iter().any(|warning| warning.contains("ignored")));
        assert_eq!(fs::read(&keep).unwrap(), b"unrelated user data");
    }

    #[test]
    fn versioned_cleanup_journal_checks_object_identity_and_rejects_plaintext_dat() {
        let f = Fixture::new();
        let stale = f.dir.join(".ciphersneaker-export-file-owned.tmp");
        fs::write(&stale, b"crashed staging").unwrap();
        let tracked = TrackedTemp::capture(&stale).unwrap();
        let record = CleanupRecord {
            version: 1,
            pid: 0xffff_fff0,
            process_started: Some(1),
            paths: vec![tracked.clone()],
        };
        let dead_journal = f.dir.join(".ciphersneaker-cleanup-dead-0001.dat");
        fs::write(
            &dead_journal,
            &*win_security::dpapi_protect_bytes(&serde_json::to_vec(&record).unwrap()).unwrap(),
        )
        .unwrap();
        // The cleanup journal is DPAPI ciphertext and never exposes the path.
        assert!(!fs::read(&dead_journal)
            .unwrap()
            .windows(stale.to_string_lossy().len())
            .any(|window| window == stale.to_string_lossy().as_bytes()));

        // Replacing a staging object with a different file at the same name
        // must not authorize deleting the replacement.
        fs::rename(&stale, f.dir.join("original-owned")).unwrap();
        fs::write(&stale, b"replacement from another program").unwrap();
        let mut warnings = cleanup_stale_export_staging(&f.dir);
        assert!(
            warnings.iter().any(|warning| warning.contains("replaced")),
            "{warnings:?}"
        );
        assert_eq!(
            fs::read(&stale).unwrap(),
            b"replacement from another program"
        );
        assert!(dead_journal.exists());
        fs::remove_file(&stale).unwrap();
        fs::rename(f.dir.join("original-owned"), &stale).unwrap();
        warnings = cleanup_stale_export_staging(&f.dir);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!stale.exists());
        assert!(!dead_journal.exists());

        // A forged plaintext .dat journal is not a delete authorization.
        let forged_target = f.dir.join(".ciphersneaker-export-file-forged.tmp");
        fs::write(&forged_target, b"keep me").unwrap();
        let forged = f.dir.join(".ciphersneaker-cleanup-999999.dat");
        fs::write(
            &forged,
            serde_json::to_vec(&vec![forged_target.clone()]).unwrap(),
        )
        .unwrap();
        let warnings = cleanup_stale_export_staging(&f.dir);
        assert!(
            warnings.iter().any(|warning| warning.contains("decrypt")),
            "{warnings:?}"
        );
        assert_eq!(fs::read(&forged_target).unwrap(), b"keep me");
        assert!(forged.exists());
    }
}
