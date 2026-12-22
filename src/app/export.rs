use std::io;
use std::sync::atomic::Ordering;

use super::jobs::stream;
use super::*;
use crate::storage::Progress;
use crate::vault_format::create_temp_file_near;

impl CipherSneakerApp {
    /// Stream one verified file or a complete tree to a new destination.
    pub fn export_entry(&mut self, index: usize) {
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
    let (path, mut file) = create_temp_file_near(target).map_err(|e| e.to_string())?;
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
        return Err(error);
    }
    Ok(())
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
    let mut random = [0u8; 16];
    crypto::fill_random(&mut random).map_err(|e| e.to_string())?;
    let stage = stage_parent.join(format!(
        ".ciphersneaker-export-{:032x}.tmp",
        u128::from_le_bytes(random)
    ));
    fs::create_dir(&stage).map_err(|e| e.to_string())?;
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
        return Err(error);
    }
    Ok(stats)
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
        let progress = Progress::default();
        assert!(export_file(&f.key, &entry, &target, &progress).is_err());
        assert_eq!(progress.done.load(Ordering::Relaxed), data.len() as u64);
        assert_eq!(fs::read(&target).unwrap(), b"previous");
        assert_eq!(fs::read_dir(&f.dir).unwrap().count(), 2);
        fs::write(&entry.disk_path, original).unwrap();
        export_file(&f.key, &entry, &target, &Progress::default()).unwrap();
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
            export_directory_entries(
                &f.key,
                &entries,
                "Parent/Docs",
                &f.dir,
                &Progress::default(),
            )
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
        let progress = Progress::default();
        assert!(stream(&f.key, &entry, &mut Cancel(&progress), &progress).is_err());
        assert_eq!(
            progress.done.load(Ordering::Relaxed),
            BLOCK_PLAIN_SIZE as u64
        );
        let target = f.dir.join("cancelled");
        assert!(export_file(&f.key, &entry, &target, &progress).is_err());
        assert!(!target.exists());
    }
}
