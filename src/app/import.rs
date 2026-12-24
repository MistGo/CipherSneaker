use std::collections::BTreeSet;

use super::jobs;
use super::*;
use crate::storage::Progress;

#[derive(Default)]
struct ImportTreeStats {
    sources: SourceSnapshot,
    files: usize,
    directories: usize,
    files_checked_for_compression: usize,
    compression_saved_bytes: u64,
    files_without_compression_benefit: usize,
}

struct ImportWalk<'a> {
    progress: &'a Progress,
    key: &'a MasterKey,
    vault_dir: &'a Path,
    options: EncryptOptions,
    expires_at: Option<u64>,
}

fn scan(
    paths: Vec<PathBuf>,
    vault: &Path,
    mut names: BTreeSet<String>,
    progress: &Progress,
) -> Result<Preview, String> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    let mut stack = vec![];
    for path in &paths {
        verified::check_location(path, vault).map_err(|e| e.to_string())?;
        stack.push((path.clone(), String::new()));
    }
    let mut result = Preview {
        paths,
        files: 0,
        bytes: 0,
        conflicts: vec![],
    };
    while let Some((path, parent)) = stack.pop() {
        progress.check()?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("Invalid filename")?;
        let relative = format!("{parent}{name}");
        let lower = relative.to_lowercase();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err("Links cannot be imported.".into());
        }
        let prefix = format!("{lower}/");
        if !names.insert(lower)
            || names
                .range(prefix.clone()..)
                .next()
                .is_some_and(|s| s.starts_with(&prefix))
        {
            result.conflicts.push(relative.clone());
        }
        if meta.is_file() {
            result.files += 1;
            result.bytes = result.bytes.saturating_add(meta.len());
        } else if verified::plain_directory(&meta) {
            for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
                stack.push((
                    entry.map_err(|e| e.to_string())?.path(),
                    format!("{relative}/"),
                ));
            }
        } else {
            return Err("Unsupported import source.".into());
        }
    }
    Ok(result)
}

pub(super) struct Preview {
    pub(super) paths: Vec<PathBuf>,
    pub(super) files: usize,
    pub(super) bytes: u64,
    pub(super) conflicts: Vec<String>,
}

impl CipherSneakerApp {
    pub(super) fn preview_import(&mut self, paths: Vec<PathBuf>) {
        if self.daily.busy()
            || self.viewer.is_some()
            || self.editor.is_some()
            || self.daily.read_only()
        {
            return;
        }
        let names = self
            .entries
            .iter()
            .map(|e| e.metadata.relative_path_str().to_lowercase())
            .collect();
        let root = self.vault_dir.clone();
        self.begin_job("Import preview", 0, move |progress| {
            scan(paths, &root, names, progress).map(jobs::Output::Preview)
        });
    }
    /// Imports dropped files and directories into the vault using atomic
    /// encryption. Directory trees keep their virtual relative paths and
    /// include directory marker entries, so empty folders survive too.
    pub(super) fn import_files(&mut self, paths: &[PathBuf]) {
        if self.daily.read_only() {
            return;
        }
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let expires_at = match compute_import_expiry(&self.import_ttl_days) {
            Ok(expires_at) => expires_at,
            Err(message) => {
                self.status_message = Some(format!("Import cancelled: {message}"));
                return;
            }
        };
        let options = EncryptOptions {
            suite: CipherSuite::default(),
            compress: self.compress_imports,
        };
        let paths = paths.to_vec();
        let vault_dir = self.vault_dir.clone();
        self.pending_source_delete = None;
        self.begin_job("Importing files", 0, move |progress| {
            let mut stats = ImportTreeStats::default();
            let mut errors = Vec::new();
            // Only originals that were imported without any error may be offered
            // for deletion; a previous unanswered prompt is dropped (originals are
            // kept by default).

            let mut delete_candidates = Vec::new();

            for source in &paths {
                progress.check()?;
                if let Err(error) = verified::check_location(source, &vault_dir) {
                    errors.push(format!("{}: {error}", source.display()));
                    continue;
                }
                let metadata = match fs::symlink_metadata(source) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        errors.push(format!("{}: {error}", source.display()));
                        continue;
                    }
                };
                let file_type = metadata.file_type();
                if file_type.is_symlink() {
                    errors.push(format!(
                        "{}: symbolic links are not imported",
                        source.display()
                    ));
                } else if file_type.is_dir() {
                    let errors_before = errors.len();
                    let directory_stats = import_directory_tree(
                        &key,
                        &vault_dir,
                        source,
                        options,
                        expires_at,
                        &mut errors,
                        progress,
                    );
                    stats.files += directory_stats.files;
                    stats.directories += directory_stats.directories;
                    stats.files_checked_for_compression +=
                        directory_stats.files_checked_for_compression;
                    stats.compression_saved_bytes += directory_stats.compression_saved_bytes;
                    stats.files_without_compression_benefit +=
                        directory_stats.files_without_compression_benefit;
                    if errors.len() == errors_before {
                        delete_candidates.push((source.clone(), directory_stats.sources));
                    }
                } else if file_type.is_file() {
                    match import_file_entry(
                        &key, &vault_dir, source, None, options, expires_at, progress,
                    ) {
                        Ok((report, receipt)) => {
                            stats.files += 1;
                            record_import_report(&mut stats, &report);
                            let mut snapshot = SourceSnapshot::default();
                            snapshot.insert(source.clone(), receipt);
                            delete_candidates.push((source.clone(), snapshot));
                        }
                        Err(error) => errors.push(format!("{}: {error}", source.display())),
                    }
                } else {
                    errors.push(format!(
                        "{}: not a regular file or directory",
                        source.display()
                    ));
                }
            }

            progress.check()?;
            let mut summary = format!(
                "Imported {} file(s) and {} director{}.",
                stats.files,
                stats.directories,
                if stats.directories == 1 { "y" } else { "ies" }
            );
            if stats.files > 0 {
                if options.compress {
                    if stats.compression_saved_bytes > 0 {
                        summary.push_str(&format!(
                            " Compression saved {} bytes.",
                            stats.compression_saved_bytes
                        ));
                    }
                    if stats.files_without_compression_benefit > 0 {
                        summary.push_str(&format!(
                            " {} file(s) would not benefit from compression.",
                            stats.files_without_compression_benefit
                        ));
                    }
                } else {
                    summary.push_str(" Compression disabled for this import.");
                }
            }
            if let Some(expires_at) = expires_at {
                summary.push_str(&format!(" New entries expire at Unix time {expires_at}."));
            }
            if !delete_candidates.is_empty() {
                summary.push_str(
                    " Original file(s) are still on disk; confirm or decline deletion below.",
                );
            }
            let message = if errors.is_empty() {
                summary
            } else {
                format!("{summary} {} failed: {}", errors.len(), errors.join("; "))
            };
            Ok(jobs::Output::Imported(message, delete_candidates))
        });
    }

    /// Securely deletes the original plaintext files/folders from the last
    /// successful import after the user confirmed the prompt.
    pub fn delete_pending_sources(&mut self) {
        if self.daily.read_only() {
            return;
        }
        let Some(paths) = self.pending_source_delete.take() else {
            return;
        };
        let mut deleted_files = 0usize;
        let mut deleted_dirs = 0usize;
        let mut errors = Vec::new();
        let Some(key) = self.master_key.as_deref() else {
            return;
        };
        for (path, snapshot) in &paths {
            secure_delete_source_path(
                key,
                path,
                snapshot,
                &mut deleted_files,
                &mut deleted_dirs,
                &mut errors,
            );
        }
        self.status_message = Some(if errors.is_empty() {
            format!(
                "Deleted original plaintext: {deleted_files} file(s), {deleted_dirs} folder(s) (best-effort overwrite with zeros)."
            )
        } else {
            format!(
                "Deleted original {deleted_files} file(s), {deleted_dirs} folder(s). Errors: {}",
                errors.join("; ")
            )
        });
    }

    /// Keeps the original files from the last import untouched.
    pub fn cancel_pending_source_delete(&mut self) {
        self.pending_source_delete = None;
        self.status_message = Some("Original file(s) kept.".to_owned());
    }

    /// Handles drag-and-drop of files onto the explorer.
    pub fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        if self.daily.read_only() {
            return;
        }
        if self.screen != Screen::Explorer
            || self.master_key.is_none()
            || self.job.is_some()
            || self.backups.open
            || self.recovery.open
            || self.doctor.open
            || self.mount.is_some()
        {
            return;
        }
        let dropped: Vec<PathBuf> = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .map(|file| file.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() {
            self.preview_import(dropped);
        }
        let hovering: Vec<PathBuf> = ctx.input(|input| {
            input
                .raw
                .hovered_files
                .iter()
                .filter_map(|file| file.path.clone())
                .collect()
        });
        if !hovering.is_empty() {
            self.status_message = Some(format!("Drop to encrypt {} file(s).", hovering.len()));
        }
    }
}
fn record_import_report(stats: &mut ImportTreeStats, report: &EncryptReport) {
    if !report.compression_enabled {
        return;
    }
    stats.files_checked_for_compression += 1;
    stats.compression_saved_bytes = stats
        .compression_saved_bytes
        .saturating_add(report.saved_bytes);
    if report.blocks > 0 && report.compressed_blocks == 0 {
        stats.files_without_compression_benefit += 1;
    }
}

fn compute_import_expiry(ttl_text: &str) -> Result<Option<u64>, String> {
    let trimmed = ttl_text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let days: u64 = trimmed
        .parse()
        .map_err(|_| "TTL must be a whole number of days.".to_owned())?;
    if days == 0 {
        return Ok(None);
    }
    let seconds = days
        .checked_mul(86_400)
        .ok_or_else(|| "TTL is too large.".to_owned())?;
    let now = unix_timestamp_now().map_err(|error| error.to_string())?;
    let expires_at = now
        .checked_add(seconds)
        .ok_or_else(|| "TTL is too large.".to_owned())?;
    Ok(Some(expires_at))
}

fn import_file_entry(
    key: &MasterKey,
    vault_dir: &Path,
    source: &Path,
    relative_path: Option<&str>,
    options: EncryptOptions,
    expires_at: Option<u64>,
    progress: &Progress,
) -> Result<(EncryptReport, Receipt), String> {
    let mut metadata = metadata_for_path_with_relative(source, None, relative_path)
        .map_err(|error| error.to_string())?;
    if let Some(expires_at) = expires_at {
        metadata = metadata
            .with_expires_at(expires_at)
            .map_err(|error| error.to_string())?;
    }
    let destination = unique_vault_path(vault_dir).map_err(|error| error.to_string())?;
    let (guard, receipt) =
        Receipt::capture(source, &destination, &metadata).map_err(|e| e.to_string())?;
    let report = crate::vault_format::encrypt_open_file(
        key,
        guard,
        &destination,
        &metadata,
        options,
        &|n| {
            progress.check().map_err(std::io::Error::other)?;
            progress.advance(n);
            Ok(())
        },
    )
    .map_err(|e| e.to_string())?;
    Ok((report, receipt))
}

fn import_directory_marker(
    source: &Path,
    key: &MasterKey,
    vault_dir: &Path,
    relative_path: &str,
    expires_at: Option<u64>,
    stats: &mut ImportTreeStats,
    errors: &mut Vec<String>,
) -> bool {
    let created_at = match unix_timestamp_now() {
        Ok(value) => value,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    let metadata = match VaultMetadata::directory(relative_path, created_at) {
        Ok(metadata) => metadata,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    let metadata = match expires_at {
        Some(expires_at) => match metadata.with_expires_at(expires_at) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("{relative_path}: {error}"));
                return false;
            }
        },
        None => metadata,
    };
    let destination = match unique_vault_path(vault_dir) {
        Ok(path) => path,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    let (_guard, receipt) = match Receipt::capture(source, &destination, &metadata) {
        Ok(pair) => pair,
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            return false;
        }
    };
    match encrypt_directory_marker(key, &destination, &metadata) {
        Ok(()) => {
            stats.sources.insert(source.to_owned(), receipt);
            stats.directories += 1;
            true
        }
        Err(error) => {
            errors.push(format!("{relative_path}: {error}"));
            false
        }
    }
}

/// Best-effort recursive deletion of original plaintext files, overwriting each
/// file with zeros first. Symlinks are never followed or deleted, and folders
/// are removed only when every entry inside them was deleted.
fn secure_delete_source_path(
    key: &MasterKey,
    path: &Path,
    snapshot: &SourceSnapshot,
    deleted_files: &mut usize,
    deleted_dirs: &mut usize,
    errors: &mut Vec<String>,
) -> bool {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            errors.push(format!("{}: {error}", path.display()));
            return false;
        }
    };
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        errors.push(format!(
            "{}: symbolic links are not deleted",
            path.display()
        ));
        return false;
    }
    let Some(original) = snapshot.get(path) else {
        errors.push(format!("{}: not imported, kept", path.display()));
        return false;
    };
    if file_type.is_file() {
        return match original.erase(key, path) {
            Ok(()) => {
                *deleted_files += 1;
                true
            }
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                false
            }
        };
    }
    if verified::plain_directory(&metadata) {
        let guard = match original.directory(key, path) {
            Ok(guard) => guard,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                return false;
            }
        };
        let read_dir = match fs::read_dir(path) {
            Ok(entries) => entries,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                return false;
            }
        };
        let mut all_ok = true;
        for entry in read_dir {
            match entry {
                Ok(entry) => {
                    if !secure_delete_source_path(
                        key,
                        &entry.path(),
                        snapshot,
                        deleted_files,
                        deleted_dirs,
                        errors,
                    ) {
                        all_ok = false;
                    }
                }
                Err(error) => {
                    errors.push(format!("{}: {error}", path.display()));
                    all_ok = false;
                }
            }
        }
        if !all_ok {
            errors.push(format!(
                "{}: folder kept because some entries could not be deleted",
                path.display()
            ));
            return false;
        }
        return match verified::dispose(&guard) {
            Ok(()) => {
                *deleted_dirs += 1;
                true
            }
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                false
            }
        };
    }
    errors.push(format!(
        "{}: not a regular file or directory",
        path.display()
    ));
    false
}

fn import_directory_tree(
    key: &MasterKey,
    vault_dir: &Path,
    source_dir: &Path,
    options: EncryptOptions,
    expires_at: Option<u64>,
    errors: &mut Vec<String>,
    progress: &Progress,
) -> ImportTreeStats {
    let mut stats = ImportTreeStats::default();
    let Some(root_name) = source_dir.file_name().and_then(|name| name.to_str()) else {
        errors.push(format!(
            "{}: directory name is missing or not valid Unicode",
            source_dir.display()
        ));
        return stats;
    };
    let relative_root = root_name.to_owned();
    if import_directory_marker(
        source_dir,
        key,
        vault_dir,
        &relative_root,
        expires_at,
        &mut stats,
        errors,
    ) {
        let walk = ImportWalk {
            progress,
            key,
            vault_dir,
            options,
            expires_at,
        };
        import_directory_contents(&walk, source_dir, &relative_root, &mut stats, errors);
    }
    stats
}

fn import_directory_contents(
    walk: &ImportWalk<'_>,
    source_dir: &Path,
    virtual_dir: &str,
    stats: &mut ImportTreeStats,
    errors: &mut Vec<String>,
) {
    match fs::symlink_metadata(source_dir) {
        Ok(metadata) if verified::plain_directory(&metadata) => {}
        Ok(_) => {
            errors.push(format!("{}: expected directory", source_dir.display()));
            return;
        }
        Err(error) => {
            errors.push(format!("{}: {error}", source_dir.display()));
            return;
        }
    }
    let read_dir = match fs::read_dir(source_dir) {
        Ok(entries) => entries,
        Err(error) => {
            errors.push(format!("{}: {error}", source_dir.display()));
            return;
        }
    };
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in read_dir {
        if walk.progress.check().is_err() {
            return;
        }
        match entry {
            Ok(entry) => entries.push(entry),
            Err(error) => errors.push(format!("{}: {error}", source_dir.display())),
        }
    }
    entries.sort_by_key(|entry| entry.file_name().to_string_lossy().to_ascii_lowercase());

    for entry in entries {
        if walk.progress.check().is_err() {
            return;
        }
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            errors.push(format!("{}: name is not valid Unicode", path.display()));
            continue;
        };
        let relative_path = format!("{virtual_dir}/{name}");
        let source_metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        let file_type = source_metadata.file_type();
        if file_type.is_symlink() {
            errors.push(format!(
                "{}: symbolic links are not imported",
                path.display()
            ));
        } else if file_type.is_dir() {
            if import_directory_marker(
                &path,
                walk.key,
                walk.vault_dir,
                &relative_path,
                walk.expires_at,
                stats,
                errors,
            ) {
                import_directory_contents(walk, &path, &relative_path, stats, errors);
            }
        } else if file_type.is_file() {
            match import_file_entry(
                walk.key,
                walk.vault_dir,
                &path,
                Some(&relative_path),
                walk.options,
                walk.expires_at,
                walk.progress,
            ) {
                Ok((report, receipt)) => {
                    stats.files += 1;
                    stats.sources.insert(path, receipt);
                    record_import_report(stats, &report);
                }
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        } else {
            errors.push(format!(
                "{}: not a regular file or directory",
                path.display()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::export::export_directory_entries;
    use crate::app::session::purge_expired_entries;

    #[test]
    fn recursive_directory_import_preserves_tree_and_empty_folders() {
        let unique = format!(
            "ciphersneaker-import-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        let source = base.join("source").join("Docs");
        let vault_dir = base.join("vault");
        fs::create_dir_all(source.join("Sub")).unwrap();
        fs::create_dir_all(source.join("Empty")).unwrap();
        fs::create_dir_all(&vault_dir).unwrap();
        fs::write(source.join("a.txt"), b"hello directory").unwrap();
        fs::write(source.join("Sub").join("b.bin"), [1u8, 2, 3, 4]).unwrap();

        let key = MasterKey::from_bytes([0x5a; 32]);
        let mut errors = Vec::new();
        let stats = import_directory_tree(
            &key,
            &vault_dir,
            &source,
            EncryptOptions::default(),
            None,
            &mut errors,
            &Default::default(),
        );
        assert!(errors.is_empty(), "unexpected import errors: {errors:?}");
        assert_eq!(stats.directories, 3);
        assert_eq!(stats.files, 2);

        let mut found = std::collections::BTreeMap::new();
        for entry in fs::read_dir(&vault_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("vault") {
                let metadata = read_metadata_from_file(&key, &path).unwrap();
                found.insert(metadata.relative_path_str().to_owned(), (path, metadata));
            }
        }
        assert_eq!(found.len(), 5);
        assert!(found["Docs"].1.is_directory);
        assert!(found["Docs/Sub"].1.is_directory);
        assert!(found["Docs/Empty"].1.is_directory);
        assert!(!found["Docs/a.txt"].1.is_directory);
        assert_eq!(found["Docs/a.txt"].1.original_size, 15);
        assert_eq!(found["Docs/Sub/b.bin"].1.original_size, 4);

        let decrypted = decrypt_file(&key, &found["Docs/a.txt"].0).unwrap();
        assert_eq!(decrypted.plaintext(), b"hello directory");
        let decrypted = decrypt_file(&key, &found["Docs/Sub/b.bin"].0).unwrap();
        assert_eq!(decrypted.plaintext(), [1u8, 2, 3, 4]);

        // Export the whole directory tree into a fresh folder.
        let entries: Vec<VaultEntry> = found
            .values()
            .map(|(path, metadata)| VaultEntry {
                disk_path: path.clone(),
                metadata: metadata.clone(),
            })
            .collect();
        let export_dir = base.join("export");
        fs::create_dir_all(&export_dir).unwrap();
        let export_progress = Progress::default();
        export_progress.set_cleanup_journal(base.join(".ciphersneaker-cleanup-test.json"));
        let export_stats =
            export_directory_entries(&key, &entries, "Docs", &export_dir, &export_progress)
                .expect("complete tree exported without errors");
        assert_eq!(export_stats.files, 2);
        assert_eq!(export_stats.directories, 3);
        assert_eq!(
            fs::read(export_dir.join("Docs").join("a.txt")).unwrap(),
            b"hello directory"
        );
        assert_eq!(
            fs::read(export_dir.join("Docs").join("Sub").join("b.bin")).unwrap(),
            [1u8, 2, 3, 4]
        );
        assert!(export_dir.join("Docs").join("Empty").is_dir());

        // The confirmation may arrive after the source tree has changed.
        let added = source.join("Sub/new.txt");
        let changed = source.join("a.txt");
        fs::write(&added, b"new").unwrap();
        fs::write(&changed, b"changed").unwrap();
        let (mut files, mut dirs) = (0, 0);
        assert!(!secure_delete_source_path(
            &key,
            &source,
            &stats.sources,
            &mut files,
            &mut dirs,
            &mut errors
        ));
        assert_eq!(fs::read(added).unwrap(), b"new");
        assert_eq!(fs::read(changed).unwrap(), b"changed");
        assert!(!source.join("Sub/b.bin").exists());
        assert_eq!((files, dirs), (1, 1));
        assert!(!errors.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn import_options_ttl_expiry_and_purge_work() {
        let unique = format!(
            "ciphersneaker-options-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        let source = base.join("source").join("Temp");
        let vault_dir = base.join("vault");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&vault_dir).unwrap();
        fs::write(source.join("repeat.txt"), vec![b'A'; 100_000]).unwrap();

        assert_eq!(compute_import_expiry("").unwrap(), None);
        assert_eq!(compute_import_expiry("0").unwrap(), None);
        assert!(compute_import_expiry("abc").is_err());
        let now = unix_timestamp_now().unwrap();
        let expires_at = now + 3_600;
        assert!(compute_import_expiry("1").unwrap().unwrap() > now);

        let key = MasterKey::from_bytes([0x6b; 32]);
        let options = EncryptOptions {
            suite: CipherSuite::XChaCha20Poly1305,
            compress: true,
        };
        let mut errors = Vec::new();
        let stats = import_directory_tree(
            &key,
            &vault_dir,
            &source,
            options,
            Some(expires_at),
            &mut errors,
            &Default::default(),
        );
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(stats.files, 1);
        assert_eq!(stats.directories, 1);
        assert!(stats.compression_saved_bytes > 50_000);

        let mut entries = Vec::new();
        for entry in fs::read_dir(&vault_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("vault") {
                let metadata = read_metadata_from_file(&key, &path).unwrap();
                assert_eq!(metadata.expires_at, Some(expires_at));
                entries.push(VaultEntry {
                    disk_path: path,
                    metadata,
                });
            }
        }
        assert_eq!(entries.len(), 2);

        // Import an already-expired file and verify that purge removes it.
        let expired_source = base.join("old.txt");
        fs::write(&expired_source, b"old").unwrap();
        let past = now.saturating_sub(10);
        let expired_meta = metadata_for_path_with_relative(&expired_source, None, None)
            .unwrap()
            .with_expires_at(past)
            .unwrap();
        let expired_path = unique_vault_path(&vault_dir).unwrap();
        crate::vault_format::encrypt_file_with_options(
            &key,
            &expired_source,
            &expired_path,
            &expired_meta,
            options,
        )
        .unwrap();
        let expired_entry = VaultEntry {
            disk_path: expired_path.clone(),
            metadata: read_metadata_from_file(&key, &expired_path).unwrap(),
        };
        entries.push(expired_entry);
        let (removed, purge_errors) = purge_expired_entries(&mut entries, false);
        assert_eq!(removed, 1);
        assert!(purge_errors.is_empty());
        assert!(!expired_path.exists(), "expired container must be deleted");
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .all(|entry| entry.metadata.expires_at == Some(expires_at)));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verified_import_rejects_damaged_container_changed_contents_and_links() {
        let base = std::env::temp_dir().join(format!(
            "verified-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let vault = base.join("vault");
        fs::create_dir_all(&vault).unwrap();
        let source = base.join("a");
        fs::write(&source, b"first").unwrap();
        let time = source.metadata().unwrap().modified().unwrap();
        let key = MasterKey::from_bytes([32; 32]);
        let import = || {
            import_file_entry(
                &key,
                &vault,
                &source,
                None,
                EncryptOptions::default(),
                None,
                &Default::default(),
            )
        };
        let (_, receipt) = import().unwrap();
        assert!(verified::check_location(&base, &vault).is_err());
        assert!(verified::check_location(&vault.join("."), &vault).is_err());
        let held = base.join("held");
        fs::rename(&source, &held).unwrap();
        fs::write(&source, b"first").unwrap();
        fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(time)
            .unwrap();
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"first");
        fs::remove_file(&source).unwrap();
        fs::rename(held, &source).unwrap();
        let alias = base.join("alias");
        fs::hard_link(&source, &alias).unwrap();
        assert!(import().is_err());
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&alias).unwrap(), b"first");
        fs::remove_file(alias).unwrap();
        fs::write(&source, b"other").unwrap();
        fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(time)
            .unwrap();
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"other");
        fs::write(&source, b"first").unwrap();
        fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(time)
            .unwrap();
        let container = fs::read_dir(&vault)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let len = container.metadata().unwrap().len();
        fs::File::options()
            .write(true)
            .open(container)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        assert!(receipt.erase(&key, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"first");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn confirmed_source_deletion_overwrites_files_and_removes_folders() {
        let unique = format!(
            "ciphersneaker-source-delete-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        let source = base.join("source");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("a.txt"), b"secret a").unwrap();
        let nested = source.join("sub").join("b.txt");
        fs::write(&nested, b"secret b").unwrap();
        let mut permissions = fs::metadata(&nested).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&nested, permissions).unwrap();

        let mut files = 0usize;
        let mut dirs = 0usize;
        let mut errors = Vec::new();
        let vault = base.join("vault");
        fs::create_dir(&vault).unwrap();
        let key = MasterKey::from_bytes([32; 32]);
        let snapshot = import_directory_tree(
            &key,
            &vault,
            &source,
            EncryptOptions::default(),
            None,
            &mut errors,
            &Default::default(),
        )
        .sources;
        assert!(secure_delete_source_path(
            &key,
            &source,
            &snapshot,
            &mut files,
            &mut dirs,
            &mut errors
        ));
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(files, 2);
        assert_eq!(dirs, 2);
        assert!(!source.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn preview_counts_nested_files_and_collisions() {
        let base = std::env::temp_dir().join(format!("cs-preview-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let root = base.join("vault");
        let src = base.join("Docs");
        fs::create_dir(&root).unwrap();
        fs::create_dir_all(src.join("inner")).unwrap();
        fs::write(src.join("a"), b"abc").unwrap();
        fs::write(src.join("inner/b"), b"de").unwrap();
        let result = scan(
            vec![src],
            &root,
            BTreeSet::from(["docs/a".into()]),
            &Progress::default(),
        )
        .unwrap();
        assert_eq!((result.files, result.bytes), (2, 5));
        assert!(result.conflicts.contains(&"Docs/a".to_string()));
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
        fs::remove_dir_all(base).unwrap();
    }
}
