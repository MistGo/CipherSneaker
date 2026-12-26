use std::collections::{BTreeMap, BTreeSet};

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

/// Instructions for the TTL expression field, shared by the explorer bar and
/// the per-file overrides in the import preview.
pub(crate) const TTL_HINT: &str = "2d 3h 15m 10s, or 2026-12-31 23:59";

/// Resolved TTL policy for one import batch.
#[derive(Debug, Clone, Default)]
pub(super) struct ImportExpiry {
    pub(super) default: Option<u64>,
    /// Canonical source paths with an explicit per-file override. A present
    /// `None` means the file overrides the default to "never expires".
    pub(super) by_file: BTreeMap<PathBuf, Option<u64>>,
}

impl ImportExpiry {
    fn for_file(&self, path: &Path) -> Option<u64> {
        fs::canonicalize(path)
            .ok()
            .and_then(|key| self.by_file.get(&key).copied())
            .unwrap_or(self.default)
    }
}

/// Parses either a compound duration (`2d 3h 15m 10s`, also full unit words)
/// or a local-calendar expiry (`YYYY-MM-DD`, `YYYY-MM-DD HH:MM[:SS]`,
/// `DD.MM.YYYY HH:MM[:SS]`). Empty, `0` and `never` mean no expiry. A
/// date-only value expires at the end of that local day.
pub(crate) fn parse_ttl_expression(text: &str, now: u64) -> Result<Option<u64>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("never") {
        return Ok(None);
    }
    if trimmed.contains(['-', '.', ':', '/']) {
        return parse_local_expiry(trimmed, now).map(Some);
    }
    match parse_duration_expression(trimmed)? {
        None => Ok(None),
        Some(seconds) => now
            .checked_add(seconds)
            .map(Some)
            .ok_or_else(|| "The resulting expiry date is too far in the future.".to_owned()),
    }
}

fn parse_duration_expression(text: &str) -> Result<Option<u64>, String> {
    use std::str::from_utf8;

    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut total = 0u64;
    let mut saw_component = false;
    while index < bytes.len() {
        while index < bytes.len() && (bytes[index].is_ascii_whitespace() || bytes[index] == b',') {
            index += 1;
        }
        if index == bytes.len() {
            break;
        }
        let number_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if number_start == index {
            return Err(format!(
                "Expected a number and a unit in the TTL. Example: {TTL_HINT}."
            ));
        }
        let amount: u64 = text[number_start..index]
            .parse()
            .map_err(|_| "A duration number is too large.".to_owned())?;
        while index < bytes.len() && bytes[index] == b' ' {
            index += 1;
        }
        let unit_start = index;
        while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
            index += 1;
        }
        if unit_start == index {
            return Err(format!(
                "A duration number needs a unit (w, d, h, m or s). Example: {TTL_HINT}."
            ));
        }
        let unit = from_utf8(&bytes[unit_start..index])
            .map_err(|_| "TTL units must be ASCII.".to_owned())?
            .to_ascii_lowercase();
        let seconds = match unit.as_str() {
            "w" | "week" | "weeks" => 604_800,
            "d" | "day" | "days" => 86_400,
            "h" | "hr" | "hour" | "hours" => 3_600,
            "m" | "min" | "minute" | "minutes" => 60,
            "s" | "sec" | "second" | "seconds" => 1,
            _ => {
                return Err(format!(
                    "Unknown TTL unit '{unit}'. Use w, d, h, m or s, or enter a date like 2026-12-31 23:59."
                ));
            }
        };
        let component = amount
            .checked_mul(seconds)
            .ok_or_else(|| "The duration is too large.".to_owned())?;
        total = total
            .checked_add(component)
            .ok_or_else(|| "The duration is too large.".to_owned())?;
        saw_component = true;
    }
    if !saw_component {
        return Err(format!("Enter a duration or date, for example {TTL_HINT}."));
    }
    Ok((total > 0).then_some(total))
}

fn parse_local_expiry(text: &str, now: u64) -> Result<u64, String> {
    let normalized = text.replace(['T', 't'], " ");
    let parts: Vec<&str> = normalized.split_whitespace().collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(date_format_error());
    }
    let (year, month, day) = parse_date_parts(parts[0])?;
    let (hour, minute, second) = if parts.len() == 2 {
        parse_time_parts(parts[1])?
    } else {
        (23, 59, 59)
    };
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err(date_format_error());
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(date_format_error()),
    };
    if day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return Err(date_format_error());
    }
    let timestamp =
        crate::win_security::local_datetime_to_unix(year, month, day, hour, minute, second)?;
    if timestamp <= now {
        return Err("The expiry date must be in the future (entered in local time).".to_owned());
    }
    Ok(timestamp)
}

fn date_format_error() -> String {
    "Invalid TTL date. Use YYYY-MM-DD HH:MM[:SS], YYYY-MM-DD, or DD.MM.YYYY HH:MM (local time)."
        .to_owned()
}

fn parse_date_parts(token: &str) -> Result<(u16, u16, u16), String> {
    if token.contains('-') {
        let mut parts = token.split('-');
        let year = parts.next().ok_or_else(date_format_error)?;
        let month = parts.next().ok_or_else(date_format_error)?;
        let day = parts.next().ok_or_else(date_format_error)?;
        if parts.next().is_some() || year.len() != 4 {
            return Err(date_format_error());
        }
        Ok((
            year.parse().map_err(|_| date_format_error())?,
            month.parse().map_err(|_| date_format_error())?,
            day.parse().map_err(|_| date_format_error())?,
        ))
    } else if token.contains('.') {
        let mut parts = token.split('.');
        let day = parts.next().ok_or_else(date_format_error)?;
        let month = parts.next().ok_or_else(date_format_error)?;
        let year = parts.next().ok_or_else(date_format_error)?;
        if parts.next().is_some() || year.len() != 4 {
            return Err(date_format_error());
        }
        Ok((
            year.parse().map_err(|_| date_format_error())?,
            month.parse().map_err(|_| date_format_error())?,
            day.parse().map_err(|_| date_format_error())?,
        ))
    } else {
        Err(date_format_error())
    }
}

fn parse_time_parts(token: &str) -> Result<(u16, u16, u16), String> {
    let mut parts = token.split(':');
    let hour = parts.next().ok_or_else(date_format_error)?;
    let minute = parts.next().ok_or_else(date_format_error)?;
    let second = parts.next();
    if parts.next().is_some() || hour.len() > 2 || minute.len() != 2 {
        return Err(date_format_error());
    }
    let hour = hour.parse().map_err(|_| date_format_error())?;
    let minute = minute.parse().map_err(|_| date_format_error())?;
    let second = match second {
        Some(value) if value.len() == 2 => value.parse().map_err(|_| date_format_error())?,
        Some(_) => return Err(date_format_error()),
        None => 0,
    };
    Ok((hour, minute, second))
}
/// Resolves the global default and all per-file overrides before a worker is
/// started. A blank per-file field inherits the default; an explicit `0` or
/// `never` overrides it to no expiry for that file.
pub(super) fn build_import_expiry(
    default_text: &str,
    files: &[PreviewFile],
    now: u64,
) -> Result<ImportExpiry, String> {
    let default =
        parse_ttl_expression(default_text, now).map_err(|error| format!("Default TTL: {error}"))?;
    let mut by_file = BTreeMap::new();
    for file in files {
        if file.expiry_text.trim().is_empty() {
            continue;
        }
        let expires = parse_ttl_expression(&file.expiry_text, now)
            .map_err(|error| format!("TTL for {}: {error}", file.label))?;
        by_file.insert(file.key.clone(), expires);
    }
    Ok(ImportExpiry { default, by_file })
}

struct ImportWalk<'a> {
    progress: &'a Progress,
    key: &'a MasterKey,
    vault_dir: &'a Path,
    options: EncryptOptions,
    expiry: &'a ImportExpiry,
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
        file_list: Vec::new(),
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
            result.file_list.push(PreviewFile {
                key: fs::canonicalize(&path).map_err(|error| error.to_string())?,
                label: relative.clone(),
                bytes: meta.len(),
                expiry_text: String::new(),
            });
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

/// One leaf file in the import preview with its optional per-file TTL input.
pub(super) struct PreviewFile {
    pub(super) key: PathBuf,
    pub(super) label: String,
    pub(super) bytes: u64,
    pub(super) expiry_text: String,
}

pub(super) struct Preview {
    pub(super) paths: Vec<PathBuf>,
    pub(super) files: usize,
    pub(super) bytes: u64,
    pub(super) conflicts: Vec<String>,
    pub(super) file_list: Vec<PreviewFile>,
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
    pub(super) fn import_files(&mut self, paths: &[PathBuf], expiry: ImportExpiry) {
        if self.daily.read_only() {
            return;
        }
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let options = EncryptOptions {
            suite: self.preferences.new_file_suite,
            compress: self.compress_imports,
        };
        let paths = paths.to_vec();
        let vault_dir = self.vault_dir.clone();
        self.pending_source_delete = None;
        self.audit_record(
            audit::AuditCategory::Operation,
            format!("Import started: {} source(s).", paths.len()),
        );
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
                        &expiry,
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
                        &key,
                        &vault_dir,
                        source,
                        None,
                        options,
                        expiry.for_file(source),
                        progress,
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
            if let Some(expires_at) = expiry.default {
                summary.push_str(&format!(
                    " Default TTL expires at {} (Unix time {expires_at}).",
                    format_timestamp(expires_at)
                ));
            } else if expiry.by_file.is_empty() {
                summary.push_str(" New entries never expire.");
            }
            if !expiry.by_file.is_empty() {
                summary.push_str(&format!(
                    " Per-file TTL overrides applied to {} file(s).",
                    expiry.by_file.len()
                ));
            }
            summary.push_str(&format!(" New entries use {}.", options.suite.label()));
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
        let Some(key) = self.master_key.clone() else {
            return;
        };
        self.begin_job("Deleting imported originals", 0, move |progress| {
            let mut deleted_files = 0usize;
            let mut deleted_dirs = 0usize;
            let mut errors = Vec::new();
            for (path, snapshot) in &paths {
                progress.check()?;
                secure_delete_source_path(
                    &key,
                    path,
                    snapshot,
                    &mut deleted_files,
                    &mut deleted_dirs,
                    &mut errors,
                );
            }
            Ok(jobs::Output::Message(if errors.is_empty() {
                format!("Deleted original plaintext: {deleted_files} file(s), {deleted_dirs} folder(s) (best-effort overwrite with zeros).")
            } else {
                format!("Deleted original {deleted_files} file(s), {deleted_dirs} folder(s). Errors: {}", errors.join("; "))
            }))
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
    walk: &ImportWalk<'_>,
    relative_path: &str,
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
    let metadata = match walk.expiry.default {
        Some(expires_at) => match metadata.with_expires_at(expires_at) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("{relative_path}: {error}"));
                return false;
            }
        },
        None => metadata,
    };
    let destination = match unique_vault_path(walk.vault_dir) {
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
    match crate::vault_format::encrypt_directory_marker_with_options(
        walk.key,
        &destination,
        &metadata,
        walk.options,
    ) {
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
    expiry: &ImportExpiry,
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
    let walk = ImportWalk {
        progress,
        key,
        vault_dir,
        options,
        expiry,
    };
    if import_directory_marker(source_dir, &walk, &relative_root, &mut stats, errors) {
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
            if import_directory_marker(&path, walk, &relative_path, stats, errors) {
                import_directory_contents(walk, &path, &relative_path, stats, errors);
            }
        } else if file_type.is_file() {
            match import_file_entry(
                walk.key,
                walk.vault_dir,
                &path,
                Some(&relative_path),
                walk.options,
                walk.expiry.for_file(&path),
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
            &ImportExpiry::default(),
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
    fn ttl_expressions_support_compound_durations_and_local_dates() {
        let now = 1_700_000_000;
        assert_eq!(parse_ttl_expression("", now).unwrap(), None);
        assert_eq!(parse_ttl_expression("0", now).unwrap(), None);
        assert_eq!(parse_ttl_expression("never", now).unwrap(), None);
        assert_eq!(parse_ttl_expression("0s", now).unwrap(), None);
        assert_eq!(
            parse_ttl_expression("2d 3h 15m 10s", now).unwrap(),
            Some(now + 2 * 86_400 + 3 * 3_600 + 15 * 60 + 10)
        );
        assert_eq!(
            parse_ttl_expression("1 day, 30 seconds", now).unwrap(),
            Some(now + 86_430)
        );
        assert_eq!(
            parse_ttl_expression("2W 1D", now).unwrap(),
            Some(now + 15 * 86_400)
        );
        assert_eq!(
            parse_ttl_expression("10m 5s", now).unwrap(),
            Some(now + 605)
        );
        for invalid in [
            "abc",
            "-1",
            "2x",
            "d2",
            "1d 2",
            "18446744073709551615d",
            "9999999999999999999999999999999999999999",
        ] {
            assert!(
                parse_ttl_expression(invalid, now).is_err(),
                "{invalid:?} must be rejected"
            );
        }

        let date = crate::win_security::local_datetime_to_unix(2099, 1, 2, 23, 59, 59).unwrap();
        assert_eq!(parse_ttl_expression("2099-01-02", 0).unwrap(), Some(date));
        let precise = crate::win_security::local_datetime_to_unix(2099, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(
            parse_ttl_expression("2099-01-02 03:04:05", 0).unwrap(),
            Some(precise)
        );
        assert_eq!(
            parse_ttl_expression("02.01.2099 03:04", 0).unwrap(),
            Some(crate::win_security::local_datetime_to_unix(2099, 1, 2, 3, 4, 0).unwrap())
        );
        assert!(parse_ttl_expression("2000-01-01", now).is_err());
        assert!(parse_ttl_expression("2099-13-40 25:61", 0).is_err());
    }

    #[test]
    fn per_file_ttl_plan_inherits_overrides_and_can_disable_default_expiry() {
        let file = |name: &str, expiry_text: &str| PreviewFile {
            key: PathBuf::from(name),
            label: name.to_owned(),
            bytes: 1,
            expiry_text: expiry_text.to_owned(),
        };
        let files = [
            file("inherits.txt", "   "),
            file("custom.txt", "2d 3h 10s"),
            file("never.txt", "never"),
            file("date.txt", "2099-01-02"),
        ];
        let now = 1_700_000_000;
        let plan = build_import_expiry("1d 2h", &files, now).unwrap();
        assert_eq!(plan.default, Some(now + 93_600));
        assert_eq!(plan.by_file.len(), 3);
        assert_eq!(plan.by_file.get(Path::new("inherits.txt")), None);
        assert_eq!(
            plan.by_file.get(Path::new("custom.txt")),
            Some(&Some(now + 2 * 86_400 + 3 * 3_600 + 10))
        );
        assert_eq!(plan.by_file.get(Path::new("never.txt")), Some(&None));
        assert!(plan.by_file[Path::new("date.txt")].is_some());
        assert!(build_import_expiry("bad", &files, now).is_err());
        let invalid = [file("bad.txt", "soon")];
        assert!(build_import_expiry("", &invalid, now).is_err());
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

        let now = unix_timestamp_now().unwrap();
        let expires_at = parse_ttl_expression("1h", now).unwrap().unwrap();
        assert_eq!(expires_at, now + 3_600);
        let expiry = ImportExpiry {
            default: Some(expires_at),
            by_file: BTreeMap::new(),
        };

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
            &expiry,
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
            &ImportExpiry::default(),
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
