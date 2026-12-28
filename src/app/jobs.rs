//! One cancellable job per unlocked session. The UI polls for finished workers.
use super::*;
use crate::storage::Progress;
use crate::vault_format::decrypt_stream;
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{
    atomic::{AtomicBool, AtomicU64},
    Mutex,
};
use std::thread::JoinHandle;

type Apply = Box<dyn FnOnce(&mut CipherSneakerApp) + Send>;

pub(super) enum Output {
    Apply(Apply),
    Preview(super::import::Preview),
    Entries(EntryLoad),
    Message(String),
    Imported(String, Vec<(PathBuf, SourceSnapshot)>),
    Deleted(DeleteReport),
    Image(VaultMetadata, ProtectedImage),
    Media(VaultMetadata, MediaKind, MediaSession),
    Pdf(
        VaultMetadata,
        Arc<hayro::hayro_syntax::Pdf>,
        Option<ProtectedImage>,
    ),
    Page(usize, Option<ProtectedImage>),
}

/// Result of a background explorer scan. Only counts and decrypted metadata
/// cross the worker boundary; individual read failures stay private.
pub(super) struct EntryLoad {
    pub(super) entries: Vec<VaultEntry>,
    pub(super) read_errors: usize,
    pub(super) removed: usize,
    pub(super) purge_errors: Vec<String>,
}

/// Outcome of a cancellable deletion job.
pub(super) struct DeleteReport {
    pub(super) deleted: usize,
    pub(super) failed: usize,
    pub(super) skipped: usize,
    pub(super) errors: Vec<String>,
    pub(super) cancelled: bool,
}

/// A container selected for background deletion.
pub(super) struct DeleteTarget {
    pub(super) path: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobKind {
    Operation,
    Deletion,
    Loading,
}

pub(crate) struct Job {
    label: &'static str,
    kind: JobKind,
    progress: Arc<Progress>,
    worker: Option<JoinHandle<Result<Output, String>>>,
    created_at: Instant,
    visible_after: Duration,
    deferred: Vec<Apply>,
}

impl Job {
    /// Returns whether this job owns the final encrypted Secure Notes save.
    pub(crate) fn is_secure_notes_save(&self) -> bool {
        self.label == "Saving secure notes"
    }

    /// Joins a final secure-notes save and applies its UI result before the
    /// vault state is wiped during locking or application shutdown.
    pub(crate) fn finish_and_apply(&mut self, app: &mut CipherSneakerApp) -> bool {
        self.deferred.clear();
        let Some(worker) = self.worker.take() else {
            return true;
        };
        match worker.join() {
            Ok(Ok(Output::Apply(finish))) => {
                finish(app);
                !self.progress.cleanup_failed.load(Ordering::Acquire)
            }
            Ok(Ok(_)) => !self.progress.cleanup_failed.load(Ordering::Acquire),
            Ok(Err(_)) | Err(_) => false,
        }
    }

    // Join before releasing the vault lock. Do not expose paths on the lock screen.
    pub(crate) fn stop(
        &mut self,
        _config: &mut Option<VaultConfig>,
        _mount: &mut Option<MountedVault>,
    ) -> bool {
        self.progress.cancel();
        self.deferred.clear();
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                return false;
            }
        }
        !self.progress.cleanup_failed.load(Ordering::Acquire)
    }

    pub(crate) fn interruption_warning(&self) -> &'static str {
        match self.kind {
            JobKind::Operation => {
                "The background operation did not confirm that its temporary plaintext was removed. Check the export destination."
            }
            JobKind::Deletion => {
                "The background deletion did not confirm completion. Some vault containers may remain or a partially overwritten container may be unusable. Inspect the vault before retrying."
            }
            JobKind::Loading => "Background vault loading did not complete.",
        }
    }

    pub(crate) fn panel(&self, ui: &mut egui::Ui) {
        ui.ctx().request_repaint_after(Duration::from_millis(50));
        ui.heading(self.label);
        if !self.deferred.is_empty() {
            ui.label(format!("{} background step(s) queued", self.deferred.len()));
        }
        let done = self.progress.done.load(Ordering::Relaxed);
        let total = self.progress.total.load(Ordering::Relaxed);
        if self.kind == JobKind::Loading {
            if total == 0 {
                ui.spinner();
                ui.label("Finding vault files…");
                return;
            }
            let ratio = (done as f64 / total as f64).clamp(0.0, 1.0) as f32;
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("{done} / {total} files"));
            });
            ui.add(egui::ProgressBar::new(ratio).show_percentage());
            if total > 0 && done >= total {
                ui.label("All file headers checked; finalizing the entry list...");
            } else {
                ui.label(
                    "Reading and authenticating encrypted file headers. The window remains responsive while this runs.",
                );
            }
            return;
        }
        if total > 0 {
            ui.add(
                egui::ProgressBar::new((done as f64 / total as f64).min(1.0) as f32)
                    .show_percentage(),
            );
            ui.label(format!("{} / {}", format_size(done), format_size(total)));
        }
        if total == 0 && done > 0 {
            ui.label(format!("{} processed", format_size(done)));
        }
        if done >= total {
            ui.spinner();
            ui.label("Processing...");
        }
        if self.progress.cancel.load(Ordering::Relaxed) {
            ui.label("Cancelling...");
        } else if ui.button("Cancel").clicked() {
            self.progress.cancel();
        }
    }

    /// Background refreshes stay hidden briefly so a fast periodic scan does
    /// not flash over the explorer. They also never replace an open viewer or
    /// editor; the applied result is still delivered to the normal UI state.
    pub(crate) fn should_show(&self, private_surface_open: bool) -> bool {
        !self.deferred.is_empty()
            || self.kind != JobKind::Loading
            || (!private_surface_open && self.created_at.elapsed() >= self.visible_after)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if self.worker.is_some() && !self.stop(&mut None, &mut None) {
            eprintln!("{}", self.interruption_warning());
        }
    }
}

impl CipherSneakerApp {
    pub(super) fn begin_job(
        &mut self,
        label: &'static str,
        total: u64,
        work: impl FnOnce(&Progress) -> Result<Output, String> + Send + 'static,
    ) {
        self.begin_job_with_kind(label, total, JobKind::Operation, work);
    }

    pub(super) fn begin_job_with_kind(
        &mut self,
        label: &'static str,
        total: u64,
        kind: JobKind,
        work: impl FnOnce(&Progress) -> Result<Output, String> + Send + 'static,
    ) {
        if let Some(active) = &mut self.job {
            active.deferred.push(Box::new(move |app| {
                app.begin_job_with_kind(label, total, kind, work)
            }));
            return;
        }
        let progress = Arc::new(Progress::new(total));
        let mut instance = [0u8; 8];
        if let Err(error) = crypto::fill_random(&mut instance) {
            self.status_message = Some(format!("Could not start background work: {error}"));
            return;
        }
        let cleanup_directory =
            crate::storage::pending_cleanup_directory().unwrap_or_else(|| self.vault_dir.clone());
        progress.set_cleanup_journal(cleanup_directory.join(format!(
            ".ciphersneaker-cleanup-{}-{:016x}.dat",
            std::process::id(),
            u64::from_le_bytes(instance)
        )));
        let worker_progress = progress.clone();
        match std::thread::Builder::new()
            .name("vault-operation".into())
            .spawn(move || work(&worker_progress))
        {
            Ok(worker) => {
                self.job = Some(Job {
                    label,
                    kind,
                    progress,
                    worker: Some(worker),
                    created_at: Instant::now(),
                    deferred: Vec::new(),
                    visible_after: Duration::ZERO,
                })
            }
            Err(error) if self.backups.open => self.backups.message = error.to_string(),
            Err(error) => self.status_message = Some(error.to_string()),
        }
    }

    pub(super) fn begin_deletion_job(&mut self, paths: Vec<PathBuf>) {
        self.begin_job_with_kind(
            "Shredding deleted containers",
            0,
            JobKind::Deletion,
            move |progress| {
                let mut total = 0u64;
                let mut targets = Vec::with_capacity(paths.len());
                for path in paths {
                    progress.check()?;
                    if let Ok(meta) = fs::symlink_metadata(&path) {
                        if meta.is_file() {
                            total = total.saturating_add(meta.len());
                        }
                    }
                    targets.push(DeleteTarget { path });
                }
                progress.total.store(total, Ordering::Relaxed);
                Ok(Output::Deleted(delete_targets(&targets, progress)))
            },
        );
    }

    /// Starts an asynchronous explorer scan. `eager` shows the progress panel
    /// immediately for the initial post-unlock load; periodic refreshes use a
    /// short delay so a fast scan does not flash over the explorer.
    pub(super) fn begin_entry_load(&mut self, eager: bool) -> bool {
        if self.doctor.open || self.mount.is_some() {
            return false;
        }
        let Some(key) = self.master_key.clone() else {
            self.entries.clear();
            return false;
        };
        if self.job.is_some() {
            self.entries_refresh_pending = true;
            return false;
        }
        let root = self.vault_dir.clone();
        let read_only = self.daily.read_only();
        self.last_refresh = Instant::now();
        self.entries_refresh_pending = false;
        self.begin_job_with_kind(
            "Loading vault files",
            0,
            JobKind::Loading,
            move |progress| {
                let (paths, errors) = collect_entry_paths(&root, progress)?;
                progress.total.store(paths.len() as u64, Ordering::Relaxed);
                load_entries(&key, &paths, errors, read_only, progress)
            },
        );
        let started = self.job.is_some();
        if let Some(job) = self.job.as_mut() {
            job.visible_after = if eager {
                Duration::ZERO
            } else {
                Duration::from_millis(150)
            };
        }
        started
    }

    pub(crate) fn poll_job(&mut self, ctx: &egui::Context) {
        if !self
            .job
            .as_ref()
            .and_then(|job| job.worker.as_ref())
            .is_some_and(|worker| worker.is_finished())
        {
            return;
        }
        let mut job = self.job.take().expect("finished job");
        let job_label = job.label;
        let joined = job.worker.take().expect("finished worker").join();
        let result = match joined {
            Ok(result) => result,
            Err(_) => {
                job.progress.cleanup_failed.store(true, Ordering::Release);
                self.startup_cleanup_warning = Some(job.interruption_warning().into());
                Err("Background operation failed.".into())
            }
        };
        let upload = |image: &ProtectedImage| {
            ctx.load_texture(
                "secure-document",
                image.to_color_image(),
                egui::TextureOptions::LINEAR,
            )
        };
        let viewer = |meta: VaultMetadata, content| SecureViewer {
            title: meta.original_name.clone(),
            content,
            hidden: self.security.screenshot_alert().is_some(),
            expires_at: meta.expires_at,
        };
        match result {
            Ok(Output::Preview(preview)) => {
                self.daily.preview = Some(preview);
                self.daily.import_error = None;
            }
            Ok(Output::Entries(load)) => {
                self.entries = load.entries;
                self.read_errors = load.read_errors;
                if load.removed > 0 {
                    let mut message = format!("Removed {} expired container(s).", load.removed);
                    if !load.purge_errors.is_empty() {
                        message.push_str(&format!(" Errors: {}", load.purge_errors.join("; ")));
                    }
                    self.status_message = Some(message);
                }
                if self
                    .selected_entry
                    .is_some_and(|selected| selected >= self.entries.len())
                {
                    self.selected_entry = None;
                }
                self.last_refresh = Instant::now();
                self.entry_load_interval = job
                    .created_at
                    .elapsed()
                    .saturating_mul(4)
                    .max(Duration::from_secs(3))
                    .min(Duration::from_secs(120));
                if std::mem::take(&mut self.mount_after_entry_load)
                    && self.mount.is_none()
                    && self.master_key.is_some()
                    && self.screen == Screen::Explorer
                    && !self.recovery.open
                {
                    self.toggle_mount();
                }
            }
            Ok(Output::Deleted(report)) => {
                self.range_cache.clear();
                self.pending_delete = None;
                self.selected_entry = None;
                self.refresh_entries();
                let mut message = if report.cancelled {
                    format!(
                        "Deletion cancelled after {} container(s); {} not processed.",
                        report.deleted, report.skipped
                    )
                } else {
                    format!(
                        "Deleted {} container(s). Live containers were overwritten with zeros before unlinking; SSD, journal, snapshot and backup copies are not guaranteed erased.",
                        report.deleted
                    )
                };
                if report.failed > 0 {
                    message.push_str(&format!(
                        " {} failed: {}",
                        report.failed,
                        report.errors.join("; ")
                    ));
                }
                self.audit_record(
                    audit::AuditCategory::Operation,
                    format!("{job_label}: {message}"),
                );
                self.status_message = Some(message);
            }
            Ok(Output::Message(message)) | Err(message) if self.backups.open => {
                self.audit_record(
                    audit::AuditCategory::Operation,
                    format!("{job_label}: {message}"),
                );
                self.backups.message = message
            }
            Ok(Output::Message(message)) => {
                self.audit_record(
                    audit::AuditCategory::Operation,
                    format!("{job_label}: {message}"),
                );
                self.status_message = Some(message);
            }
            Err(message) => {
                self.audit_record(
                    audit::AuditCategory::Operation,
                    format!("{job_label} failed: {message}"),
                );
                if let Some(SecureViewer {
                    content: ViewerContent::Pdf { error, .. },
                    ..
                }) = &mut self.viewer
                {
                    *error = Some(message);
                } else {
                    self.status_message = Some(message);
                }
            }
            _ if job.progress.check().is_err() => {
                self.audit_record(
                    audit::AuditCategory::Operation,
                    format!("{job_label}: cancelled"),
                );
                self.status_message = Some("Operation cancelled.".into())
            }
            Ok(Output::Apply(finish)) => finish(self),
            Ok(Output::Imported(message, candidates)) => {
                self.refresh_entries();
                self.audit_record(
                    audit::AuditCategory::Operation,
                    format!("{job_label}: {message}"),
                );
                self.status_message = Some(message);
                self.pending_source_delete = (!candidates.is_empty()).then_some(candidates);
            }
            Ok(Output::Image(meta, image)) => {
                self.viewer = Some(viewer(
                    meta,
                    ViewerContent::Image {
                        size: image.resolution(),
                        texture: upload(&image),
                        source: image,
                    },
                ));
            }
            Ok(Output::Media(meta, kind, session)) => {
                self.viewer = Some(viewer(
                    meta.clone(),
                    ViewerContent::Media {
                        kind,
                        total_size: meta.original_size,
                        session,
                    },
                ));
            }
            Ok(Output::Pdf(meta, pdf, image)) => {
                self.viewer = Some(viewer(
                    meta,
                    ViewerContent::Pdf {
                        total_pages: pdf.pages().len(),
                        page: 0,
                        pdf,
                        error: image
                            .is_none()
                            .then(|| "Page 1 has no renderable content.".to_owned()),
                        texture: image.as_ref().map(upload),
                    },
                ));
            }
            Ok(Output::Page(target, rendered)) => {
                if let Some(SecureViewer {
                    content:
                        ViewerContent::Pdf {
                            page,
                            texture,
                            error,
                            ..
                        },
                    ..
                }) = &mut self.viewer
                {
                    *page = target;
                    *error = rendered
                        .is_none()
                        .then(|| format!("Page {} has no renderable content.", target + 1));
                    *texture = rendered.map(|image| upload(&image));
                }
            }
        }
        if !job.deferred.is_empty() {
            let mut deferred = std::mem::take(&mut job.deferred);
            let start = deferred.remove(0);
            start(self);
            if let Some(active) = self.job.as_mut() {
                active.deferred.extend(deferred);
            }
        }
        if self.entries_refresh_pending && self.job.is_none() {
            self.entries_refresh_pending = false;
            self.begin_entry_load(true);
        }
    }
}

/// Enumerates regular `.vault` candidates without reading or decrypting any
/// file contents.
fn collect_entry_paths(
    vault_dir: &Path,
    progress: &Progress,
) -> Result<(Vec<PathBuf>, usize), String> {
    let mut paths = Vec::new();
    let mut read_errors = 0usize;
    if let Ok(directory) = fs::read_dir(vault_dir) {
        for entry in directory {
            progress.check()?;
            let Ok(entry) = entry else {
                read_errors = read_errors.saturating_add(1);
                continue;
            };
            let path = entry.path();
            if !crate::vault_format::has_vault_extension(&path) {
                continue;
            }
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                read_errors = read_errors.saturating_add(1);
                continue;
            }
            paths.push(path);
        }
    } else {
        read_errors = read_errors.saturating_add(1);
    }
    Ok((paths, read_errors))
}

/// Off-thread metadata scan used by the explorer loader. Each iteration
/// authenticates one encrypted header and advances one file of progress.
fn load_entries(
    key: &MasterKey,
    paths: &[PathBuf],
    initial_read_errors: usize,
    read_only: bool,
    progress: &Progress,
) -> Result<Output, String> {
    load_entries_with_hook(
        key,
        paths,
        initial_read_errors,
        read_only,
        progress,
        &mut |_| {},
    )
}

fn load_entries_with_hook(
    key: &MasterKey,
    paths: &[PathBuf],
    initial_read_errors: usize,
    read_only: bool,
    progress: &Progress,
    after_file: &mut dyn FnMut(&Progress),
) -> Result<Output, String> {
    let mut entries = Vec::with_capacity(paths.len());
    let mut read_errors = initial_read_errors;
    for path in paths {
        progress.check()?;
        if let Ok(metadata) = read_metadata_from_file(key, path) {
            entries.push(VaultEntry {
                disk_path: path.clone(),
                metadata,
            });
        } else {
            read_errors = read_errors.saturating_add(1);
        }
        progress.advance(1);
        after_file(progress);
    }
    entries.sort_by(|left, right| {
        left.metadata
            .relative_path_str()
            .to_ascii_lowercase()
            .cmp(&right.metadata.relative_path_str().to_ascii_lowercase())
            .then_with(|| {
                left.metadata
                    .relative_path_str()
                    .cmp(right.metadata.relative_path_str())
            })
    });
    let (removed, purge_errors) = super::session::purge_expired_entries(&mut entries, read_only);
    progress.check()?;
    Ok(Output::Entries(EntryLoad {
        entries,
        read_errors,
        removed,
        purge_errors,
    }))
}

/// Deletes complete containers in order. Cancellation is checked between each
/// secure-overwrite chunk so a long deletion can stop promptly.
fn delete_targets(targets: &[DeleteTarget], progress: &Progress) -> DeleteReport {
    delete_targets_with_hook(targets, progress, &mut |_| {})
}

fn delete_targets_with_hook(
    targets: &[DeleteTarget],
    progress: &Progress,
    after_target: &mut dyn FnMut(usize),
) -> DeleteReport {
    let mut report = DeleteReport {
        deleted: 0,
        failed: 0,
        skipped: 0,
        errors: Vec::new(),
        cancelled: false,
    };
    for (index, target) in targets.iter().enumerate() {
        if progress.check().is_err() {
            report.cancelled = true;
            report.skipped = targets.len() - index;
            break;
        }
        let result = crate::versions::delete_with_progress(&target.path, &mut |bytes| {
            progress
                .check()
                .map_err(|_| io::Error::new(io::ErrorKind::Interrupted, "deletion cancelled"))?;
            progress.advance(bytes);
            Ok(())
        });
        match result {
            Ok(()) => report.deleted += 1,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                report.cancelled = true;
                report.skipped = targets.len().saturating_sub(index + 1);
                break;
            }
            Err(error) => {
                report.failed += 1;
                report
                    .errors
                    .push(format!("{}: {error}", target.path.display()));
            }
        }
        after_target(index);
    }
    report
}

pub(super) fn stream(
    key: &MasterKey,
    entry: &VaultEntry,
    out: &mut impl Write,
    progress: &Progress,
) -> Result<(), String> {
    progress.check()?;
    let file = fs::File::open(&entry.disk_path).map_err(|e| e.to_string())?;
    let (meta, _) = decrypt_stream(key, file, |bytes| {
        progress.check().map_err(io::Error::other)?;
        out.write_all(bytes)?;
        progress.advance(bytes.len());
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    if meta != entry.metadata {
        return Err("Container metadata changed. Refresh and retry.".into());
    }
    progress.check()
}

pub(super) fn preview(
    key: Arc<MasterKey>,
    entry: VaultEntry,
    kind: &str,
    progress: &Progress,
) -> Result<Output, String> {
    let mut bytes = crate::protected::ProtectedBuffer::empty();
    stream(&key, &entry, &mut bytes, progress)?;
    drop(key);
    let output = if kind == "image" {
        Output::Image(entry.metadata, decode_image(&bytes)?)
    } else {
        let pdf = Arc::new(
            hayro::hayro_syntax::Pdf::new(Arc::new(PinnedPdfBytes(bytes)))
                .map_err(|e| format!("Invalid PDF: {e:?}"))?,
        );
        if pdf.pages().is_empty() {
            return Err("PDF has no pages".into());
        }
        progress.check()?;
        let image = render_pdf_page(&pdf, 0)?;
        Output::Pdf(entry.metadata, pdf, image)
    };
    progress.check()?;
    Ok(output)
}

/// Starts a streaming ffplay backend. Plaintext is authenticated and written
/// to the player's stdin in 64 KiB chunks, so no media file is created on disk
/// and the application never accumulates the complete plaintext.
pub(super) fn start_media_stream(
    key: Arc<MasterKey>,
    entry: VaultEntry,
    kind: MediaKind,
    progress: &Progress,
) -> Result<Output, String> {
    progress.check()?;
    let processed = Arc::new(AtomicU64::new(0));
    let finished = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let error = Arc::new(Mutex::new(None));
    let session = MediaSession::new(
        processed.clone(),
        finished.clone(),
        stop.clone(),
        error.clone(),
    );

    let mut command = Command::new("ffplay");
    command
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-autoexit",
            "-nostdin",
        ])
        .arg("-i")
        .arg("pipe:0")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if kind == MediaKind::Audio {
        command.arg("-nodisp");
    } else {
        command.args(["-window_title", "CipherSneaker Secure Viewer"]);
    }
    let mut child = command.spawn().map_err(|error| {
        format!("Could not start ffplay. Install ffmpeg and ensure ffplay is on PATH: {error}")
    })?;
    let Some(mut input) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("ffplay did not provide a streaming input pipe".to_owned());
    };
    let path = entry.disk_path.clone();
    let expected = entry.metadata.clone();
    std::thread::spawn(move || {
        let mut result = (|| -> Result<(), String> {
            let file = std::fs::File::open(&path).map_err(|error| error.to_string())?;
            let (metadata, _) = decrypt_stream(&key, file, |bytes| {
                if stop.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(crate::vault_format::VaultError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "media stream stopped",
                    )));
                }
                input.write_all(bytes)?;
                processed.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            })
            .map_err(|error| error.to_string())?;
            if metadata != expected {
                return Err("Container metadata changed while streaming media".to_owned());
            }
            Ok(())
        })();
        if result.is_err() {
            drop(input);
            let _ = child.kill();
            let _ = child.wait();
        } else {
            drop(input);
            match child.wait() {
                Ok(status)
                    if status.success() || stop.load(std::sync::atomic::Ordering::Acquire) => {}
                Ok(status) => result = Err(format!("ffplay exited with status {status}")),
                Err(error) => result = Err(error.to_string()),
            }
        }
        if let Err(message) = result {
            if let Ok(mut slot) = error.lock() {
                *slot = Some(message);
            }
        }
        finished.store(true, std::sync::atomic::Ordering::Release);
    });
    Ok(Output::Media(entry.metadata, kind, session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_format::{encrypt_bytes, BLOCK_PLAIN_SIZE};
    use std::sync::atomic::AtomicU64;
    struct Fixture {
        dir: PathBuf,
        key: MasterKey,
    }
    impl Fixture {
        fn new() -> Self {
            let mut random = [0; 16];
            crypto::fill_random(&mut random).unwrap();
            let dir =
                std::env::temp_dir().join(format!("jobs-{:032x}", u128::from_le_bytes(random)));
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
    fn previews_decode_authenticated_image_and_pdf_in_workers() {
        let f = Fixture::new();
        let mut png = io::Cursor::new(Vec::new());
        image::DynamicImage::new_rgba8(4, 3)
            .write_to(&mut png, image::ImageFormat::Png)
            .unwrap();
        let mut pdf = String::from("%PDF-1.4\n");
        let mut offsets = Vec::new();
        for object in [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 64 64] /Resources << >> >>",
        ] {
            offsets.push(pdf.len());
            pdf.push_str(&format!("{} 0 obj\n{object}\nendobj\n", offsets.len()));
        }
        let xref = pdf.len();
        pdf.push_str("xref\n0 4\n0000000000 65535 f \n");
        for offset in offsets {
            pdf.push_str(&format!("{offset:010} 00000 n \n"));
        }
        pdf.push_str(&format!(
            "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
        ));
        for (kind, mime, bytes) in [
            ("image", "image/png", png.get_ref().as_slice()),
            ("pdf", "application/pdf", pdf.as_bytes()),
        ] {
            let entry = f.entry(
                VaultMetadata::new(kind, bytes.len() as u64, 1, mime).unwrap(),
                bytes,
            );
            let worker = std::thread::spawn(move || {
                preview(
                    Arc::new(MasterKey::from_bytes([7; 32])),
                    entry,
                    kind,
                    &Progress::default(),
                )
            });
            match worker.join().unwrap().unwrap() {
                Output::Image(_, image) => {
                    assert_eq!(image.resolution(), [4, 3]);
                    assert!(image.pixels.is_memory_locked());
                }
                Output::Pdf(_, pdf, Some(image)) => {
                    assert_eq!(pdf.pages().len(), 1);
                    assert_eq!(image.resolution(), [80, 80]);
                    assert!(image.pixels.is_memory_locked());
                }
                _ => panic!("expected decoded document"),
            }
        }
    }

    #[test]
    fn cancelled_import_does_not_publish_a_partial_container() {
        let f = Fixture::new();
        let source = f.dir.join("input");
        let target = f.dir.join("partial.vault");
        let data = vec![7; 3 * BLOCK_PLAIN_SIZE];
        fs::write(&source, &data).unwrap();
        let meta = VaultMetadata::new("input", data.len() as u64, 1, "text/plain").unwrap();
        let bytes = AtomicU64::default();
        let result = crate::vault_format::encrypt_open_file(
            &f.key,
            fs::File::open(&source).unwrap(),
            &target,
            &meta,
            EncryptOptions::default(),
            &|n| {
                if bytes.fetch_add(n as u64, Ordering::Relaxed) >= BLOCK_PLAIN_SIZE as u64 {
                    return Err(io::Error::other("cancelled"));
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&source).unwrap(), data);
        assert_eq!(fs::read_dir(&f.dir).unwrap().count(), 1);
    }

    fn deletion_fixture(f: &Fixture, names: &[(&str, usize)]) -> Vec<DeleteTarget> {
        names
            .iter()
            .map(|(name, length)| {
                let path = f.dir.join(name);
                fs::write(&path, vec![0x5a; *length]).unwrap();
                DeleteTarget { path }
            })
            .collect()
    }

    #[test]
    fn background_deletion_reports_partial_failure_and_continues() {
        let f = Fixture::new();
        let missing = f.dir.join("missing.vault");
        let existing = f.dir.join("existing.vault");
        fs::write(&existing, vec![0x6b; 5000]).unwrap();
        let targets = vec![
            DeleteTarget {
                path: missing.clone(),
            },
            DeleteTarget {
                path: existing.clone(),
            },
        ];
        let progress = Progress::new(5001);
        let report = delete_targets(&targets, &progress);
        assert_eq!(report.deleted, 1);
        assert_eq!(report.failed, 1);
        assert_eq!(report.skipped, 0);
        assert!(!report.cancelled);
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("missing.vault"));
        assert!(!missing.exists());
        assert!(!existing.exists());
        assert_eq!(progress.done.load(Ordering::Relaxed), 5000);
    }

    #[test]
    fn background_deletion_cancels_only_between_complete_files() {
        let f = Fixture::new();
        let targets = deletion_fixture(
            &f,
            &[
                ("first.vault", 300_000),
                ("second.vault", 200_000),
                ("third.vault", 100_000),
            ],
        );
        let progress = Progress::new(600_000);
        let report = delete_targets_with_hook(&targets, &progress, &mut |index| {
            if index == 0 {
                progress.cancel();
            }
        });
        assert!(report.cancelled);
        assert_eq!(report.deleted, 1);
        assert_eq!(report.failed, 0);
        assert_eq!(report.skipped, 2);
        assert!(!targets[0].path.exists());
        assert_eq!(fs::read(&targets[1].path).unwrap(), vec![0x5a; 200_000]);
        assert_eq!(fs::read(&targets[2].path).unwrap(), vec![0x5a; 100_000]);
        assert_eq!(progress.done.load(Ordering::Relaxed), 300_000);
        assert!(progress.check().is_err());
    }

    #[test]
    fn background_deletion_cancelled_before_start_touches_nothing() {
        let f = Fixture::new();
        let targets = deletion_fixture(&f, &[("one.vault", 17), ("two.vault", 23)]);
        let progress = Progress::new(40);
        progress.cancel();
        let report = delete_targets(&targets, &progress);
        assert!(report.cancelled);
        assert_eq!(report.deleted, 0);
        assert_eq!(report.skipped, 2);
        assert_eq!(fs::read(&targets[0].path).unwrap(), vec![0x5a; 17]);
        assert_eq!(fs::read(&targets[1].path).unwrap(), vec![0x5a; 23]);
        assert_eq!(progress.done.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn background_entry_load_counts_each_candidate_and_reports_private_read_errors() {
        let f = Fixture::new();
        for (name, data) in [("z.txt", b"zzz".as_slice()), ("a.txt", b"aa".as_slice())] {
            let metadata = VaultMetadata::new(name, data.len() as u64, 1, "text/plain").unwrap();
            f.entry(metadata, data);
        }
        fs::write(f.dir.join("broken.vault"), b"not a container").unwrap();
        fs::write(f.dir.join("ignored.txt"), b"not a vault extension").unwrap();
        fs::create_dir(f.dir.join("directory.vault")).unwrap();

        let (paths, initial_errors) = collect_entry_paths(&f.dir, &Progress::default()).unwrap();
        assert_eq!(paths.len(), 3);
        assert_eq!(initial_errors, 1);
        let progress = Progress::new(paths.len() as u64);
        let mut observed = Vec::new();
        let loaded = load_entries_with_hook(
            &f.key,
            &paths,
            initial_errors,
            true,
            &progress,
            &mut |progress| observed.push(progress.done.load(Ordering::Relaxed)),
        )
        .unwrap();
        assert_eq!(observed, [1, 2, 3]);
        let Output::Entries(load) = loaded else {
            panic!("expected loaded entries");
        };
        assert_eq!(
            load.entries
                .iter()
                .map(|entry| entry.metadata.original_name.as_str())
                .collect::<Vec<_>>(),
            ["a.txt", "z.txt"]
        );
        assert_eq!(load.read_errors, 2, "directory entry and damaged file");
        assert_eq!(load.removed, 0);
        assert!(load.purge_errors.is_empty());
        assert_eq!(progress.done.load(Ordering::Relaxed), 3);
        assert_eq!(progress.total.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn cancelled_entry_load_publishes_no_partial_list() {
        let f = Fixture::new();
        let metadata = VaultMetadata::new("one.txt", 1, 1, "text/plain").unwrap();
        f.entry(metadata, b"x");
        let (paths, errors) = collect_entry_paths(&f.dir, &Progress::default()).unwrap();
        let progress = Progress::new(paths.len() as u64);
        progress.cancel();
        let result = load_entries(&f.key, &paths, errors, true, &progress);
        assert!(result.is_err());
        assert_eq!(progress.done.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn loading_job_is_eager_only_for_initial_unlock_and_hidden_over_private_surfaces() {
        let progress = Arc::new(Progress::new(4));
        let eager = Job {
            label: "Loading vault files",
            kind: JobKind::Loading,
            progress: progress.clone(),
            worker: None,
            created_at: Instant::now(),
            deferred: Vec::new(),
            visible_after: Duration::ZERO,
        };
        assert!(eager.should_show(false));
        assert!(!eager.should_show(true));
        let periodic = Job {
            label: "Loading vault files",
            kind: JobKind::Loading,
            progress,
            worker: None,
            created_at: Instant::now(),
            deferred: Vec::new(),
            visible_after: Duration::from_secs(60),
        };
        assert!(!periodic.should_show(false));
        assert!(!periodic.should_show(true));
    }
}
