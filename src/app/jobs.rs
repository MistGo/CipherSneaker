//! One cancellable job per unlocked session. The UI polls for finished workers.
use super::*;
use crate::vault_format::{create_temp_file_near, decrypt_stream};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;

#[derive(Default)]
pub(super) struct Progress {
    cancel: AtomicBool,
    cleanup_failed: AtomicBool,
    done: AtomicU64,
    total: u64,
}

impl Progress {
    pub(super) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }
    pub(super) fn check(&self) -> Result<(), String> {
        if self.cancel.load(Ordering::Acquire) {
            Err("Operation cancelled.".into())
        } else {
            Ok(())
        }
    }
    pub(super) fn advance(&self, len: usize) {
        self.done.fetch_add(len as u64, Ordering::Relaxed);
    }
}

pub(super) enum Output {
    Preview(super::daily::Preview),
    Message(String),
    Imported(String, Vec<(PathBuf, SourceSnapshot)>),
    Image(VaultMetadata, egui::ColorImage),
    Pdf(
        VaultMetadata,
        Arc<hayro::hayro_syntax::Pdf>,
        Option<egui::ColorImage>,
    ),
    Page(usize, Option<egui::ColorImage>),
}

pub(crate) struct Job {
    label: &'static str,
    progress: Arc<Progress>,
    worker: Option<JoinHandle<Result<Output, String>>>,
}

impl Job {
    // Join before releasing the vault lock. Do not expose paths on the lock screen.
    pub(super) fn stop(&mut self) -> bool {
        self.progress.cancel();
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                return false;
            }
        }
        !self.progress.cleanup_failed.load(Ordering::Acquire)
    }

    pub(crate) fn panel(&self, ui: &mut egui::Ui) {
        ui.heading(self.label);
        let done = self.progress.done.load(Ordering::Relaxed);
        let total = self.progress.total;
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
}

impl Drop for Job {
    fn drop(&mut self) {
        if self.worker.is_some() && !self.stop() {
            eprintln!("Background worker cleanup failed. Check the export destination.");
        }
    }
}

impl CryptoSneakerApp {
    pub(super) fn begin_job(
        &mut self,
        label: &'static str,
        total: u64,
        work: impl FnOnce(&Progress) -> Result<Output, String> + Send + 'static,
    ) {
        if self.job.is_some() {
            return;
        }
        let progress = Arc::new(Progress {
            total,
            ..Default::default()
        });
        let worker_progress = progress.clone();
        match std::thread::Builder::new()
            .name("vault-operation".into())
            .spawn(move || work(&worker_progress))
        {
            Ok(worker) => {
                self.job = Some(Job {
                    label,
                    progress,
                    worker: Some(worker),
                })
            }
            Err(error) if self.backups.open => self.backups.message = error.to_string(),
            Err(error) => self.status_message = Some(error.to_string()),
        }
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
        let result = job
            .worker
            .take()
            .expect("finished worker")
            .join()
            .unwrap_or_else(|_| Err("Background operation failed.".into()));
        let upload =
            |image| ctx.load_texture("secure-document", image, egui::TextureOptions::LINEAR);
        let viewer = |meta: VaultMetadata, content| SecureViewer {
            title: meta.original_name.clone(),
            content,
            hidden: self.security.screenshot_alert().is_some(),
            expires_at: meta.expires_at,
        };
        match result {
            Ok(Output::Preview(preview)) => self.daily.preview = Some(preview),
            Ok(Output::Message(message)) | Err(message) if self.backups.open => {
                self.backups.message = message
            }
            Ok(Output::Message(message)) => self.status_message = Some(message),
            Err(message) => {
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
                self.status_message = Some("Operation cancelled.".into())
            }
            Ok(Output::Imported(message, candidates)) => {
                self.refresh_entries();
                self.status_message = Some(message);
                self.pending_source_delete = (!candidates.is_empty()).then_some(candidates);
            }
            Ok(Output::Image(meta, image)) => {
                self.viewer = Some(viewer(
                    meta,
                    ViewerContent::Image {
                        size: image.resolution(),
                        texture: upload(image),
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
                        texture: image.map(upload),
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
                    *texture = rendered.map(upload);
                }
            }
        }
    }
}

fn stream(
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
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(
            usize::try_from(entry.metadata.original_size).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    stream(&key, &entry, &mut *bytes, progress)?;
    drop(key);
    let output = if kind == "image" {
        Output::Image(entry.metadata, decode_image(&bytes)?)
    } else {
        let pdf = Arc::new(
            hayro::hayro_syntax::Pdf::new(Arc::new(ZeroizingPdfBytes(bytes)))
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

fn check_space(parent: &Path, bytes: u64) -> Result<(), String> {
    let available = doctor_ui::Space::query(parent)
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

#[derive(Default)]
pub(super) struct ExportStats {
    pub files: usize,
    pub directories: usize,
    pub skipped_expired: usize,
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
        ".cryptosneaker-export-{:032x}.tmp",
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
                Output::Image(_, image) => assert_eq!(image.resolution(), [4, 3]),
                Output::Pdf(_, pdf, Some(image)) => {
                    assert_eq!(pdf.pages().len(), 1);
                    assert_eq!(image.resolution(), [80, 80]);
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
}
