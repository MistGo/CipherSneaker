//! One cancellable job per unlocked session. The UI polls for finished workers.
use super::*;
use crate::storage::Progress;
use crate::vault_format::decrypt_stream;
use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;

pub(super) enum Output {
    Preview(super::import::Preview),
    Message(String),
    Imported(String, Vec<(PathBuf, SourceSnapshot)>),
    Image(VaultMetadata, ProtectedImage),
    Pdf(
        VaultMetadata,
        Arc<hayro::hayro_syntax::Pdf>,
        Option<ProtectedImage>,
    ),
    Page(usize, Option<ProtectedImage>),
}

pub(crate) struct Job {
    label: &'static str,
    progress: Arc<Progress>,
    worker: Option<JoinHandle<Result<Output, String>>>,
}

impl Job {
    // Join before releasing the vault lock. Do not expose paths on the lock screen.
    pub(crate) fn stop(&mut self) -> bool {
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

impl CipherSneakerApp {
    pub(super) fn begin_job(
        &mut self,
        label: &'static str,
        total: u64,
        work: impl FnOnce(&Progress) -> Result<Output, String> + Send + 'static,
    ) {
        if self.job.is_some() {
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
        let joined = job.worker.take().expect("finished worker").join();
        let result = match joined {
            Ok(result) => result,
            Err(_) => {
                job.progress.cleanup_failed.store(true, Ordering::Release);
                self.startup_cleanup_warning = Some(
                    "A background operation stopped unexpectedly. Temporary plaintext may remain; check the export destination before continuing."
                        .into(),
                );
                Err("Background operation failed.".into())
            }
        };
        let upload = |image: ProtectedImage| {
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
    let mut bytes = crate::protected::ProtectedBuffer::zeroed(0);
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
}
