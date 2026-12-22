use crate::{
    app::{format_size, format_timestamp},
    crypto::MasterKey,
    doctor::{self, Progress, Report},
    mount::MountError,
};
use eframe::egui;
use std::{
    io::{self, Write},
    path::Path,
    sync::{atomic::Ordering, Arc},
    thread::JoinHandle,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(super) struct Space {
    pub(super) available: u64,
    total: u64,
}

impl Space {
    fn warning_level(self) -> u64 {
        // Five percent of the caller's quota, capped on large volumes.
        (self.total / 20).min(10 * 1024 * 1024 * 1024)
    }
    fn low(self) -> bool {
        self.available <= self.warning_level()
    }

    pub(super) fn query(root: &Path) -> windows::core::Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        use windows::{core::PCWSTR, Win32::Storage::FileSystem::GetDiskFreeSpaceExW};
        let path: Vec<u16> = root.as_os_str().encode_wide().chain([0]).collect();
        let (mut available, mut total) = (0, 0);
        // SAFETY: path is terminated and the output pointers live through the call.
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(path.as_ptr()),
                Some(&mut available),
                Some(&mut total),
                None,
            )?;
        }
        Ok(Self { available, total })
    }
}

fn save_preview(path: &Path, preview: &str) -> io::Result<()> {
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return Err(io::Error::other("Choose a new .json file"));
    }
    let mut file = std::fs::File::create_new(path)?;
    file.write_all(preview.as_bytes())?;
    file.sync_all()
}

#[derive(Default)]
pub(crate) struct Doctor {
    pub open: bool,
    pub isolated: bool,
    pub message: String,
    pub last_full: Option<u64>,
    progress: Arc<Progress>,
    worker: Option<JoinHandle<Result<Report, MountError>>>,
    report: Option<Report>,
    confirm: bool,
    preview: Option<String>,
    space: Option<Space>,
    last_query: Option<Instant>,
}

impl Drop for Doctor {
    fn drop(&mut self) {
        self.progress.cancel.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                eprintln!("Vault Doctor worker stopped unexpectedly");
            }
        }
    }
}

impl Doctor {
    pub fn refresh_space(&mut self, root: &Path) {
        if self
            .last_query
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
        {
            self.space = Space::query(root).ok();
            self.last_query = Some(Instant::now());
        }
    }

    pub fn space_label(&self, ui: &mut egui::Ui) {
        match self.space {
            Some(space) if space.low() => {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!(
                        "Low disk space. {} available on the vault drive. Warning threshold {}.",
                        format_size(space.available),
                        format_size(space.warning_level())
                    ),
                );
            }
            Some(space) => {
                ui.label(format!(
                    "Vault drive  •  {} available of {}",
                    format_size(space.available),
                    format_size(space.total)
                ));
            }
            None => {
                ui.label("Vault drive space unavailable.");
            }
        }
    }
    fn start(&mut self, root: &Path, key: &Arc<MasterKey>, full: bool) {
        self.preview = None;
        self.report = None;
        self.confirm = false;
        self.progress = Arc::default();
        let progress = self.progress.clone();
        let key = key.clone();
        let root = root.to_owned();
        self.message.clear();
        match std::thread::Builder::new()
            .name("vault-doctor".into())
            .spawn(move || doctor::scan(&root, &key, full, &progress))
        {
            Ok(worker) => self.worker = Some(worker),
            Err(error) => self.message = error.to_string(),
        }
    }

    pub fn panel(&mut self, ui: &mut egui::Ui, root: &Path, key: &Arc<MasterKey>) -> bool {
        ui.heading("Vault Doctor");
        if let Some(preview) = &self.preview {
            ui.label("Portable diagnostics preview. The JSON includes aggregate counts and sizes. It excludes names, paths, hashes and error messages.");
            ui.horizontal(|ui| {
                if ui.button("Save as JSON...").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("JSON", &["json"])
                        .set_file_name("CryptoSneaker-diagnostics.json")
                        .save_file()
                    {
                        self.message = match save_preview(&path, preview) {
                            Ok(()) => "Diagnostics saved.".into(),
                            Err(e) => format!("Save failed. Choose a new JSON file. {e}"),
                        };
                    }
                }
            });
            if !self.message.is_empty() {
                ui.label(&self.message);
            }
            let back = ui.button("Back to results").clicked();
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.monospace(preview);
            });
            if back {
                self.preview = None;
                self.message.clear();
            }
            return false;
        }
        ui.label("Scans never modify containers. Quick checks headers and footers. Full also verifies every unexpired block and the plaintext hash.");
        if self
            .worker
            .as_ref()
            .is_some_and(|handle| handle.is_finished())
        {
            match self.worker.take().expect("finished scan").join() {
                Ok(Ok(report)) => {
                    if report.full {
                        self.last_full = Some(report.time());
                    }
                    self.report = Some(report);
                }
                Ok(Err(error)) => self.message = error.to_string(),
                Err(_) => self.message = "Scan worker stopped unexpectedly.".into(),
            }
        }
        if let Some(time) = self.last_full {
            ui.label(format!(
                "Last full scan this session: {}",
                format_timestamp(time)
            ));
        }
        if self.worker.is_some() {
            ui.spinner();
            ui.label(format!(
                "Scanning container {}",
                self.progress.done.load(Ordering::Relaxed)
            ));
            if ui.button("Cancel scan").clicked() {
                self.progress.cancel.store(true, Ordering::Relaxed);
            }
            return false;
        }
        let mut leave = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Quick scan").clicked() {
                self.start(root, key, false);
            }
            if ui.button("Full verification + Duplicate Finder").clicked() {
                self.start(root, key, true);
            }
            if ui
                .button(if self.isolated {
                    "Lock vault"
                } else {
                    "Back to explorer"
                })
                .clicked()
            {
                leave = true;
            }
        });
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
        if let Some(r) = &self.report {
            if ui.button("Preview diagnostic report...").clicked() {
                self.preview = Some(r.portable_json(self.space.map(Space::low)));
                self.message.clear();
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                show_report(
                    ui,
                    r,
                    self.isolated,
                    &mut self.confirm,
                    &mut self.message,
                    root,
                    key,
                );
                for issue in &r.issues {
                    ui.label(issue);
                }
            });
        }
        if leave {
            self.preview = None;
            self.report = None;
            self.confirm = false;
            self.message.clear();
        }
        leave
    }
}

fn show_report(
    ui: &mut egui::Ui,
    r: &Report,
    isolated: bool,
    confirm: &mut bool,
    message: &mut String,
    root: &Path,
    key: &MasterKey,
) {
    ui.separator();
    ui.heading(if r.full {
        "Full verification"
    } else {
        "Quick scan"
    });
    ui.label(format!(
        "{} containers   |   {} passed   |   {} expired",
        r.checked, r.good, r.expired
    ));
    ui.label(format!(
        "{} unreadable   |   {} invalid   |   {} duplicate paths",
        r.unreadable, r.invalid, r.duplicates
    ));
    if let Some(time) = r.previous {
        ui.label(format!("Saved inventory: {}. Missing since then: {}. Intentional moves or deletions count too.",format_timestamp(time),r.missing));
    } else {
        ui.label("No verified inventory. Missing containers cannot be identified.");
    }
    if r.can_save() && !isolated {
        if *confirm {
            ui.label("Replace the saved list with this scan? Previously missing files will no longer be expected.");
            if ui.button("Confirm inventory update").clicked() {
                *message = match r.save(root, key) {
                    Ok(()) => "Encrypted inventory saved. Run another scan to compare.".into(),
                    Err(e) => e.to_string(),
                };
                *confirm = false;
            }
        } else if ui.button("Save encrypted inventory...").clicked() {
            *confirm = true;
        }
    }
    ui.separator();
    ui.heading("Vault statistics");
    let stats = &r.stats;
    ui.label(format!(
        "{} files  •  {} folders  •  {} original",
        stats.files,
        stats.directories,
        format_size(stats.original_bytes)
    ));
    ui.label(format!(
        "{} in containers  •  {} saved by compression",
        format_size(stats.container_bytes),
        format_size(stats.compression_saved_bytes)
    ));
    ui.small("Original sizes cover passed files. Container sizes include overhead and all readable file lengths.");
    if let Some(delta) = stats.change_since_inventory {
        let sign = if delta > 0 {
            "+"
        } else if delta < 0 {
            "-"
        } else {
            ""
        };
        ui.label(format!(
            "Change since inventory  {sign}{}",
            format_size(delta.unsigned_abs() as u64)
        ));
    } else {
        ui.small("Growth needs a saved inventory with sizes and a scan without read errors.");
    }
    ui.separator();
    ui.heading("Duplicate Finder");
    if r.full {
        ui.label(format!(
            "{} groups of identical verified files. No files are removed.",
            r.groups.len()
        ));
        for (i, group) in r.groups.iter().enumerate() {
            ui.collapsing(
                format!(
                    "Group {}  •  {} files  •  {} each",
                    i + 1,
                    group.names.len(),
                    format_size(group.size)
                ),
                |ui| {
                    for path in &group.names {
                        ui.label(path.as_str());
                    }
                },
            );
        }
    } else {
        ui.label("Run full verification to compare file contents.");
    }
    if !r.issues.is_empty() {
        ui.heading("Findings");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn space_checks_caller_capacity_and_warning_boundary() {
        let mut space = Space {
            total: 1000,
            available: 50,
        };
        assert!(space.low());
        space.available = 51;
        assert!(!space.low());
        space.total = 1 << 40;
        assert_eq!(space.warning_level(), 10 << 30);
        let local = Space::query(&std::env::temp_dir()).unwrap();
        assert!(local.total > 0);
    }
    #[test]
    fn export_matches_preview_and_never_replaces_files() {
        let path = std::env::temp_dir().join(format!(
            "diagnostic-test-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(save_preview(&path.with_extension("vault"), "{}").is_err());
        let preview = r#"{"containers":3}"#;
        save_preview(&path, preview).unwrap();
        assert!(save_preview(&path, "{}").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), preview);
        std::fs::remove_file(path).unwrap();
    }
}
