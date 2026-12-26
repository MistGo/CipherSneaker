use super::{format_size, format_timestamp, unix_timestamp_now, CipherSneakerApp};
use crate::versions::{self, Status};
use eframe::egui;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Panel {
    pub open: bool,
    target: Option<PathBuf>,
    history: Vec<versions::Version>,
    rows: Vec<versions::Recovery>,
    label: String,
    confirm: Option<usize>,
    message: String,
    preview: Option<(usize, Zeroizing<String>)>,
}

impl Panel {
    pub(crate) fn hide_preview(&mut self) {
        self.preview = None;
    }
}

impl CipherSneakerApp {
    pub(crate) fn scan_recovery(&mut self, manual: bool) {
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let panel = Panel {
            open: true,
            ..Default::default()
        };
        let root = self.vault_dir.clone();
        self.recovery = panel;
        self.begin_job("Scanning crash recovery", 0, move |progress| {
            progress.check()?;
            match versions::scan(&root, &key) {
                Ok(rows) => Ok(super::jobs::Output::Apply(Box::new(move |app| {
                    app.recovery.open = manual || !rows.is_empty();
                    app.recovery.rows = rows;
                }))),
                Err(error) => Ok(super::jobs::Output::Apply(Box::new(move |app| {
                    app.recovery.message = format!("Cannot verify the save journal. {error}");
                    app.recovery.open = manual;
                }))),
            }
        });
    }
    pub(crate) fn history_for(&mut self, index: usize) {
        let Some(entry) = self.entries.get(index) else {
            return;
        };
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let panel = Panel {
            open: true,
            target: Some(entry.disk_path.clone()),
            ..Default::default()
        };
        self.recovery = panel;
        let path = entry.disk_path.clone();
        self.begin_job("Loading document history", 0, move |progress| {
            progress.check()?;
            match versions::list(&path, &key) {
                Ok(list) => Ok(super::jobs::Output::Apply(Box::new(move |app| {
                    app.recovery.history = list;
                }))),
                Err(error) => Ok(super::jobs::Output::Apply(Box::new(move |app| {
                    app.recovery.message = error.to_string();
                }))),
            }
        });
    }
    pub(crate) fn crash_panel(&mut self, ui: &mut egui::Ui) {
        if ui.button("Back to explorer").clicked() {
            self.recovery = Panel::default();
            return;
        }
        if self.security.screenshot_alert().is_some() {
            self.recovery.preview = None;
            if ui.button("Content hidden • Show again").clicked() {
                self.show_again();
            }
            return;
        }
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let ro = self.daily.read_only();
        let panel = &mut self.recovery;
        if !panel.message.is_empty() {
            ui.label(&panel.message);
        }
        if let Some(target) = panel.target.clone() {
            ui.heading("Document history");
            let Some(entry) = self.entries.iter().find(|e| e.disk_path == target) else {
                ui.label("Document unavailable.");
                return;
            };
            ui.label(entry.metadata.relative_path_str());
            ui.label("10 versions • 32 MiB total per document • oldest versions including checkpoints rotate out. Restoring replaces the current contents and keeps the current path.");
            if entry.metadata.original_size > 32 * 1024 * 1024 {
                ui.colored_label(crate::ui::warning_color(ui),"Current document exceeds the limit. Restoring will replace it without an automatic version.");
            }
            let mut checkpoint = None;
            if !ro {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut panel.label)
                            .hint_text("Checkpoint name")
                            .char_limit(80),
                    );
                    if ui
                        .add_enabled(
                            !panel.label.trim().is_empty(),
                            egui::Button::new("Save checkpoint"),
                        )
                        .clicked()
                    {
                        checkpoint = Some(panel.label.trim().to_owned());
                        panel.label.clear();
                        panel.message = "Saving checkpoint in the background…".into();
                    }
                });
            }
            if let Some(label) = checkpoint {
                let path = target.clone();
                let background_key = key.clone();
                let _ = panel;
                self.begin_job("Saving document checkpoint", 0, move |progress| {
                    progress.check()?;
                    let result = versions::snapshot(&path, &background_key, &label)
                        .and_then(|_| versions::list(&path, &background_key));
                    Ok(super::jobs::Output::Apply(Box::new(
                        move |app| match result {
                            Ok(list) => {
                                app.recovery.confirm = None;
                                app.recovery.history = list;
                                app.recovery.message = "Checkpoint saved.".into();
                            }
                            Err(error) => app.recovery.message = error.to_string(),
                        },
                    )))
                });
                return;
            }
            if panel.history.is_empty() {
                ui.label("No saved versions.");
            }
            let mut selected = None;
            for (i, v) in panel.history.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "{} • {} • {}",
                        format_timestamp(v.time),
                        format_size(v.size),
                        if v.label.is_empty() {
                            "Automatic"
                        } else {
                            &v.label
                        }
                    ));
                    if !ro {
                        if panel.confirm == Some(i) {
                            if ui.button("Confirm replacement").clicked() {
                                selected = Some(i);
                            }
                            if ui.button("Cancel").clicked() {
                                panel.confirm = None;
                            }
                        } else if ui.button("Restore version").clicked() {
                            panel.confirm = Some(i);
                        }
                    }
                });
            }
            if let Some(i) = selected {
                let version = panel.history[i].clone();
                let path = target.clone();
                let background_key = key.clone();
                panel.message = "Restoring version in the background…".into();
                let _ = panel;
                self.begin_job("Restoring document version", 0, move |progress| {
                    progress.check()?;
                    versions::restore(&path, &background_key, &version)
                        .map_err(|error| error.to_string())?;
                    Ok(super::jobs::Output::Apply(Box::new(|app| {
                        app.range_cache.clear();
                        app.recovery = Panel::default();
                        app.refresh_entries();
                        app.status_message = Some("Version restored.".into());
                    })))
                });
            }
            return;
        }
        ui.heading("Crash Recovery");
        ui.label("Completed saves already reached disk. Interrupted saves have no verified draft. Only an unchanged destination can be recovered. Dismiss removes the journal and draft.");
        if panel.rows.is_empty() && panel.message.is_empty() {
            ui.label("No pending document saves.");
        }
        if ro {
            ui.label("Unlock a writable session to recover or dismiss saves.");
        }
        let mut action = None;
        for (i, row) in panel.rows.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("{:?} • {}", row.status, row.path));
                if row.status == Status::Recoverable {
                    if ui.button("Preview first 4 KiB").clicked() {
                        match row.preview(&key) {
                            Ok(text) => panel.preview = Some((i, text)),
                            Err(e) => panel.message = e.to_string(),
                        }
                    }
                    if !ro && ui.button("Recover save").clicked() {
                        action = Some((i, true));
                    }
                }
                if !ro && ui.button("Dismiss").clicked() {
                    action = Some((i, false));
                }
            });
        }
        if let Some((i, text)) = &panel.preview {
            if panel.rows[*i].expired(unix_timestamp_now().unwrap_or(u64::MAX)) {
                panel.preview = None;
            } else {
                ui.monospace(text.as_str());
            }
        }
        if let Some((i, recover)) = action {
            let row = panel.rows[i].clone();
            let background_key = key.clone();
            panel.message = if recover {
                "Recovering save in the background…".into()
            } else {
                "Dismissing save in the background…".into()
            };
            let _ = panel;
            self.begin_job("Updating crash recovery", 0, move |progress| {
                progress.check()?;
                row.resolve(&background_key, recover)
                    .map_err(|error| error.to_string())?;
                Ok(super::jobs::Output::Apply(Box::new(move |app| {
                    app.range_cache.clear();
                    app.scan_recovery(true);
                    if recover {
                        app.refresh_entries();
                        app.status_message = Some("Version recovered.".into());
                    }
                })))
            });
        }
    }
}
