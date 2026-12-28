//! Backup & Restore panel. The snapshot engine lives in `storage::backup`.
use crate::auth::Keyfile;
use crate::storage::backup::{create, recover, Action, Credentials};
use crate::ui::secure_text_edit;
use eframe::egui;
use std::path::PathBuf;

#[derive(Default)]
pub(crate) struct BackupUi {
    pub(crate) open: bool,
    pub(super) message: String,
    snapshot: Option<PathBuf>,
    auth: Credentials,
}

impl super::CipherSneakerApp {
    pub(crate) fn backup_panel(&mut self, ui: &mut egui::Ui) {
        use super::jobs::Output;
        use rfd::FileDialog;
        ui.heading("Backup & Restore");
        if ui.button("Back").clicked() {
            self.backups = BackupUi::default();
            return;
        }
        let live = self.vault_dir.clone();
        ui.label("The wrapped keys in .vault-config.json are essential. Each snapshot includes these settings. Store the recovery code and any keyfile separately.");
        if let (Some(key), Some(config)) = (&self.master_key, &self.config) {
            if ui.button("Create backup on another drive…").clicked() {
                if let Some(parent) = FileDialog::new().pick_folder() {
                    let key = key.clone();
                    let config = config.clone();
                    self.audit_record(
                        super::audit::AuditCategory::Operation,
                        "Backup creation started.",
                    );
                    self.begin_job("Creating and checking backup", 0, move |p| {
                        create(&live, &parent, &key, &config, p).map(Output::Message)
                    });
                    return;
                }
            }
        } else {
            ui.label("Unlock your vault to create a backup.");
        }
        ui.separator();
        let state = &mut self.backups;
        if ui.button("Choose a generated .csbackup folder…").clicked() {
            if let Some(path) = FileDialog::new().pick_folder() {
                state.snapshot = Some(path);
                state.auth = Credentials::default();
                state.message.clear();
            }
        }
        if let Some(root) = state.snapshot.clone() {
            ui.label(root.display().to_string());
            let auth = &mut state.auth;
            if ui
                .checkbox(&mut auth.recovery, "Use recovery code")
                .changed()
            {
                *auth = Credentials {
                    recovery: auth.recovery,
                    ..Default::default()
                };
            }
            ui.label(if auth.recovery {
                "Recovery code"
            } else {
                "Snapshot password"
            });
            secure_text_edit(
                ui,
                egui::TextEdit::singleline(&mut auth.secret).password(true),
            );
            if !auth.recovery {
                ui.label("Authenticator code (if enabled)");
                secure_text_edit(
                    ui,
                    egui::TextEdit::singleline(&mut auth.totp).password(true),
                );
                if auth.keyfile.is_some() {
                    if ui.button("Remove keyfile").clicked() {
                        auth.keyfile = None;
                    }
                } else if ui.button("Select keyfile (if required)…").clicked() {
                    if let Some(path) = FileDialog::new().pick_file() {
                        match Keyfile::read_from_file(&path) {
                            Ok(file) => auth.keyfile = Some(file),
                            Err(e) => state.message = e.to_string(),
                        }
                    }
                }
            }
            ui.label("Verify shows the last test date. Test Recovery uses temporary storage and saves a dated record on the backup medium. Restore creates a new folder.");
            let mut action = None;
            ui.horizontal_wrapped(|ui| {
                for (a, label) in [
                    (Action::Verify, "Verify"),
                    (Action::Test, "Test Recovery"),
                    (Action::Restore, "Restore to…"),
                ] {
                    if ui.button(label).clicked() {
                        action = Some(a);
                    }
                }
            });
            if let Some(action) = action {
                let parent = if action == Action::Restore {
                    let Some(dir) = FileDialog::new().pick_folder() else {
                        return;
                    };
                    dir
                } else {
                    std::env::temp_dir()
                };
                let credentials = std::mem::take(auth);
                self.audit_record(
                    super::audit::AuditCategory::Operation,
                    "Backup verification or recovery started.",
                );
                self.begin_job("Checking backup and recovery", 0, move |p| {
                    recover(&root, &live, &parent, action, &credentials, p).map(Output::Message)
                });
                return;
            }
        }
        ui.label(&state.message);
    }
}
