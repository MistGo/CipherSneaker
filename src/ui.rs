//! `eframe`/`egui` user interface for CryptoSneaker.

use std::path::PathBuf;
use std::time::Duration;

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, RichText, Sense, Stroke, Vec2};
use zeroize::Zeroize;

use crate::app::{
    format_size, format_timestamp, CryptoSneakerApp, Screen, VaultEntry, ViewerContent,
};
use crate::mount::MountEngine;

const GREEN: Color32 = Color32::from_rgb(22, 101, 52);
const YELLOW: Color32 = Color32::from_rgb(133, 77, 14);
const RED: Color32 = Color32::from_rgb(185, 28, 28);
const GREY: Color32 = Color32::from_rgb(63, 63, 70);
const DARK_BG: Color32 = Color32::from_rgb(24, 24, 28);
const PANEL_BG: Color32 = Color32::from_rgb(34, 34, 40);

impl eframe::App for CryptoSneakerApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick();
        // Repaint periodically so the monitor, auto-lock and idle checks run
        // even when the user is not moving the mouse.
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.handle_dropped_files(ui.ctx());

        egui::Panel::top("CryptoSneaker_security_bar")
            .frame(egui::Frame::new().fill(DARK_BG).inner_margin(8.0))
            .show(ui, |ui| {
                self.security_bar(ui);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(DARK_BG).inner_margin(16.0))
            .show(ui, |ui| {
                if self.viewer.is_some() {
                    self.viewer_panel(ui);
                } else {
                    match self.screen {
                        Screen::Setup => self.setup_panel(ui),
                        Screen::Lock => self.lock_panel(ui),
                        Screen::Explorer => self.explorer_panel(ui),
                    }
                }
            });
    }
}

impl CryptoSneakerApp {
    fn show_again(&mut self) {
        if let Some(monitor) = &self.monitor {
            monitor.acknowledge_screenshot();
            self.security = monitor.snapshot();
        } else {
            self.security = Default::default();
        }
        if let Some(viewer) = &mut self.viewer {
            viewer.hidden = false;
        }
    }

    fn security_bar(&mut self, ui: &mut egui::Ui) {
        let alert = self.security.screenshot_alert().is_some();
        let apps = self.security.capture_apps().to_vec();
        let capture_ok = self.capture_protection_ok;
        let warning = self.capture_warning.clone();
        let monitor_error = self.monitor_error.clone();

        let (color, text) = if alert {
            (
                RED,
                "🚨 Screenshot attempt detected! The clipboard was cleared and secret content is hidden."
                    .to_owned(),
            )
        } else if !apps.is_empty() {
            (
                YELLOW,
                format!(
                    "⚠️ Screen capture program detected: {}. Window capture is blocked by Windows, but please stay careful.",
                    apps.join(", ")
                ),
            )
        } else if capture_ok {
            (
                GREEN,
                "[Shield active] Capture protection is on. No capture tools or screenshots detected."
                    .to_owned(),
            )
        } else {
            (
                GREY,
                "WARNING: Capture protection is not active on this window.".to_owned(),
            )
        };

        let mut panic = false;
        let mut show_again = false;
        egui::Frame::new()
            .fill(color)
            .corner_radius(6.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(text).color(Color32::WHITE).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .button(RichText::new("Panic Lock").strong())
                            .on_hover_text(
                                "Unmount the drive, wipe caches and erase the master key",
                            )
                            .clicked()
                        {
                            panic = true;
                        }
                        if alert && ui.button("Show again").clicked() {
                            show_again = true;
                        }
                    });
                });
            });

        if let Some(message) = warning {
            ui.label(
                RichText::new(message)
                    .color(Color32::from_rgb(251, 191, 36))
                    .small(),
            );
        }
        if let Some(message) = monitor_error {
            ui.label(
                RichText::new(format!("Monitor: {message}"))
                    .color(Color32::from_rgb(251, 191, 36))
                    .small(),
            );
        }

        if show_again {
            self.show_again();
        }
        if panic {
            self.lock_now(Some("Locked with Panic Lock.".to_owned()));
        }
    }

    fn viewer_panel(&mut self, ui: &mut egui::Ui) {
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let mut close = false;
        let mut show_again = false;

        ui.horizontal(|ui| {
            ui.heading(format!("Secure Viewer — {}", viewer.title));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Close viewer").clicked() {
                    close = true;
                }
            });
        });
        ui.separator();

        if viewer.hidden {
            egui::Frame::new()
                .fill(Color32::from_rgb(127, 29, 29))
                .corner_radius(8.0)
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.heading("🚨 Content hidden");
                    ui.label("A screenshot attempt or clipboard image was detected. The clipboard was cleared.");
                    ui.add_space(8.0);
                    if ui.button(RichText::new("Show again").strong()).clicked() {
                        show_again = true;
                    }
                });
        } else {
            match &mut viewer.content {
                ViewerContent::Image { texture, size } => {
                    let available = ui.available_size();
                    let texture_size = Vec2::new(size[0] as f32, size[1] as f32);
                    let scale = (available.x / texture_size.x.max(1.0))
                        .min(available.y / texture_size.y.max(1.0))
                        .clamp(0.05, 1.5);
                    let target = texture_size * scale;
                    egui::ScrollArea::both().show(ui, |ui| {
                        ui.add(
                            egui::Image::new(egui::load::SizedTexture::new(texture.id(), target))
                                .corner_radius(4.0),
                        );
                    });
                }
                ViewerContent::Text { text, truncated } => {
                    if *truncated {
                        ui.label(
                            RichText::new(
                                "Preview truncated at 2 MiB. Export the file to view it fully.",
                            )
                            .color(Color32::from_rgb(251, 191, 36)),
                        );
                    }
                    ui.label("Text selection and copying are disabled in the Secure Viewer.");
                    ui.separator();
                    egui::ScrollArea::both()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(text.as_str()).monospace().size(14.0),
                                )
                                .selectable(false)
                                .wrap(),
                            );
                        });
                }
                ViewerContent::Pdf {
                    pages,
                    page,
                    total_pages,
                } => {
                    ui.horizontal(|ui| {
                        if ui.button("◀ Previous").clicked() && *page > 0 {
                            *page -= 1;
                        }
                        ui.label(format!(
                            "Page {} of {} ({} rendered in RAM)",
                            *page + 1,
                            *total_pages,
                            pages.len()
                        ));
                        if ui.button("Next ▶").clicked() && *page + 1 < pages.len() {
                            *page += 1;
                        }
                        if *total_pages > pages.len() {
                            ui.label(
                                RichText::new(format!(
                                    "Only the first {} pages are rendered.",
                                    pages.len()
                                ))
                                .color(Color32::from_rgb(251, 191, 36)),
                            );
                        }
                    });
                    ui.separator();
                    if let Some(texture) = pages.get(*page) {
                        let available = ui.available_size();
                        let texture_size = texture.resolution_vec2();
                        let scale = (available.x / texture_size.x.max(1.0))
                            .min(available.y / texture_size.y.max(1.0))
                            .max(0.05);
                        let target = texture_size * scale;
                        egui::ScrollArea::both().show(ui, |ui| {
                            ui.add(egui::Image::new(egui::load::SizedTexture::new(
                                texture.id(),
                                target,
                            )));
                        });
                    }
                }
            }
        }

        if show_again {
            self.show_again();
        }
        if close {
            self.viewer = None;
        }
    }

    fn setup_panel(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("CryptoSneaker — Create your vault");
            ui.label(format!("Vault folder: {}", self.vault_dir.display()));
            ui.add_space(8.0);

            if self.setup.pending_setup.is_some() {
                self.setup_totp_panel(ui);
                return;
            }

            // --- Entropy canvas -------------------------------------------------
            ui.label(RichText::new("Step 1 — Collect mouse entropy").strong());
            ui.label(
                "Move the mouse randomly inside the box. At least 256 pointer events are required.",
            );
            let (rect, response) = ui.allocate_exact_size(
                Vec2::new(ui.available_width().min(760.0), 140.0),
                Sense::hover(),
            );
            let entropy_ready = self.setup.seed.is_some() || self.setup.collector.is_ready();
            let color = if entropy_ready {
                Color32::from_rgb(21, 94, 55)
            } else if response.hovered() {
                Color32::from_rgb(45, 55, 95)
            } else {
                PANEL_BG
            };
            ui.painter().rect_filled(rect, 6.0, color);
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                if entropy_ready {
                    "Entropy collected"
                } else {
                    "Move the mouse here"
                },
                FontId::proportional(18.0),
                Color32::WHITE,
            );

            let mut added_event = false;
            if response.hovered() && self.setup.seed.is_none() {
                if let Some(pointer) = ui.ctx().pointer_latest_pos() {
                    let sample = (pointer.x, pointer.y);
                    if self.setup.last_pointer != Some(sample) {
                        let nanos = self.setup.started.elapsed().as_nanos();
                        self.setup.collector.add_event(pointer.x, pointer.y, nanos);
                        self.setup.last_pointer = Some(sample);
                        added_event = true;
                    }
                }
            }
            if added_event {
                self.setup_poll_entropy();
            }
            let required_events = self.setup.collector.required_events();
            let event_count = if self.setup.seed.is_some() {
                required_events
            } else {
                self.setup.collector.events()
            };
            let entropy_progress = if self.setup.seed.is_some() {
                1.0
            } else {
                self.setup.collector.progress()
            };
            ui.add(
                egui::ProgressBar::new(entropy_progress)
                    .show_percentage()
                    .text(format!(
                        "{} / {} events{}",
                        event_count,
                        required_events,
                        if self.setup.seed.is_some() {
                            " — seed derived"
                        } else {
                            ""
                        }
                    )),
            );
            ui.add_space(10.0);

            // --- Password and key file -----------------------------------------
            ui.label(RichText::new("Step 2 — Master password and key file").strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.setup.password)
                    .password(true)
                    .hint_text("Master password (at least 12 characters)")
                    .desired_width(360.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.setup.confirm_password)
                    .password(true)
                    .hint_text("Repeat master password")
                    .desired_width(360.0),
            );
            let keyfile_toggled = ui
                .checkbox(
                    &mut self.setup.use_keyfile,
                    "Require a key file (master.key) on a separate drive",
                )
                .changed();
            if keyfile_toggled && !self.setup.use_keyfile {
                self.setup.keyfile = None;
                self.setup.keyfile_path = None;
            }
            let mut choose_keyfile = false;
            if self.setup.use_keyfile {
                ui.horizontal(|ui| {
                    if ui.button("Choose where to save master.key…").clicked() {
                        choose_keyfile = true;
                    }
                    if let Some(path) = &self.setup.keyfile_path {
                        ui.label(format!("Key file: {}", path.display()));
                    }
                });
            }
            let mut generate = false;
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.setup.seed.is_some()
                            && !self.setup.password.is_empty()
                            && !self.setup.confirm_password.is_empty(),
                        egui::Button::new("Generate QR code and recovery code"),
                    )
                    .clicked()
                {
                    generate = true;
                }
            });

            if let Some(message) = &self.setup.message {
                ui.label(RichText::new(message).color(Color32::from_rgb(134, 239, 172)));
            }
            if let Some(error) = &self.setup.error {
                ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
            }

            if choose_keyfile {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("master.key")
                    .save_file()
                {
                    self.setup_create_keyfile(path);
                }
            }
            if generate {
                self.setup_generate();
            }
        });
    }

    fn setup_totp_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Step 3 — Two-factor authentication").strong());
        ui.label("Scan this QR code with Google Authenticator or another TOTP app. Save the recovery code in a safe place; it is shown only once.");
        ui.add_space(8.0);

        let mut confirm = false;
        let mut cancel = false;
        if let Some(setup) = self.setup.pending_setup.as_ref() {
            let provisioning = setup.provisioning();
            draw_qr(ui, provisioning.qr(), 260.0, "qr_setup");
            ui.add_space(6.0);
            ui.label(format!("Manual secret: {}", provisioning.secret_base32()));
            ui.label(format!("otpauth URI: {}", provisioning.otpauth_uri()));
            ui.add_space(8.0);

            egui::Frame::new()
                .fill(Color32::from_rgb(66, 32, 6))
                .corner_radius(6.0)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.label(RichText::new("Recovery code (24 characters)").strong());
                    ui.label(
                        RichText::new(setup.recovery_code().grouped())
                            .monospace()
                            .size(22.0)
                            .strong(),
                    );
                    ui.label("Write it down now. It is not stored anywhere in plaintext.");
                });
            ui.add_space(8.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.setup.totp_code)
                    .hint_text("Enter the 6-digit code from your authenticator")
                    .desired_width(320.0),
            );
            ui.horizontal(|ui| {
                if ui
                    .button(RichText::new("Confirm code and save vault").strong())
                    .clicked()
                {
                    confirm = true;
                }
                if ui.button("Back").clicked() {
                    cancel = true;
                }
            });
        }
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }
        if cancel {
            self.setup.pending_setup = None;
            self.setup.totp_code.zeroize();
        }
        if confirm {
            self.setup_confirm();
        }
    }

    fn lock_panel(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            if self.lock.pending_reset.is_some() {
                self.reset_totp_panel(ui);
                return;
            }

            ui.heading("CryptoSneaker — Vault locked");
            ui.label(format!("Vault folder: {}", self.vault_dir.display()));
            if let Some(reason) = &self.lock_reason {
                ui.label(RichText::new(reason).color(Color32::from_rgb(251, 191, 36)));
            }
            if let Some(notice) = &self.lock.notice {
                ui.label(RichText::new(notice).color(Color32::from_rgb(134, 239, 172)));
            }
            ui.add_space(10.0);

            if self.lock.recovery_open {
                self.recovery_panel(ui);
                return;
            }

            let Some(config) = self.config.as_ref() else {
                ui.label(
                    RichText::new(
                        self.lock
                            .error
                            .clone()
                            .unwrap_or_else(|| "Vault settings are not loaded.".to_owned()),
                    )
                    .color(Color32::from_rgb(252, 165, 165)),
                );
                return;
            };
            let keyfile_enabled = config.keyfile_enabled();

            ui.label("Master password");
            ui.add(
                egui::TextEdit::singleline(&mut self.lock.password)
                    .password(true)
                    .desired_width(360.0),
            );

            if keyfile_enabled {
                ui.add_space(6.0);
                ui.label("Key file (master.key)");
                ui.horizontal(|ui| {
                    if ui.button("Select master.key…").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Key file", &["key"])
                            .pick_file()
                        {
                            match crate::auth::Keyfile::read_from_file(&path) {
                                Ok(keyfile) => {
                                    self.lock.keyfile = Some(keyfile);
                                    self.lock.keyfile_name = Some(path.file_name().map_or_else(
                                        || path.display().to_string(),
                                        |name| name.to_string_lossy().into_owned(),
                                    ));
                                    self.lock.error = None;
                                }
                                Err(error) => {
                                    self.lock.error = Some(format!("Invalid key file: {error}"));
                                }
                            }
                        }
                    }
                    ui.label(
                        self.lock
                            .keyfile_name
                            .clone()
                            .unwrap_or_else(|| "No key file selected".to_owned()),
                    );
                });
            }

            ui.add_space(6.0);
            ui.label("Authenticator code (6 digits)");
            ui.add(
                egui::TextEdit::singleline(&mut self.lock.totp_code)
                    .hint_text("000000")
                    .desired_width(180.0),
            );
            ui.add_space(10.0);

            let mut unlock = false;
            let mut open_recovery = false;
            ui.horizontal(|ui| {
                if ui.button(RichText::new("Unlock").strong()).clicked() {
                    unlock = true;
                }
                if ui.button("Use recovery code instead").clicked() {
                    open_recovery = true;
                }
            });
            if let Some(error) = &self.lock.error {
                ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
            }

            if open_recovery {
                self.lock.recovery_open = true;
                self.lock.error = None;
            }
            if unlock {
                self.unlock();
            }
        });
    }

    fn recovery_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Recover access with your 24-character recovery code").strong());
        ui.label("Recovery sets a new password, enrolls a new authenticator and issues a new recovery code. Existing files remain readable.");
        ui.add_space(8.0);
        ui.label("Recovery code");
        ui.add(
            egui::TextEdit::singleline(&mut self.lock.recovery_code)
                .hint_text("XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                .desired_width(420.0),
        );
        ui.label("New master password (12+ characters)");
        ui.add(
            egui::TextEdit::singleline(&mut self.lock.new_password)
                .password(true)
                .desired_width(360.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut self.lock.confirm_new_password)
                .password(true)
                .hint_text("Repeat new password")
                .desired_width(360.0),
        );
        ui.add_space(8.0);
        let mut start = false;
        let mut back = false;
        ui.horizontal(|ui| {
            if ui
                .button(RichText::new("Continue to new authenticator").strong())
                .clicked()
            {
                start = true;
            }
            if ui.button("Back to unlock").clicked() {
                back = true;
            }
        });
        if let Some(error) = &self.lock.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }
        if back {
            self.lock.recovery_open = false;
            self.lock.error = None;
            self.lock.recovery_code.zeroize();
            self.lock.new_password.zeroize();
            self.lock.confirm_new_password.zeroize();
        }
        if start {
            self.recovery_start();
        }
    }

    fn reset_totp_panel(&mut self, ui: &mut egui::Ui) {
        ui.heading("Recovery — enroll a new authenticator");
        ui.label("Scan this new QR code, save the new recovery code, then confirm the first 6-digit code.");
        ui.add_space(8.0);

        let mut confirm = false;
        let mut back = false;
        if let Some(setup) = self.lock.pending_reset.as_ref() {
            let provisioning = setup.provisioning();
            draw_qr(ui, provisioning.qr(), 260.0, "qr_reset");
            ui.add_space(6.0);
            ui.label(format!("Manual secret: {}", provisioning.secret_base32()));
            egui::Frame::new()
                .fill(Color32::from_rgb(66, 32, 6))
                .corner_radius(6.0)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.label(RichText::new("New recovery code").strong());
                    ui.label(
                        RichText::new(setup.recovery_code().grouped())
                            .monospace()
                            .size(22.0)
                            .strong(),
                    );
                });
            ui.add(
                egui::TextEdit::singleline(&mut self.lock.reset_totp_code)
                    .hint_text("6-digit code from the new authenticator")
                    .desired_width(320.0),
            );
            ui.horizontal(|ui| {
                if ui
                    .button(RichText::new("Confirm and save").strong())
                    .clicked()
                {
                    confirm = true;
                }
                if ui.button("Cancel").clicked() {
                    back = true;
                }
            });
        }
        if let Some(error) = &self.lock.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }
        if back {
            self.lock.pending_reset = None;
            self.lock.reset_totp_code.zeroize();
        }
        if confirm {
            self.recovery_confirm();
        }
    }

    fn explorer_panel(&mut self, ui: &mut egui::Ui) {
        let mut action: Option<ExplorerAction> = None;

        ui.horizontal(|ui| {
            ui.heading("Vault Explorer");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mount_label = match &self.mount {
                    Some(mounted) => format!("Unmount {}", mounted.info().drive_path),
                    None => "Mount Drive (Z:\\)".to_owned(),
                };
                if ui.button(RichText::new(mount_label).strong()).clicked() {
                    action = Some(ExplorerAction::ToggleMount);
                }
            });
        });
        ui.label(format!(
            "Vault folder: {}. Only valid .vault files are shown.",
            self.vault_dir.display()
        ));

        if let Some(mounted) = &self.mount {
            let info = mounted.info();
            let engine = match info.engine {
                MountEngine::WebDav => "WebDAV (loopback)",
                MountEngine::WinFsp => "WinFsp (native)",
            };
            egui::Frame::new()
                .fill(Color32::from_rgb(30, 58, 138))
                .corner_radius(6.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.label(RichText::new(format!("Work Session active: {} — {engine}", info.drive_path)).strong());
                    if let Some(endpoint) = &info.endpoint {
                        ui.label(format!("Endpoint: {endpoint}"));
                    }
                    if info.winfsp_detected {
                        ui.label("WinFsp was detected, but the native engine is not implemented yet; WebDAV is used.");
                    }
                    ui.label("Remember: external editors on this drive are NOT hidden from screenshots or screen recording.");
                });
        }
        if let Some(status) = &self.status_message {
            ui.label(RichText::new(status).color(Color32::from_rgb(147, 197, 253)));
        }
        ui.label("Drag and drop files anywhere on this window to encrypt them into the vault.");
        ui.separator();

        if self.entries.is_empty() {
            ui.add_space(20.0);
            ui.label("No valid .vault files in this folder yet.");
            ui.label("Drop a file here to encrypt it.");
        } else {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("vault_entries")
                        .num_columns(6)
                        .striped(true)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Name").strong());
                            ui.label(RichText::new("Size").strong());
                            ui.label(RichText::new("Type").strong());
                            ui.label(RichText::new("Added").strong());
                            ui.label("");
                            ui.label("");
                            ui.end_row();

                            for (index, entry) in self.entries.iter().enumerate() {
                                entry_row(ui, index, entry, &mut action);
                                ui.end_row();
                            }
                        });
                });
        }

        if let Some(pending) = self.pending_delete.clone() {
            ui.separator();
            egui::Frame::new()
                .fill(Color32::from_rgb(127, 29, 29))
                .corner_radius(6.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.label("Delete this file permanently? CryptoSneaker overwrites it with zeros before unlinking (best effort on SSDs).");
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Overwrite and delete").strong()).clicked() {
                            action = Some(ExplorerAction::ConfirmDelete(pending.clone()));
                        }
                        if ui.button("Cancel").clicked() {
                            action = Some(ExplorerAction::CancelDelete);
                        }
                    });
                });
        }

        if let Some(action) = action {
            match action {
                ExplorerAction::Open(index) => self.open_entry(index, ui.ctx()),
                ExplorerAction::Export(index) => self.export_entry(index),
                ExplorerAction::RequestDelete(index) => {
                    if let Some(entry) = self.entries.get(index) {
                        self.pending_delete = Some(entry.disk_path.clone());
                    }
                }
                ExplorerAction::ConfirmDelete(path) => self.delete_entry(&path),
                ExplorerAction::CancelDelete => self.pending_delete = None,
                ExplorerAction::Select(index) => self.selected_entry = Some(index),
                ExplorerAction::ToggleMount => {
                    self.toggle_mount();
                    self.selected_entry = None;
                }
            }
        }
    }
}

enum ExplorerAction {
    Open(usize),
    Export(usize),
    RequestDelete(usize),
    ConfirmDelete(PathBuf),
    CancelDelete,
    Select(usize),
    ToggleMount,
}

fn entry_row(
    ui: &mut egui::Ui,
    index: usize,
    entry: &VaultEntry,
    action: &mut Option<ExplorerAction>,
) {
    let selected = ui
        .selectable_label(false, &entry.metadata.original_name)
        .on_hover_text(&entry.metadata.original_name);
    if selected.clicked() {
        *action = Some(ExplorerAction::Select(index));
    }
    ui.label(format_size(entry.metadata.original_size));
    ui.label(&entry.metadata.mime_type);
    ui.label(format_timestamp(entry.metadata.created_at));
    if ui.button("Open").clicked() {
        *action = Some(ExplorerAction::Open(index));
    }
    ui.horizontal(|ui| {
        if ui.button("Export").clicked() {
            *action = Some(ExplorerAction::Export(index));
        }
        if ui.button("Delete").clicked() {
            *action = Some(ExplorerAction::RequestDelete(index));
        }
    });
}

fn draw_qr(ui: &mut egui::Ui, qr: &crate::auth::QrMatrix, size: f32, id: &str) {
    ui.push_id(id, |ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::WHITE);
        let width = qr.width();
        if width == 0 {
            return;
        }
        let cell = size / width as f32;
        for y in 0..width {
            for x in 0..width {
                if qr.is_dark(x, y) {
                    let min = rect.min + Vec2::new(x as f32 * cell, y as f32 * cell);
                    let cell_rect = egui::Rect::from_min_size(min, Vec2::splat(cell + 0.2));
                    painter.rect_filled(cell_rect, 0.0, Color32::BLACK);
                }
            }
        }
        painter.rect_stroke(
            rect,
            0.0,
            Stroke::new(1.0, Color32::from_gray(120)),
            egui::StrokeKind::Inside,
        );
    });
}
