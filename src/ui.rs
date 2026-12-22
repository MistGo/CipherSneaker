//! `eframe`/`egui` user interface for CryptoSneaker.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Stroke, Vec2};
use zeroize::Zeroize;

use crate::app::{
    format_size, format_timestamp, has_outer_whitespace, sanitize_password_field, CryptoSneakerApp,
    Screen, SetupStep, VaultEntry, ViewerContent,
};
use crate::integrity::IntegrityStatus;
use crate::win_security::{self, ProcessRisk};

const GREEN: Color32 = Color32::from_rgb(22, 101, 52);
const YELLOW: Color32 = Color32::from_rgb(133, 77, 14);
const RED: Color32 = Color32::from_rgb(185, 28, 28);
const GREY: Color32 = Color32::from_rgb(63, 63, 70);
const DARK_BG: Color32 = Color32::from_rgb(24, 24, 28);

impl eframe::App for CryptoSneakerApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick();
        // Repaint periodically so the monitor, auto-lock and idle checks run
        // even when the user is not moving the mouse.
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.handle_dropped_files(ui.ctx());

        if self.integrity.is_tampered() {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(DARK_BG).inner_margin(16.0))
                .show(ui, |ui| self.integrity_tampered_panel(ui));
            return;
        }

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
        let threats = self.security.capture_threats().to_vec();
        let capture_ok = self.capture_protection_ok;
        let warning = self.capture_warning.clone();
        let monitor_error = self.monitor_error.clone();
        let integrity = self.integrity.clone();
        let can_panic_lock = self.config.is_some();

        let dangerous: Vec<&str> = threats
            .iter()
            .filter(|threat| threat.risk == ProcessRisk::Dangerous)
            .map(|threat| threat.name.as_str())
            .collect();
        let medium: Vec<&str> = threats
            .iter()
            .filter(|threat| threat.risk == ProcessRisk::Medium)
            .map(|threat| threat.name.as_str())
            .collect();

        let (color, text) = if alert {
            (
                RED,
                "🚨 Screenshot attempt detected! The clipboard was cleared and secret content is hidden."
                    .to_owned(),
            )
        } else if !dangerous.is_empty() || !medium.is_empty() {
            let mut parts = Vec::new();
            if !dangerous.is_empty() {
                parts.push(format!(
                    "Dangerous capture or recording program detected: {}",
                    dangerous.join(", ")
                ));
            }
            if !medium.is_empty() {
                parts.push(format!(
                    "Windows capture component has a visible window: {}",
                    medium.join(", ")
                ));
            }
            (
                YELLOW,
                format!(
                    "⚠️ {}. Window capture is blocked by Windows, but please stay careful.",
                    parts.join(". ")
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
                        if can_panic_lock
                            && ui
                                .button(RichText::new("Panic Lock").strong())
                                .on_hover_text(
                                    "Wipe in-memory views and caches, then erase the master key",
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

        let integrity_color = match &integrity {
            IntegrityStatus::Verified { .. } => Color32::from_rgb(134, 239, 172),
            IntegrityStatus::Unsealed
            | IntegrityStatus::Mismatch { .. }
            | IntegrityStatus::Io(_) => Color32::from_rgb(251, 191, 36),
        };
        ui.label(
            RichText::new(format!("Executable integrity: {integrity}"))
                .color(integrity_color)
                .small(),
        );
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

    fn integrity_tampered_panel(&self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(Color32::from_rgb(127, 29, 29))
            .corner_radius(8.0)
            .inner_margin(24.0)
            .show(ui, |ui| {
                ui.heading("🚨 Executable integrity check failed");
                ui.label("The CryptoSneaker executable was modified after it was sealed with scripts/seal_exe.py.");
                ui.label(format!("Integrity status: {}", self.integrity));
                ui.add_space(8.0);
                ui.label("The application refuses to unlock any vault in this state. Replace the executable with a trusted copy.");
            });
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
            ui.heading("CryptoSneaker ? Create your vault");
            ui.label(format!("Vault folder: {}", self.vault_dir.display()));
            ui.add_space(6.0);
            self.setup_step_indicator(ui);
            ui.separator();
            match self.setup.step {
                SetupStep::Password => self.setup_password_step(ui),
                SetupStep::Totp => self.setup_totp_panel(ui),
            }
        });
    }

    fn setup_step_indicator(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let second_step_label = if self.setup.totp_enabled {
                "2. Authenticator & recovery"
            } else {
                "2. Recovery code"
            };
            let steps = [
                (SetupStep::Password, "1. Password & key file"),
                (SetupStep::Totp, second_step_label),
            ];
            for (index, (step, label)) in steps.into_iter().enumerate() {
                let is_current = self.setup.step == step;
                let rich = RichText::new(label);
                if is_current {
                    ui.label(rich.strong().color(Color32::from_rgb(147, 197, 253)));
                } else {
                    ui.label(rich.weak());
                }
                if index + 1 < steps.len() {
                    ui.label("?");
                }
            }
        });
    }

    fn setup_password_step(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Step 1 - Master password and key file").strong());
        let mut password_changed = false;
        let mut confirm_changed = false;
        ui.horizontal(|ui| {
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.setup.password)
                    .password(!self.setup.show_password)
                    .hint_text("Master password (at least 12 characters)")
                    .desired_width(360.0),
            );
            password_changed = response.changed();
            ui.checkbox(&mut self.setup.show_password, "Show");
        });
        if password_changed {
            sanitize_password_field(&mut self.setup.password);
        }
        ui.horizontal(|ui| {
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.setup.confirm_password)
                    .password(!self.setup.show_confirm_password)
                    .hint_text("Repeat master password")
                    .desired_width(360.0),
            );
            confirm_changed = response.changed();
            ui.checkbox(&mut self.setup.show_confirm_password, "Show");
        });
        if confirm_changed {
            sanitize_password_field(&mut self.setup.confirm_password);
        }
        ui.label(format!(
            "Password length: {} characters",
            self.setup.password.chars().count()
        ));
        if has_outer_whitespace(&self.setup.password) {
            ui.label(
                RichText::new(
                    "The password starts or ends with whitespace. Remove outer spaces before continuing.",
                )
                .color(Color32::from_rgb(251, 191, 36)),
            );
        }
        draw_keyboard_warnings(ui);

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
        let mut chosen_keyfile: Option<PathBuf> = None;
        if self.setup.use_keyfile {
            ui.horizontal(|ui| {
                if ui.button("Choose where to save master.key?").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("master.key")
                        .save_file()
                    {
                        chosen_keyfile = Some(path);
                    }
                }
                if let Some(path) = &self.setup.keyfile_path {
                    ui.label(format!("Key file: {}", path.display()));
                }
            });
        }
        if let Some(path) = chosen_keyfile {
            self.setup_create_keyfile(path);
        }
        ui.add_space(4.0);
        ui.checkbox(
            &mut self.setup.totp_enabled,
            "Require TOTP two-factor authentication (recommended)",
        );
        ui.label(
            "If disabled, unlocking needs only the password and optional key file. The recovery code is still generated, and TOTP can be enabled later.",
        );
        if let Some(message) = &self.setup.message {
            ui.label(RichText::new(message).color(Color32::from_rgb(134, 239, 172)));
        }
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }
        ui.add_space(8.0);
        let mut next = false;
        if ui.button(RichText::new("Next ->").strong()).clicked() {
            next = true;
        }
        if next {
            self.setup_generate();
        }
    }

    fn setup_totp_panel(&mut self, ui: &mut egui::Ui) {
        let totp_enabled = self
            .setup
            .pending_setup
            .as_ref()
            .is_none_or(|pending| pending.provisioning().is_some());
        ui.label(
            RichText::new(if totp_enabled {
                "Step 2 - Authenticator and recovery code"
            } else {
                "Step 2 - Recovery code"
            })
            .strong(),
        );
        if self.security.screenshot_alert().is_some() {
            let mut show_again = false;
            egui::Frame::new()
                .fill(Color32::from_rgb(127, 29, 29))
                .corner_radius(8.0)
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.heading("Secrets hidden");
                    ui.label("A screenshot attempt was detected. The QR code, manual secret and recovery code are hidden, and the clipboard was cleared.");
                    if ui.button(RichText::new("Show again").strong()).clicked() {
                        show_again = true;
                    }
                });
            if show_again {
                self.show_again();
            }
            return;
        }

        let mut recovery_action: Option<RecoveryAction> = None;
        let mut confirm = false;
        let mut back = false;
        {
            let setup = &mut self.setup;
            if let Some(pending) = setup.pending_setup.as_ref() {
                if let Some(provisioning) = pending.provisioning() {
                    ui.label("Scan this QR code with Google Authenticator or another TOTP app.");
                    ui.add_space(6.0);
                    draw_qr(ui, provisioning.qr(), 260.0, "qr_setup");
                    ui.add_space(4.0);
                    ui.label(format!("Manual secret: {}", provisioning.secret_base32()));
                    ui.label(format!("otpauth URI: {}", provisioning.otpauth_uri()));
                    ui.add_space(8.0);
                } else {
                    ui.label(RichText::new("TOTP two-factor authentication is disabled").strong());
                    ui.label("Unlocking will require only your master password (and key file, if configured). You can enable TOTP later while the vault is unlocked.");
                    ui.add_space(8.0);
                }

                let recovery = pending.recovery_code().grouped();
                let revealed = setup
                    .recovery_reveal_until
                    .is_some_and(|until| Instant::now() < until);
                let display = if revealed {
                    recovery.clone()
                } else {
                    "****-****-****-****-****-****".to_owned()
                };
                egui::Frame::new()
                    .fill(Color32::from_rgb(66, 32, 6))
                    .corner_radius(6.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("Recovery code (hidden by default, shown only here)")
                                .strong(),
                        );
                        ui.label(RichText::new(display).monospace().size(22.0).strong());
                        ui.horizontal(|ui| {
                            if revealed {
                                if ui.button("Hide").clicked() {
                                    recovery_action = Some(RecoveryAction::Hide);
                                }
                            } else if ui.button("Reveal for 30 s").clicked() {
                                recovery_action = Some(RecoveryAction::Reveal);
                            }
                            if ui.button("Copy").clicked() {
                                recovery_action = Some(RecoveryAction::Copy);
                            }
                            if ui.button("Save as TXT...").clicked() {
                                recovery_action = Some(RecoveryAction::Save);
                            }
                        });
                        if revealed {
                            ui.label("Auto-hides after 30 seconds.");
                        }
                        ui.checkbox(
                            &mut setup.recovery_saved,
                            "I saved the recovery code in a safe place",
                        );
                        if let Some(notice) = &setup.recovery_notice {
                            ui.label(RichText::new(notice).color(Color32::from_rgb(134, 239, 172)));
                        }
                    });
                ui.add_space(8.0);

                let totp_enabled = pending.provisioning().is_some();
                if totp_enabled {
                    ui.label("Confirm the first 6-digit code from your authenticator:");
                    ui.add(
                        egui::TextEdit::singleline(&mut setup.totp_code)
                            .hint_text("000000")
                            .desired_width(180.0),
                    );
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("<- Back").clicked() {
                        back = true;
                    }
                    let button_text = if totp_enabled {
                        "Confirm code and save vault"
                    } else {
                        "Save vault"
                    };
                    if ui.button(RichText::new(button_text).strong()).clicked() {
                        confirm = true;
                    }
                });
            }
        }
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }

        if let Some(action) = recovery_action {
            if let Some(code) = self
                .setup
                .pending_setup
                .as_ref()
                .map(|pending| pending.recovery_code().grouped())
            {
                match action {
                    RecoveryAction::Reveal => {
                        self.setup.recovery_reveal_until =
                            Some(Instant::now() + Duration::from_secs(30));
                        self.setup.recovery_notice =
                            Some("Recovery code revealed for 30 seconds.".to_owned());
                    }
                    RecoveryAction::Hide => {
                        self.setup.recovery_reveal_until = None;
                        self.setup.recovery_notice = Some("Recovery code hidden.".to_owned());
                    }
                    RecoveryAction::Copy => {
                        ui.ctx().copy_text(code);
                        self.clipboard_clear_deadline =
                            Some(Instant::now() + Duration::from_secs(30));
                        self.setup.recovery_notice = Some(
                            "Recovery code copied. The clipboard clears in 30 seconds or on lock."
                                .to_owned(),
                        );
                    }
                    RecoveryAction::Save => {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("CryptoSneaker-recovery.txt")
                            .save_file()
                        {
                            match write_recovery_file(&path, &code) {
                                Ok(()) => {
                                    self.setup.recovery_notice = Some(format!(
                                        "Recovery code saved to {} (plaintext file!).",
                                        path.display()
                                    ));
                                }
                                Err(error) => {
                                    self.setup.error =
                                        Some(format!("Could not save recovery file: {error}"));
                                }
                            }
                        }
                    }
                }
            }
        }
        if back {
            self.setup.pending_setup = None;
            self.setup.totp_code.zeroize();
            self.setup.recovery_reveal_until = None;
            self.setup.recovery_saved = false;
            self.setup.recovery_notice = None;
            self.setup.error = None;
            self.setup.step = SetupStep::Password;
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

            let retry_after = self.lock_retry_after_seconds();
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
            let totp_enabled = config.totp_enabled();

            ui.label("Master password");
            let mut password_changed = false;
            ui.horizontal(|ui| {
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.lock.password)
                        .password(!self.lock.show_password)
                        .desired_width(360.0),
                );
                password_changed = response.changed();
                ui.checkbox(&mut self.lock.show_password, "Show");
            });
            if password_changed {
                sanitize_password_field(&mut self.lock.password);
            }
            if has_outer_whitespace(&self.lock.password) {
                ui.label(
                    RichText::new(
                        "The password starts or ends with whitespace. Whitespace is not stripped and the password is tried exactly as typed.",
                    )
                    .color(Color32::from_rgb(251, 191, 36)),
                );
            }
            draw_keyboard_warnings(ui);
            if let Some(hint) = &self.lock.password_hint {
                ui.label(RichText::new(hint).color(Color32::from_rgb(251, 191, 36)));
            }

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
            if totp_enabled {
                ui.label("Authenticator code (6 digits)");
                ui.add(
                    egui::TextEdit::singleline(&mut self.lock.totp_code)
                        .hint_text("000000")
                        .desired_width(180.0),
                );
            } else {
                ui.label("TOTP two-factor authentication is disabled for this vault.");
            }
            if retry_after > 0 {
                ui.label(
                    RichText::new(format!(
                        "Too many failed attempts. Try again in {retry_after} seconds."
                    ))
                    .color(Color32::from_rgb(251, 191, 36))
                    .strong(),
                );
            }
            ui.add_space(10.0);

            let mut unlock = false;
            let mut open_recovery = false;
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        retry_after == 0,
                        egui::Button::new(RichText::new("Unlock").strong()),
                    )
                    .clicked()
                {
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
        let retry_after = self.lock_retry_after_seconds();
        ui.label(RichText::new("Recover access with your 24-character recovery code").strong());
        ui.label("Recovery sets a new password, optionally enrolls a new authenticator and issues a new recovery code. Existing files remain readable.");
        ui.add_space(8.0);
        ui.label("Recovery code");
        ui.add(
            egui::TextEdit::singleline(&mut self.lock.recovery_code)
                .hint_text("XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                .desired_width(420.0),
        );
        ui.label("New master password (12+ characters)");
        let mut new_changed = false;
        let mut confirm_changed = false;
        ui.horizontal(|ui| {
            new_changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.lock.new_password)
                        .password(true)
                        .desired_width(360.0),
                )
                .changed();
        });
        confirm_changed |= ui
            .add(
                egui::TextEdit::singleline(&mut self.lock.confirm_new_password)
                    .password(true)
                    .hint_text("Repeat new password")
                    .desired_width(360.0),
            )
            .changed();
        if new_changed {
            sanitize_password_field(&mut self.lock.new_password);
        }
        if confirm_changed {
            sanitize_password_field(&mut self.lock.confirm_new_password);
        }
        if has_outer_whitespace(&self.lock.new_password) {
            ui.label(
                RichText::new("The new password must not start or end with whitespace.")
                    .color(Color32::from_rgb(251, 191, 36)),
            );
        }
        draw_keyboard_warnings(ui);
        ui.add_space(4.0);
        ui.checkbox(
            &mut self.lock.reset_totp_enabled,
            "Require TOTP two-factor authentication for the reset vault",
        );
        if retry_after > 0 {
            ui.label(
                RichText::new(format!(
                    "Too many failed attempts. Try again in {retry_after} seconds."
                ))
                .color(Color32::from_rgb(251, 191, 36))
                .strong(),
            );
        }
        ui.add_space(8.0);
        let mut start = false;
        let mut back = false;
        ui.horizontal(|ui| {
            let continue_label = if self.lock.reset_totp_enabled {
                "Continue to new authenticator"
            } else {
                "Continue to new recovery code"
            };
            if ui
                .add_enabled(
                    retry_after == 0,
                    egui::Button::new(RichText::new(continue_label).strong()),
                )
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
        let totp_enabled = self
            .lock
            .pending_reset
            .as_ref()
            .is_none_or(|setup| setup.provisioning().is_some());
        ui.heading(if totp_enabled {
            "Recovery - enroll a new authenticator"
        } else {
            "Recovery - save the new recovery code"
        });
        if self.security.screenshot_alert().is_some() {
            let mut show_again = false;
            egui::Frame::new()
                .fill(Color32::from_rgb(127, 29, 29))
                .corner_radius(8.0)
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.heading("Secrets hidden");
                    ui.label("A screenshot attempt was detected. The new QR code, manual secret and recovery code are hidden.");
                    if ui.button(RichText::new("Show again").strong()).clicked() {
                        show_again = true;
                    }
                });
            if show_again {
                self.show_again();
            }
            return;
        }
        ui.label(if totp_enabled {
            "Scan this new QR code, save the new recovery code, then confirm the first 6-digit code."
        } else {
            "TOTP is disabled for the reset vault. Save the new recovery code, then confirm."
        });
        ui.add_space(8.0);

        let mut recovery_action: Option<RecoveryAction> = None;
        let mut confirm = false;
        let mut back = false;
        {
            let lock = &mut self.lock;
            if let Some(setup) = lock.pending_reset.as_ref() {
                let totp_enabled = setup.provisioning().is_some();
                if let Some(provisioning) = setup.provisioning() {
                    draw_qr(ui, provisioning.qr(), 260.0, "qr_reset");
                    ui.add_space(6.0);
                    ui.label(format!("Manual secret: {}", provisioning.secret_base32()));
                    ui.add_space(6.0);
                } else {
                    ui.label(
                        RichText::new("TOTP two-factor authentication will be disabled.").strong(),
                    );
                    ui.label("The new password and recovery code will work without an authenticator code.");
                    ui.add_space(6.0);
                }

                let recovery = setup.recovery_code().grouped();
                let revealed = lock
                    .reset_recovery_reveal_until
                    .is_some_and(|until| Instant::now() < until);
                let display = if revealed {
                    recovery.clone()
                } else {
                    "****-****-****-****-****-****".to_owned()
                };
                egui::Frame::new()
                    .fill(Color32::from_rgb(66, 32, 6))
                    .corner_radius(6.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.label(RichText::new("New recovery code (hidden by default)").strong());
                        ui.label(RichText::new(display).monospace().size(22.0).strong());
                        ui.horizontal(|ui| {
                            if revealed {
                                if ui.button("Hide").clicked() {
                                    recovery_action = Some(RecoveryAction::Hide);
                                }
                            } else if ui.button("Reveal for 30 s").clicked() {
                                recovery_action = Some(RecoveryAction::Reveal);
                            }
                            if ui.button("Copy").clicked() {
                                recovery_action = Some(RecoveryAction::Copy);
                            }
                            if ui.button("Save as TXT...").clicked() {
                                recovery_action = Some(RecoveryAction::Save);
                            }
                        });
                        if revealed {
                            ui.label("Auto-hides after 30 seconds.");
                        }
                        ui.checkbox(
                            &mut lock.reset_recovery_saved,
                            "I saved the new recovery code in a safe place",
                        );
                        if let Some(notice) = &lock.reset_recovery_notice {
                            ui.label(RichText::new(notice).color(Color32::from_rgb(134, 239, 172)));
                        }
                    });
                ui.add_space(8.0);
                if totp_enabled {
                    ui.add(
                        egui::TextEdit::singleline(&mut lock.reset_totp_code)
                            .hint_text("6-digit code from the new authenticator")
                            .desired_width(320.0),
                    );
                    ui.add_space(6.0);
                }
                ui.horizontal(|ui| {
                    let button_label = if totp_enabled {
                        "Confirm and save"
                    } else {
                        "Save vault settings"
                    };
                    if ui.button(RichText::new(button_label).strong()).clicked() {
                        confirm = true;
                    }
                    if ui.button("Cancel").clicked() {
                        back = true;
                    }
                });
            }
        }
        if let Some(error) = &self.lock.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }

        if let Some(action) = recovery_action {
            if let Some(code) = self
                .lock
                .pending_reset
                .as_ref()
                .map(|pending| pending.recovery_code().grouped())
            {
                match action {
                    RecoveryAction::Reveal => {
                        self.lock.reset_recovery_reveal_until =
                            Some(Instant::now() + Duration::from_secs(30));
                        self.lock.reset_recovery_notice =
                            Some("New recovery code revealed for 30 seconds.".to_owned());
                    }
                    RecoveryAction::Hide => {
                        self.lock.reset_recovery_reveal_until = None;
                        self.lock.reset_recovery_notice =
                            Some("New recovery code hidden.".to_owned());
                    }
                    RecoveryAction::Copy => {
                        ui.ctx().copy_text(code);
                        self.clipboard_clear_deadline =
                            Some(Instant::now() + Duration::from_secs(30));
                        self.lock.reset_recovery_notice = Some(
                            "New recovery code copied. The clipboard clears in 30 seconds or on lock."
                                .to_owned(),
                        );
                    }
                    RecoveryAction::Save => {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("CryptoSneaker-recovery.txt")
                            .save_file()
                        {
                            match write_recovery_file(&path, &code) {
                                Ok(()) => {
                                    self.lock.reset_recovery_notice = Some(format!(
                                        "New recovery code saved to {} (plaintext file!).",
                                        path.display()
                                    ));
                                }
                                Err(error) => {
                                    self.lock.error =
                                        Some(format!("Could not save recovery file: {error}"));
                                }
                            }
                        }
                    }
                }
            }
        }
        if back {
            self.lock.pending_reset = None;
            self.lock.reset_totp_code.zeroize();
            self.lock.reset_recovery_reveal_until = None;
            self.lock.reset_recovery_saved = false;
            self.lock.reset_recovery_notice = None;
            self.lock.error = None;
        }
        if confirm {
            self.recovery_confirm();
        }
    }

    fn explorer_panel(&mut self, ui: &mut egui::Ui) {
        let mut action: Option<ExplorerAction> = None;

        ui.heading("Vault Explorer");
        ui.label(format!(
            "Vault folder: {}. Only valid .vault files are shown.",
            self.vault_dir.display()
        ));

        let totp_enabled = self
            .config
            .as_ref()
            .is_some_and(|config| config.totp_enabled());
        let mut totp_action: Option<TotpAction> = None;
        let mut show_again = false;
        if totp_enabled {
            ui.horizontal(|ui| {
                ui.label(RichText::new("TOTP two-factor authentication: ON").strong());
                ui.add(
                    egui::TextEdit::singleline(&mut self.totp_settings.code)
                        .hint_text("current 6-digit code")
                        .desired_width(130.0),
                );
                if ui.button("Disable TOTP").clicked() {
                    totp_action = Some(TotpAction::Disable);
                }
            });
        } else if self.totp_settings.enrollment.is_some() {
            if self.security.screenshot_alert().is_some() {
                ui.label(
                    RichText::new(
                        "TOTP enrollment secrets are hidden because of a screenshot alarm.",
                    )
                    .color(Color32::from_rgb(252, 165, 165)),
                );
                if ui.button("Show again").clicked() {
                    show_again = true;
                }
            } else {
                let state = &mut self.totp_settings;
                if let Some(enrollment) = state.enrollment.as_ref() {
                    let provisioning = enrollment.provisioning();
                    ui.label(
                        RichText::new(
                            "TOTP two-factor authentication: OFF - enroll a new authenticator",
                        )
                        .strong(),
                    );
                    draw_qr(ui, provisioning.qr(), 200.0, "qr_totp_toggle");
                    ui.label(format!("Manual secret: {}", provisioning.secret_base32()));
                    ui.label(format!("otpauth URI: {}", provisioning.otpauth_uri()));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.confirm_code)
                                .hint_text("6-digit code")
                                .desired_width(130.0),
                        );
                        if ui
                            .button(RichText::new("Confirm and enable").strong())
                            .clicked()
                        {
                            totp_action = Some(TotpAction::ConfirmEnable);
                        }
                        if ui.button("Cancel").clicked() {
                            totp_action = Some(TotpAction::CancelEnable);
                        }
                    });
                }
            }
        } else {
            ui.horizontal(|ui| {
                ui.label(RichText::new("TOTP two-factor authentication: OFF").strong());
                if ui.button("Enable TOTP").clicked() {
                    totp_action = Some(TotpAction::BeginEnable);
                }
            });
        }
        if let Some(error) = &self.totp_settings.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }
        if show_again {
            self.show_again();
        }
        if let Some(action) = totp_action {
            match action {
                TotpAction::Disable => self.disable_totp(),
                TotpAction::BeginEnable => self.begin_enable_totp(),
                TotpAction::ConfirmEnable => self.confirm_enable_totp(),
                TotpAction::CancelEnable => self.cancel_enable_totp(),
            }
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.compress_imports,
                "Compress new files when it saves space",
            );
            ui.label("TTL for new imports (days, empty = never):");
            ui.add(
                egui::TextEdit::singleline(&mut self.import_ttl_days)
                    .hint_text("never")
                    .desired_width(70.0),
            );
        });
        if let Some(status) = &self.status_message {
            ui.label(RichText::new(status).color(Color32::from_rgb(147, 197, 253)));
        }
        ui.label("Drag and drop files or folders anywhere on this window to encrypt them into the vault.");
        ui.separator();

        if self.entries.is_empty() {
            ui.add_space(20.0);
            ui.label("No valid .vault files in this folder yet.");
            ui.label("Drop a file or folder here to encrypt it.");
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
                    let is_directory = self
                        .entries
                        .iter()
                        .any(|entry| entry.disk_path == pending && entry.metadata.is_directory);
                    if is_directory {
                        ui.label("Delete this directory and all files inside it permanently? CryptoSneaker overwrites each container with zeros before unlinking (best effort on SSDs).");
                    } else {
                        ui.label("Delete this file permanently? CryptoSneaker overwrites it with zeros before unlinking (best effort on SSDs).");
                    }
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
            }
        }
    }
}

enum RecoveryAction {
    Reveal,
    Hide,
    Copy,
    Save,
}

fn draw_keyboard_warnings(ui: &mut egui::Ui) {
    if win_security::caps_lock_on() {
        ui.label(
            RichText::new("⚠ Caps Lock is ON. Password letters may be entered in the wrong case.")
                .color(Color32::from_rgb(251, 191, 36)),
        );
    }
    if let Some(layout) = win_security::keyboard_layout_code() {
        ui.label(
            RichText::new(format!(
                "Keyboard layout: {layout}. Make sure it matches the layout used for the password."
            ))
            .color(Color32::from_rgb(147, 197, 253)),
        );
    }
}

fn write_recovery_file(path: &Path, code: &str) -> std::io::Result<()> {
    let contents = format!(
        "CryptoSneaker recovery code\n\
         ============================\n\n\
         {code}\n\n\
         Keep this file offline and private.\n\
         This file is NOT encrypted. Anyone with this code can recover the vault\n\
         master key and reset the password, authenticator and recovery code.\n"
    );
    fs::write(path, contents)
}

enum TotpAction {
    Disable,
    BeginEnable,
    ConfirmEnable,
    CancelEnable,
}

enum ExplorerAction {
    Open(usize),
    Export(usize),
    RequestDelete(usize),
    ConfirmDelete(PathBuf),
    CancelDelete,
    Select(usize),
}

fn entry_row(
    ui: &mut egui::Ui,
    index: usize,
    entry: &VaultEntry,
    action: &mut Option<ExplorerAction>,
) {
    let display = if entry.metadata.is_directory {
        format!("{}/", entry.metadata.relative_path_str())
    } else {
        entry.metadata.relative_path_str().to_owned()
    };
    let selected = ui.selectable_label(false, &display).on_hover_text(&display);
    if selected.clicked() {
        *action = Some(ExplorerAction::Select(index));
    }
    ui.label(format_size(entry.metadata.original_size));
    ui.label(&entry.metadata.mime_type);
    ui.label(format_timestamp(entry.metadata.created_at));
    if entry.metadata.is_directory {
        ui.label(RichText::new("directory").weak());
        ui.horizontal(|ui| {
            if ui.button("Export").clicked() {
                *action = Some(ExplorerAction::Export(index));
            }
            if ui.button("Delete").clicked() {
                *action = Some(ExplorerAction::RequestDelete(index));
            }
        });
    } else {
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
