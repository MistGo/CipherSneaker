//! `eframe`/`egui` user interface for CryptoSneaker.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, RichText, Sense, Stroke, Vec2};
use zeroize::Zeroize;

use crate::app::{
    format_size, format_timestamp, has_outer_whitespace, sanitize_password_field, CryptoSneakerApp,
    Screen, SetupStep, VaultEntry, ViewerContent,
};
use crate::integrity::IntegrityStatus;
use crate::mount::MountEngine;
use crate::win_security::{self, ProcessRisk};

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
                SetupStep::Entropy => self.setup_entropy_step(ui),
                SetupStep::Password => self.setup_password_step(ui),
                SetupStep::Totp => self.setup_totp_panel(ui),
            }
        });
    }

    fn setup_step_indicator(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let steps = [
                (SetupStep::Entropy, "1. Entropy"),
                (SetupStep::Password, "2. Password & key file"),
                (SetupStep::Totp, "3. Authenticator & recovery"),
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

    fn setup_entropy_step(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Step 1 ? Collect mouse entropy").strong());
        ui.label(
            "Move the mouse across the whole box, changing direction and speed. Wiggling in one corner will not fill the bar.",
        );
        let (rect, response) = ui.allocate_exact_size(
            Vec2::new(ui.available_width().min(760.0), 170.0),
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
                "Entropy collected ? 100%"
            } else {
                "Move the mouse across the whole box"
            },
            FontId::proportional(18.0),
            Color32::WHITE,
        );

        let mut added_event = false;
        if response.hovered() && self.setup.seed.is_none() {
            if let Some(pointer) = ui.ctx().pointer_latest_pos() {
                let width = rect.width().max(1.0);
                let height = rect.height().max(1.0);
                let x = (pointer.x - rect.min.x) / width;
                let y = (pointer.y - rect.min.y) / height;
                if (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y) {
                    let sample = (x, y);
                    if self.setup.last_pointer != Some(sample) {
                        let nanos = self.setup.started.elapsed().as_nanos();
                        self.setup.collector.add_event(x, y, nanos);
                        self.setup.last_pointer = Some(sample);
                        added_event = true;
                    }
                }
            }
        }
        if added_event {
            self.setup_poll_entropy();
        }

        let (percent, events, required_events, zones, required_zones, turns, required_turns) =
            if self.setup.seed.is_some() {
                let required_events = self.setup.collector.required_events();
                let required_zones = self.setup.collector.required_zones();
                let required_turns = self.setup.collector.required_direction_changes();
                (
                    100,
                    required_events,
                    required_events,
                    required_zones,
                    required_zones,
                    required_turns,
                    required_turns,
                )
            } else {
                (
                    self.setup.collector.progress_percent(),
                    self.setup.collector.events(),
                    self.setup.collector.required_events(),
                    self.setup.collector.zones_visited(),
                    self.setup.collector.required_zones(),
                    self.setup.collector.direction_changes(),
                    self.setup.collector.required_direction_changes(),
                )
            };

        ui.add_space(6.0);
        ui.label(
            RichText::new(format!("Entropy collected: {percent}%"))
                .size(20.0)
                .strong(),
        );
        ui.add(
            egui::ProgressBar::new(percent.min(100) as f32 / 100.0)
                .show_percentage()
                .text(format!(
                    "{events}/{required_events} events ? {zones}/{required_zones} zones ? {turns}/{required_turns} direction changes"
                )),
        );
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }
        ui.add_space(8.0);
        let mut next = false;
        if ui
            .add_enabled(
                self.setup.seed.is_some(),
                egui::Button::new(RichText::new("Next ?").strong()),
            )
            .clicked()
        {
            next = true;
        }
        if next {
            self.setup.error = None;
            self.setup.step = SetupStep::Password;
        }
        ui.ctx().request_repaint_after(Duration::from_millis(50));
    }

    fn setup_password_step(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Step 2 ? Master password and key file").strong());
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
        if let Some(message) = &self.setup.message {
            ui.label(RichText::new(message).color(Color32::from_rgb(134, 239, 172)));
        }
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(Color32::from_rgb(252, 165, 165)));
        }
        ui.add_space(8.0);
        let mut back = false;
        let mut next = false;
        ui.horizontal(|ui| {
            if ui.button("? Back").clicked() {
                back = true;
            }
            if ui
                .add_enabled(
                    self.setup.seed.is_some(),
                    egui::Button::new(RichText::new("Next ?").strong()),
                )
                .clicked()
            {
                next = true;
            }
        });
        if back {
            self.setup.error = None;
            self.setup.message = None;
            self.setup.step = SetupStep::Entropy;
        }
        if next {
            self.setup_generate();
        }
    }

    fn setup_totp_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Step 3 ? Authenticator and recovery code").strong());
        if self.security.screenshot_alert().is_some() {
            let mut show_again = false;
            egui::Frame::new()
                .fill(Color32::from_rgb(127, 29, 29))
                .corner_radius(8.0)
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.heading("?? Secrets hidden");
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
                ui.label("Scan this QR code with Google Authenticator or another TOTP app.");
                ui.add_space(6.0);
                let provisioning = pending.provisioning();
                draw_qr(ui, provisioning.qr(), 260.0, "qr_setup");
                ui.add_space(4.0);
                ui.label(format!("Manual secret: {}", provisioning.secret_base32()));
                ui.label(format!("otpauth URI: {}", provisioning.otpauth_uri()));
                ui.add_space(8.0);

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
                            if ui.button("Save as TXT?").clicked() {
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
                ui.label("Confirm the first 6-digit code from your authenticator:");
                ui.add(
                    egui::TextEdit::singleline(&mut setup.totp_code)
                        .hint_text("000000")
                        .desired_width(180.0),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("? Back").clicked() {
                        back = true;
                    }
                    if ui
                        .button(RichText::new("Confirm code and save vault").strong())
                        .clicked()
                    {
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
                        "The password starts or ends with whitespace. It will be tried both as typed and trimmed.",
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
        ui.heading("Recovery ? enroll a new authenticator");
        if self.security.screenshot_alert().is_some() {
            let mut show_again = false;
            egui::Frame::new()
                .fill(Color32::from_rgb(127, 29, 29))
                .corner_radius(8.0)
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.heading("?? Secrets hidden");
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
        ui.label("Scan this new QR code, save the new recovery code, then confirm the first 6-digit code.");
        ui.add_space(8.0);

        let mut recovery_action: Option<RecoveryAction> = None;
        let mut confirm = false;
        let mut back = false;
        {
            let lock = &mut self.lock;
            if let Some(setup) = lock.pending_reset.as_ref() {
                let provisioning = setup.provisioning();
                draw_qr(ui, provisioning.qr(), 260.0, "qr_reset");
                ui.add_space(6.0);
                ui.label(format!("Manual secret: {}", provisioning.secret_base32()));
                ui.add_space(6.0);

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
                            if ui.button("Save as TXT?").clicked() {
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
                ui.add(
                    egui::TextEdit::singleline(&mut lock.reset_totp_code)
                        .hint_text("6-digit code from the new authenticator")
                        .desired_width(320.0),
                );
                ui.add_space(6.0);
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
