//! `eframe`/`egui` user interface for CipherSneaker.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Stroke, Vec2};
use zeroize::Zeroize;

use crate::app::daily::{Daily, Mode};
use crate::app::{
    format_size, has_outer_whitespace, sanitize_password_field, CipherSneakerApp, Screen,
    SetupStep, TextEncoding, VaultEntry, ViewerContent, HEX_PAGE_BYTES,
};
use crate::integrity::IntegrityStatus;
use crate::win_security::{self, ProcessRisk};

const GREEN: Color32 = Color32::from_rgb(22, 101, 52);
const YELLOW: Color32 = Color32::from_rgb(133, 77, 14);
const RED: Color32 = Color32::from_rgb(185, 28, 28);
const GREY: Color32 = Color32::from_rgb(63, 63, 70);
/// Dark code canvas shared by the editor and Secure Viewer, independent of
/// window chrome. Code surfaces stay black for contrast in both themes.
pub(crate) const CODE_BG: Color32 = Color32::from_rgb(16, 16, 20);
pub(crate) const CODE_FG: Color32 = Color32::from_rgb(230, 230, 235);
const CODE_GUTTER_FG: Color32 = Color32::from_rgb(150, 158, 174);

pub(crate) fn success_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(134, 239, 172)
    } else {
        Color32::from_rgb(22, 101, 52)
    }
}

/// Removes egui's persistent undo snapshots for a text widget. Passwords and
/// editor content are already held in protected application buffers, so an
/// additional `String` history is unnecessary plaintext retention.
pub(crate) fn clear_text_edit_history(ctx: &egui::Context, id: egui::Id) {
    if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
        state.clear_undoer();
        state.store(ctx, id);
    }
}

pub(crate) fn secure_text_edit(ui: &mut egui::Ui, edit: egui::TextEdit<'_>) -> egui::Response {
    let response = ui.add(edit);
    clear_text_edit_history(ui.ctx(), response.id);
    response
}

pub(crate) fn warning_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(251, 191, 36)
    } else {
        Color32::from_rgb(146, 64, 14)
    }
}

pub(crate) fn error_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(252, 165, 165)
    } else {
        Color32::from_rgb(153, 27, 27)
    }
}

pub(crate) fn info_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(147, 197, 253)
    } else {
        Color32::from_rgb(30, 64, 175)
    }
}

pub(crate) fn danger_fill(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(127, 29, 29)
    } else {
        Color32::from_rgb(254, 226, 226)
    }
}

pub(crate) fn caution_fill(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(66, 32, 6)
    } else {
        Color32::from_rgb(254, 243, 199)
    }
}

pub(crate) fn info_fill(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(30, 58, 138)
    } else {
        Color32::from_rgb(219, 234, 254)
    }
}

/// Applies the saved theme choice. `System` keeps egui's live link to the
/// Windows app theme, so a Windows light/dark switch is reflected without
/// restarting CipherSneaker.
pub(crate) fn apply_theme(ctx: &egui::Context, choice: crate::app::preferences::ThemeChoice) {
    ctx.set_theme(match choice {
        crate::app::preferences::ThemeChoice::System => egui::ThemePreference::System,
        crate::app::preferences::ThemeChoice::Light => egui::ThemePreference::Light,
        crate::app::preferences::ThemeChoice::Dark => egui::ThemePreference::Dark,
    });
}

#[derive(Clone, Copy)]
enum ViewerScroll {
    LineDown,
    LineUp,
    PageDown,
    PageUp,
    Home,
    End,
}

#[derive(Clone, Copy)]
enum HexAction {
    Previous,
    Next,
    GoTo(u64),
}

impl eframe::App for CipherSneakerApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_job(ctx);
        self.tick();
        if self.exit_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            if let Some(mut job) = self.job.take() {
                if !job.stop(&mut self.config, &mut self.mount) {
                    self.startup_cleanup_warning = Some(format!(
                        "Close paused: {}. Press Close again to exit anyway; inspect the vault or export destination on the next launch.",
                        job.interruption_warning()
                    ));
                    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    return;
                }
            }
            if let Some(mounted) = self.mount.as_mut() {
                if let Err(error) = mounted.try_unmount() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    self.status_message = Some(format!(
                        "Close cancelled: pending drive changes could not be saved: {error}. Close programs using the drive and try again. Panic Lock discards pending writes."
                    ));
                    return;
                }
                self.lock_now(Some("Closing drive.".into()));
            }
        }
        // Repaint periodically so the monitor, auto-lock and idle checks run
        // even when the user is not moving the mouse.
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.handle_dropped_files(ui.ctx());

        if self.integrity.is_tampered() {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(ui.visuals().panel_fill)
                        .inner_margin(16.0),
                )
                .show(ui, |ui| self.integrity_tampered_panel(ui));
            return;
        }

        egui::Panel::top("CipherSneaker_security_bar")
            .frame(
                egui::Frame::new()
                    .fill(ui.visuals().panel_fill)
                    .inner_margin(8.0),
            )
            .show(ui, |ui| {
                self.security_bar(ui);
                self.access_bar(ui);
            });

        let private_surface_open = self.viewer.is_some() || self.editor.is_some();
        if self
            .job
            .as_ref()
            .is_some_and(|job| !job.should_show(private_surface_open))
        {
            // A short hidden periodic scan still needs to wake the UI so its
            // result is applied and a longer scan can reveal its progress.
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(ui.visuals().panel_fill)
                    .inner_margin(16.0),
            )
            .show(ui, |ui| {
                if let Some(index) = self.pending_export {
                    self.export_confirmation(ui, index);
                } else if let Some(job) = self
                    .job
                    .as_ref()
                    .filter(|job| job.should_show(private_surface_open))
                {
                    job.panel(ui);
                } else if self.audit.open {
                    self.audit_panel(ui);
                } else if self.recovery.open {
                    egui::ScrollArea::vertical().show(ui, |ui| self.crash_panel(ui));
                } else if self.backups.open {
                    egui::ScrollArea::vertical().show(ui, |ui| self.backup_panel(ui));
                } else if self.editor.is_some() {
                    self.editor_panel(ui);
                } else if self.viewer.is_some() {
                    self.viewer_panel(ui);
                } else {
                    if self.screen == Screen::Explorer
                        && self.mount.is_none()
                        && !self.doctor.open
                        && !self.daily.busy()
                        && ui.button("Crash Recovery").clicked()
                    {
                        self.scan_recovery(true);
                        return;
                    }
                    if self.mount.is_none()
                        && !self.doctor.open
                        && !self.daily.busy()
                        && ui.button("Backup & Restore").clicked()
                    {
                        self.backups.open = true;
                        return;
                    }
                    match self.screen {
                        Screen::Setup => self.setup_panel(ui),
                        Screen::Lock => self.lock_panel(ui),
                        Screen::Explorer => self.explorer_panel(ui),
                    }
                }
            });
        self.private_output(ui.ctx());
    }
}

impl CipherSneakerApp {
    pub(crate) fn show_again(&mut self) {
        if let Some(viewer) = &mut self.viewer {
            if let ViewerContent::Text { display, .. } | ViewerContent::Hex { display, .. } =
                &mut viewer.content
            {
                if let Err(error) = display.unseal() {
                    self.status_message = Some(format!(
                        "Cannot reveal hidden text because it could not be restored from memory protection: {error}"
                    ));
                    return;
                }
            }
        }
        if let Some(editor) = &mut self.editor {
            if let Err(error) = editor.text.unseal() {
                self.status_message = Some(format!(
                    "Cannot reveal hidden text because it could not be restored from memory protection: {error}"
                ));
                return;
            }
        }
        if let Err(error) = self.daily.unseal_private() {
            self.status_message = Some(format!(
                "Cannot reveal hidden notes because they could not be restored from memory protection: {error}"
            ));
            return;
        }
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
        let session_warning = self.session_notification_warning.clone();
        let power_memory_warning = self.power_memory_warning.clone();
        let power_memory_status_warning = self.power_memory_status_warning.clone();
        let preferences_warning = self.preferences_warning.clone();
        let startup_cleanup_warning = self.startup_cleanup_warning.clone();
        let privacy_hotkey_warning = self.privacy_hotkey_warning.clone();
        let display_topology = self.display_topology;
        let display_watch_warning = self.display_watch_warning.clone();
        let integrity = self.integrity.clone();
        let can_panic_lock = self.config.is_some() || self.backups.open;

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
                "🚨 Screenshot attempt detected! Secret content is hidden.".to_owned(),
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
                "🛡 Guard active: capture protection is on and no capture tools were found. Hover for full status and advice."
                    .to_owned(),
            )
        } else {
            (
                GREY,
                "WARNING: Capture protection is not active on this window.".to_owned(),
            )
        };

        let mut panic = false;
        let mut lock = false;
        let mut show_again = false;
        egui::Frame::new()
            .fill(color)
            .corner_radius(6.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(text).color(Color32::WHITE).strong())
                        .on_hover_ui(|ui| self.guardian_hover(ui));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if can_panic_lock
                            && ui
                                .button(RichText::new("Panic Lock").strong())
                                .on_hover_text(
                                    "Disconnect immediately and discard pending drive writes and unsaved edits",
                                )
                                .clicked()
                        {
                            panic = true;
                        }
                        if self.screen==Screen::Explorer && ui.button("Lock").on_hover_text("Save pending drive writes and lock. Unsaved editor text is discarded.").clicked(){lock=true;}
                        if alert && ui.button("Show again").clicked() {
                            show_again = true;
                        }
                    });
                });
            });

        let integrity_color = match &integrity {
            IntegrityStatus::Verified { .. } => success_color(ui),
            IntegrityStatus::Unsealed
            | IntegrityStatus::Mismatch { .. }
            | IntegrityStatus::Io(_) => warning_color(ui),
        };
        ui.label(
            RichText::new(format!("Executable integrity: {integrity}"))
                .color(integrity_color)
                .small(),
        );
        if let Some(message) = warning {
            ui.label(RichText::new(message).color(warning_color(ui)).small());
        }
        if let Some(message) = monitor_error {
            ui.label(
                RichText::new(format!("Monitor: {message}"))
                    .color(warning_color(ui))
                    .small(),
            );
        }
        if let Some(message) = session_warning {
            ui.label(
                RichText::new(format!("Power/session protection: {message}"))
                    .color(warning_color(ui))
                    .small(),
            );
        }
        if let Some(message) = power_memory_warning {
            ui.label(
                RichText::new(format!("Memory warning: {message}"))
                    .color(warning_color(ui))
                    .strong(),
            );
        }
        if let Some(message) = power_memory_status_warning {
            ui.label(RichText::new(message).color(warning_color(ui)).small());
        }
        if crate::protected::pinned_memory_fallback_used() {
            ui.label(
                RichText::new(
                    "Memory warning: Windows refused to pin one or more plaintext buffers. They remain zeroized on release, but part of active memory may be pageable while open.",
                )
                .color(warning_color(ui))
                .small(),
            );
        }
        if let Some(message) = preferences_warning {
            ui.label(RichText::new(message).color(warning_color(ui)).small());
        }
        if let Some(message) = startup_cleanup_warning {
            ui.label(RichText::new(message).color(warning_color(ui)).small());
        }
        if let Some(topology) = display_topology {
            ui.label(
                RichText::new(format!(
                    "Display watch: {}. Capture exclusion is re-checked after changes.",
                    topology.summary()
                ))
                .small(),
            );
        }
        if let Some(message) = display_watch_warning {
            ui.label(RichText::new(message).color(warning_color(ui)).small());
        }
        if let Some(message) = privacy_hotkey_warning {
            ui.label(RichText::new(message).color(warning_color(ui)).small());
        }

        if show_again {
            self.show_again();
        }
        if panic {
            self.panic_lock();
        } else if lock {
            self.lock_now(Some("Vault locked.".into()));
        }
    }

    /// Rich hover report for the top guardian bar. It combines the monitor
    /// snapshot with the current protection state and gives short, actionable
    /// advice instead of only a colour code.
    fn guardian_hover(&self, ui: &mut egui::Ui) {
        use crate::win_security::{
            CaptureDisposition, ClipboardImageKind, ProcessRisk, ScreenshotSource,
        };

        ui.set_max_width(560.0);
        ui.heading("🛡 Guardian — full status");
        ui.label(
            "Hover report only: no process list or screenshot observation is written to the audit log.",
        );
        ui.separator();
        ui.strong("Protection right now");
        ui.label(if self.capture_protection_ok {
            "• Screen-capture exclusion: ACTIVE on the CipherSneaker window."
        } else {
            "• Screen-capture exclusion: NOT VERIFIED. Keep the vault locked."
        });
        if let Some(warning) = &self.capture_warning {
            ui.colored_label(warning_color(ui), warning);
        }
        if let Some(error) = self.security.last_error() {
            ui.colored_label(warning_color(ui), format!("• Guardian error: {error}"));
        } else if let Some(error) = &self.monitor_error {
            ui.colored_label(warning_color(ui), format!("• Monitor unavailable: {error}"));
        } else {
            ui.label("• Guardian monitor: running.");
        }

        let source_label = |source: ScreenshotSource| match source {
            ScreenshotSource::PrintScreenKey => "PrintScreen key".to_owned(),
            ScreenshotSource::WinShiftSKey => "Win+Shift+S snipping shortcut".to_owned(),
            ScreenshotSource::ClipboardImage(kind) => {
                let kind = match kind {
                    ClipboardImageKind::Bitmap => "CF_BITMAP",
                    ClipboardImageKind::Dib => "CF_DIB",
                    ClipboardImageKind::DibV5 => "CF_DIBV5",
                    ClipboardImageKind::Png => "PNG",
                };
                format!("clipboard image ({kind})")
            }
        };
        ui.label(match self.security.screenshot_alert() {
            Some(source) => format!(
                "• Active screenshot alarm: {} — private UI hidden.",
                source_label(source)
            ),
            None => "• Active screenshot alarm: none.".to_owned(),
        });
        match self.security.last_capture_observation() {
            Some(observation) => {
                let when = observation
                    .at_unix
                    .map_or_else(|| "unknown time".to_owned(), crate::app::format_timestamp);
                let result = match observation.disposition {
                    CaptureDisposition::Alerted { clipboard_cleared } => {
                        if clipboard_cleared {
                            "alarm raised; clipboard image cleared"
                        } else {
                            "alarm raised; no clipboard image needed clearing"
                        }
                    }
                    CaptureDisposition::IgnoredOutside => {
                        "CipherSneaker was in the background — ignored, clipboard left untouched"
                    }
                };
                ui.label(format!(
                    "• Last screenshot-like observation: {when} — {} — {result}.",
                    source_label(observation.source)
                ));
            }
            None => {
                ui.label("• No screenshot-like activity observed this session.");
            }
        }
        ui.label(
            "• Screenshot alarm scope: only while CipherSneaker is foreground. Background screenshots are not deleted or hidden.",
        );
        ui.label(if self.clipboard_clear_deadline.is_some() {
            "• Private clipboard copy: pending automatic clear."
        } else {
            "• Private clipboard copy: none pending."
        });

        let threats = self.security.capture_threats();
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
        ui.separator();
        ui.strong("Capture-capable programs");
        if dangerous.is_empty() && medium.is_empty() {
            ui.label("None found in the last scan.");
        } else {
            if !dangerous.is_empty() {
                ui.label(format!("Dangerous: {}", dangerous.join(", ")));
            }
            if !medium.is_empty() {
                ui.label(format!("Built-in capture UI open: {}", medium.join(", ")));
            }
        }

        ui.separator();
        let running = self.security.running_processes();
        ui.strong(format!("Running programs ({})", running.len()));
        let updated = self.security.last_process_scan_at();
        ui.label(
            match (updated, crate::vault_format::unix_timestamp_now().ok()) {
                (Some(at), Some(now)) => format!(
                "Last inventory: {} ({} s ago). Names are collected locally for this session only.",
                crate::app::format_timestamp(at),
                now.saturating_sub(at)
            ),
                (Some(at), None) => {
                    format!("Last inventory: {}.", crate::app::format_timestamp(at))
                }
                _ => "Inventory has not completed yet.".to_owned(),
            },
        );
        if running.is_empty() {
            ui.label("No process names available yet.");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("guardian-running-processes")
                .max_height(145.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.label(running.join(" · "));
                });
        }

        ui.separator();
        ui.strong("Advice");
        let mut advice: Vec<&str> = Vec::new();
        if !self.capture_protection_ok {
            advice.push("Keep the vault locked until capture exclusion is restored and verified.");
        }
        if self.security.screenshot_alert().is_some() {
            advice.push("Private editor/viewer/notes are hidden and DPAPI-sealed. Check your surroundings before pressing Show again.");
        }
        if !dangerous.is_empty() {
            advice.push("A dedicated capture/recording program is running. Windows excludes CipherSneaker from capture, but close unexpected tools and check camera or external capture devices yourself.");
        } else if !medium.is_empty() {
            advice.push("A built-in capture UI is open. Capture exclusion still applies to this window; close the tool if you did not open it.");
        }
        if self.monitor_error.is_some() || self.security.last_error().is_some() {
            advice.push("The guardian is not fully healthy. Restart CipherSneaker before treating this status as complete.");
        }
        if self.session_notification_warning.is_some() || self.display_watch_warning.is_some() {
            advice.push("A power/session/display safeguard failed to register. Restart the app and check the yellow warnings below the bar.");
        }
        if self.power_memory_warning.is_some() {
            advice.push("Hibernation is available and Windows may write unlocked memory to hiberfil.sys. Lock first and consider disabling hibernation for stronger protection.");
        }
        if crate::protected::pinned_memory_fallback_used() {
            advice.push("Windows refused to pin some plaintext buffers. Close unused large files and other memory-hungry programs before reopening them.");
        }
        if let Some(warning) = &self.preferences_warning {
            advice.push(if warning.contains("until exit only") {
                "The last preference change could not be saved and lasts only for this run. Fix vault-folder write access before relying on it."
            } else {
                "App preferences could not be loaded; defaults are in use. Check the preferences file permissions."
            });
        }
        if self.audit.warning.is_some() {
            advice.push("The local audit log reported a problem. Open Audit log in the toolbar to read or reset it; the guardian and vault encryption do not depend on that file.");
        }
        if advice.is_empty() {
            advice.push("No action needed right now. Lock the vault when you step away; camera, hardware capture and a compromised account remain outside this guardian's boundary.");
        }
        for line in advice {
            ui.label(format!("• {line}"));
        }
    }

    fn integrity_tampered_panel(&self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(danger_fill(ui))
            .corner_radius(8.0)
            .inner_margin(24.0)
            .show(ui, |ui| {
                ui.heading("🚨 Executable integrity check failed");
                ui.label("The CipherSneaker executable was modified after it was sealed with scripts/seal_exe.py.");
                ui.label(format!("Integrity status: {}", self.integrity));
                ui.add_space(8.0);
                ui.label("The application refuses to unlock any vault in this state. Replace the executable with a trusted copy.");
            });
    }

    fn viewer_panel(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let scroll_command = if viewer.hidden {
            None
        } else {
            ui.input_mut(|input| {
                if input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown) {
                    Some(ViewerScroll::LineDown)
                } else if input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp) {
                    Some(ViewerScroll::LineUp)
                } else if input.consume_key(egui::Modifiers::NONE, egui::Key::PageDown) {
                    Some(ViewerScroll::PageDown)
                } else if input.consume_key(egui::Modifiers::NONE, egui::Key::PageUp) {
                    Some(ViewerScroll::PageUp)
                } else if input.consume_key(egui::Modifiers::NONE, egui::Key::Home) {
                    Some(ViewerScroll::Home)
                } else if input.consume_key(egui::Modifiers::NONE, egui::Key::End) {
                    Some(ViewerScroll::End)
                } else {
                    None
                }
            })
        };
        let mut close = false;
        let mut show_again = false;
        // `Some(true)` = next page, `Some(false)` = previous page.
        let mut text_action: Option<bool> = None;
        let mut hex_action: Option<HexAction> = None;
        let mut encoding_target: Option<TextEncoding> = None;
        let mut hex_input_error: Option<String> = None;
        let mut pdf_target: Option<usize> = None;
        let mut copy_image = false;

        ui.horizontal(|ui| {
            ui.heading(format!("Secure Viewer ? {}", viewer.title));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Close viewer").clicked() {
                    close = true;
                }
            });
        });
        ui.separator();

        if viewer.hidden {
            egui::Frame::new()
                .fill(danger_fill(ui))
                .corner_radius(8.0)
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.heading("?? Content hidden");
                    ui.label("A screenshot attempt or clipboard image was detected.");
                    ui.add_space(8.0);
                    if ui.button(RichText::new("Show again").strong()).clicked() {
                        show_again = true;
                    }
                });
        } else {
            match &mut viewer.content {
                ViewerContent::Image { texture, size, .. } => {
                    ui.horizontal(|ui| {
                        if ui.button("Copy image to protected clipboard").clicked() {
                            copy_image = true;
                        }
                        ui.label("The copy clears automatically after 30 seconds.");
                    });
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
                ViewerContent::Media {
                    kind,
                    total_size,
                    session,
                } => {
                    ui.ctx().request_repaint_after(Duration::from_millis(100));
                    let label = match kind {
                        crate::app::MediaKind::Audio => "Audio",
                        crate::app::MediaKind::Video => "Video",
                    };
                    ui.heading(format!("{label} stream"));
                    let processed = session.processed();
                    ui.add(
                        egui::ProgressBar::new(
                            (processed as f64 / (*total_size).max(1) as f64).min(1.0) as f32,
                        )
                        .show_percentage(),
                    );
                    ui.label(format!(
                        "Streamed {} of {} without creating a plaintext file.",
                        format_size(processed),
                        format_size(*total_size)
                    ));
                    if let Some(error) = session.error() {
                        ui.colored_label(error_color(ui), error);
                    } else if session.finished() {
                        ui.label("Playback finished.");
                    } else {
                        ui.label("Playback is running in the ffplay backend.");
                        if *kind == crate::app::MediaKind::Video {
                            ui.colored_label(
                                warning_color(ui),
                                "The ffplay video window is outside CipherSneaker's capture exclusion.",
                            );
                        }
                    }
                    if ui.button("Stop playback").clicked() {
                        session.stop();
                        close = true;
                    }
                }
                ViewerContent::Text {
                    offset,
                    page_bytes,
                    display,
                    first_line,
                    line_count,
                    scroll_y,
                    scroll_max_y,
                    total_size,
                    history,
                    encoding,
                    encoding_selection,
                    ..
                } => {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!history.is_empty(), egui::Button::new("? Previous page"))
                            .clicked()
                        {
                            text_action = Some(false);
                        }
                        if ui
                            .add_enabled(
                                *page_bytes > 0 && *offset + *page_bytes < *total_size,
                                egui::Button::new("Next page ?"),
                            )
                            .clicked()
                        {
                            text_action = Some(true);
                        }
                        let first = if *total_size == 0 { 0 } else { *offset + 1 };
                        let last = offset.saturating_add(*page_bytes);
                        ui.label(format!(
                            "Bytes {}?{} of {} (streamed pages)",
                            first, last, total_size
                        ));
                        if *line_count == 0 {
                            ui.label("Lines: 0");
                        } else {
                            let last_line =
                                first_line.saturating_add(line_count.saturating_sub(1) as u64);
                            ui.label(format!("Lines {first_line}-{last_line}"));
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Character encoding:");
                        let mut selected = *encoding_selection;
                        egui::ComboBox::from_id_salt("viewer-text-encoding")
                            .selected_text(selected.label())
                            .width(170.0)
                            .show_ui(ui, |ui| {
                                for choice in TextEncoding::ALL {
                                    ui.selectable_value(&mut selected, choice, choice.label());
                                }
                            });
                        if selected != *encoding_selection {
                            encoding_target = Some(selected);
                        }
                        ui.label(format!(
                            "Decoded as {}. Auto-detection is a guess; choose the encoding manually if the text is wrong.",
                            encoding.label()
                        ));
                    });
                    ui.label("Text selection and copying are disabled in the Secure Viewer. Mouse wheel, arrow keys, Page Up/Down, Home and End scroll this page.");
                    ui.separator();
                    let viewport_height = ui.available_height().max(80.0);
                    let mut scroll_area = egui::ScrollArea::vertical()
                        .id_salt(("secure-text-viewer", *offset))
                        .auto_shrink([false, false])
                        .max_height(viewport_height);
                    if let Some(command) = scroll_command {
                        let target = match command {
                            ViewerScroll::LineDown => *scroll_y + 24.0,
                            ViewerScroll::LineUp => *scroll_y - 24.0,
                            ViewerScroll::PageDown => *scroll_y + viewport_height * 0.9,
                            ViewerScroll::PageUp => *scroll_y - viewport_height * 0.9,
                            ViewerScroll::Home => 0.0,
                            ViewerScroll::End => *scroll_max_y,
                        };
                        scroll_area = scroll_area.vertical_scroll_offset(target.max(0.0));
                    }
                    let output = scroll_area.show(ui, |ui| {
                        egui::Frame::new()
                            .fill(CODE_BG)
                            .inner_margin(10.0)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(display.as_str())
                                            .monospace()
                                            .size(14.0)
                                            .color(CODE_FG),
                                    )
                                    .selectable(false)
                                    .wrap(),
                                );
                            });
                    });
                    *scroll_y = output.state.clamped_offset().y;
                    *scroll_max_y = (output.content_size.y - output.inner_rect.height()).max(0.0);
                }
                ViewerContent::Hex {
                    offset,
                    display,
                    page_bytes,
                    total_size,
                    history,
                    scroll_y,
                    scroll_max_y,
                    goto_input,
                    ..
                } => {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!history.is_empty(), egui::Button::new("Previous page"))
                            .clicked()
                        {
                            hex_action = Some(HexAction::Previous);
                        }
                        if ui
                            .add_enabled(
                                *page_bytes > 0 && *offset + *page_bytes < *total_size,
                                egui::Button::new("Next page"),
                            )
                            .clicked()
                        {
                            hex_action = Some(HexAction::Next);
                        }
                        let first = if *total_size == 0 { 0 } else { *offset + 1 };
                        let last = offset.saturating_add(*page_bytes);
                        ui.label(format!(
                            "Bytes {first}-{last} of {total_size} ({HEX_PAGE_BYTES}-byte pages)"
                        ));
                        ui.label(format!("Page starts at offset {:#X}", *offset));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Go to byte offset (decimal or 0x-hex):");
                        secure_text_edit(
                            ui,
                            egui::TextEdit::singleline(goto_input)
                                .hint_text("0x1000 or 4096")
                                .desired_width(160.0),
                        );
                        if ui.button("Go").clicked() {
                            match crate::app::parse_hex_offset(goto_input, *total_size) {
                                Ok(target) => hex_action = Some(HexAction::GoTo(target)),
                                Err(error) => hex_input_error = Some(error),
                            }
                        }
                    });
                    ui.label("Read-only hexadecimal dump: offset, bytes, printable ASCII. Text selection and copying are disabled; the screen-capture alarm hides and seals this page.");
                    ui.separator();
                    let viewport_height = ui.available_height().max(80.0);
                    let mut scroll_area = egui::ScrollArea::both()
                        .id_salt(("secure-hex-viewer", *offset))
                        .auto_shrink([false, false])
                        .max_height(viewport_height);
                    if let Some(command) = scroll_command {
                        let target = match command {
                            ViewerScroll::LineDown => *scroll_y + 24.0,
                            ViewerScroll::LineUp => *scroll_y - 24.0,
                            ViewerScroll::PageDown => *scroll_y + viewport_height * 0.9,
                            ViewerScroll::PageUp => *scroll_y - viewport_height * 0.9,
                            ViewerScroll::Home => 0.0,
                            ViewerScroll::End => *scroll_max_y,
                        };
                        scroll_area = scroll_area.vertical_scroll_offset(target.max(0.0));
                    }
                    let output = scroll_area.show(ui, |ui| {
                        egui::Frame::new()
                            .fill(CODE_BG)
                            .inner_margin(10.0)
                            .show(ui, |ui| {
                                if *total_size == 0 {
                                    ui.label(
                                        RichText::new("(empty file — no bytes to display)")
                                            .monospace()
                                            .color(CODE_FG),
                                    );
                                } else {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(display.as_str())
                                                .monospace()
                                                .size(14.0)
                                                .color(CODE_FG),
                                        )
                                        .selectable(false)
                                        .extend(),
                                    );
                                }
                            });
                    });
                    *scroll_y = output.state.clamped_offset().y;
                    *scroll_max_y = (output.content_size.y - output.inner_rect.height()).max(0.0);
                }
                ViewerContent::Pdf {
                    page,
                    total_pages,
                    texture,
                    error,
                    ..
                } => {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(*page > 0, egui::Button::new("? Previous"))
                            .clicked()
                        {
                            pdf_target = Some(*page - 1);
                        }
                        ui.label(format!(
                            "Page {} of {} (rendered on demand)",
                            *page + 1,
                            *total_pages
                        ));
                        if ui
                            .add_enabled(*page + 1 < *total_pages, egui::Button::new("Next ?"))
                            .clicked()
                        {
                            pdf_target = Some(*page + 1);
                        }
                    });
                    ui.separator();
                    if let Some(render_error) = error {
                        ui.label(
                            RichText::new(format!("Could not render this page: {render_error}"))
                                .color(warning_color(ui)),
                        );
                    } else if let Some(texture) = texture {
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
                    } else {
                        ui.label("This page has no renderable content.");
                    }
                }
            }
        }

        if close {
            if let Some(ViewerContent::Media { session, .. }) =
                self.viewer.as_ref().map(|viewer| &viewer.content)
            {
                session.stop();
            }
            self.viewer = None;
            return;
        }
        if copy_image {
            self.copy_viewer_image_to_private_clipboard();
        }
        if show_again {
            self.show_again();
        }
        if let Some(next) = text_action {
            if next {
                self.viewer_text_next();
            } else {
                self.viewer_text_previous();
            }
        }
        if let Some(selection) = encoding_target {
            self.viewer_text_set_encoding(selection);
        }
        if let Some(action) = hex_action {
            match action {
                HexAction::Previous => self.viewer_hex_previous(),
                HexAction::Next => self.viewer_hex_next(),
                HexAction::GoTo(target) => self.viewer_hex_go_to(target),
            }
        }
        if let Some(error) = hex_input_error {
            self.status_message = Some(error);
        }
        if let Some(target) = pdf_target {
            self.viewer_pdf_go_to(target, &ctx);
        }
    }

    fn copy_viewer_image_to_private_clipboard(&mut self) {
        let Some(owner) = self.hwnd else {
            self.copy_error = true;
            self.status_message =
                Some("The private clipboard is unavailable without a window handle.".into());
            return;
        };
        let png = match self.viewer.as_ref() {
            Some(viewer) => match &viewer.content {
                ViewerContent::Image { source, .. } => match source.to_png() {
                    Ok(png) => png,
                    Err(error) => {
                        self.status_message = Some(format!("Could not encode the image: {error}"));
                        return;
                    }
                },
                _ => return,
            },
            None => return,
        };
        match win_security::copy_private_png(owner, &png) {
            Ok(sequence) => {
                self.copied_sequence = sequence;
                self.copy_error = false;
                self.clipboard_clear_deadline =
                    Some(Instant::now() + crate::app::daily::PRIVATE_CLIPBOARD_LIFETIME);
                self.status_message = Some(
                    "Image copied to the protected clipboard and will clear automatically.".into(),
                );
            }
            Err(error) => {
                self.copy_error = true;
                self.status_message = Some(format!(
                    "Could not copy the image to the protected clipboard: {error}"
                ));
            }
        }
    }

    fn editor_panel(&mut self, ui: &mut egui::Ui) {
        let alert = self.security.screenshot_alert().is_some();
        let mut save =
            !alert && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::S));
        let mut close = false;
        let mut show_again = false;
        if let Some(editor) = self.editor.as_mut() {
            let is_new = editor.disk_path.is_none();
            ui.horizontal(|ui| {
                ui.heading(if is_new {
                    "Text Editor - new file"
                } else {
                    "Text Editor"
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Close (discard unsaved)").clicked() {
                        close = true;
                    }
                    if !alert
                        && ui
                            .button(RichText::new("Save encrypted").strong())
                            .clicked()
                    {
                        save = true;
                    }
                });
            });
            if alert {
                egui::Frame::new()
                    .fill(danger_fill(ui))
                    .corner_radius(8.0)
                    .inner_margin(24.0)
                    .show(ui, |ui| {
                        ui.heading("Content hidden");
                        ui.label("A screenshot attempt or clipboard image was detected.");
                        ui.add_space(8.0);
                        if ui.button(RichText::new("Show again").strong()).clicked() {
                            show_again = true;
                        }
                    });
            } else {
                if is_new {
                    ui.horizontal(|ui| {
                        ui.label("Virtual path:");
                        secure_text_edit(
                            ui,
                            egui::TextEdit::singleline(&mut editor.path_input)
                                .hint_text("note.txt or Docs/note.md")
                                .desired_width(360.0),
                        );
                    });
                } else {
                    ui.label(format!("Editing: {}", editor.path_input));
                }
                ui.label(
                    "Plaintext stays in memory. Saving encrypts directly into a .vault container; no plaintext file is created. Copy/paste uses the Windows clipboard.",
                );
                let (line_count, character_count, byte_count, changed_lines) =
                    editor_stats(editor.original_text.as_str(), editor.text.as_str());
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Lines: {line_count} • Characters: {character_count} • Bytes: {byte_count} • Diff lines: {changed_lines}"
                    ));
                    if editor.dirty {
                        ui.colored_label(warning_color(ui), "● Unsaved changes");
                    } else {
                        ui.colored_label(success_color(ui), "● Saved");
                    }
                });
                ui.separator();
                let digits = line_count.to_string().len().max(2);
                let font_id = egui::TextStyle::Monospace.resolve(ui.style());
                let digit_width = ui.fonts_mut(|fonts| fonts.glyph_width(&font_id, '0'));
                let gutter_width = (digits as f32 * digit_width + 18.0).ceil();
                let output = egui::TextEdit::multiline(&mut editor.text)
                    .code_editor()
                    .text_color(CODE_FG)
                    .background_color(CODE_BG)
                    .desired_width(f32::INFINITY)
                    .desired_rows(24)
                    .margin(egui::Margin {
                        left: gutter_width.clamp(0.0, 120.0) as i8,
                        right: 8,
                        top: 6,
                        bottom: 6,
                    })
                    .hint_text("Write text here...")
                    .show(ui);
                clear_text_edit_history(ui.ctx(), output.response.id);
                if output.response.changed() {
                    editor.dirty = true;
                }
                // Paint numbers in the reserved left margin. A logical line gets
                // one number even when egui wraps it across several visual rows.
                // `text_clip_rect` is the inner text rectangle and excludes the
                // reserved left margin. Clip to the full widget rect so the
                // gutter numbers are actually painted.
                let painter = ui.painter().with_clip_rect(output.response.response.rect);
                let right = output.galley_pos.x - 7.0;
                let mut number = 1u64;
                for (index, row) in output.galley.rows.iter().enumerate() {
                    let starts_logical_line =
                        index == 0 || output.galley.rows[index - 1].ends_with_newline;
                    if !starts_logical_line {
                        continue;
                    }
                    let y = output.galley_pos.y + row.pos.y + row.size.y * 0.5;
                    painter.text(
                        egui::Pos2::new(right, y),
                        egui::Align2::RIGHT_CENTER,
                        number.to_string(),
                        font_id.clone(),
                        CODE_GUTTER_FG,
                    );
                    number += 1;
                }
                if let Some(error) = &editor.error {
                    ui.label(RichText::new(error).color(error_color(ui)));
                }
                if let Some(message) = &editor.message {
                    ui.label(RichText::new(message).color(success_color(ui)));
                }
                if editor.dirty {
                    ui.label(
                        RichText::new("Unsaved changes (closing or locking discards them).")
                            .color(warning_color(ui)),
                    );
                }
            }
        }
        if show_again {
            self.show_again();
        }
        if save {
            self.save_editor();
        }
        if close {
            self.close_editor();
        }
    }

    fn setup_panel(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("CipherSneaker ? Create your vault");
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
                    ui.label(rich.strong().color(info_color(ui)));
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
            let response = secure_text_edit(
                ui,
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
            let response = secure_text_edit(
                ui,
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
                .color(warning_color(ui)),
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
            ui.label(RichText::new(message).color(success_color(ui)));
        }
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(error_color(ui)));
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
        ui.label(RichText::new("Step 2 - Save recovery code").strong());
        if self.security.screenshot_alert().is_some() {
            let mut show_again = false;
            egui::Frame::new()
                .fill(danger_fill(ui))
                .corner_radius(8.0)
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.heading("Secrets hidden");
                    ui.label("A screenshot attempt was detected. The QR code, manual secret and recovery code are hidden.");
                    if ui.button(RichText::new("Show again").strong()).clicked() {
                        show_again = true;
                    }
                });
            if show_again {
                self.show_again();
            }
            return;
        }
        if self.setup.recovery_verify_only {
            self.setup_recovery_verification(ui);
            return;
        }

        let mut copy = false;
        let mut save = false;
        let mut back = false;
        let mut continue_verify = false;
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
                egui::Frame::new()
                    .fill(caution_fill(ui))
                    .corner_radius(6.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.label(RichText::new("Recovery code — save it now").strong());
                        ui.label(RichText::new(recovery).monospace().size(22.0).strong());
                        ui.horizontal(|ui| {
                            if ui.button("Copy").clicked() {
                                copy = true;
                            }
                            if ui.button("Save as TXT...").clicked() {
                                save = true;
                            }
                        });
                        if let Some(notice) = &setup.recovery_notice {
                            ui.label(RichText::new(notice).color(success_color(ui)));
                        }
                        ui.label("This code is shown once during setup. After you continue, it will be hidden and cannot be reopened; the next screen contains only the field where you type the code from your saved copy.");
                        if ui.button(RichText::new("I saved it — continue to verification ->").strong()).clicked() {
                            continue_verify = true;
                        }
                    });
                ui.add_space(8.0);
            }
            if ui.button("<- Back").clicked() {
                back = true;
            }
        }
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(error_color(ui)));
        }
        if copy || save {
            if let Some(code) = self
                .setup
                .pending_setup
                .as_ref()
                .map(|pending| pending.recovery_code().grouped())
            {
                if copy {
                    ui.ctx().copy_text(code.clone());
                    self.setup.recovery_notice = Some(
                        "Copied to the private clipboard; it will clear automatically.".to_owned(),
                    );
                }
                if save {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("CipherSneaker-recovery.txt")
                        .save_file()
                    {
                        self.save_recovery_file_background(path, code, true);
                    }
                }
            }
        }
        if back {
            self.setup.pending_setup = None;
            self.setup.totp_code.zeroize();
            self.setup.recovery_reveal_until = None;
            self.setup.recovery_saved = false;
            self.setup.recovery_verify_only = false;
            self.setup.recovery_input.zeroize();
            self.setup.recovery_started_at = None;
            self.setup.recovery_notice = None;
            self.setup.error = None;
            self.setup.step = SetupStep::Password;
        }
        if continue_verify {
            self.setup.recovery_verify_only = true;
            self.setup.recovery_saved = false;
            self.setup.recovery_input.zeroize();
            self.setup.recovery_reveal_until = None;
            self.setup.recovery_started_at = Some(Instant::now());
            self.setup.recovery_notice = None;
            self.setup.error = None;
        }
    }

    fn setup_recovery_verification(&mut self, ui: &mut egui::Ui) {
        let totp_enabled = self
            .setup
            .pending_setup
            .as_ref()
            .is_some_and(|pending| pending.provisioning().is_some());
        ui.label(RichText::new("Step 2 - Verify recovery code").strong());
        let mut verify = false;
        let mut confirm = false;
        let mut back = false;
        {
            let setup = &mut self.setup;
            ui.label("The recovery code is hidden and cannot be reopened in this setup. Type it from your saved copy to prove that the copy is usable.");
            secure_text_edit(
                ui,
                egui::TextEdit::singleline(&mut setup.recovery_input)
                    .password(true)
                    .hint_text("Recovery code from your saved copy")
                    .desired_width(360.0),
            );
            if ui.button("Verify saved recovery code").clicked() {
                verify = true;
            }
            if setup.recovery_saved {
                ui.label(
                    RichText::new("Recovery code verified. The vault can now be created.")
                        .color(success_color(ui))
                        .strong(),
                );
            }
            if totp_enabled {
                ui.add_space(8.0);
                ui.label("Confirm the first 6-digit code from your authenticator:");
                secure_text_edit(
                    ui,
                    egui::TextEdit::singleline(&mut setup.totp_code)
                        .hint_text("000000")
                        .desired_width(180.0),
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("<- Back to password").clicked() {
                    back = true;
                }
                let button_text = if totp_enabled {
                    "Confirm code and save vault"
                } else {
                    "Save vault"
                };
                if ui
                    .add_enabled(
                        setup.recovery_saved,
                        egui::Button::new(RichText::new(button_text).strong()),
                    )
                    .clicked()
                {
                    confirm = true;
                }
            });
            ui.label(
                "Going back to the password step discards this recovery code; continuing again generates a new one.",
            );
        }
        if let Some(error) = &self.setup.error {
            ui.label(RichText::new(error).color(error_color(ui)));
        }
        if verify {
            self.verify_setup_recovery_copy();
        }
        if back {
            self.setup.pending_setup = None;
            self.setup.totp_code.zeroize();
            self.setup.recovery_input.zeroize();
            self.setup.recovery_reveal_until = None;
            self.setup.recovery_saved = false;
            self.setup.recovery_verify_only = false;
            self.setup.recovery_started_at = None;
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
            ui.heading("CipherSneaker — Vault locked");
            ui.horizontal_wrapped(|ui|{
                ui.radio_value(&mut self.daily.mode,Mode::Internal,"Built-in explorer");
                ui.radio_value(&mut self.daily.mode,Mode::Read,"Read-only drive");
                ui.radio_value(&mut self.daily.mode,Mode::Work,"Work session");
            });
            ui.label(format!("Vault folder: {}", self.vault_dir.display()));
            if let Some(reason) = &self.lock_reason {
                ui.label(RichText::new(reason).color(warning_color(ui)));
            }
            if let Some(warning) = &self.mount_lock_warning {
                ui.label(RichText::new(warning).color(error_color(ui)));
            }
            if let Some(notice) = &self.lock.notice {
                ui.label(RichText::new(notice).color(success_color(ui)));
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
                    .color(error_color(ui)),
                );
                return;
            };
            let keyfile_enabled = config.keyfile_enabled();
            let totp_enabled = config.totp_enabled();

            ui.checkbox(&mut self.scan_only,"Open Vault Doctor only (no move recovery or expiry cleanup)");
            ui.label("Master password");
            let mut password_changed = false;
            ui.horizontal(|ui| {
                let response = secure_text_edit(ui, egui::TextEdit::singleline(&mut self.lock.password)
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
                    .color(warning_color(ui)),
                );
            }
            draw_keyboard_warnings(ui);
            if let Some(hint) = &self.lock.password_hint {
                ui.label(RichText::new(hint).color(warning_color(ui)));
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
                secure_text_edit(ui, egui::TextEdit::singleline(&mut self.lock.totp_code)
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
                    .color(warning_color(ui))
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
                ui.label(RichText::new(error).color(error_color(ui)));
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
        secure_text_edit(
            ui,
            egui::TextEdit::singleline(&mut self.lock.recovery_code)
                .hint_text("XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                .desired_width(420.0),
        );
        ui.label("New master password (12+ characters)");
        let mut new_changed = false;
        let mut confirm_changed = false;
        ui.horizontal(|ui| {
            new_changed |= secure_text_edit(
                ui,
                egui::TextEdit::singleline(&mut self.lock.new_password)
                    .password(true)
                    .desired_width(360.0),
            )
            .changed();
        });
        confirm_changed |= secure_text_edit(
            ui,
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
                    .color(warning_color(ui)),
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
                .color(warning_color(ui))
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
            ui.label(RichText::new(error).color(error_color(ui)));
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
                .fill(danger_fill(ui))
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
        let mut verify_recovery = false;
        let clipboard_pending = self.clipboard_clear_deadline.is_some();
        let now = Instant::now();
        let reset_wait_ready = crate::app::recovery_confirmation_ready(
            self.lock.reset_recovery_started_at,
            clipboard_pending,
            now,
        );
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
                    .is_some_and(|until| Instant::now() < until)
                    && !reset_wait_ready;
                let display = if revealed {
                    recovery.clone()
                } else {
                    "****-****-****-****-****-****".to_owned()
                };
                egui::Frame::new()
                    .fill(caution_fill(ui))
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
                        if let Some(notice) = &lock.reset_recovery_notice {
                            ui.label(RichText::new(notice).color(success_color(ui)));
                        }
                        if lock.reset_recovery_saved {
                            ui.label(
                                RichText::new("Saved copy verified. The new settings can now be saved.")
                                    .color(success_color(ui))
                                    .strong(),
                            );
                        } else if let Some(started) = lock.reset_recovery_started_at {
                            let remaining = crate::app::RECOVERY_COPY_CONFIRMATION_WAIT
                                .saturating_sub(now.saturating_duration_since(started));
                            if remaining.is_zero() && !clipboard_pending {
                                ui.label(
                                    RichText::new(
                                        "The new code is hidden now. Type it from your saved copy to prove that the copy is usable.",
                                    )
                                    .strong(),
                                );
                                secure_text_edit(ui, egui::TextEdit::singleline(&mut lock.reset_recovery_input)
                                        .password(true)
                                        .hint_text("New recovery code from your saved copy")
                                        .desired_width(360.0),
                                );
                                if ui.button("Verify new saved recovery code").clicked() {
                                    verify_recovery = true;
                                }
                            } else {
                                let copy_wait = if clipboard_pending {
                                    " The private clipboard must clear first."
                                } else {
                                    ""
                                };
                                let visibility = if revealed {
                                    "The new code is visible now; write down or store this copy."
                                } else {
                                    "The new code is hidden; keep the saved copy safe."
                                };
                                ui.label(format!(
                                    "{visibility} Confirmation opens in {} s.{copy_wait}",
                                    remaining.as_secs().max(1)
                                ));
                            }
                        } else {
                            ui.label(
                                "Reveal, Copy or Save as TXT first. Saving settings stays disabled until the new recovery code is verified from its saved copy.",
                            );
                        }
                    });
                ui.add_space(8.0);
                if totp_enabled {
                    secure_text_edit(
                        ui,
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
                    if ui
                        .add_enabled(
                            lock.reset_recovery_saved,
                            egui::Button::new(RichText::new(button_label).strong()),
                        )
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
            ui.label(RichText::new(error).color(error_color(ui)));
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
                        self.lock
                            .reset_recovery_started_at
                            .get_or_insert_with(Instant::now);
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
                        self.lock
                            .reset_recovery_started_at
                            .get_or_insert_with(Instant::now);

                        self.lock.reset_recovery_notice =
                            Some("Check the clipboard timer above.".to_owned());
                    }
                    RecoveryAction::Save => {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("CipherSneaker-recovery.txt")
                            .save_file()
                        {
                            self.save_recovery_file_background(path, code, false);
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
            self.lock.reset_recovery_input.zeroize();
            self.lock.reset_recovery_started_at = None;
            self.lock.reset_recovery_notice = None;
            self.lock.error = None;
        }
        if verify_recovery {
            self.verify_reset_recovery_copy();
        }
        if confirm {
            self.recovery_confirm();
        }
    }

    fn explorer_panel(&mut self, ui: &mut egui::Ui) {
        self.doctor.space_label(ui);
        if self.doctor.open {
            if let Some(key) = &self.master_key {
                if self.doctor.panel(ui, &self.vault_dir, key) {
                    if self.doctor.isolated {
                        self.lock_now(None);
                    } else {
                        self.doctor.open = false;
                    }
                }
            }
            return;
        }
        if self.read_errors > 0 {
            ui.colored_label(
                error_color(ui),
                format!(
                    "{} entries could not be read. Run Vault Doctor.",
                    self.read_errors
                ),
            );
        }
        if self.daily_panel(ui) {
            return;
        }
        let ro = self.daily.read_only();
        if ro {
            ui.label("Read-only session • lock to change mode");
        }
        let mut action: Option<ExplorerAction> = None;

        ui.horizontal(|ui| {
            ui.heading("Vault Explorer");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mount_label = match &self.mount {
                    Some(mounted) => format!("Unmount {}", mounted.info().drive_path),
                    None => "Mount Drive (WinFsp)".to_owned(),
                };
                if ui.button(RichText::new(mount_label).strong()).clicked() {
                    action = Some(ExplorerAction::ToggleMount);
                }
                if !ro && self.mount.is_none() && ui.button("Vault Doctor").clicked() {
                    self.doctor.open = true;
                }
                if !ro && self.mount.is_none() && ui.button("New text file").clicked() {
                    action = Some(ExplorerAction::NewTextFile);
                }
            });
        });
        ui.label(format!(
            "Vault folder: {}. Only valid .vault files are shown.",
            self.vault_dir.display()
        ));

        if !ro {
            let totp_enabled = self
                .config
                .as_ref()
                .is_some_and(|config| config.totp_enabled());
            let mut totp_action: Option<TotpAction> = None;
            let mut show_again = false;
            if totp_enabled {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("TOTP two-factor authentication: ON").strong());
                    secure_text_edit(
                        ui,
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
                        .color(error_color(ui)),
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
                            secure_text_edit(
                                ui,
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
                ui.label(RichText::new(error).color(error_color(ui)));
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
                ui.label("Default TTL for new imports:");
                secure_text_edit(
                    ui,
                    egui::TextEdit::singleline(&mut self.import_ttl)
                        .hint_text("never — or 2d 3h 10s — or 2026-12-31 23:59")
                        .desired_width(330.0),
                )
                .on_hover_text(crate::app::import::TTL_HINT);
            });
        }
        if let Some(mounted) = &self.mount {
            let info = mounted.info();
            egui::Frame::new()
                .fill(info_fill(ui))
                .corner_radius(6.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Drive active: {} • {}",
                            info.drive_path, info.engine
                        ))
                        .strong(),
                    );
                    ui.label(format!("Pending files: {}",mounted.fs().dirty_count()));
                    if let Some(error)=mounted.fs().last_error(){ui.colored_label(error_color(ui),error);}
                    ui.label("Native WinFsp drive. Dirty files are persisted after ~300 ms; unmounting flushes pending writes.");
                    ui.label("Remember: external editors on this drive are NOT hidden from screenshots, screen recording or their own local caches.");
                });
        }
        if let Some(status) = &self.status_message {
            ui.label(RichText::new(status).color(info_color(ui)));
        }
        if self.mount.is_some() {
            ui.label("Use the mounted drive for file operations. Unmount to refresh the explorer or run Vault Doctor.");
            if matches!(action, Some(ExplorerAction::ToggleMount)) {
                self.toggle_mount();
                self.selected_entry = None;
            }
            return;
        }
        if let Some(sources) = &self.pending_source_delete {
            egui::Frame::new()
                .fill(danger_fill(ui))
                .corner_radius(6.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "Encryption finished. Delete the original plaintext file(s)/folder(s)?",
                        )
                        .strong(),
                    );
                    for (source, _) in sources.iter().take(6) {
                        ui.label(format!("• {}", source.display()));
                    }
                    if sources.len() > 6 {
                        ui.label(format!("... and {} more", sources.len() - 6));
                    }
                    ui.label("Each file is verified against its encrypted copy before overwriting and deletion. Changed or unverified files are kept. Overwriting is best effort on SSDs. This cannot be undone.");
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new("Overwrite originals and delete").strong())
                            .clicked()
                        {
                            action = Some(ExplorerAction::ConfirmDeleteSources);
                        }
                        if ui.button("Keep originals").clicked() {
                            action = Some(ExplorerAction::CancelDeleteSources);
                        }
                    });
                });
        }
        if let Some(pending) = self.pending_delete.clone() {
            egui::Frame::new()
                .fill(danger_fill(ui))
                .corner_radius(6.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    let is_directory = self
                        .entries
                        .iter()
                        .any(|entry| entry.disk_path == pending && entry.metadata.is_directory);
                    if is_directory {
                        ui.label("Delete this directory, its contents and their version histories permanently? CipherSneaker overwrites each container with zeros before unlinking (best effort on SSDs).");
                    } else {
                        ui.label("Delete this file and its version history permanently? CipherSneaker overwrites it with zeros before unlinking (best effort on SSDs).");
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
        if !ro {
            ui.label("Drop files or folders to preview import. Select a file and press Space for Quick Look.");
        }
        ui.separator();

        if ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Space)) {
            if let Some(index) = self.selected_entry {
                action = Some(ExplorerAction::Open(index));
            }
        }

        if self.entries.is_empty() {
            ui.add_space(20.0);
            ui.label("No valid .vault files in this folder yet.");
            if !ro {
                ui.label("Drop a file or folder here to encrypt it.");
            }
        } else {
            let tree = build_file_tree(&self.entries, &self.daily);
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    draw_file_tree(
                        ui,
                        &tree,
                        &self.entries,
                        &mut action,
                        &mut self.selected_entry,
                        &self.daily,
                    );
                });
        }

        if let Some(action) = action {
            match action {
                ExplorerAction::History(index) => self.history_for(index),
                ExplorerAction::Favorite(path) => self.toggle_favorite(path),
                ExplorerAction::Open(index) => self.open_entry(index, ui.ctx()),
                ExplorerAction::Hex(index) => self.open_hex_entry(index),
                ExplorerAction::Export(index) => self.export_entry(index),
                ExplorerAction::RequestDelete(index) => {
                    if let Some(entry) = self.entries.get(index) {
                        self.pending_delete = Some(entry.disk_path.clone());
                    }
                }
                ExplorerAction::ConfirmDelete(path) => self.delete_entry(&path),
                ExplorerAction::CancelDelete => self.pending_delete = None,
                ExplorerAction::ConfirmDeleteSources => self.delete_pending_sources(),
                ExplorerAction::CancelDeleteSources => self.cancel_pending_source_delete(),
                ExplorerAction::Edit(index) => self.open_editor_for_entry(index),
                ExplorerAction::NewTextFile => self.open_new_editor(),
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
                .color(warning_color(ui)),
        );
    }
    if let Some(layout) = win_security::keyboard_layout_code() {
        ui.label(
            RichText::new(format!(
                "Keyboard layout: {layout}. Make sure it matches the layout used for the password."
            ))
            .color(info_color(ui)),
        );
    }
}

enum TotpAction {
    Disable,
    BeginEnable,
    ConfirmEnable,
    CancelEnable,
}

enum ExplorerAction {
    History(usize),
    Favorite(String),
    Open(usize),
    Hex(usize),
    Export(usize),
    RequestDelete(usize),
    ConfirmDelete(PathBuf),
    CancelDelete,
    ConfirmDeleteSources,
    CancelDeleteSources,
    Edit(usize),
    NewTextFile,
    ToggleMount,
}

#[derive(Default)]
struct FileTreeNode {
    name: String,
    path: String,
    entry_index: Option<usize>,
    is_directory: bool,
    children: BTreeMap<String, FileTreeNode>,
}

impl FileTreeNode {
    fn ordered(&self) -> impl Iterator<Item = &Self> {
        let children = self.children.values();
        children
            .clone()
            .filter(|n| n.is_directory)
            .chain(children.filter(|n| !n.is_directory))
    }
}

fn build_file_tree(entries: &[VaultEntry], daily: &Daily) -> FileTreeNode {
    let mut root = FileTreeNode::default();
    for (index, entry) in entries.iter().enumerate() {
        let relative = entry.metadata.relative_path_str();
        if !daily.matches(relative) {
            continue;
        }
        let parts: Vec<&str> = relative.split('/').collect();
        let mut current = &mut root;
        for (part_index, part) in parts.iter().enumerate() {
            let is_last = part_index + 1 == parts.len();
            let path = parts[..=part_index].join("/");
            let key = part.to_lowercase();
            if !current.children.contains_key(&key) {
                current.children.insert(
                    key.clone(),
                    FileTreeNode {
                        name: (*part).to_owned(),
                        path: path.clone(),
                        entry_index: None,
                        is_directory: !is_last || entry.metadata.is_directory,
                        children: BTreeMap::new(),
                    },
                );
            }
            let Some(next) = current.children.get_mut(&key) else {
                break;
            };
            if is_last {
                next.entry_index = Some(index);
                next.is_directory = entry.metadata.is_directory;
            }
            current = next;
        }
    }
    root
}

fn draw_file_tree(
    ui: &mut egui::Ui,
    node: &FileTreeNode,
    entries: &[VaultEntry],
    action: &mut Option<ExplorerAction>,
    selected_entry: &mut Option<usize>,
    daily: &Daily,
) {
    for child in node.ordered() {
        let star = |ui: &mut egui::Ui, action: &mut Option<ExplorerAction>| {
            if !daily.read_only()
                && ui
                    .button(if daily.favorite(&child.path) {
                        "Unpin"
                    } else {
                        "Pin"
                    })
                    .clicked()
            {
                *action = Some(ExplorerAction::Favorite(child.path.clone()));
            }
        };
        if child.is_directory {
            egui::CollapsingHeader::new(format!("{}/", child.name))
                .id_salt((&child.path, !daily.search.is_empty(), daily.favorites_only))
                .default_open(!daily.search.is_empty() || daily.favorites_only)
                .show(ui, |ui| {
                    star(ui, action);
                    if let Some(index) = child.entry_index {
                        ui.horizontal(|ui| {
                            if ui.button("Export folder").clicked() {
                                *action = Some(ExplorerAction::Export(index));
                            }
                            if !daily.read_only() && ui.button("Delete folder").clicked() {
                                *action = Some(ExplorerAction::RequestDelete(index));
                            }
                        });
                    }
                    draw_file_tree(ui, child, entries, action, selected_entry, daily);
                    if child.children.is_empty() && child.entry_index.is_none() {
                        ui.label(RichText::new("(empty)").weak());
                    }
                });
        } else if let Some(index) = child.entry_index {
            if let Some(entry) = entries.get(index) {
                ui.horizontal_wrapped(|ui| {
                    star(ui, action);
                    if ui
                        .selectable_label(*selected_entry == Some(index), &child.name)
                        .clicked()
                    {
                        *selected_entry = Some(index);
                    }
                    ui.label(RichText::new(format_size(entry.metadata.original_size)).weak());
                    if ui.button("History").clicked() {
                        *action = Some(ExplorerAction::History(index));
                    }
                    if !daily.read_only() && ui.button("Edit").clicked() {
                        *action = Some(ExplorerAction::Edit(index));
                    }
                    if ui.button("Open").clicked() {
                        *action = Some(ExplorerAction::Open(index));
                    }
                    if ui.button("HEX").clicked() {
                        *action = Some(ExplorerAction::Hex(index));
                    }
                    if ui.button("Export").clicked() {
                        *action = Some(ExplorerAction::Export(index));
                    }
                    if !daily.read_only() && ui.button("Delete").clicked() {
                        *action = Some(ExplorerAction::RequestDelete(index));
                    }
                });
            }
        }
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

/// Number of editor lines, including the empty final line after a trailing
/// newline and the first line of an empty buffer.
fn editor_line_count(text: &str) -> usize {
    text.split('\n').count().max(1)
}

fn editor_stats(original: &str, current: &str) -> (usize, usize, usize, usize) {
    let old_lines = original.split('\n').collect::<Vec<_>>();
    let new_lines = current.split('\n').collect::<Vec<_>>();
    let changed = old_lines
        .iter()
        .zip(new_lines.iter())
        .filter(|(old, new)| old != new)
        .count()
        + old_lines.len().abs_diff(new_lines.len());
    (
        editor_line_count(current),
        current.chars().count(),
        current.len(),
        changed,
    )
}

#[cfg(test)]
mod tree_tests {
    use super::*;
    #[test]
    fn folders_before_files_in_name_order() {
        let mut tree = FileTreeNode::default();
        for (name, is_directory) in [("a", false), ("z", true), ("b", true), ("c", false)] {
            tree.children.insert(
                name.into(),
                FileTreeNode {
                    name: name.into(),
                    is_directory,
                    ..Default::default()
                },
            );
        }
        assert_eq!(
            tree.ordered().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["b", "z", "a", "c"]
        );
    }
}

#[cfg(test)]
mod editor_number_tests {
    use super::{editor_line_count, editor_stats};

    #[test]
    fn line_count_includes_empty_and_trailing_lines() {
        assert_eq!(editor_line_count(""), 1);
        assert_eq!(editor_line_count("one line"), 1);
        assert_eq!(editor_line_count("one\ntwo"), 2);
        assert_eq!(editor_line_count("one\ntwo\n"), 3);
        assert_eq!(editor_line_count("\n\n"), 3);
        assert_eq!(editor_line_count("one\r\ntwo"), 2);
    }

    #[test]
    fn editor_stats_reports_current_size_and_changed_lines() {
        assert_eq!(
            editor_stats("one\ntwo", "one\nchanged\nthree"),
            (3, 17, 17, 2)
        );
        assert_eq!(editor_stats("", ""), (1, 0, 0, 0));
    }
}

#[cfg(test)]
mod theme_tests {
    use super::apply_theme;

    #[test]
    fn explicit_theme_choices_switch_egui_visuals() {
        let ctx = eframe::egui::Context::default();
        apply_theme(&ctx, crate::app::preferences::ThemeChoice::Light);
        ctx.run_ui(eframe::egui::RawInput::default(), |_| {})
            .drop_without_applying_deltas();
        assert_eq!(ctx.theme(), eframe::egui::Theme::Light);
        apply_theme(&ctx, crate::app::preferences::ThemeChoice::Dark);
        ctx.run_ui(eframe::egui::RawInput::default(), |_| {})
            .drop_without_applying_deltas();
        assert_eq!(ctx.theme(), eframe::egui::Theme::Dark);
    }
}

#[cfg(test)]
mod viewer_scroll_tests {
    use super::*;

    #[test]
    fn long_text_scroll_area_moves_down_on_wheel() {
        let ctx = egui::Context::default();
        let text = (1..=500)
            .map(|line| format!("{line:04}: long line of source text for the viewer"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(800.0, 600.0),
            )),
            ..Default::default()
        };
        let mut offset = Vec2::ZERO;
        for frame in 0..5 {
            raw.time = Some(f64::from(frame));
            raw.events = match frame {
                0 => vec![egui::Event::PointerMoved(egui::Pos2::new(400.0, 300.0))],
                1 => vec![egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: Vec2::new(0.0, -120.0),
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Unknown,
                    modifiers: egui::Modifiers::NONE,
                }],
                _ => Vec::new(),
            };
            let output = ctx.run_ui(raw.clone(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    let output = egui::ScrollArea::vertical()
                        .id_salt(("secure-text-viewer", 0u64))
                        .auto_shrink([false, false])
                        .max_height(ui.available_height().max(80.0))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&text).monospace().size(14.0))
                                    .selectable(false)
                                    .wrap(),
                            );
                        });
                    offset = output.state.clamped_offset();
                });
            });
            output.drop_without_applying_deltas();
        }
        assert!(
            offset.y > 0.0,
            "wheel should scroll the text viewer down, offset={offset:?}"
        );
    }
}
