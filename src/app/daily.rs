use super::audit;
use super::{
    format_size, format_timestamp, import::Preview, protected_text::ProtectedText,
    unix_timestamp_now, validate_new_password_input, win_security, CipherSneakerApp,
};
use crate::storage::backup;
use crate::ui::secure_text_edit;
use crate::vault_format::CipherSuite;
use crate::{auth::Keyfile, crypto::MasterKey};
use eframe::egui;
use eframe::egui::text::LayoutJob;
use eframe::egui::{FontId, TextFormat};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

pub(crate) const FILE: &str = ".ciphersneaker-notes";
pub(crate) const LABEL: &[u8] = b"CipherSneaker/notebook/v1";
/// Lifetime of text copied through CipherSneaker's private clipboard path.
pub const PRIVATE_CLIPBOARD_LIFETIME: Duration = Duration::from_secs(30);
#[derive(Default, PartialEq, Clone, Copy)]
pub(crate) enum Mode {
    #[default]
    Internal,
    Read,
    Work,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Note {
    draft: ProtectedText,
    history: Vec<(u64, ProtectedText)>,
}
impl Note {
    fn checkpoint(&mut self, now: u64) {
        if self.history.last().is_none_or(|(_, s)| s != &self.draft) {
            self.history.push((now, self.draft.clone()));
            if self.history.len() > 10 {
                self.history.remove(0);
            }
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Book {
    pub(crate) favorites: BTreeSet<String>,
    notes: Vec<Note>,
}
pub(crate) fn read_book(path: &Path, key: &MasterKey) -> Result<Book, String> {
    backup::unseal(&backup::bounded(path, 64 * 1024 * 1024)?, key, LABEL)
}

#[derive(Default)]
struct Password {
    old: ProtectedText,
    new: ProtectedText,
    confirm: ProtectedText,
    current: Option<Keyfile>,
    next: Option<Keyfile>,
    remove: bool,
}
#[derive(Default)]
pub(crate) struct Daily {
    pub mode: Mode,
    pub search: String,
    pub favorites_only: bool,
    pub(super) book: Book,
    unavailable: bool,
    pub(super) preview: Option<Preview>,
    pub(super) import_error: Option<String>,
    password: Option<Password>,
    notes: bool,
    selected: usize,
    render: bool,
    pub(super) dirty: Option<Instant>,
    message: String,
}
impl Daily {
    pub(crate) fn seal_private(&mut self) -> Result<(), crate::win_security::SecurityError> {
        if let Some(password) = &mut self.password {
            password.old.seal()?;
            password.new.seal()?;
            password.confirm.seal()?;
        }
        for note in &mut self.book.notes {
            note.draft.seal()?;
            for (_, history) in &mut note.history {
                history.seal()?;
            }
        }
        Ok(())
    }

    pub(crate) fn unseal_private(&mut self) -> Result<(), crate::win_security::SecurityError> {
        if let Some(password) = &mut self.password {
            password.old.unseal()?;
            password.new.unseal()?;
            password.confirm.unseal()?;
        }
        for note in &mut self.book.notes {
            note.draft.unseal()?;
            for (_, history) in &mut note.history {
                history.unseal()?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_password_form(&mut self) {
        self.password = Some(Password {
            old: ProtectedText::from_text("old password"),
            new: ProtectedText::from_text("new password"),
            confirm: ProtectedText::from_text("new password"),
            ..Password::default()
        });
    }

    #[cfg(test)]
    pub(crate) fn test_password_fields_sealed(&self) -> bool {
        self.password.as_ref().is_some_and(|password| {
            password.old.is_sealed() && password.new.is_sealed() && password.confirm.is_sealed()
        })
    }

    #[cfg(test)]
    pub(crate) fn test_old_password(&self) -> Option<&str> {
        self.password.as_ref().map(|password| password.old.as_str())
    }
}
impl Daily {
    pub fn read_only(&self) -> bool {
        self.mode == Mode::Read
    }
    pub fn favorite(&self, path: &str) -> bool {
        self.book.favorites.contains(path)
    }
    pub fn matches(&self, path: &str) -> bool {
        (!self.favorites_only
            || self.favorite(path)
            || path
                .match_indices('/')
                .any(|(i, _)| self.favorite(&path[..i])))
            && path.to_lowercase().contains(&self.search.to_lowercase())
    }
    pub fn busy(&self) -> bool {
        self.notes || self.password.is_some() || self.preview.is_some()
    }
}

impl CipherSneakerApp {
    pub(super) fn load_daily(&mut self) {
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let path = self.vault_dir.join(FILE);
        self.begin_job("Loading secure notes", 0, move |progress| {
            progress.check()?;
            let result = path
                .try_exists()
                .map_err(|error| error.to_string())
                .and_then(|exists| {
                    if exists {
                        read_book(&path, &key)
                    } else {
                        Ok(Book::default())
                    }
                });
            Ok(super::jobs::Output::Apply(Box::new(
                move |app| match result {
                    Ok(book) => {
                        app.daily.book = book;
                        app.daily.unavailable = false;
                    }
                    Err(error) => {
                        app.daily.unavailable = true;
                        app.daily.message = format!("Cannot open notes and favorites. {error}");
                    }
                },
            )))
        });
    }
    pub(super) fn save_daily(&mut self) {
        if self.daily.read_only() || self.daily.unavailable || self.daily.dirty.is_none() {
            return;
        }
        if self.job.is_some() {
            return;
        }
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let path = self.vault_dir.join(FILE);
        let book = self.daily.book.clone();
        let dirty_at = self.daily.dirty;
        self.begin_job("Saving secure notes", 0, move |progress| {
            progress.check()?;
            let result = backup::seal(&path, &key, LABEL, &book);
            Ok(super::jobs::Output::Apply(Box::new(
                move |app| match result {
                    Ok(()) => {
                        if app.daily.dirty == dirty_at {
                            app.daily.dirty = None;
                        }
                        app.daily.message = "Encrypted and saved".into();
                    }
                    Err(error) => {
                        app.daily.message = format!("Save failed. {error}");
                        app.daily.dirty.get_or_insert_with(Instant::now);
                    }
                },
            )))
        });
    }

    fn save_preferences_background(&mut self) {
        let directory = self.vault_dir.clone();
        let preferences = self.preferences;
        self.begin_job("Saving preferences", 0, move |progress| {
            progress.check()?;
            let result = super::preferences::save(&directory, &preferences);
            Ok(super::jobs::Output::Apply(Box::new(move |app| match result {
                Ok(()) => app.preferences_warning = None,
                Err(error) => {
                    app.preferences_warning = Some(format!(
                        "Could not save app preferences: {error}. This choice applies until exit only."
                    ));
                }
            })))
        });
    }
    pub(crate) fn toggle_favorite(&mut self, path: String) {
        if self.daily.read_only() || self.daily.unavailable {
            return;
        }
        if !self.daily.book.favorites.remove(&path) {
            self.daily.book.favorites.insert(path);
        }
        self.daily.dirty = Some(Instant::now());
        self.save_daily();
    }
    pub(super) fn clear_private(&mut self) {
        if self.clipboard_clear_deadline.is_some() {
            if win_security::clear_matching(self.copied_sequence).is_ok() {
                self.clipboard_clear_deadline = None;
            } else {
                self.clipboard_clear_deadline = Some(Instant::now());
            }
        }
    }
    /// Retries a pending private-clipboard clear during shutdown, when there is
    /// no next UI tick to try again. Returns `true` if no guarded copy remains.
    pub(super) fn clear_private_on_exit(&mut self, attempts: u32) -> bool {
        for attempt in 0..attempts.max(1) {
            self.clear_private();
            if self.clipboard_clear_deadline.is_none() {
                return true;
            }
            if attempt + 1 < attempts {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        self.clipboard_clear_deadline.is_none()
    }
    pub(crate) fn private_output(&mut self, ctx: &egui::Context) {
        ctx.output_mut(|out| {
            out.commands.retain_mut(|cmd| {
                if let egui::OutputCommand::CopyText(text) = cmd {
                    let result = self
                        .hwnd
                        .and_then(|owner| win_security::copy_private(owner, text).ok());
                    text.zeroize();
                    self.copy_error = result.is_none();
                    if let Some(seq) = result {
                        self.copied_sequence = seq;
                        self.clipboard_clear_deadline =
                            Some(Instant::now() + PRIVATE_CLIPBOARD_LIFETIME);
                    }
                    return false;
                }
                true
            })
        });
    }
    pub(crate) fn access_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let mut auto_close = self.preferences.auto_close;
            ui.menu_button(format!("Auto-close: {}", auto_close.label()), |ui| {
                ui.label("Exit completely after this much time without keyboard or mouse input:");
                for choice in super::preferences::AutoCloseDelay::ALL {
                    ui.radio_value(&mut auto_close, choice, choice.label());
                }
                ui.label(
                    "Auto-close discards unsaved editor text. Pending drive writes are flushed; if saving fails, the vault locks and stays open with a warning.",
                );
            });
            if auto_close != self.preferences.auto_close {
                self.preferences.auto_close = auto_close;
                self.auto_close_blocked = false;
                self.save_preferences_background();
                self.audit_record(
                    audit::AuditCategory::Setting,
                    format!("Auto-close preference changed to {}.", auto_close.label()),
                );
            }
            let mut new_file_suite = self.preferences.new_file_suite;
            ui.menu_button(
                format!("New files: {}", new_file_suite.label()),
                |ui| {
                    ui.label(
                        "AEAD cipher for newly created vault containers. Existing files stay readable and are re-encrypted with this choice on their next successful save.",
                    );
                    for suite in [
                        CipherSuite::XChaCha20Poly1305,
                        CipherSuite::Aes256Gcm,
                        CipherSuite::KuznyechikMgm,
                    ] {
                        ui.radio_value(&mut new_file_suite, suite, suite.label());
                    }
                },
            );
            if new_file_suite != self.preferences.new_file_suite {
                self.preferences.new_file_suite = new_file_suite;
                self.save_preferences_background();
                self.audit_record(
                    audit::AuditCategory::Setting,
                    format!("New-file cipher preference changed to {}.", new_file_suite.label()),
                );
            }
            if self.master_key.is_some() {
                let audit_label = if self.audit.warning.is_some() {
                    format!("Audit log ({} entries) ⚠", self.audit.entries().len())
                } else {
                    format!("Audit log ({} entries)", self.audit.entries().len())
                };
                if ui.button(audit_label).clicked() {
                    self.audit.open = !self.audit.open;
                }
            }
            let mut theme = self.preferences.theme;
            ui.menu_button(format!("Theme: {}", theme.label()), |ui| {
                ui.label("App theme. System follows the Windows app theme and updates live.");
                for choice in super::preferences::ThemeChoice::ALL {
                    ui.radio_value(&mut theme, choice, choice.label());
                }
            });
            if theme != self.preferences.theme {
                self.preferences.theme = theme;
                crate::ui::apply_theme(ui.ctx(), theme);
                self.save_preferences_background();
                self.audit_record(
                    audit::AuditCategory::Setting,
                    format!("Theme preference changed to {}.", theme.label()),
                );
            }
            ui.menu_button("Accessibility", |ui| {
                let mut zoom = ui.ctx().zoom_factor();
                if ui
                    .add(egui::Slider::new(&mut zoom, 0.8..=2.0).text("Scale"))
                    .changed()
                {
                    ui.ctx().set_zoom_factor(zoom);
                }
                ui.label(
                    "Tab / Shift+Tab to move, Enter to activate, Ctrl+F to search, Ctrl+S to save.",
                );
            });
            if self.copy_error && ui.button("Clipboard unavailable — dismiss").clicked() {
                self.copy_error = false;
            }
            if let Some(deadline) = self.clipboard_clear_deadline {
                ui.label(format!(
                    "Private clipboard • {:.0}s",
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs_f32()
                ));
                if ui.button("Clear now").clicked() {
                    self.clear_private();
                }
            }
        });
        ui.label(
            egui::RichText::new(
                "Clipboard protection: copies made here opt out of Windows clipboard history and cloud sync where supported, and are cleared after 30 seconds or on lock, sleep, hibernation and exit. Other software can read or retain the clipboard while a copy exists.",
            )
            .small(),
        );
        ui.label(
            egui::RichText::new(format!(
                "Privacy curtain: {} locks the vault, flushes pending drive writes and hides private content without discarding saved data.",
                super::win_security::PRIVACY_CURTAIN_HOTKEY
            ))
            .small(),
        );
    }
}

fn select_key(ui: &mut egui::Ui, label: &str, key: &mut Option<Keyfile>, message: &mut String) {
    ui.horizontal_wrapped(|ui| {
        if ui.button(label).clicked() {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                match Keyfile::read_from_file(&path) {
                    Ok(k) => *key = Some(k),
                    Err(e) => *message = e.to_string(),
                }
            }
        }
        if key.is_some() && ui.button("Selected • clear").clicked() {
            *key = None;
        }
    });
}
#[derive(Clone, Copy, Default)]
struct MarkdownStyle {
    emphasis: bool,
    strong: bool,
    strike: bool,
    code: bool,
    link: bool,
}

struct MarkdownInline {
    text: String,
    style: MarkdownStyle,
}

enum MarkdownBlock {
    Paragraph(Vec<MarkdownInline>),
    Heading(HeadingLevel, Vec<MarkdownInline>),
    Quote(Vec<MarkdownInline>),
    Item(usize, Vec<MarkdownInline>),
    Code(String),
    Rule,
}

fn markdown(ui: &mut egui::Ui, text: &str) {
    #[derive(Clone, Copy)]
    enum MarkdownBlockKind {
        Paragraph,
        Heading(HeadingLevel),
        Quote,
        Item,
    }

    let mut blocks = Vec::new();
    let mut current: Option<Vec<MarkdownInline>> = None;
    let mut current_kind = None;
    let mut style = MarkdownStyle::default();
    let mut list_depth = 0usize;
    let mut code = None::<String>;

    let flush = |blocks: &mut Vec<MarkdownBlock>,
                 current: &mut Option<Vec<MarkdownInline>>,
                 kind,
                 depth: usize| {
        let Some(inlines) = current.take() else {
            return;
        };
        blocks.push(match kind {
            Some(MarkdownBlockKind::Heading(level)) => MarkdownBlock::Heading(level, inlines),
            Some(MarkdownBlockKind::Quote) => MarkdownBlock::Quote(inlines),
            Some(MarkdownBlockKind::Item) => MarkdownBlock::Item(depth, inlines),
            _ => MarkdownBlock::Paragraph(inlines),
        });
    };

    for event in Parser::new_ext(text, Options::all()) {
        match event {
            Event::Start(Tag::Paragraph) => {
                flush(&mut blocks, &mut current, current_kind.take(), list_depth);
                current_kind = Some(MarkdownBlockKind::Paragraph);
                current = Some(Vec::new());
            }
            Event::Start(Tag::Heading { level, .. }) => {
                flush(&mut blocks, &mut current, current_kind.take(), list_depth);
                current_kind = Some(MarkdownBlockKind::Heading(level));
                current = Some(Vec::new());
            }
            Event::Start(Tag::BlockQuote(_)) => {
                flush(&mut blocks, &mut current, current_kind.take(), list_depth);
                current_kind = Some(MarkdownBlockKind::Quote);
                current = Some(Vec::new());
            }
            Event::Start(Tag::Item) => {
                flush(&mut blocks, &mut current, current_kind.take(), list_depth);
                current_kind = Some(MarkdownBlockKind::Item);
                current = Some(Vec::new());
            }
            Event::Start(Tag::List(_)) => list_depth = list_depth.saturating_add(1),
            Event::End(TagEnd::List(_)) => list_depth = list_depth.saturating_sub(1),
            Event::End(TagEnd::Paragraph)
            | Event::End(TagEnd::Heading(_))
            | Event::End(TagEnd::BlockQuote(_))
            | Event::End(TagEnd::Item) => {
                flush(&mut blocks, &mut current, current_kind.take(), list_depth);
            }
            Event::Start(Tag::Emphasis) => style.emphasis = true,
            Event::End(TagEnd::Emphasis) => style.emphasis = false,
            Event::Start(Tag::Strong) => style.strong = true,
            Event::End(TagEnd::Strong) => style.strong = false,
            Event::Start(Tag::Strikethrough) => style.strike = true,
            Event::End(TagEnd::Strikethrough) => style.strike = false,
            Event::Start(Tag::Link { .. }) => style.link = true,
            Event::End(TagEnd::Link) => style.link = false,
            Event::Start(Tag::CodeBlock(_)) => code = Some(String::new()),
            Event::End(TagEnd::CodeBlock) => {
                if let Some(code) = code.take() {
                    blocks.push(MarkdownBlock::Code(code));
                }
            }
            Event::Text(value) | Event::InlineHtml(value) | Event::Html(value) => {
                if let Some(code) = &mut code {
                    code.push_str(&value);
                } else {
                    current.get_or_insert_with(Vec::new).push(MarkdownInline {
                        text: value.into_string(),
                        style,
                    });
                }
            }
            Event::Code(value) => current.get_or_insert_with(Vec::new).push(MarkdownInline {
                text: value.into_string(),
                style: MarkdownStyle {
                    code: true,
                    ..style
                },
            }),
            Event::SoftBreak | Event::HardBreak => {
                if let Some(code) = &mut code {
                    code.push('\n');
                } else {
                    current.get_or_insert_with(Vec::new).push(MarkdownInline {
                        text: "\n".to_owned(),
                        style,
                    });
                }
            }
            Event::Rule => blocks.push(MarkdownBlock::Rule),
            Event::TaskListMarker(checked) => {
                current.get_or_insert_with(Vec::new).push(MarkdownInline {
                    text: if checked {
                        "☑ ".to_owned()
                    } else {
                        "☐ ".to_owned()
                    },
                    style,
                })
            }
            Event::FootnoteReference(label) => {
                current.get_or_insert_with(Vec::new).push(MarkdownInline {
                    text: format!("[^{label}]"),
                    style,
                })
            }
            Event::InlineMath(value) | Event::DisplayMath(value) => {
                current.get_or_insert_with(Vec::new).push(MarkdownInline {
                    text: value.into_string(),
                    style: MarkdownStyle {
                        code: true,
                        ..style
                    },
                })
            }
            _ => {}
        }
    }
    flush(&mut blocks, &mut current, current_kind.take(), list_depth);

    for block in blocks {
        match block {
            MarkdownBlock::Paragraph(inlines) => render_markdown_inlines(ui, &inlines, 16.0, false),
            MarkdownBlock::Heading(level, inlines) => {
                let size = match level {
                    HeadingLevel::H1 => 26.0,
                    HeadingLevel::H2 => 22.0,
                    HeadingLevel::H3 => 19.0,
                    _ => 17.0,
                };
                render_markdown_inlines(ui, &inlines, size, true);
            }
            MarkdownBlock::Quote(inlines) => {
                ui.horizontal(|ui| {
                    ui.colored_label(egui::Color32::from_rgb(120, 150, 190), "│");
                    render_markdown_inlines(ui, &inlines, 16.0, false);
                });
            }
            MarkdownBlock::Item(depth, inlines) => {
                ui.horizontal(|ui| {
                    ui.add_space((depth.saturating_sub(1) * 18) as f32);
                    ui.label("•");
                    render_markdown_inlines(ui, &inlines, 16.0, false);
                });
            }
            MarkdownBlock::Code(code) => {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(code)
                            .monospace()
                            .background_color(egui::Color32::from_gray(35)),
                    )
                    .wrap(),
                );
            }
            MarkdownBlock::Rule => {
                ui.separator();
            }
        }
    }
}

fn render_markdown_inlines(
    ui: &mut egui::Ui,
    inlines: &[MarkdownInline],
    size: f32,
    heading: bool,
) {
    let mut job = LayoutJob::default();
    let text_color = ui.visuals().text_color();
    for inline in inlines {
        let mut format = TextFormat {
            font_id: if inline.style.code {
                FontId::monospace(size)
            } else {
                FontId::proportional(size)
            },
            color: if inline.style.link {
                egui::Color32::from_rgb(100, 160, 240)
            } else {
                text_color
            },
            ..Default::default()
        };
        format.italics = inline.style.emphasis;
        if inline.style.link {
            format.underline = egui::Stroke::new(1.0, egui::Color32::from_rgb(100, 160, 240));
        }
        if heading || inline.style.strong {
            format.font_id = FontId::proportional(size);
            format.color = text_color;
        }
        if inline.style.strike {
            format.strikethrough = egui::Stroke::new(1.0, format.color);
        }
        job.append(&inline.text, 0.0, format);
    }
    ui.label(job);
}
impl CipherSneakerApp {
    pub(crate) fn daily_panel(&mut self, ui: &mut egui::Ui) -> bool {
        if self.mount.is_some() {
            return false;
        }
        if self.daily.preview.is_some() {
            let mut start_import = false;
            let mut cancel_import = false;
            let now_for_ttl = unix_timestamp_now().unwrap_or(0);
            ui.heading("Import preview");
            if let Some(preview) = self.daily.preview.as_mut() {
                ui.label(format!(
                    "{} files • {} • {} path conflicts",
                    preview.files,
                    format_size(preview.bytes),
                    preview.conflicts.len()
                ));
                for name in preview.conflicts.iter().take(8) {
                    ui.label(name);
                }
                if !preview.conflicts.is_empty() {
                    ui.label("Rename conflicting paths and drop again.");
                } else {
                    ui.separator();
                    ui.label(egui::RichText::new("TTL for new files").strong());
                    ui.label("Enter a compound duration such as 2d 3h 15m 10s, or a local date such as 2026-12-31 23:59. Days, hours, minutes and seconds can be combined. Empty, 0 or never = no expiry.");
                    ui.horizontal(|ui| {
                        ui.label("Default TTL:");
                        secure_text_edit(
                            ui,
                            egui::TextEdit::singleline(&mut self.import_ttl)
                                .hint_text("never — or 2d 3h 15m 10s — or 2026-12-31 23:59")
                                .desired_width(430.0),
                        );
                    });
                    match super::import::parse_ttl_expression(&self.import_ttl, now_for_ttl) {
                        Ok(Some(at)) => {
                            ui.label(format!(
                                "Default expiry: {} (UTC). Times entered as calendar dates use your local time zone.",
                                format_timestamp(at)
                            ));
                        }
                        Ok(None) => {
                            ui.label("Default: files do not expire unless a per-file TTL is entered below.");
                        }
                        Err(error) => {
                            ui.colored_label(
                                ui.visuals().error_fg_color,
                                format!("Default TTL: {error}"),
                            );
                        }
                    }
                    if !preview.file_list.is_empty() {
                        ui.label("Per-file TTL overrides (blank inherits default; 0 or never removes expiry for that file):");
                        egui::ScrollArea::vertical()
                            .id_salt("import-ttl-files")
                            .max_height(230.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                for file in &mut preview.file_list {
                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            [260.0, 20.0],
                                            egui::Label::new(file.label.as_str()).truncate(),
                                        );
                                        ui.label(format_size(file.bytes));
                                        secure_text_edit(
                                            ui,
                                            egui::TextEdit::singleline(&mut file.expiry_text)
                                                .hint_text("Use default")
                                                .desired_width(220.0),
                                        );
                                        if !file.expiry_text.trim().is_empty() {
                                            if let Err(error) = super::import::parse_ttl_expression(
                                                &file.expiry_text,
                                                now_for_ttl,
                                            ) {
                                                ui.colored_label(ui.visuals().error_fg_color, "!")
                                                    .on_hover_text(error);
                                            }
                                        }
                                    });
                                }
                            });
                    }
                    if let Some(error) = &self.daily.import_error {
                        ui.colored_label(ui.visuals().error_fg_color, error);
                    }
                    if ui.button("Import and verify").clicked() {
                        start_import = true;
                    }
                }
                if ui.button("Cancel").clicked() {
                    cancel_import = true;
                }
            }
            if start_import {
                let now = unix_timestamp_now().unwrap_or(0);
                let resolved = self.daily.preview.as_ref().map(|preview| {
                    super::import::build_import_expiry(&self.import_ttl, &preview.file_list, now)
                });
                match resolved {
                    Some(Ok(expiry)) => {
                        let preview = self.daily.preview.take().unwrap();
                        self.daily.import_error = None;
                        self.import_files(&preview.paths, expiry);
                        return true;
                    }
                    Some(Err(error)) => self.daily.import_error = Some(error),
                    None => {}
                }
            }
            if cancel_import {
                self.daily.preview = None;
                self.daily.import_error = None;
            }
            return true;
        }
        if self.security.screenshot_alert().is_some()
            && (self.daily.password.is_some() || self.daily.notes)
        {
            ui.heading("Sensitive content hidden");
            ui.label("A screenshot attempt or clipboard image was detected. The hidden text is temporarily encrypted in memory.");
            if ui.button("Show again").clicked() {
                self.show_again();
            }
            return true;
        }
        let mut password_change = None;
        if let Some(pass) = &mut self.daily.password {
            ui.heading("Change password and keyfile");
            ui.label("Use the existing keyfile to keep it. Older backups still require their original credentials.");
            for (label, value) in [
                ("Current password", &mut pass.old),
                ("New password", &mut pass.new),
                ("Confirm new password", &mut pass.confirm),
            ] {
                ui.label(label);
                secure_text_edit(ui, egui::TextEdit::singleline(&mut *value).password(true));
            }
            if self.config.as_ref().is_some_and(|c| c.keyfile_enabled()) {
                select_key(
                    ui,
                    "Current keyfile",
                    &mut pass.current,
                    &mut self.daily.message,
                );
                ui.checkbox(&mut pass.remove, "Remove keyfile requirement");
            }
            if !pass.remove {
                select_key(
                    ui,
                    "New keyfile (optional)",
                    &mut pass.next,
                    &mut self.daily.message,
                );
            }
            if ui.button("Apply changes").clicked() {
                match validate_new_password_input(&pass.new, &pass.confirm) {
                    Ok(()) => {
                        let clone_key = |key: &Option<Keyfile>| {
                            key.as_ref()
                                .map(|key| Keyfile::from_bytes(*key.expose_secret()))
                        };
                        password_change = Some((
                            pass.old.as_str().to_owned(),
                            pass.new.as_str().to_owned(),
                            pass.confirm.as_str().to_owned(),
                            clone_key(&pass.current),
                            clone_key(&pass.next),
                            pass.remove,
                        ));
                    }
                    Err(error) => self.daily.message = error.to_owned(),
                }
            }
            ui.label(&self.daily.message);
            if ui.button("Back").clicked() {
                self.daily.password = None;
            }
            if let Some((old, new, confirm, current, next, remove)) = password_change {
                self.start_password_change(old, new, confirm, current, next, remove);
            }
            return true;
        }
        if self.daily.notes {
            egui::ScrollArea::vertical().show(ui, |ui| self.notes_panel(ui));
            return true;
        }
        let d = &mut self.daily;
        ui.horizontal_wrapped(|ui| {
            let field = secure_text_edit(
                ui,
                egui::TextEdit::singleline(&mut d.search)
                    .hint_text("Search paths (Ctrl+F)")
                    .desired_width(180.0),
            );
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
                field.request_focus();
            }
            ui.checkbox(&mut d.favorites_only, "Favorites");
            if !d.unavailable && ui.button("Secure Notes").clicked() {
                d.notes = true;
            }
            if !d.read_only() && ui.button("Password and keyfile").clicked() {
                d.password = Some(Default::default());
                d.message.clear();
            }
        });
        if !d.message.is_empty() {
            ui.label(&d.message);
        }
        d.busy()
    }

    fn start_password_change(
        &mut self,
        old: String,
        new: String,
        confirm: String,
        current: Option<Keyfile>,
        next: Option<Keyfile>,
        remove: bool,
    ) {
        let Some(config) = self.config.clone() else {
            self.daily.message = "Vault is locked.".into();
            return;
        };
        let root = self.vault_dir.clone();
        self.begin_job("Changing vault credentials", 0, move |progress| {
            progress.check()?;
            let key = if remove {
                None
            } else {
                next.as_ref().or(current.as_ref())
            };
            let updated = config
                .change_password(old.as_bytes(), current.as_ref(), new.as_bytes(), key)
                .map_err(|error| error.to_string())?;
            updated
                .save_to_dir(&root)
                .map_err(|error| error.to_string())?;
            Ok(super::jobs::Output::Apply(Box::new(move |app| {
                app.config = Some(updated);
                app.daily.password = None;
                app.daily.message = "Credentials updated. Create a fresh backup.".into();
            })))
        });
        let _ = confirm;
    }

    fn notes_panel(&mut self, ui: &mut egui::Ui) {
        if ui.button("Back").clicked() {
            self.save_daily();
            self.daily.notes = false;
            return;
        }
        let d = &mut self.daily;
        let ro = d.read_only();
        ui.heading("Secure Notes");
        ui.label("Markdown • first line is the title • encrypted draft autosaves after one second");
        ui.horizontal_wrapped(|ui| {
            if !ro && ui.button("New note").clicked() {
                d.selected = d.book.notes.len();
                d.book.notes.push(Note::default());
                d.render = false;
                d.dirty = Some(Instant::now());
            }
            for (i, note) in d.book.notes.iter().enumerate() {
                let title = note
                    .draft
                    .lines()
                    .next()
                    .unwrap_or("Untitled")
                    .chars()
                    .take(32)
                    .collect::<String>();
                ui.selectable_value(&mut d.selected, i, format!("{} · {title}", i + 1));
            }
        });
        ui.label(&d.message);
        let Some(note) = d.book.notes.get_mut(d.selected) else {
            return;
        };
        ui.checkbox(&mut d.render, "Markdown preview");
        if d.render || ro {
            markdown(ui, &note.draft);
        } else if secure_text_edit(
            ui,
            egui::TextEdit::multiline(&mut note.draft)
                .desired_rows(10)
                .desired_width(f32::INFINITY)
                .char_limit(65536),
        )
        .changed()
        {
            d.dirty = Some(Instant::now());
            d.message = "Draft pending".into();
        }
        if !ro
            && (ui.button("Save version (last 10)").clicked()
                || ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::S)))
        {
            match unix_timestamp_now() {
                Ok(now) => {
                    note.checkpoint(now);
                    d.dirty = Some(Instant::now());
                    self.save_daily();
                }
                Err(e) => d.message = e.to_string(),
            }
            return;
        }
        let mut restore = None;
        for (i, (when, text)) in note.history.iter().enumerate().rev() {
            ui.collapsing(format!("{} • {}", i + 1, format_timestamp(*when)), |ui| {
                markdown(ui, text);
                if !ro && ui.button("Restore as draft").clicked() {
                    restore = Some(text.clone());
                }
            });
        }
        if let Some(text) = restore {
            note.draft = text;
            d.dirty = Some(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn search_pinned_folder_and_versions() {
        let mut d = Daily {
            favorites_only: true,
            search: "отчёт".into(),
            ..Default::default()
        };
        d.book.favorites.insert("Работа".into());
        assert!(d.matches("Работа/ОТЧЁТ.md"));
        assert!(!d.matches("Работа2/ОТЧЁТ.md"));
        assert!(!d.matches("Работа/other"));
        let mut note = Note::default();
        for n in 1..=12 {
            note.draft = format!("# Version {n}").into();
            note.checkpoint(n);
            note.checkpoint(n);
        }
        assert_eq!(note.history.len(), 10);
        assert_eq!(note.history[0].0, 3);
        d.book.notes.push(note);
        let key = MasterKey::generate().unwrap();
        let path = std::env::temp_dir().join(format!("cs-book-{}", std::process::id()));
        backup::seal(&path, &key, LABEL, &d.book).unwrap();
        assert!(!fs::read(&path)
            .unwrap()
            .windows(9)
            .any(|s| s == b"# Version"));
        assert!(read_book(&path, &MasterKey::generate().unwrap()).is_err());
        let loaded = read_book(&path, &key).unwrap();
        assert_eq!(loaded.notes[0].draft.as_str(), "# Version 12");
        assert_eq!(loaded.notes[0].history.len(), 10);
        assert_eq!(loaded.favorites, d.book.favorites);
        fs::remove_file(path).unwrap();
    }
}
