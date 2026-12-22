use super::{
    format_size, format_timestamp, import::Preview, unix_timestamp_now,
    validate_new_password_input, win_security, CipherSneakerApp,
};
use crate::storage::backup;
use crate::{auth::Keyfile, crypto::MasterKey};
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const FILE: &str = ".ciphersneaker-notes";
pub(crate) const LABEL: &[u8] = b"CipherSneaker/notebook/v1";
#[derive(Default, PartialEq, Clone, Copy)]
pub(crate) enum Mode {
    #[default]
    Internal,
    Read,
    Work,
}

#[derive(Default, Serialize, Deserialize)]
struct Note {
    draft: String,
    history: Vec<(u64, String)>,
}
impl Drop for Note {
    fn drop(&mut self) {
        self.draft.zeroize();
        for (_, text) in &mut self.history {
            text.zeroize();
        }
    }
}
impl Note {
    fn checkpoint(&mut self, now: u64) {
        if self.history.last().is_none_or(|(_, s)| s != &self.draft) {
            self.history.push((now, self.draft.clone()));
            if self.history.len() > 10 {
                self.history.remove(0).1.zeroize();
            }
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Book {
    pub(crate) favorites: BTreeSet<String>,
    notes: Vec<Note>,
}
pub(crate) fn read_book(path: &Path, key: &MasterKey) -> Result<Book, String> {
    backup::unseal(&backup::bounded(path, 64 * 1024 * 1024)?, key, LABEL)
}

#[derive(Default)]
struct Password {
    old: Zeroizing<String>,
    new: Zeroizing<String>,
    confirm: Zeroizing<String>,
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
    password: Option<Password>,
    notes: bool,
    selected: usize,
    render: bool,
    pub(super) dirty: Option<Instant>,
    message: String,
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
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        let path = self.vault_dir.join(FILE);
        match path
            .try_exists()
            .map_err(|e| e.to_string())
            .and_then(|exists| {
                if exists {
                    read_book(&path, key)
                } else {
                    Ok(Book::default())
                }
            }) {
            Ok(book) => self.daily.book = book,
            Err(e) => {
                self.daily.unavailable = true;
                self.daily.message = format!("Cannot open notes and favorites. {e}");
            }
        }
    }
    pub(super) fn save_daily(&mut self) {
        if self.daily.read_only() || self.daily.unavailable || self.daily.dirty.is_none() {
            return;
        }
        let Some(key) = self.master_key.as_ref() else {
            return;
        };
        match backup::seal(&self.vault_dir.join(FILE), key, LABEL, &self.daily.book) {
            Ok(()) => {
                self.daily.dirty = None;
                self.daily.message = "Encrypted and saved".into();
            }
            Err(e) => {
                self.daily.message = format!("Save failed. {e}");
                self.daily.dirty = Some(Instant::now());
            }
        }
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
                            Some(Instant::now() + Duration::from_secs(30));
                    }
                    return false;
                }
                true
            })
        });
    }
    pub(crate) fn access_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.menu_button("Accessibility", |ui| {
                let mut zoom = ui.ctx().zoom_factor();
                if ui
                    .add(egui::Slider::new(&mut zoom, 0.8..=2.0).text("Scale"))
                    .changed()
                {
                    ui.ctx().set_zoom_factor(zoom);
                }
                for (title, bg, fg) in [
                    ("High contrast", egui::Color32::BLACK, egui::Color32::WHITE),
                    ("Amber", egui::Color32::BLACK, egui::Color32::YELLOW),
                    (
                        "Standard",
                        egui::Color32::from_gray(27),
                        egui::Color32::WHITE,
                    ),
                ] {
                    if ui.button(title).clicked() {
                        let mut v = egui::Visuals::dark();
                        if title != "Standard" {
                            v.panel_fill = bg;
                            v.window_fill = bg;
                            v.override_text_color = Some(fg);
                            v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, fg);
                        }
                        ui.ctx().set_visuals(v);
                    }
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
fn markdown(ui: &mut egui::Ui, text: &str) {
    for line in text.lines() {
        if let Some(title) = line.strip_prefix("# ") {
            ui.heading(title);
        } else if let Some(title) = line.strip_prefix("## ") {
            ui.strong(title);
        } else if let Some(item) = line.strip_prefix("- ") {
            ui.label(format!("• {item}"));
        } else if let Some(quote) = line.strip_prefix("> ") {
            ui.label(egui::RichText::new(quote).italics());
        } else {
            ui.label(line);
        }
    }
}
impl CipherSneakerApp {
    pub(crate) fn daily_panel(&mut self, ui: &mut egui::Ui) -> bool {
        if self.mount.is_some() {
            return false;
        }
        if let Some(preview) = &self.daily.preview {
            ui.heading("Import preview");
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
            } else if ui.button("Import and verify").clicked() {
                let paths = self.daily.preview.take().unwrap().paths;
                self.import_files(&paths);
                return true;
            }
            if ui.button("Cancel").clicked() {
                self.daily.preview = None;
            }
            return true;
        }
        if let Some(pass) = &mut self.daily.password {
            ui.heading("Change password and keyfile");
            ui.label("Use the existing keyfile to keep it. Older backups still require their original credentials.");
            for (label, value) in [
                ("Current password", &mut pass.old),
                ("New password", &mut pass.new),
                ("Confirm new password", &mut pass.confirm),
            ] {
                ui.label(label);
                ui.add(egui::TextEdit::singleline(&mut **value).password(true));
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
                let result = (|| -> Result<_, String> {
                    validate_new_password_input(&pass.new, &pass.confirm)?;
                    let key = if pass.remove {
                        None
                    } else {
                        pass.next.as_ref().or(pass.current.as_ref())
                    };
                    let config = self
                        .config
                        .as_ref()
                        .ok_or("Locked")?
                        .change_password(
                            pass.old.as_bytes(),
                            pass.current.as_ref(),
                            pass.new.as_bytes(),
                            key,
                        )
                        .map_err(|e| e.to_string())?;
                    config
                        .save_to_dir(&self.vault_dir)
                        .map_err(|e| e.to_string())?;
                    Ok(config)
                })();
                match result {
                    Ok(config) => {
                        self.config = Some(config);
                        self.daily.password = None;
                        self.daily.message = "Credentials updated. Create a fresh backup.".into();
                    }
                    Err(e) => self.daily.message = e,
                }
            }
            ui.label(&self.daily.message);
            if ui.button("Back").clicked() {
                self.daily.password = None;
            }
            return true;
        }
        if self.daily.notes && self.security.screenshot_alert().is_some() {
            if ui
                .button("Notes hidden after screenshot alert • Show again")
                .clicked()
            {
                self.show_again();
            }
            return true;
        }
        if self.daily.notes {
            egui::ScrollArea::vertical().show(ui, |ui| self.notes_panel(ui));
            return true;
        }
        let d = &mut self.daily;
        ui.horizontal_wrapped(|ui| {
            let field = ui.add(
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
        } else if ui
            .add(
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
            note.draft.zeroize();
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
            note.draft = format!("# Version {n}");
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
        assert_eq!(loaded.notes[0].draft, "# Version 12");
        assert_eq!(loaded.notes[0].history.len(), 10);
        assert_eq!(loaded.favorites, d.book.favorites);
        fs::remove_file(path).unwrap();
    }
}
