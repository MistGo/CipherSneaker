//! Authenticated range reads and page layout run on the session worker.
use super::{
    detect_viewer_encoding, jobs::Output, looks_like_text_prefix, media_kind, number_text_page,
    open_hex_viewer, open_text_viewer, read_text_page, unix_timestamp_now, viewer_kind,
    CipherSneakerApp, MasterKey, RangeCache, SecureViewer, TextEncoding, ViewerContent, ViewerText,
    HEX_ROW_BYTES, TEXT_SNIFF_BYTES,
};
use eframe::egui;

enum Navigation {
    Next,
    Previous,
    Jump(u64),
    Encoding(TextEncoding),
}

impl CipherSneakerApp {
    /// Opens an explorer entry in the Secure Viewer.
    pub fn open_entry(&mut self, index: usize, _ctx: &egui::Context) {
        self.open_document(index, false);
    }

    pub(crate) fn open_hex_entry(&mut self, index: usize) {
        self.open_document(index, true);
    }

    fn open_document(&mut self, index: usize, hex: bool) {
        self.clear_private();
        let (Some(entry), Some(key)) = (self.entries.get(index).cloned(), self.master_key.clone())
        else {
            return;
        };
        if entry.metadata.is_directory {
            self.status_message = Some("Open a file inside this directory.".into());
            return;
        }
        if entry.metadata.is_expired(unix_timestamp_now().unwrap_or(0)) {
            self.refresh_entries();
            self.status_message = Some("This file has expired.".into());
            return;
        }
        let kind = if hex {
            Some("hex")
        } else {
            viewer_kind(&entry.metadata)
        };
        let size = entry.metadata.original_size;
        if let Some(kind @ ("image" | "pdf")) = kind {
            self.begin_job("Opening document", size, move |p| {
                super::jobs::preview(key, entry, kind, p)
            });
            return;
        }
        if kind == Some("media") {
            let Some(media) = media_kind(&entry.metadata) else {
                self.status_message = Some("The media type is not recognized.".into());
                return;
            };
            self.begin_job("Starting media stream", size, move |p| {
                super::jobs::start_media_stream(key, entry, media, p)
            });
            return;
        }
        let mut cache = std::mem::take(&mut self.range_cache);
        self.begin_job("Opening document", 0, move |p| {
            p.check()?;
            let path = &entry.disk_path;
            let text = match kind {
                Some("text") => true,
                Some(_) => false,
                None if size == 0 => true,
                None => {
                    let (_, prefix) = cache
                        .read(&key, path, 0, size.min(TEXT_SNIFF_BYTES + 4))
                        .map_err(|e| e.to_string())?;
                    looks_like_text_prefix(&prefix)
                        || (prefix.starts_with(&[0xff, 0xfe])
                            && !prefix.starts_with(&[0xff, 0xfe, 0, 0]))
                        || prefix.starts_with(&[0xfe, 0xff])
                }
            };
            p.check()?;
            let content = if text {
                open_text_viewer(
                    &mut cache,
                    &key,
                    path,
                    size,
                    0,
                    TextEncoding::Auto,
                    kind.is_some(),
                )?
            } else {
                open_hex_viewer(&mut cache, &key, path, size, 0)?
            };
            Ok(Output::Apply(Box::new(move |app| {
                app.range_cache = cache;
                app.viewer = Some(SecureViewer {
                    title: entry.metadata.original_name.clone(),
                    expires_at: entry.metadata.expires_at,
                    hidden: app.security.screenshot_alert().is_some(),
                    content,
                });
            })))
        });
    }

    pub(crate) fn viewer_text_set_encoding(&mut self, selection: TextEncoding) {
        self.navigate(Navigation::Encoding(selection), true);
    }
    /// Loads the next text page.
    pub fn viewer_text_next(&mut self) {
        self.navigate(Navigation::Next, true);
    }
    /// Loads the previous text page.
    pub fn viewer_text_previous(&mut self) {
        self.navigate(Navigation::Previous, true);
    }
    /// Loads the next hexadecimal page.
    pub fn viewer_hex_next(&mut self) {
        self.navigate(Navigation::Next, false);
    }
    /// Loads the previous hexadecimal page.
    pub fn viewer_hex_previous(&mut self) {
        self.navigate(Navigation::Previous, false);
    }
    /// Jumps to a row-aligned byte offset.
    pub fn viewer_hex_go_to(&mut self, target: u64) {
        self.navigate(Navigation::Jump(target), false);
    }

    fn navigate(&mut self, action: Navigation, text: bool) {
        let Some(viewer) = &mut self.viewer else {
            return;
        };
        match &mut viewer.content {
            ViewerContent::Text {
                disk_path,
                offset,
                first_line,
                page_newlines,
                history,
                page_bytes,
                total_size,
                encoding,
                encoding_selection,
                ..
            } if text => {
                let (path, size, old, selection) = (
                    disk_path.clone(),
                    *total_size,
                    *encoding,
                    *encoding_selection,
                );
                let (target, line) = match action {
                    Navigation::Next
                        if *page_bytes > 0 && offset.saturating_add(*page_bytes) < size =>
                    {
                        (
                            offset.saturating_add(*page_bytes),
                            first_line.saturating_add(*page_newlines),
                        )
                    }
                    Navigation::Previous => {
                        let Some(&pair) = history.last() else { return };
                        pair
                    }
                    Navigation::Encoding(choice) if choice != selection => (0, 1),
                    _ => return,
                };
                self.read_page(move |cache, key| {
                    let choice = match action {
                        Navigation::Encoding(c) => c,
                        _ => selection,
                    };
                    let resolved = match action {
                        Navigation::Encoding(TextEncoding::Auto) => {
                            detect_viewer_encoding(cache, key, &path, size, true)?
                        }
                        Navigation::Encoding(c) => c,
                        _ => old,
                    };
                    if matches!(action, Navigation::Encoding(_)) && resolved == old {
                        return Ok(Box::new(move |current| {
                            if let ViewerContent::Text {
                                encoding_selection, ..
                            } = current
                            {
                                *encoding_selection = choice;
                            }
                        }));
                    }
                    let (page, bytes) = read_text_page(cache, key, &path, size, target, resolved)?;
                    let (numbered, newlines, lines) = number_text_page(&page, line);
                    let rendered = ViewerText::new(numbered);
                    Ok(Box::new(move |current| {
                        if let ViewerContent::Text {
                            disk_path,
                            offset,
                            first_line,
                            page_newlines,
                            history,
                            page_bytes,
                            encoding,
                            encoding_selection,
                            display,
                            line_count,
                            scroll_y,
                            scroll_max_y,
                            ..
                        } = current
                        {
                            if *disk_path != path {
                                return;
                            }
                            match action {
                                Navigation::Next => history.push((*offset, *first_line)),
                                Navigation::Previous => {
                                    history.pop();
                                }
                                Navigation::Encoding(_) => history.clear(),
                                Navigation::Jump(_) => return,
                            }
                            *offset = target;
                            *first_line = line;
                            *page_newlines = newlines;
                            *page_bytes = bytes;
                            *encoding = resolved;
                            *encoding_selection = choice;
                            *display = rendered;
                            *line_count = lines;
                            *scroll_y = 0.0;
                            *scroll_max_y = 0.0;
                        }
                    }))
                });
            }
            ViewerContent::Hex {
                disk_path,
                offset,
                history,
                page_bytes,
                total_size,
                goto_input,
                ..
            } if !text => {
                let (path, size) = (disk_path.clone(), *total_size);
                let target = match action {
                    Navigation::Next
                        if *page_bytes > 0 && offset.saturating_add(*page_bytes) < size =>
                    {
                        offset.saturating_add(*page_bytes)
                    }
                    Navigation::Previous => {
                        let Some(&prev) = history.last() else { return };
                        prev
                    }
                    Navigation::Jump(n) if size > 0 => {
                        n.min(size - 1) & !(HEX_ROW_BYTES as u64 - 1)
                    }
                    _ => return,
                };
                if target == *offset {
                    *goto_input = format!("{target:#X}");
                    return;
                }
                self.read_page(move |cache, key| {
                    let mut page = open_hex_viewer(cache, key, &path, size, target)?;
                    Ok(Box::new(move |current| {
                        if let (
                            ViewerContent::Hex {
                                disk_path,
                                history,
                                offset,
                                ..
                            },
                            ViewerContent::Hex { history: next, .. },
                        ) = (&mut *current, &mut page)
                        {
                            if *disk_path != path {
                                return;
                            }
                            *next = std::mem::take(history);
                            if matches!(action, Navigation::Previous) {
                                next.pop();
                            } else {
                                next.push(*offset);
                            }
                            *current = page;
                        }
                    }))
                });
            }
            _ => {}
        }
    }

    fn read_page(
        &mut self,
        read: impl FnOnce(&mut RangeCache, &MasterKey) -> Result<PageUpdate, String> + Send + 'static,
    ) {
        let Some(key) = self.master_key.clone() else {
            return;
        };
        let mut cache = std::mem::take(&mut self.range_cache);
        self.begin_job("Loading page", 0, move |p| {
            p.check()?;
            let update = read(&mut cache, &key)?;
            Ok(Output::Apply(Box::new(move |app| {
                app.range_cache = cache;
                if let Some(viewer) = &mut app.viewer {
                    update(&mut viewer.content);
                }
            })))
        });
    }
}
type PageUpdate = Box<dyn FnOnce(&mut ViewerContent) + Send>;
