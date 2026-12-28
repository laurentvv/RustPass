//! Explicit, memory-only attachment previews. Only Export writes a file.
use super::*;
use crate::ui::widgets::{card, field_label, field_row};
use image::{ImageFormat, ImageReader, Limits};
use std::io::Cursor;

const MAX_TEXT: usize = 16 * 1024;
const MAX_IMAGE: usize = 4 * 1024 * 1024;
const MAX_SIDE: u32 = 2048;

/// The editor drops this handle on tab changes, close and attachment removal.
/// Text is borrowed from the draft instead of storing a second plaintext copy.
pub(super) struct Preview {
    index: usize,
    image: Option<TextureHandle>,
}

fn preview_text(data: &[u8]) -> Option<&str> {
    if data.is_empty() || data.len() > MAX_TEXT {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    (!text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    .then_some(text)
}

fn preview_image(data: &[u8]) -> Option<ColorImage> {
    if data.len() > MAX_IMAGE {
        return None;
    }
    let format = image::guess_format(data).ok()?;
    if !matches!(format, ImageFormat::Png | ImageFormat::Jpeg) {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(data), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    let rgba = reader.decode().ok()?.into_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let pixels = Zeroizing::new(rgba.into_raw());
    Some(ColorImage::from_rgba_unmultiplied(size, &pixels))
}

fn export_name(name: &str) -> &str {
    name.rsplit(['/', '\\'])
        .next()
        .filter(|s| {
            !matches!(*s, "" | "." | "..") && !s.contains(':') && !s.chars().any(char::is_control)
        })
        .unwrap_or("attachment.bin")
}

fn size_label(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

impl EntryEditorModal {
    pub(super) fn ui_attachments(
        &mut self,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &'static Texts,
    ) {
        if accent_button(ui, Some(Icon::Attachment), t.ed_attach_file, palette).clicked()
            && let Some(path) = rfd::FileDialog::new().pick_file()
        {
            match std::fs::read(&path) {
                Ok(data) => self.draft.attachments.push(Attachment {
                    name: path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("attachment.bin")
                        .to_owned(),
                    data,
                    protected: true,
                }),
                Err(_) => self.error_msg = Some(t.ed_attachment_read_failed.to_owned()),
            }
        }
        ui.add_space(6.0);
        let mut remove = None;
        card(ui, palette, |ui| {
            if self.draft.attachments.is_empty() {
                ui.add_space(12.0);
                field_label(ui, t.ed_attachment_empty, palette);
                ui.add_space(12.0);
            }
            for (index, att) in self.draft.attachments.iter().enumerate() {
                if index > 0 {
                    card_divider(ui, palette);
                }
                ui.push_id(index, |ui| {
                    let shown = self
                        .attachment_preview
                        .as_ref()
                        .is_some_and(|p| p.index == index);
                    field_row(
                        ui,
                        3,
                        |ui| {
                            ui.add(egui::Label::new(semibold_text(&att.name, 14.0)).truncate());
                        },
                        |ui| field_label(ui, &size_label(att.data.len()), palette),
                        |ui| {
                            if icon_button(ui, Icon::Trash, palette, t.btn_remove).clicked() {
                                remove = Some(index);
                            }
                            if icon_button(ui, Icon::Download, palette, t.btn_export).clicked()
                                && let Some(dest) = rfd::FileDialog::new()
                                    .set_file_name(export_name(&att.name))
                                    .save_file()
                                && let Err(e) = std::fs::write(dest, &att.data)
                            {
                                self.error_msg = Some(fill(t.st_attachment_failed, &[&e]));
                            }
                            let (icon, tip) = if shown {
                                (Icon::EyeOff, t.btn_hide)
                            } else {
                                (Icon::Eye, t.md_preview)
                            };
                            if icon_button(ui, icon, palette, tip).clicked() {
                                self.attachment_preview = (!shown).then(|| Preview {
                                    index,
                                    image: preview_image(&att.data).map(|image| {
                                        ui.ctx().load_texture(
                                            "attachment-preview",
                                            image,
                                            TextureOptions::LINEAR,
                                        )
                                    }),
                                });
                            }
                        },
                    );
                    if let Some(preview) = self
                        .attachment_preview
                        .as_ref()
                        .filter(|p| p.index == index)
                    {
                        if let Some(image) = &preview.image {
                            ui.add(
                                egui::Image::new(image)
                                    .max_width(ui.available_width())
                                    .max_height(240.0),
                            );
                        } else if let Some(text) = preview_text(&att.data) {
                            egui::ScrollArea::vertical()
                                .id_salt("attachment_preview")
                                .max_height(200.0)
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(RichText::new(text).monospace())
                                            .wrap()
                                            .selectable(false),
                                    );
                                });
                        } else {
                            field_label(ui, t.ed_attachment_unavailable, palette);
                        }
                        ui.add_space(12.0);
                    }
                });
            }
        });
        if let Some(index) = remove {
            self.attachment_preview = None;
            self.draft.attachments.remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_accepts_bounded_plain_text_only() {
        assert_eq!(preview_text("Labas\nété".as_bytes()), Some("Labas\nété"));
        assert_eq!(preview_text(b"a\0b"), None);
        assert_eq!(preview_text(&[0xff]), None);
        assert_eq!(preview_text(&vec![b'a'; MAX_TEXT + 1]), None);
    }

    #[test]
    fn image_preview_rejects_invalid_and_oversized_images() {
        assert!(preview_image(b"\x89PNG\r\n\x1a\n").is_none());
        for width in [1, MAX_SIDE + 1] {
            let mut data = Cursor::new(Vec::new());
            image::RgbaImage::new(width, 1)
                .write_to(&mut data, ImageFormat::Png)
                .unwrap();
            assert_eq!(preview_image(data.get_ref()).is_some(), width == 1);
        }
    }

    #[test]
    fn export_suggests_only_a_file_name() {
        assert_eq!(export_name("../dir/test.txt"), "test.txt");
        assert_eq!(export_name(r"C:\dir\test.txt"), "test.txt");
        assert_eq!(export_name(".."), "attachment.bin");
        assert_eq!(export_name("C:foo"), "attachment.bin");
    }
}
