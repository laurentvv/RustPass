//! Explicit, memory-only attachment previews. Only Export writes a file.
use super::*;
use crate::ui::widgets::{EntryRow, entry_row, field_label};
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
    confirm_remove: bool,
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
        let mut attach = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(semibold_text(t.ed_tab_attachments, 21.0).color(palette.text_primary));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                attach = accent_button(ui, Some(Icon::Plus), t.ed_attach_file, palette).clicked();
            });
        });
        field_label(ui, t.ed_attachment_hint, palette);
        if attach && let Some(path) = rfd::FileDialog::new().pick_file() {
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
        let mut remove = false;
        egui::Frame::NONE
            .fill(palette.bg_surface)
            .stroke(egui::Stroke::new(1.0, palette.border))
            .corner_radius(11.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if self.draft.attachments.is_empty() {
                    field_label(ui, t.ed_attachment_empty, palette);
                    return;
                }
                let width = ui.available_width();
                let split = width >= 480.0;
                let layout = if split {
                    egui::Layout::left_to_right(egui::Align::Min)
                } else {
                    egui::Layout::top_down(egui::Align::Min)
                };
                ui.with_layout(layout, |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(if split { width * 0.36 } else { width });
                        egui::ScrollArea::vertical()
                            .id_salt("attachment_list")
                            .max_height(if split { 320.0 } else { 124.0 })
                            .auto_shrink([false, !split])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 4.0;
                                self.attachment_list(ui, palette);
                            });
                    });
                    if split {
                        let (line, _) =
                            ui.allocate_exact_size(egui::vec2(1.0, 320.0), egui::Sense::hover());
                        ui.painter().rect_filled(line, 0., palette.border);
                    } else {
                        card_divider(ui, palette);
                    }
                    ui.vertical(|ui| {
                        ui.set_width(ui.available_width());
                        remove = self.attachment_details(ui, palette, t);
                    });
                });
            });
        if remove && let Some(preview) = self.attachment_preview.take() {
            self.draft.attachments.remove(preview.index);
        }
    }

    fn attachment_list(&mut self, ui: &mut egui::Ui, palette: &VaultPalette) {
        for (index, att) in self.draft.attachments.iter().enumerate() {
            let selected = self
                .attachment_preview
                .as_ref()
                .is_some_and(|p| p.index == index);
            let row = EntryRow {
                icon: match image::guess_format(&att.data) {
                    Ok(ImageFormat::Png | ImageFormat::Jpeg) => Icon::Monitor,
                    _ => Icon::Note,
                },
                title: &att.name,
                subtitle: &size_label(att.data.len()),
                selected,
                warning: None,
            };
            if entry_row(ui, &row, 56.0, palette)
                .on_hover_text(&att.name)
                .clicked()
            {
                self.attachment_preview = (!selected).then(|| Preview {
                    index,
                    image: preview_image(&att.data).map(|image| {
                        ui.ctx()
                            .load_texture("attachment-preview", image, TextureOptions::LINEAR)
                    }),
                    confirm_remove: false,
                });
            }
        }
    }

    fn attachment_details(
        &mut self,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> bool {
        let Some(preview) = self.attachment_preview.as_mut() else {
            ui.vertical_centered(|ui| {
                ui.add_space(42.);
                crate::ui::vectors::draw_icon(ui, Icon::Attachment, 28., palette.text_muted);
                field_label(ui, t.md_preview, palette);
            });
            return false;
        };
        let Some(att) = self.draft.attachments.get(preview.index) else {
            return false;
        };
        let mut hide = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - 102.0).max(50.0));
                ui.add(egui::Label::new(semibold_text(&att.name, 15.0)).wrap());
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icon_button(ui, Icon::Trash, palette, t.btn_remove).clicked() {
                    preview.confirm_remove = true;
                }
                if icon_button(ui, Icon::Download, palette, t.btn_export).clicked()
                    && let Some(dest) = rfd::FileDialog::new()
                        .set_file_name(export_name(&att.name))
                        .save_file()
                    && let Err(e) = std::fs::write(dest, &att.data)
                {
                    self.error_msg = Some(fill(t.st_attachment_failed, &[&e]));
                }
                hide = icon_button(ui, Icon::EyeOff, palette, t.btn_hide).clicked();
            });
        });
        if hide {
            self.attachment_preview = None;
            return false;
        }
        card_divider(ui, palette);
        if preview.confirm_remove {
            ui.label(t.ed_attachment_remove);
            return ui
                .horizontal_wrapped(|ui| {
                    if ui.button(t.cancel).clicked() {
                        preview.confirm_remove = false;
                    }
                    ui.button(RichText::new(t.btn_remove).color(palette.danger))
                        .clicked()
                })
                .inner;
        }
        if let Some(image) = &preview.image {
            ui.add(
                egui::Image::new(image)
                    .max_width(ui.available_width())
                    .max_height(250.0),
            );
        } else if let Some(text) = preview_text(&att.data) {
            egui::ScrollArea::vertical()
                .id_salt(("attachment_preview", preview.index))
                .max_height(250.0)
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
        false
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
