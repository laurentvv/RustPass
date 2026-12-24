//! "New entry" dialog: template list on the left, preview of the included fields on the right.

use crate::i18n::{Language, texts};
use crate::template::{EntryTemplate, FieldKind, TEMPLATES};
use crate::ui::themes::VaultPalette;
use crate::ui::vectors::{Icon, keepass_icon, paint_icon};
use crate::ui::widgets::{
    card, dialog_buttons, modal_dialog, nav_row, primary_button, semibold_text,
};
use eframe::egui::{self, Key, Modifiers, RichText, Sense, Vec2, vec2};

/// State of the template picker.
#[derive(Default)]
pub struct TemplatePicker {
    pub open: bool,
    selected: usize,
}

impl TemplatePicker {
    /// Opens the picker on the login template, so `Ctrl+I` then `Enter` creates a login.
    pub fn show(&mut self) {
        self.open = true;
        self.selected = 0;
    }

    /// Renders the dialog and returns the template to use once confirmed.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        lang: Language,
    ) -> Option<&'static EntryTemplate> {
        if !self.open {
            return None;
        }
        let t = texts(lang);
        let last = TEMPLATES.len() - 1;
        let mut confirmed = ctx.input_mut(|i| {
            if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                self.selected = (self.selected + 1).min(last);
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                self.selected = self.selected.saturating_sub(1);
            }
            i.consume_key(Modifiers::NONE, Key::Enter)
        });

        let (cancelled, dismissed) =
            modal_dialog(ctx, "template_picker", t.tpl_title, 640.0, palette, |ui| {
                egui::ScrollArea::vertical()
                    .max_height((ctx.content_rect().height() - 190.0).max(120.0))
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            ui.allocate_ui(vec2(220.0, 0.0), |ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    for (index, template) in TEMPLATES.iter().enumerate() {
                                        let row = nav_row(
                                            ui,
                                            template_icon(template),
                                            template.name.get(lang),
                                            index == self.selected,
                                            None,
                                            palette,
                                        );
                                        // Two quick clicks on two templates are not a double-click.
                                        confirmed |= row.double_clicked() && self.selected == index;
                                        if row.clicked() {
                                            self.selected = index;
                                        }
                                    }
                                });
                            });
                            ui.add_space(10.0);
                            ui.vertical(|ui| {
                                card(ui, palette, |ui| {
                                    preview(ui, &TEMPLATES[self.selected], palette, lang);
                                });
                            });
                        })
                    });
                ui.add_space(14.0);
                let (ok, cancel) =
                    dialog_buttons(ui, primary_button(t.tpl_use, palette), true, palette, t);
                confirmed |= ok;
                cancel
            });

        if confirmed || cancelled || dismissed {
            self.open = false;
        }
        confirmed.then(|| &TEMPLATES[self.selected])
    }
}

fn template_icon(template: &EntryTemplate) -> Icon {
    if template.sections.is_empty() {
        Icon::Blank
    } else {
        keepass_icon(template.icon_id)
    }
}

fn preview(ui: &mut egui::Ui, template: &EntryTemplate, palette: &VaultPalette, lang: Language) {
    let t = texts(lang);
    ui.set_min_height(348.0);
    ui.spacing_mut().item_spacing.y = 4.0;
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
        paint_icon(ui.painter(), rect, template_icon(template), palette.accent);
        ui.add_space(4.0);
        ui.label(semibold_text(template.name.get(lang), 19.0).color(palette.text_primary));
    });
    ui.add_space(10.0);
    if template.sections.is_empty() {
        ui.label(RichText::new(t.tpl_blank_hint).color(palette.text_muted));
        return;
    }
    ui.label(
        RichText::new(t.tpl_included)
            .size(12.5)
            .color(palette.text_muted),
    );
    for section in template.sections {
        ui.add_space(8.0);
        ui.label(semibold_text(section.title.get(lang), 14.0).color(palette.text_primary));
        let fields: Vec<&str> = section.fields.iter().map(|f| f.label.get(lang)).collect();
        ui.label(
            RichText::new(fields.join(" · "))
                .size(13.0)
                .color(palette.text_muted),
        );
    }
    if template
        .sections
        .iter()
        .flat_map(|s| s.fields)
        .any(|f| f.kind != FieldKind::Notes && f.kind.is_custom())
    {
        ui.add_space(10.0);
        ui.label(
            RichText::new(t.tpl_empty_hint)
                .size(12.5)
                .color(palette.text_muted),
        );
    }
    ui.add_space(8.0);
}
