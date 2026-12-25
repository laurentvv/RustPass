//! Editor of the templates made by the user: names, icon and sections, never a value.

use crate::i18n::Texts;
use crate::template::{CustomTemplate, section_label, standard_field_label};
use crate::ui::layout_editor::{Change, LayoutEditor, Target, kinds};
use crate::ui::themes::VaultPalette;
use crate::ui::vectors::{Icon, keepass_icon};
use crate::ui::widgets::{
    DialogResult, accent_button, confirm_dialog, dialog_buttons, focus_selected, form_dialog,
    form_row, icon_button, input_field, primary_button, semibold_text,
};
use eframe::egui::{self, RichText};

/// Standard `KeePass` icon numbers offered for a template, one per picture `RustPass` draws.
const ICONS: [u32; 9] = [0, 1, 3, 6, 7, 20, 23, 29, 33];

/// What the user did with the template.
pub enum EditResult {
    Open,
    Closed,
    Saved(CustomTemplate),
}

pub struct TemplateEditor {
    draft: CustomTemplate,
    /// Template as it was opened; `None` when it is not in the list yet.
    original: Option<CustomTemplate>,
    layout_editor: LayoutEditor,
    error: Option<String>,
    confirm_discard: bool,
    focus_name: bool,
}

impl TemplateEditor {
    /// Edits a template of the list.
    #[must_use]
    pub fn edit(template: CustomTemplate) -> Self {
        Self {
            original: Some(template.clone()),
            ..Self::create(template)
        }
    }

    /// Prepares a template that joins the list once saved.
    #[must_use]
    pub fn create(template: CustomTemplate) -> Self {
        Self {
            draft: template,
            original: None,
            layout_editor: LayoutEditor::for_template(),
            error: None,
            confirm_discard: false,
            focus_name: true,
        }
    }

    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> EditResult {
        let height = (ctx.content_rect().height() - 210.0).max(160.0);
        let labels = (t.tpl_edit_title, t.ed_close);
        let ((save, cancel), closed) =
            form_dialog(ctx, "template_editor", labels, 700.0, palette, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(height)
                    .show(ui, |ui| {
                        let margin = egui::Margin {
                            right: 12,
                            ..egui::Margin::ZERO
                        };
                        egui::Frame::NONE
                            .inner_margin(margin)
                            .show(ui, |ui| self.form(ui, palette, t));
                    });
                if let Some(ref error) = self.error {
                    ui.add_space(6.0);
                    ui.colored_label(palette.danger, error);
                }
                ui.add_space(12.0);
                dialog_buttons(
                    ui,
                    primary_button(t.ed_save_entry, palette),
                    true,
                    palette,
                    t,
                )
            });
        if save && let Some(template) = self.finish(t) {
            return EditResult::Saved(template);
        }
        if cancel || closed {
            let changed = self.original.as_ref() != Some(&self.draft);
            if !changed && !self.layout_editor.is_renaming() {
                return EditResult::Closed;
            }
            self.confirm_discard = true;
        }
        if self.confirm_discard {
            let answers = [t.ed_keep_editing, t.ed_discard];
            let (title, body) = (t.ed_discard_title, t.tpl_changed);
            match confirm_dialog(ctx, "discard_template", title, body, answers, palette) {
                DialogResult::Open => {}
                DialogResult::Cancelled => self.confirm_discard = false,
                DialogResult::Confirmed => return EditResult::Closed,
            }
        }
        EditResult::Open
    }

    /// Validates the draft, or explains what is wrong.
    fn finish(&mut self, t: &'static Texts) -> Option<CustomTemplate> {
        self.error = None;
        // A name still being typed counts too.
        if self.layout_editor.is_renaming() {
            self.change(Change::FinishRename, t);
        }
        self.draft.name = self.draft.name.trim().to_string();
        if self.draft.name.is_empty() {
            self.error = Some(t.tpl_name_required.to_string());
        }
        self.error.is_none().then(|| self.draft.clone())
    }

    fn change(&mut self, change: Change, t: &'static Texts) {
        self.error = None;
        // A template has no values, so only a refused name matters here.
        let layout = &mut self.draft.layout;
        if let Err(message) = self.layout_editor.apply(layout, change, |_| false, t) {
            self.error = Some(message);
        }
    }

    fn form(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        let muted = |text: &str| RichText::new(text).size(12.5).color(palette.text_muted);
        ui.add(egui::Label::new(muted(t.tpl_local_hint)).wrap());
        ui.add_space(8.0);
        form_row(ui, t.tpl_name, palette, |ui| {
            let (field, _) = input_field(ui, &mut self.draft.name, false, "", None, palette);
            if std::mem::take(&mut self.focus_name) {
                focus_selected(ui, &field, &self.draft.name);
            }
        });
        form_row(ui, t.tpl_icon, palette, |ui| {
            for (number, id) in ICONS.into_iter().enumerate() {
                let icon = keepass_icon(id);
                let selected = icon == keepass_icon(self.draft.icon_id);
                let frame = egui::Frame::NONE.corner_radius(8.0).fill(if selected {
                    palette.selection_bg
                } else {
                    egui::Color32::TRANSPARENT
                });
                let tip = format!("{} {}", t.tpl_icon, number + 1);
                let clicked = frame
                    .show(ui, |ui| icon_button(ui, icon, palette, &tip).clicked())
                    .inner;
                if clicked {
                    self.draft.icon_id = id;
                }
            }
        });
        form_row(ui, "", palette, |ui| {
            ui.checkbox(&mut self.draft.suggest_credentials, t.tpl_suggest);
        });

        ui.add_space(6.0);
        ui.label(semibold_text(t.tpl_standard, 14.5).color(palette.text_primary));
        let layout = &mut self.draft.layout;
        for (label, name) in [
            (t.tpl_heading, &mut layout.credentials),
            (t.lbl_username, &mut layout.username),
            (t.lbl_password, &mut layout.password),
            (t.ins_url, &mut layout.url),
        ] {
            // Names taken from a built-in template follow the interface language.
            let stored = name.as_deref().unwrap_or_default();
            let mut text = match section_label(stored, t.lang) {
                same if same == stored => standard_field_label(stored, t.lang),
                title => title,
            }
            .to_string();
            form_row(ui, label, palette, |ui| {
                let (field, _) = input_field(ui, &mut text, false, label, None, palette);
                if field.changed() {
                    *name = (!text.trim().is_empty()).then_some(text);
                }
            });
        }

        let layout = self.draft.layout.clone();
        let mut change = None;
        for (index, section) in layout.sections.iter().enumerate() {
            let target = Target::Section(index);
            let editor = &mut self.layout_editor;
            change = change.or(editor.heading(ui, &layout, &target, true, palette, t));
            for (place, field) in section.fields.iter().enumerate() {
                ui.push_id(("field", &field.key), |ui| {
                    ui.horizontal(|ui| {
                        change = change
                            .take()
                            .or(editor.field_name(ui, &field.key, palette, t));
                        let kind = &mut self.draft.layout.sections[index].fields[place].kind;
                        let current = kinds(t).into_iter().find(|(k, _)| *k == field.kind);
                        egui::ComboBox::from_id_salt("kind")
                            .width(220.0)
                            .selected_text(current.map_or("", |(_, label)| label))
                            .show_ui(ui, |ui| {
                                for (value, label) in kinds(t) {
                                    ui.selectable_value(kind, value, label);
                                }
                            });
                        let menu = editor.field_menu(ui, &layout, &field.key, true, palette, t);
                        change = change.take().or(menu);
                    });
                });
            }
            form_row(ui, "", palette, |ui| {
                change = change.take().or(editor.add_field(ui, index, palette, t));
            });
        }
        ui.add_space(4.0);
        if accent_button(ui, Some(Icon::Plus), t.lay_add_section, palette).clicked() {
            change = Some(Change::AddSection);
        }
        ui.add_space(6.0);
        if let Some(change) = change {
            self.change(change, t);
        }
    }
}
