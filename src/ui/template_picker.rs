//! "New entry" dialog: template list on the left, preview of the included fields on the right.

use crate::i18n::{Language, fill, texts};
use crate::layout::Layout;
use crate::template::{
    CustomTemplate, Template, TemplateSection, TemplateSettings, attribute_label, section_label,
    standard_field_label,
};
use crate::ui::template_editor::{EditResult, TemplateEditor};
use crate::ui::themes::VaultPalette;
use crate::ui::vectors::{Icon, keepass_icon, paint_icon};
use crate::ui::widgets::{
    DialogResult, accent_button, card, confirm_dialog, dialog_buttons, icon_button, menu_item,
    menu_spacing, modal_dialog, nav_row, primary_button, semibold_text,
};
use eframe::egui::{self, Key, Modifiers, RichText, Sense, Vec2, vec2};

/// What the user asked for in the picker.
pub enum PickerAction {
    /// Start an entry from this copy of the chosen template.
    Use(CustomTemplate),
    /// The templates or their order changed.
    SettingsChanged,
}

/// Change asked in the menu of a template.
enum Edit {
    Open(Box<TemplateEditor>),
    Place { other: String, after: bool },
    Hide(bool),
    AskDelete,
}

/// State of the template picker.
#[derive(Default)]
pub struct TemplatePicker {
    pub open: bool,
    /// Identifier of the highlighted template; the first one when it is not listed.
    selected: String,
    show_hidden: bool,
    editor: Option<TemplateEditor>,
    confirm_delete: bool,
    /// Rows of the last frame: `Enter` on one of them uses the template.
    rows: Vec<egui::Id>,
}

impl TemplatePicker {
    /// Opens the picker on the first template, so `Ctrl+I` then `Enter` creates a login.
    pub fn show(&mut self) {
        *self = Self {
            open: true,
            ..Self::default()
        };
    }

    /// Renders the dialog and returns the template to use once confirmed.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        lang: Language,
        settings: &mut TemplateSettings,
    ) -> Option<PickerAction> {
        if !self.open {
            return None;
        }
        let t = texts(lang);
        if let Some(ref mut editor) = self.editor {
            match editor.ui(ctx, palette, t) {
                EditResult::Open => return None,
                EditResult::Closed => self.editor = None,
                EditResult::Saved(template) => {
                    self.editor = None;
                    self.selected.clone_from(&template.id);
                    settings.save(template);
                    return Some(PickerAction::SettingsChanged);
                }
            }
        }

        let list = settings.shown(self.show_hidden);
        let place = |id: &str| list.iter().position(|t| t.id() == id);
        let mut index = place(&self.selected).unwrap_or(0);
        let last = list.len() - 1;
        // A focused button, an open menu or the question about a deletion keeps the keyboard.
        let focused = ctx.memory(egui::Memory::focused);
        let ours = focused.is_none_or(|id| self.rows.contains(&id));
        let keyboard = ours && !self.confirm_delete && !egui::Popup::is_any_open(ctx);
        let mut confirmed = keyboard
            && ctx.input_mut(|i| {
                if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                    index = (index + 1).min(last);
                }
                if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                    index = index.saturating_sub(1);
                }
                i.consume_key(Modifiers::NONE, Key::Enter)
            });

        let mut edit = None;
        self.rows.clear();
        let (cancelled, dismissed) =
            modal_dialog(ctx, "template_picker", t.tpl_title, 660.0, palette, |ui| {
                egui::ScrollArea::vertical()
                    .max_height((ctx.content_rect().height() - 226.0).max(120.0))
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            ui.allocate_ui(vec2(240.0, 0.0), |ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    for (row, template) in list.iter().enumerate() {
                                        let mut name = template.name(lang).to_string();
                                        if settings.is_hidden(template.id()) {
                                            name = fill(t.tpl_hidden_name, &[&name]);
                                        }
                                        let (icon, selected) =
                                            (template_icon(template), row == index);
                                        let row_ui =
                                            nav_row(ui, icon, &name, selected, None, palette);
                                        self.rows.push(row_ui.id);
                                        // Two quick clicks on two templates are not a double-click.
                                        confirmed |= row_ui.double_clicked() && index == row;
                                        if row_ui.clicked() {
                                            index = row;
                                        }
                                    }
                                });
                            });
                            ui.add_space(10.0);
                            ui.vertical(|ui| {
                                card(ui, palette, |ui| {
                                    edit = self.preview(ui, &list, index, settings, palette, lang);
                                });
                            });
                        })
                    });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if accent_button(ui, Some(Icon::Plus), t.tpl_new, palette).clicked() {
                        let blank = CustomTemplate::new(t.tpl_new);
                        edit = Some(Edit::Open(Box::new(TemplateEditor::create(blank))));
                    }
                    if !settings.hidden.is_empty() {
                        let label = fill(t.tpl_show_hidden, &[&settings.hidden.len()]);
                        ui.checkbox(&mut self.show_hidden, label);
                    }
                });
                ui.add_space(6.0);
                let (ok, cancel) =
                    dialog_buttons(ui, primary_button(t.tpl_use, palette), true, palette, t);
                confirmed |= ok;
                cancel
            });

        let chosen = list[index.min(last)];
        self.selected = chosen.id().to_string();
        if confirmed {
            let entry = chosen.duplicate(chosen.name(lang));
            self.open = false;
            return Some(PickerAction::Use(entry));
        }
        if self.confirm_delete {
            let body = fill(t.tpl_delete_body, &[&chosen.name(lang)]);
            let answers = [t.cancel, t.tpl_delete];
            match confirm_dialog(
                ctx,
                "delete_template",
                t.tpl_delete,
                &body,
                answers,
                palette,
            ) {
                DialogResult::Open => {}
                DialogResult::Cancelled => self.confirm_delete = false,
                DialogResult::Confirmed => {
                    self.confirm_delete = false;
                    settings.delete(&self.selected);
                    return Some(PickerAction::SettingsChanged);
                }
            }
            return None;
        }
        if cancelled || dismissed {
            self.open = false;
        }
        match edit? {
            Edit::Open(editor) => self.editor = Some(*editor),
            Edit::AskDelete => self.confirm_delete = true,
            Edit::Place { other, after } => {
                settings.place(&self.selected, &other, after);
                return Some(PickerAction::SettingsChanged);
            }
            Edit::Hide(hidden) => {
                settings.set_hidden(&self.selected, hidden);
                return Some(PickerAction::SettingsChanged);
            }
        }
        None
    }

    /// Fields of the highlighted template, and the menu to arrange the list.
    fn preview(
        &self,
        ui: &mut egui::Ui,
        list: &[Template<'_>],
        index: usize,
        settings: &TemplateSettings,
        palette: &VaultPalette,
        lang: Language,
    ) -> Option<Edit> {
        let t = texts(lang);
        let template = &list[index];
        let name = template.name(lang);
        let mut edit = None;
        ui.set_min_height(348.0);
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
            paint_icon(ui.painter(), rect, template_icon(template), palette.accent);
            ui.add_space(4.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let more = icon_button(ui, Icon::More, palette, &fill(t.tpl_menu, &[&name]));
                egui::Popup::menu(&more).show(|ui| {
                    menu_spacing(ui);
                    let mut item =
                        |ui: &mut egui::Ui, on: bool, icon: Icon, label: &str, asked: Edit| {
                            if menu_item(ui, on, icon, label) {
                                edit = Some(asked);
                            }
                        };
                    if let Template::Custom(custom) = template {
                        let editor = TemplateEditor::edit((*custom).clone());
                        item(
                            ui,
                            true,
                            Icon::Edit,
                            t.tpl_edit,
                            Edit::Open(Box::new(editor)),
                        );
                    }
                    let copy = template.duplicate(&fill(t.tpl_copy_name, &[&name]));
                    let copy = Edit::Open(Box::new(TemplateEditor::create(copy)));
                    item(ui, true, Icon::Copy, t.tpl_duplicate, copy);
                    ui.separator();
                    let mut place =
                        |ui: &mut egui::Ui, label, other: Option<&Template<'_>>, after| {
                            let id = other.map(|o| o.id().to_string()).unwrap_or_default();
                            let asked = Edit::Place { other: id, after };
                            item(
                                ui,
                                other.is_some(),
                                if after {
                                    Icon::ChevronDown
                                } else {
                                    Icon::ChevronUp
                                },
                                label,
                                asked,
                            );
                        };
                    let above = index.checked_sub(1).and_then(|i| list.get(i));
                    place(ui, t.lay_up, above, false);
                    place(ui, t.lay_down, list.get(index + 1), true);
                    ui.separator();
                    if settings.is_hidden(template.id()) {
                        item(ui, true, Icon::Eye, t.tpl_unhide, Edit::Hide(false));
                    } else {
                        let others = settings.shown(false).len() > 1;
                        item(ui, others, Icon::EyeOff, t.tpl_hide, Edit::Hide(true));
                    }
                    if matches!(template, Template::Custom(_)) {
                        item(ui, true, Icon::Trash, t.tpl_delete, Edit::AskDelete);
                    }
                });
                let title = semibold_text(name, 19.0).color(palette.text_primary);
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add(egui::Label::new(title).truncate());
                });
            });
        });
        ui.add_space(10.0);
        let muted = |text: String, size| RichText::new(text).size(size).color(palette.text_muted);
        let sections = sections(template, lang);
        if sections.is_empty() {
            ui.label(muted(t.tpl_blank_hint.to_string(), 14.0));
            return edit;
        }
        ui.label(muted(t.tpl_included.to_string(), 12.5));
        for (title, fields) in sections {
            ui.add_space(8.0);
            ui.label(semibold_text(&title, 14.0).color(palette.text_primary));
            ui.label(muted(fields.join(" · "), 13.0));
        }
        if !template.duplicate("").layout.sections.is_empty() {
            ui.add_space(10.0);
            ui.label(muted(t.tpl_empty_hint.to_string(), 12.5));
        }
        ui.add_space(8.0);
        edit
    }
}

/// Titles and field names of a template, as the editor will show them.
fn sections(template: &Template<'_>, lang: Language) -> Vec<(String, Vec<String>)> {
    let custom = match template {
        Template::BuiltIn(t) => {
            let names = |s: &TemplateSection| s.fields.iter().map(|f| f.label.get(lang).into());
            let all = t.sections.iter();
            return all
                .map(|s| (s.title.get(lang).into(), names(s).collect()))
                .collect();
        }
        Template::Custom(custom) => custom,
    };
    let (t, layout) = (texts(lang), &custom.layout);
    if *layout == Layout::default() {
        return Vec::new();
    }
    let name = |stored: &Option<String>, usual: &str| match stored {
        Some(name) => standard_field_label(name, lang).to_string(),
        None => usual.to_string(),
    };
    let standard = vec![
        name(&layout.username, t.lbl_username),
        name(&layout.password, t.lbl_password),
        name(&layout.url, t.ins_url),
    ];
    let title = section_label(layout.credentials.as_deref().unwrap_or("Credentials"), lang);
    let mut list = vec![(title.to_string(), standard)];
    list.extend(layout.sections.iter().map(|section| {
        let fields = section.fields.iter();
        let names = fields.map(|f| attribute_label(&f.key, lang).to_string());
        let title = section_label(&section.title, lang).to_string();
        (title, names.collect())
    }));
    list
}

fn template_icon(template: &Template<'_>) -> Icon {
    match template {
        Template::BuiltIn(t) if t.sections.is_empty() => Icon::Blank,
        _ => keepass_icon(template.icon_id()),
    }
}
