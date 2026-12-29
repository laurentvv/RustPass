//! Headings, menus and renaming shared by everything that edits the sections of a [`Layout`].

use crate::i18n::{Language, Texts, fill};
use crate::layout::{Field, Layout, LineKind, Section, move_item};
use crate::template::{attribute_label, section_label};
use crate::ui::themes::VaultPalette;
use crate::ui::vectors::Icon;
use crate::ui::widgets::{
    accent_button, focus_selected, icon_button, menu_item, menu_spacing, semibold_text, submenu,
};
use eframe::egui::{self, Align, FontId, RichText, vec2};

/// Something that can be renamed in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Title above the standard fields.
    Credentials,
    Section(usize),
    Field(String),
}

/// What the user asked for in a menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    StartRename(Target),
    /// The name typed for the current target is complete.
    FinishRename,
    AddSection,
    /// `true` moves the section down.
    MoveSection(usize, bool),
    RemoveSection(usize),
    AddField(Option<usize>, LineKind),
    MoveField(String, bool),
    /// Moves the field to a section, or out of all of them.
    MoveFieldTo(String, Option<usize>),
    DeleteField(String),
}

/// What a [`Change`] means for the values of the fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldEffect {
    None,
    Added(Field),
    Renamed { old: String, new: String },
    Deleted(String),
}

/// Names that a custom field cannot take, whatever their case.
const RESERVED: [&str; 7] = [
    "title", "username", "user", "password", "url", "notes", "otp",
];

/// Whether `name` belongs to a standard field, so that no custom field may take it.
#[must_use]
pub fn is_reserved(name: &str) -> bool {
    RESERVED.contains(&name.to_lowercase().as_str())
        || name.starts_with(crate::model::ADDITIONAL_URL_PREFIX)
}

/// Every kind of field with its name.
#[must_use]
pub const fn kinds(t: &'static Texts) -> [(LineKind, &'static str); 5] {
    [
        (LineKind::Text, t.lay_kind_text),
        (LineKind::Secret, t.lay_kind_secret),
        (LineKind::Website, t.lay_kind_website),
        (LineKind::Multiline, t.lay_kind_multiline),
        (LineKind::SecretMultiline, t.lay_kind_secret_multiline),
    ]
}

/// Keep the confirmation action inside the title field.
pub(super) fn section_input(
    ui: &mut egui::Ui,
    field: egui::TextEdit<'_>,
    palette: &VaultPalette,
    t: &'static Texts,
) -> (egui::Response, bool) {
    egui::Frame::new()
        .fill(palette.bg_canvas)
        .stroke((1., palette.border))
        .corner_radius(7.)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let response = ui.add(
                    field
                        .frame(egui::Frame::NONE)
                        .min_size(vec2(0., 30.))
                        .align(egui::Align2::LEFT_CENTER),
                );
                let apply = icon_button(ui, Icon::Check, palette, t.dbs_apply);
                let done = response.lost_focus() || apply.clicked();
                (response, done)
            })
            .inner
        })
        .inner
}

struct Rename {
    target: Target,
    text: String,
    focus: bool,
}

/// Renaming in progress; the layout itself belongs to the caller.
#[derive(Default)]
pub struct LayoutEditor {
    rename: Option<Rename>,
    /// Edits a template: fields have no value, and none stays outside of a section.
    template: bool,
}

impl LayoutEditor {
    #[must_use]
    pub fn for_template() -> Self {
        Self {
            rename: None,
            template: true,
        }
    }

    #[must_use]
    pub const fn is_renaming(&self) -> bool {
        self.rename.is_some()
    }

    /// Title of a section, or of the standard fields, with its menu.
    pub fn heading(
        &mut self,
        ui: &mut egui::Ui,
        layout: &Layout,
        target: &Target,
        editable: bool,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> Option<Change> {
        let stored = match target {
            Target::Section(index) => layout.sections[*index].title.as_str(),
            _ => layout.credentials.as_deref().unwrap_or_default(),
        };
        let title = section_label(stored, t.lang);
        let mut change = None;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.set_min_height(30.0);
            let editing = self.renaming(target);
            if let Some(rename) = self.rename.as_mut().filter(|_| editing) {
                let width = (ui.available_width() - 115.).clamp(70., 320.);
                let field = egui::TextEdit::singleline(&mut rename.text).desired_width(width);
                let (response, done) = section_input(ui, field, palette, t);
                if std::mem::take(&mut rename.focus) {
                    focus_selected(ui, &response, &rename.text);
                    response.scroll_to_me(None);
                }
                change = done.then_some(Change::FinishRename);
            } else {
                ui.allocate_ui_with_layout(
                    vec2((ui.available_width() - 220.).clamp(48., 320.), 30.),
                    egui::Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                semibold_text(title, 14.5).color(palette.text_primary),
                            )
                            .truncate(),
                        );
                    },
                );
            }
            if !editable {
                return;
            }
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if !self.template
                    && let Target::Section(index) = *target
                {
                    let tip = if layout.sections[index].fields.is_empty() {
                        t.lay_delete_section
                    } else {
                        t.lay_remove_section
                    };
                    if icon_button(ui, Icon::Trash, palette, tip).clicked() {
                        change = Some(Change::RemoveSection(index));
                    }
                }
                if editing {
                    return;
                }
                let tip = fill(t.lay_section_menu, &[&title]);
                let more = icon_button(ui, Icon::More, palette, &tip);
                egui::Popup::menu(&more).show(|ui| {
                    menu_spacing(ui);
                    let mut item =
                        |ui: &mut egui::Ui, on: bool, icon: Icon, label: &str, asked: Change| {
                            if menu_item(ui, on, icon, label) {
                                change = Some(asked);
                            }
                        };
                    let rename = Change::StartRename(target.clone());
                    item(ui, true, Icon::Edit, t.lay_rename, rename);
                    if let Target::Section(index) = *target {
                        let last = layout.sections.len() - 1;
                        let (up, down) = (index > 0, index < last);
                        item(
                            ui,
                            up,
                            Icon::ChevronUp,
                            t.lay_up,
                            Change::MoveSection(index, false),
                        );
                        item(
                            ui,
                            down,
                            Icon::ChevronDown,
                            t.lay_down,
                            Change::MoveSection(index, true),
                        );
                        ui.separator();
                        let remove = Change::RemoveSection(index);
                        let label = if self.template {
                            t.lay_delete_section
                        } else {
                            t.lay_remove_section
                        };
                        item(ui, true, Icon::Trash, label, remove);
                    }
                });
                if !self.template
                    && let Target::Section(index) = *target
                {
                    change = change.take().or(self.add_field(ui, index, palette, t));
                }
            });
        });
        change
    }

    /// Name of the field `key`, as wide as the label of a form row.
    pub fn field_name(
        &mut self,
        ui: &mut egui::Ui,
        key: &str,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> Option<Change> {
        let target = Target::Field(key.to_string());
        let size = vec2(150.0, 40.0);
        if self.renaming(&target) {
            let layout = egui::Layout::left_to_right(Align::Center);
            return ui
                .allocate_ui_with_layout(size, layout, |ui| {
                    ui.set_min_size(size);
                    self.rename_field(ui, 134.0)
                })
                .inner;
        }
        let label = attribute_label(key, t.lang);
        let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
        let text = RichText::new(label)
            .font(FontId::proportional(14.0))
            .color(palette.text_primary);
        let rect = rect.with_max_x(rect.right() - 8.0);
        let layout = egui::Layout::left_to_right(Align::Center);
        let mut inner = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(layout));
        inner.add(egui::Label::new(text).truncate().selectable(false));
        response
            .on_hover_text(label)
            .on_hover_cursor(egui::CursorIcon::Text)
            .clicked()
            .then_some(Change::StartRename(target))
    }

    /// Menu of the field `key`. Without `editable`, the field can only be deleted.
    pub fn field_menu(
        &self,
        ui: &mut egui::Ui,
        layout: &Layout,
        key: &str,
        editable: bool,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> Option<Change> {
        let mut change = None;
        let place = layout.find(key);
        let tip = fill(t.lay_field_menu, &[&attribute_label(key, t.lang)]);
        let more = icon_button(ui, Icon::More, palette, &tip);
        egui::Popup::menu(&more).show(|ui| {
            menu_spacing(ui);
            let mut item = |ui: &mut egui::Ui, on: bool, icon: Icon, label: &str, asked: Change| {
                if menu_item(ui, on, icon, label) {
                    change = Some(asked);
                }
            };
            let name = || key.to_string();
            let rename = Change::StartRename(Target::Field(name()));
            item(ui, true, Icon::Edit, t.lay_rename, rename);
            if let Some((section, index)) = place {
                let last = layout.sections[section].fields.len() - 1;
                item(
                    ui,
                    index > 0,
                    Icon::ChevronUp,
                    t.lay_up,
                    Change::MoveField(name(), false),
                );
                item(
                    ui,
                    index < last,
                    Icon::ChevronDown,
                    t.lay_down,
                    Change::MoveField(name(), true),
                );
            }
            if editable && (place.is_some() || !layout.sections.is_empty()) {
                submenu(ui, Icon::Layers, t.lay_move_to, |ui| {
                    for (index, section) in layout.sections.iter().enumerate() {
                        let elsewhere = place.is_none_or(|(current, _)| current != index);
                        let label = section_label(&section.title, t.lang);
                        let asked = Change::MoveFieldTo(name(), Some(index));
                        ui.push_id(index, |ui| item(ui, elsewhere, Icon::Folder, label, asked));
                    }
                    if !self.template {
                        ui.separator();
                        let asked = Change::MoveFieldTo(name(), None);
                        item(ui, place.is_some(), Icon::Minus, t.lay_no_section, asked);
                    }
                });
            }
            ui.separator();
            item(
                ui,
                true,
                Icon::Trash,
                t.lay_delete_field,
                Change::DeleteField(name()),
            );
        });
        change
    }

    /// Button adding a field of a chosen kind to the section `index`.
    pub fn add_field(
        &self,
        ui: &mut egui::Ui,
        index: usize,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> Option<Change> {
        let mut change = None;
        let add = accent_button(ui, Some(Icon::Plus), t.lay_add_field, palette);
        egui::Popup::menu(&add).show(|ui| {
            menu_spacing(ui);
            for (kind, label) in kinds(t) {
                let icon = match kind {
                    LineKind::Text => Icon::Tag,
                    LineKind::Secret => Icon::Key,
                    LineKind::Website => Icon::ExternalLink,
                    LineKind::Multiline => Icon::Note,
                    LineKind::SecretMultiline => Icon::Lock,
                };
                if menu_item(ui, true, icon, label) {
                    change = Some(Change::AddField(Some(index), kind));
                }
            }
        });
        change
    }

    /// Applies `change` to `layout` and tells what it means for the values.
    ///
    /// `taken` tells whether a field name is already used outside the layout.
    ///
    /// # Errors
    /// The message to show when a new name cannot be used; the old one is kept.
    pub fn apply(
        &mut self,
        layout: &mut Layout,
        change: Change,
        taken: impl Fn(&str) -> bool,
        t: &'static Texts,
    ) -> Result<FieldEffect, String> {
        match change {
            Change::StartRename(target) => self.start_rename(layout, target, t.lang),
            Change::FinishRename => return self.finish_rename(layout, taken, t),
            Change::AddSection => {
                layout.sections.push(Section {
                    title: t.lay_new_section.to_string(),
                    fields: Vec::new(),
                });
                let target = Target::Section(layout.sections.len() - 1);
                self.start_rename(layout, target, t.lang);
            }
            Change::MoveSection(index, down) => move_item(&mut layout.sections, index, down),
            Change::RemoveSection(index) => {
                layout.sections.remove(index);
            }
            Change::AddField(index, kind) => {
                let used = |name: &str| taken(name) || layout.fields().any(|f| f.key == name);
                let mut key = t.lay_new_field.to_string();
                let mut number = 1;
                while used(&key) {
                    number += 1;
                    key = format!("{} {number}", t.lay_new_field);
                }
                let field = Field { key, kind };
                if let Some(index) = index {
                    layout.sections[index].fields.push(field.clone());
                }
                self.start_rename(layout, Target::Field(field.key.clone()), t.lang);
                return Ok(FieldEffect::Added(field));
            }
            Change::MoveField(key, down) => {
                if let Some((section, index)) = layout.find(&key) {
                    move_item(&mut layout.sections[section].fields, index, down);
                }
            }
            Change::MoveFieldTo(key, section) => {
                let field = layout.remove_field(&key).unwrap_or(Field {
                    key,
                    kind: LineKind::Text,
                });
                if let Some(section) = section {
                    layout.sections[section].fields.push(field);
                }
            }
            Change::DeleteField(key) => {
                layout.remove_field(&key);
                return Ok(FieldEffect::Deleted(key));
            }
        }
        Ok(FieldEffect::None)
    }

    fn renaming(&self, target: &Target) -> bool {
        self.rename.as_ref().is_some_and(|r| r.target == *target)
    }

    /// Text box of the current target; `Enter` or leaving it validates the name.
    fn rename_field(&mut self, ui: &mut egui::Ui, width: f32) -> Option<Change> {
        let rename = self.rename.as_mut()?;
        let field = egui::TextEdit::singleline(&mut rename.text).desired_width(width);
        let response = ui.add(field);
        if std::mem::take(&mut rename.focus) {
            focus_selected(ui, &response, &rename.text);
            response.scroll_to_me(None);
        }
        response.lost_focus().then_some(Change::FinishRename)
    }

    fn start_rename(&mut self, layout: &Layout, target: Target, lang: Language) {
        let text = match &target {
            Target::Credentials => {
                section_label(layout.credentials.as_deref().unwrap_or_default(), lang)
            }
            Target::Section(index) => section_label(&layout.sections[*index].title, lang),
            Target::Field(key) => attribute_label(key, lang),
        }
        .to_string();
        self.rename = Some(Rename {
            target,
            text,
            focus: true,
        });
    }

    fn finish_rename(
        &mut self,
        layout: &mut Layout,
        taken: impl Fn(&str) -> bool,
        t: &'static Texts,
    ) -> Result<FieldEffect, String> {
        let Some(Rename { target, text, .. }) = self.rename.take() else {
            return Ok(FieldEffect::None);
        };
        let new = text.trim();
        if new.is_empty() {
            return Ok(FieldEffect::None);
        }
        match target {
            // Left as it was, a built-in title keeps following the interface language.
            Target::Credentials => {
                let title = layout.credentials.get_or_insert_default();
                if section_label(title, t.lang) != new {
                    *title = new.to_string();
                }
            }
            Target::Section(index) => {
                if let Some(section) = layout.sections.get_mut(index)
                    && section_label(&section.title, t.lang) != new
                {
                    section.title = new.to_string();
                }
            }
            Target::Field(old) => {
                if attribute_label(&old, t.lang) == new || old == new {
                    return Ok(FieldEffect::None);
                }
                let same = |name: &str| name.to_lowercase() == new.to_lowercase();
                let other = |name: &str| name != old && same(name);
                let used = layout.fields().any(|f| other(&f.key));
                // A change of case only does not collide with the field itself.
                if is_reserved(new) || used || (!same(&old) && taken(new)) {
                    return Err(fill(t.lay_name_taken, &[&new]));
                }
                layout.rename_field(&old, new);
                return Ok(FieldEffect::Renamed {
                    old,
                    new: new.to_string(),
                });
            }
        }
        Ok(FieldEffect::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::texts;

    #[test]
    fn editing_section_title_centers_the_text_in_the_input() {
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::apply_theme(&ctx, crate::settings::ThemeChoice::RelayDark);
        let mut name = "Hardware".to_owned();
        let mut center = 0.;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let (response, _) = section_input(
                ui,
                egui::TextEdit::singleline(&mut name),
                &palette,
                texts(Language::English),
            );
            center = response.rect.center().y;
        });
        output.textures_delta.clear();
        let text = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(text) if text.galley.text() == name => {
                    Some(text.pos.y + text.galley.size().y / 2.)
                }
                _ => None,
            })
            .expect("title");
        assert!((text - center).abs() <= 1., "expected {center}, got {text}");
    }

    #[test]
    fn saved_section_title_starts_at_the_left_edge() {
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::apply_theme(&ctx, crate::settings::ThemeChoice::RelayDark);
        let mut layout = Layout::default();
        layout.sections.push(Section {
            title: "Hardware".into(),
            fields: vec![],
        });
        let mut editor = LayoutEditor::default();
        for width in [420., 660.] {
            let mut left = 0.;
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_width(width);
                left = ui.cursor().left();
                editor.heading(
                    ui,
                    &layout,
                    &Target::Section(0),
                    true,
                    &palette,
                    texts(Language::English),
                );
            });
            output.textures_delta.clear();
            let x = output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(text) if text.galley.text() == "Hardware" => Some(text.pos.x),
                    _ => None,
                })
                .expect("section title");
            assert!((x - left).abs() < 1., "expected {left}, got {x}");
        }
    }

    fn rename(layout: &mut Layout, target: Target, name: &str) -> Result<FieldEffect, String> {
        let t = texts(Language::French);
        let mut editor = LayoutEditor::default();
        let start = Change::StartRename(target);
        editor.apply(layout, start, |_| false, t).expect("start");
        editor.rename.as_mut().expect("renaming").text = name.to_string();
        let taken = |name: &str| name.eq_ignore_ascii_case("outside");
        editor.apply(layout, Change::FinishRename, taken, t)
    }

    fn sample() -> Layout {
        let field = |key: &str| Field {
            key: key.into(),
            kind: LineKind::Text,
        };
        let section = |title: &str, keys: &[&str]| Section {
            title: title.into(),
            fields: keys.iter().map(|k| field(k)).collect(),
        };
        Layout {
            sections: vec![
                section("RAID controller", &["RAID username", "Port"]),
                section("SSH access", &["SSH host"]),
            ],
            ..Layout::default()
        }
    }

    #[test]
    fn names_that_are_used_or_reserved_are_refused() {
        for name in ["ssh HOST", "Outside", "Password", "notes", "KP2A_URL_4"] {
            let mut layout = sample();
            let result = rename(&mut layout, Target::Field("Port".into()), name);
            assert!(result.is_err(), "{name}");
            assert_eq!(layout, sample(), "{name}");
        }
        // Changing the case of a name is allowed.
        let mut layout = sample();
        let effect = rename(&mut layout, Target::Field("Port".into()), "PORT");
        let (old, new) = ("Port".to_string(), "PORT".to_string());
        assert_eq!(effect, Ok(FieldEffect::Renamed { old, new }));
        assert_eq!(layout.find("PORT"), Some((0, 1)));
    }

    #[test]
    fn leaving_a_translated_name_unchanged_keeps_the_stored_one() {
        let mut layout = sample();
        let shown = section_label("RAID controller", Language::French).to_string();
        assert_ne!(shown, "RAID controller");
        rename(&mut layout, Target::Section(0), &shown).expect("same title");
        let shown = attribute_label("RAID username", Language::French).to_string();
        let effect = rename(&mut layout, Target::Field("RAID username".into()), &shown);
        assert_eq!(effect, Ok(FieldEffect::None));
        assert_eq!(layout, sample());
        rename(&mut layout, Target::Section(0), "  Baie  ").expect("new title");
        assert_eq!(layout.sections[0].title, "Baie");
    }

    #[test]
    fn fields_and_sections_move_without_losing_any() {
        let t = texts(Language::English);
        let mut editor = LayoutEditor::default();
        let mut layout = sample();
        for change in [
            Change::MoveField("RAID username".into(), true),
            Change::MoveField("RAID username".into(), true),
            Change::MoveFieldTo("Port".into(), Some(1)),
            Change::MoveSection(1, false),
            Change::MoveSection(0, false),
        ] {
            let effect = editor.apply(&mut layout, change, |_| false, t);
            assert_eq!(effect, Ok(FieldEffect::None));
        }
        let keys: Vec<&str> = layout.fields().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["SSH host", "Port", "RAID username"]);
        assert_eq!(layout.sections[0].title, "SSH access");
    }
}
