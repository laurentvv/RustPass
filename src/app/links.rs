//! Linked entries: the lists in the detail pane, the dialog that adds one, and the way back.

use super::vault_view::{entry_icon, show_in_list};
use super::{RustPassApp, SidebarFilter, VaultSession};
use crate::i18n::{Texts, fill, texts};
use crate::links;
use crate::model::{Database, Entry, KdbxVersion};
use crate::ui::themes::VaultPalette;
use crate::ui::vectors::{Icon, draw_icon};
use crate::ui::widgets::{
    EntryRow, accent_button, card, card_divider, dialog_buttons, entry_row, field_label, field_row,
    icon_button, input_field, modal_dialog, primary_button, section_header, semibold_text,
};
use eframe::egui::{self, Key, Modifiers, RichText, Sense, vec2};
use uuid::Uuid;

/// Most places kept to go back to.
const MAX_BACK: usize = 50;
/// Most entries listed at once by the dialog.
const MAX_FOUND: usize = 100;
const ROW_HEIGHT: f32 = 52.0;

pub(super) enum LinkAction {
    /// Choose an entry to link to.
    Pick,
    Add(Uuid),
    Remove(Uuid),
    Open(Uuid),
    Back,
}

/// Where the list of entries scrolls to on the next frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum ListScroll {
    Offset(f32),
    Selection,
}

/// What was on screen before a link was followed.
struct Place {
    filter: SidebarFilter,
    query: String,
    entry: Uuid,
    scroll: f32,
    /// Entry the link opened: the way back is offered from there only.
    target: Uuid,
}

struct Picker {
    query: String,
    index: usize,
}

/// Part of a vault tab that follows links. It never changes the vault.
#[derive(Default)]
pub(super) struct LinkState {
    back: Vec<Place>,
    picker: Option<Picker>,
    /// Current position of the list of entries.
    pub(super) scroll: f32,
    pub(super) scroll_to: Option<ListScroll>,
}

impl LinkState {
    pub(super) const fn picking(&self) -> bool {
        self.picker.is_some()
    }
}

/// Entry to go back to from the selected one.
pub(super) fn way_back(sess: &VaultSession) -> Option<Uuid> {
    let place = sess.links.back.last()?;
    (sess.selected_entry == Some(place.target)).then_some(place.entry)
}

/// Whether `version` has a place for the links of an entry.
pub(super) fn supported(version: KdbxVersion) -> bool {
    version != KdbxVersion::V3_1
}

/// Folder of an entry, for lists.
fn folder(db: &Database, id: Uuid) -> String {
    let path = db.root.entry_group_path(id).unwrap_or_default();
    if path.is_empty() {
        return db.root.name.clone();
    }
    let names: Vec<&str> = path.iter().map(|(_, name)| name.as_str()).collect();
    names.join(" / ")
}

/// Lists of the entries linked to and from `entry`. Draws nothing when there are none.
pub(super) fn show(
    ui: &mut egui::Ui,
    db: &Database,
    entry: &Entry,
    palette: &VaultPalette,
    t: &'static Texts,
) -> Option<LinkAction> {
    let outgoing = links::of(entry);
    let incoming = links::incoming(db, entry.uuid);
    let mut action = None;
    if outgoing != Ok(Vec::new()) {
        ui.add_space(12.0);
        if section_header(ui, "links", t.lnk_title, true, palette) {
            ui.add_space(4.0);
            match &outgoing {
                Ok(ids) => {
                    card(ui, palette, |ui| {
                        for (i, id) in ids.iter().enumerate() {
                            if i > 0 {
                                card_divider(ui, palette);
                            }
                            action = action.take().or(row(ui, db, *id, true, palette, t));
                        }
                    });
                    if supported(db.version)
                        && accent_button(ui, Some(Icon::Plus), t.lnk_add, palette).clicked()
                    {
                        action = Some(LinkAction::Pick);
                    }
                }
                Err(_) => {
                    let note = RichText::new(t.lnk_unreadable).color(palette.text_muted);
                    ui.add(egui::Label::new(note).wrap());
                }
            }
        }
    }
    if !incoming.is_empty() {
        ui.add_space(12.0);
        if section_header(ui, "links_incoming", t.lnk_incoming, true, palette) {
            ui.add_space(4.0);
            card(ui, palette, |ui| {
                for (i, source) in incoming.iter().enumerate() {
                    if i > 0 {
                        card_divider(ui, palette);
                    }
                    action = action
                        .take()
                        .or(row(ui, db, source.uuid, false, palette, t));
                }
            });
        }
    }
    action
}

/// One linked entry; `removable` when the link belongs to the entry on screen.
fn row(
    ui: &mut egui::Ui,
    db: &Database,
    id: Uuid,
    removable: bool,
    palette: &VaultPalette,
    t: &'static Texts,
) -> Option<LinkAction> {
    let (mut open, mut remove) = (false, false);
    let target = db.root.find_entry_by_uuid(id);
    let place = match target {
        None => t.lnk_missing_hint.to_string(),
        Some(_) if db.is_in_recycle_bin(id) => t.lnk_trashed.to_string(),
        Some(_) => folder(db, id),
    };
    ui.push_id((id, removable), |ui| {
        field_row(
            ui,
            usize::from(removable),
            |ui| field_label(ui, &place, palette),
            |ui| match target {
                Some(entry) => {
                    let title = RichText::new(&entry.title).color(palette.accent);
                    open = ui.link(title).on_hover_text(t.lnk_open).clicked();
                }
                None => {
                    ui.label(RichText::new(t.lnk_missing).color(palette.warning));
                }
            },
            |ui| {
                if removable {
                    remove = icon_button(ui, Icon::Close, palette, t.lnk_remove).clicked();
                }
            },
        );
    });
    if remove {
        return Some(LinkAction::Remove(id));
    }
    open.then_some(LinkAction::Open(id))
}

/// Entries whose title, account or folder contain every word of `query`.
fn find<'a>(db: &'a Database, source: &Entry, query: &str) -> Vec<(String, &'a Entry)> {
    let linked = links::of(source).unwrap_or_default();
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut found: Vec<(String, &Entry)> = db.all_entries(false);
    found.retain(|(group, e)| {
        let text = format!("{}\n{}\n{group}", e.title, e.username).to_lowercase();
        e.uuid != source.uuid
            && !linked.contains(&e.uuid)
            && words.iter().all(|word| text.contains(word.as_str()))
    });
    found.sort_by_cached_key(|(_, e)| e.title.to_lowercase());
    found
}

impl RustPassApp {
    /// Dialog that searches the entry to link to; returns nothing while it stays open.
    pub(super) fn render_link_picker(&mut self, ctx: &egui::Context) {
        let (palette, t) = (self.palette, texts(self.settings.language));
        let Some(sess) = self.sessions.get_mut(self.active_tab) else {
            return;
        };
        let source = sess
            .db
            .as_ref()
            .zip(sess.selected_entry)
            .and_then(|(db, id)| Some((db, db.root.find_entry_by_uuid(id)?)));
        let (Some(picker), Some((db, source))) = (sess.links.picker.as_mut(), source) else {
            return;
        };
        let mut confirmed = ctx.input_mut(|i| {
            if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                picker.index += 1;
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                picker.index = picker.index.saturating_sub(1);
            }
            i.consume_key(Modifiers::NONE, Key::Enter)
        });
        let title = fill(t.lnk_dialog_title, &[&source.title]);
        let mut chosen = None;
        let (cancel, dismissed) = modal_dialog(ctx, "link_picker", &title, 700.0, &palette, |ui| {
            let (field, _) =
                input_field(ui, &mut picker.query, false, t.lnk_search, None, &palette);
            // The arrows belong to the list, so the keyboard stays in the search field.
            // Guard with `has_focus()` so we don't interrupt active IME composition each frame.
            if !field.has_focus() {
                field.request_focus();
            }
            if field.changed() {
                picker.index = 0;
            }
            ui.add_space(8.0);
            let found = find(db, source, &picker.query);
            picker.index = picker.index.min(found.len().saturating_sub(1));
            let height = (ctx.content_rect().height() - 290.0).clamp(120.0, 330.0);
            ui.horizontal_top(|ui| {
                let column = egui::Layout::top_down(egui::Align::Min);
                ui.allocate_ui_with_layout(vec2(300.0, height), column, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("link_results")
                        .min_scrolled_height(height)
                        .max_height(height)
                        .show(ui, |ui| {
                            ui.set_min_size(vec2(290.0, height));
                            ui.spacing_mut().item_spacing.y = 0.0;
                            for (i, (group, entry)) in found.iter().take(MAX_FOUND).enumerate() {
                                let selected = i == picker.index;
                                let folder = group.rsplit('/').next().unwrap_or(group);
                                let subtitle = match entry.username.as_str() {
                                    "" => folder.to_string(),
                                    account => format!("{folder} · {account}"),
                                };
                                let line = EntryRow {
                                    icon: entry_icon(entry),
                                    title: &entry.title,
                                    subtitle: &subtitle,
                                    selected,
                                    warning: None,
                                };
                                let row = ui.push_id(entry.uuid, |ui| {
                                    entry_row(ui, &line, ROW_HEIGHT, &palette)
                                });
                                let row = row.inner;
                                if row.clicked() {
                                    confirmed |= row.double_clicked() && selected;
                                    picker.index = i;
                                }
                                if selected && ui.input(|i| !i.events.is_empty()) {
                                    row.scroll_to_me(None);
                                }
                            }
                            if found.is_empty() {
                                ui.label(RichText::new(t.lnk_none).color(palette.text_muted));
                            }
                        });
                });
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    card(ui, &palette, |ui| {
                        ui.set_min_height(height - 20.0);
                        if let Some((_, entry)) = found.get(picker.index) {
                            preview(ui, db, entry, &palette, t);
                        }
                    });
                });
            });
            ui.add_space(12.0);
            let button = primary_button(t.lnk_confirm, &palette);
            let (ok, cancel) = dialog_buttons(ui, button, !found.is_empty(), &palette, t);
            if ok || confirmed {
                chosen = found.get(picker.index).map(|(_, e)| e.uuid);
            }
            cancel
        });
        if chosen.is_some() || cancel || dismissed {
            sess.links.picker = None;
        }
        if let Some(id) = chosen {
            self.apply_link_action(LinkAction::Add(id));
        }
    }

    pub(super) fn apply_link_action(&mut self, action: LinkAction) {
        let t = texts(self.settings.language);
        let reveal = !self.settings.mask_passwords_by_default;
        let Some(sess) = self.sessions.get_mut(self.active_tab) else {
            return;
        };
        let (Some(selected), Some(db)) = (sess.selected_entry, sess.db.as_mut()) else {
            return;
        };
        match action {
            LinkAction::Pick => {
                let entry = db.root.find_entry_by_uuid(selected);
                if !supported(db.version) {
                    self.status_message = t.lnk_kdbx3.to_string();
                } else if entry.is_some_and(|e| links::of(e).is_err()) {
                    self.status_message = t.lnk_unreadable.to_string();
                } else if entry.is_some() {
                    sess.links.picker = Some(Picker {
                        query: String::new(),
                        index: 0,
                    });
                }
            }
            LinkAction::Add(id) => {
                if change_links(db, selected, |links| links.push(id)) {
                    self.links_changed(t.st_linked);
                }
            }
            LinkAction::Remove(id) => {
                if change_links(db, selected, |links| links.retain(|l| *l != id)) {
                    self.links_changed(t.st_unlinked);
                }
            }
            LinkAction::Open(id) => {
                if db.root.find_entry_by_uuid(id).is_none() {
                    return;
                }
                let trash = db.meta.recycle_bin_uuid;
                let trashed = db.is_in_recycle_bin(id);
                if way_back(sess).is_none() {
                    sess.links.back.clear();
                }
                sess.links.back.push(Place {
                    filter: sess.sidebar_filter.clone(),
                    query: sess.search_query.clone(),
                    entry: selected,
                    scroll: sess.links.scroll,
                    target: id,
                });
                if sess.links.back.len() > MAX_BACK {
                    sess.links.back.remove(0);
                }
                if trashed {
                    sess.sidebar_filter = SidebarFilter::Group(trash);
                    sess.search_query.clear();
                }
                show_in_list(sess, id);
                sess.select_entry(Some(id), reveal);
                sess.links.scroll_to = Some(ListScroll::Selection);
            }
            LinkAction::Back => {
                if way_back(sess).is_none() {
                    return;
                }
                let Some(place) = sess.links.back.pop() else {
                    return;
                };
                sess.sidebar_filter = place.filter;
                sess.search_query = place.query;
                sess.select_entry(Some(place.entry), reveal);
                sess.links.scroll_to = Some(ListScroll::Offset(place.scroll));
            }
        }
    }

    fn links_changed(&mut self, message: &str) {
        self.status_message = message.to_string();
        if let Some(sess) = self.sessions.get_mut(self.active_tab) {
            sess.mark_dirty();
            if self.settings.auto_save_on_change && sess.path.is_some() {
                self.save_active_vault(false);
            }
        }
    }
}

/// Changes the links of the entry `id`, keeping its previous state in its history.
fn change_links(db: &mut Database, id: Uuid, change: impl FnOnce(&mut Vec<Uuid>)) -> bool {
    let history_max = db.meta.history_max_items;
    let Some(entry) = db.root.find_entry_by_uuid_mut(id) else {
        return false;
    };
    let Ok(before) = links::of(entry) else {
        return false;
    };
    let mut after = before.clone();
    change(&mut after);
    if after == before {
        return false;
    }
    entry.push_history_snapshot(history_max);
    links::store(entry, &after);
    entry.times.touch_modified();
    true
}

/// What tells two entries apart, without any secret.
fn preview(
    ui: &mut egui::Ui,
    db: &Database,
    entry: &Entry,
    palette: &VaultPalette,
    t: &'static Texts,
) {
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        draw_icon(ui, entry_icon(entry), 22.0, palette.accent);
        ui.add_space(4.0);
        let title = semibold_text(&entry.title, 17.0).color(palette.text_primary);
        ui.add(egui::Label::new(title).truncate());
    });
    let tags = entry.tags.join(", ");
    for (label, value) in [
        (t.lnk_folder, folder(db, entry.uuid)),
        (t.lbl_username, entry.username.clone()),
        (t.ins_url, entry.url.clone()),
        (t.lbl_tags, tags),
    ] {
        if !value.is_empty() {
            ui.add_space(8.0);
            field_label(ui, label, palette);
            ui.add(egui::Label::new(value).truncate().sense(Sense::hover()));
        }
    }
}
