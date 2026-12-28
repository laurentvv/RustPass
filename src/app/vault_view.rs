//! Unlocked vault layout: navigation sidebar, two-line entry list and entry detail pane.

use super::entry_move::Drag;
use super::links::{self, LinkAction, ListScroll};
use super::{RustPassApp, SidebarFilter, SortColumn, VaultDbAction, VaultSession};
use crate::generator::{StrengthLevel, estimate_password};
use crate::i18n::{Language, Texts, fill, texts};
use crate::layout::Layout as EntryLayout;
use crate::model::{Attachment, CustomAttribute, Database, Entry, Group};
use crate::reference::profile::Usage;
use crate::reference::{
    FieldSelector, Reference, StandardField, custom_key_is_addressable, suggest_env_name,
};
use crate::search::{SearchContext, SearchQuery};
use crate::settings::UiDensity;
use crate::template::{attribute_label, section_label, standard_field_label};
use crate::totp::TotpConfig;
use crate::ui::markdown::{is_safe_http_url, render_markdown_preview};
use crate::ui::modals::build_qr_texture;
use crate::ui::palette::PaletteAction;
use crate::ui::themes::{VaultPalette, mix, strength_color};
use crate::ui::vectors::{Icon, draw_icon, keepass_icon};
use crate::ui::widgets::{
    DialogResult, EntryRow, TreeRow, accent_button, card, card_divider, confirm_dialog,
    countdown_ring, dialog_buttons, entry_row, field_label, field_row, icon_button,
    icon_button_colored, modal_dialog, nav_row, paint_gradient, primary_button, section_header,
    semibold_text, tree_row,
};
use crate::ui::widgets::{menu_item, menu_spacing, submenu};
use eframe::egui::{self, Align, Layout, RichText, Sense, UiBuilder, vec2};
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;
use uuid::Uuid;

/// Work requested from inside a panel closure, applied once the session borrow is released.
#[derive(Default)]
struct Deferred {
    db: Option<VaultDbAction>,
    action: Option<PaletteAction>,
    copy: Option<(&'static str, String)>,
    status: Option<String>,
    /// Website to open in the browser.
    open_url: Option<String>,
    /// `rp://` reference to copy. It names a field and never contains its value.
    reference: Option<String>,
    link: Option<LinkAction>,
}

/// Query behind the "weak or reused" filter and the warning shown on list rows.
fn weak_query() -> &'static SearchQuery {
    static QUERY: OnceLock<SearchQuery> = OnceLock::new();
    QUERY.get_or_init(|| SearchQuery::parse("is:weak"))
}

fn reused_query() -> &'static SearchQuery {
    static QUERY: OnceLock<SearchQuery> = OnceLock::new();
    QUERY.get_or_init(|| SearchQuery::parse("is:reused"))
}

fn has_totp(entry: &Entry) -> bool {
    entry.otp.as_ref().is_some_and(|o| !o.is_empty()) || entry.get_attribute("TOTP Seed").is_some()
}

/// Largest share of the remaining width the sidebar, then the entry list, may take. What is left
/// keeps the detail pane readable in a small window or with large text.
const SIDEBAR_SHARE: f32 = 0.36;
const LIST_SHARE: f32 = 0.48;

fn column_max(ui: &egui::Ui, share: f32, min: f32, max: f32) -> f32 {
    (ui.available_width() * share).clamp(min, max)
}

/// Maps the standard `KeePass` icon number of an entry to the closest vector icon.
pub(super) fn entry_icon(entry: &Entry) -> Icon {
    match keepass_icon(entry.icon_id) {
        Icon::Key if entry.password.is_empty() && !entry.notes.trim().is_empty() => Icon::Note,
        icon => icon,
    }
}

impl RustPassApp {
    pub(super) fn render_unlocked_vault(&mut self, root_ui: &mut egui::Ui, ctx: &egui::Context) {
        self.render_external_change_banner(root_ui);
        let palette = self.palette;
        let mut deferred = Deferred::default();

        if self.active_session().is_some_and(|s| !s.sidebar_collapsed) {
            egui::Panel::left("rustpass_sidebar")
                .resizable(true)
                .default_size(262.0)
                .size_range(200.0..=column_max(root_ui, SIDEBAR_SHARE, 200.0, 420.0))
                .show_separator_line(false)
                .frame(egui::Frame::NONE)
                .show(root_ui, |ui| {
                    paint_panel(ui, &palette);
                    self.render_sidebar(ui, &mut deferred);
                });
        }

        egui::Panel::left("rustpass_entry_list")
            .resizable(true)
            .default_size(316.0)
            .size_range(200.0..=column_max(root_ui, LIST_SHARE, 200.0, 560.0))
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(palette.bg_canvas)
                    .inner_margin(egui::Margin::symmetric(10, 0)),
            )
            .show(root_ui, |ui| self.render_entry_list(ui, &mut deferred));

        egui::CentralPanel::no_frame().show(root_ui, |ui| {
            paint_panel(ui, &palette);
            let mut area = egui::ScrollArea::vertical()
                .id_salt("entry_detail")
                .auto_shrink([false, false]);
            // Another entry opens at its title, wherever the previous one was scrolled to.
            let shown = self.active_session().and_then(|s| s.selected_entry);
            let last = egui::Id::unique("entry_detail_shown");
            if ui.data(|d| d.get_temp::<Option<uuid::Uuid>>(last)) != Some(shown) {
                ui.data_mut(|d| d.insert_temp(last, shown));
                area = area.vertical_scroll_offset(0.0);
            }
            area.show(ui, |ui| {
                egui::Frame::NONE
                    .inner_margin(egui::Margin {
                        left: 30,
                        right: 26,
                        top: 20,
                        bottom: 28,
                    })
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(820.0));
                        self.render_detail(ui, ctx, &mut deferred);
                    });
            });
        });

        self.render_group_dialogs(ctx, &mut deferred);
        self.render_link_picker(ctx);
        self.render_project_view(ctx);
        if let Some(action) = self
            .active_session_mut()
            .and_then(|s| s.finish_drag(ctx, &palette))
        {
            self.move_item(action, false);
            ctx.request_repaint();
        }
        self.apply_deferred(deferred);
    }

    fn apply_deferred(&mut self, deferred: Deferred) {
        if let Some((label, secret)) = deferred.copy {
            self.copy_with_auto_clear(label, &secret);
        }
        if let Some(reference) = deferred.reference {
            // Not a secret: no timed clearing, and the message must say so.
            let message = texts(self.settings.language).ins_ref_copied;
            self.copy_plain(message, &reference);
        }
        if let Some(message) = deferred.status {
            self.status_message = message;
        }
        if let Some(url) = deferred.open_url {
            self.open_website(&url);
        }
        if let Some(action) = deferred.link {
            self.apply_link_action(action);
        }
        if let Some(action) = deferred.db {
            self.apply_db_action(action);
        }
        if let Some(action) = deferred.action {
            self.trigger_action(action);
        }
    }

    fn apply_db_action(&mut self, action: VaultDbAction) {
        let t = texts(self.settings.language);
        let Some(sess) = self.active_session_mut() else {
            return;
        };
        let Some(ref mut db) = sess.db else {
            return;
        };
        let outcome = match action {
            VaultDbAction::RestoreEntry(id) => db
                .restore_entry_from_recycle_bin(id)
                .map(|()| t.st_restored.to_string()),
            VaultDbAction::TrashEntry(id) => db.delete_entry_by_uuid(id, false).map(|()| {
                sess.select_entry(None, false);
                t.st_trashed.to_string()
            }),
            VaultDbAction::DeleteEntryPermanent(id) => {
                db.delete_entry_by_uuid(id, true).map(|()| {
                    if sess.selected_entry == Some(id) {
                        sess.select_entry(None, false);
                    }
                    t.st_deleted.to_string()
                })
            }
            VaultDbAction::RestoreAllTrash => {
                let bin_id = db.meta.recycle_bin_uuid;
                let ids: Vec<Uuid> = db
                    .root
                    .find_group_by_uuid(bin_id)
                    .map_or_else(Vec::new, |b| b.entries.iter().map(|e| e.uuid).collect());
                let mut restored = 0usize;
                let mut first_err = None;
                for id in ids {
                    match db.restore_entry_from_recycle_bin(id) {
                        Ok(()) => restored += 1,
                        Err(e) => {
                            first_err.get_or_insert(e);
                        }
                    }
                }
                match first_err {
                    Some(e) => Err(e),
                    None => Ok(fill(t.st_restored_all.select(restored), &[&restored])),
                }
            }
            VaultDbAction::EmptyTrash => db
                .empty_recycle_bin()
                .map(|n| fill(t.st_trash_emptied.select(n), &[&n])),
            VaultDbAction::RenameGroup(id, name) => db
                .rename_group_by_uuid(id, &name)
                .map(|()| t.st_group_renamed.to_string()),
            VaultDbAction::DeleteGroup(id) => db.remove_group_by_uuid(id).map(|()| {
                sess.sidebar_filter = SidebarFilter::AllEntries;
                t.st_group_deleted.to_string()
            }),
        };
        match outcome {
            Ok(message) => {
                sess.mark_dirty();
                self.status_message = message;
            }
            Err(e) => self.status_message = fill(t.st_action_failed, &[&e]),
        }
    }

    // ---------------------------------------------------------------- sidebar

    fn render_sidebar(&mut self, ui: &mut egui::Ui, deferred: &mut Deferred) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let margin = egui::Margin::symmetric(12, 0);

        egui::Panel::bottom("rustpass_sidebar_footer")
            .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(12, 8)))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                for (icon, label, action) in [
                    (Icon::Shield, t.nav_audit, PaletteAction::OpenSecurityAudit),
                    (Icon::Dice, t.nav_generator, PaletteAction::OpenGenerator),
                    (
                        Icon::Settings,
                        t.nav_settings,
                        PaletteAction::OpenDbSettings,
                    ),
                ] {
                    if nav_row(ui, icon, label, false, None, &palette).clicked() {
                        deferred.action = Some(action);
                    }
                }
            });

        let mut request: Option<GroupRequest> = None;
        egui::CentralPanel::no_frame().show(ui, |ui| {
            let Some(sess) = self.sessions.get_mut(self.active_tab) else {
                return;
            };
            let title = sess.tab_title();
            let Some(ref db) = sess.db else {
                return;
            };
            egui::Frame::NONE.inner_margin(margin).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    draw_icon(ui, Icon::Database, 18.0, palette.accent);
                    ui.add_space(5.0);
                    let hover = sess
                        .path
                        .as_ref()
                        .map_or_else(|| title.clone(), |p| p.display().to_string());
                    ui.add(
                        egui::Label::new(
                            semibold_text(title.clone(), 14.5).color(palette.text_primary),
                        )
                        .truncate(),
                    )
                    .on_hover_text(hover);
                });
                ui.add_space(8.0);

                // One traversal per frame for every counter.
                let (mut total, mut notes) = (0usize, 0usize);
                let mut tags = TagCounts::new();
                for (_, entry) in db.all_entries(false) {
                    total += 1;
                    notes += usize::from(!entry.notes.trim().is_empty());
                    count_tags(entry, &mut tags);
                }
                // The last entry with the selected tag may have been edited or deleted.
                if let SidebarFilter::Tag(tag) = &sess.sidebar_filter
                    && !tags.contains_key(&tag_key(tag))
                {
                    sess.sidebar_filter = SidebarFilter::AllEntries;
                }
                for (icon, label, filter, count) in [
                    (
                        Icon::Layers,
                        t.all_entries,
                        SidebarFilter::AllEntries,
                        total,
                    ),
                    (Icon::Note, t.notes_entries, SidebarFilter::NotesOnly, notes),
                ] {
                    let selected = sess.sidebar_filter == filter;
                    if nav_row(ui, icon, label, selected, Some(count), &palette).clicked() {
                        sess.sidebar_filter = filter;
                    }
                }

                ui.add_space(10.0);
                if let Some(drag) = sess.drag.as_mut().filter(|d| d.can_promote(db.root.uuid)) {
                    let (rect, response) = ui.allocate_exact_size(
                        vec2(ui.available_width(), ui.spacing().interact_size.y),
                        Sense::hover(),
                    );
                    ui.painter().rect_filled(rect, 6.0, palette.bg_elevated);
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        t.move_to_root,
                        egui::FontId::proportional(13.0),
                        palette.accent,
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::accesskit::Role::Button,
                            true,
                            t.move_to_root,
                        )
                    });
                    drag.row(ui, &response, &db.root, false, &palette);
                } else {
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(t.groups_header)
                                .size(11.5)
                                .extra_letter_spacing(1.1)
                                .color(palette.text_muted),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if icon_button(ui, Icon::Plus, &palette, t.add_group).clicked() {
                                request = Some(GroupRequest::New(None));
                            }
                        });
                    });
                }
                egui::ScrollArea::vertical()
                    .id_salt("group_tree")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if sess.drag.is_some() {
                            Drag::scroll(ui);
                        }
                        for child in &db.root.children {
                            render_group(
                                ui,
                                child,
                                db.meta.recycle_bin_uuid,
                                0,
                                &mut sess.sidebar_filter,
                                &mut sess.collapsed_groups,
                                &mut sess.drag,
                                Some(db.root.uuid),
                                &palette,
                                t,
                                &mut request,
                            );
                        }
                        if !tags.is_empty() {
                            ui.add_space(6.0);
                            render_tags(
                                ui,
                                &tags,
                                &mut sess.sidebar_filter,
                                &mut sess.tags_expanded,
                                &palette,
                                t,
                            );
                        }
                    });
            });
        });
        if let Some(request) = request {
            self.open_group_dialog(request);
        }
    }

    fn open_group_dialog(&mut self, request: GroupRequest) {
        match request {
            GroupRequest::New(parent) => {
                if let Some(sess) = self.active_session_mut() {
                    if let Some(id) = parent {
                        sess.sidebar_filter = SidebarFilter::Group(id);
                    }
                    sess.new_group_prompt = Some(String::new());
                }
            }
            GroupRequest::Rename(id) => {
                self.group_rename_buf = self
                    .active_session()
                    .and_then(|s| s.db.as_ref())
                    .and_then(|db| db.root.find_group_by_uuid(id))
                    .map_or_else(String::new, |g| g.name.clone());
                self.pending_group_rename = Some(id);
            }
            GroupRequest::Delete(id) => {
                let db = self.active_session().and_then(|s| s.db.as_ref());
                let group = db.and_then(|db| db.root.find_group_by_uuid(id));
                let mut inside = Vec::new();
                if let Some(group) = group {
                    group.collect_entries("", &mut inside);
                }
                let ids: Vec<Uuid> = inside.iter().map(|(_, e)| e.uuid).collect();
                self.delete_usages = self.usages_of(&ids);
                self.pending_group_delete = Some(id);
            }
            GroupRequest::EmptyTrash => self.pending_empty_trash = true,
        }
    }

    /// Whether a group or deletion dialog currently owns the keyboard.
    pub(super) fn group_dialog_open(&self) -> bool {
        self.pending_empty_trash
            || self.pending_entry_delete.is_some()
            || self.pending_group_delete.is_some()
            || self.pending_group_rename.is_some()
            || self
                .active_session()
                .is_some_and(|s| s.new_group_prompt.is_some())
    }

    /// `question` followed by the project variables that what is deleted would break.
    fn with_usages(&self, question: &str) -> String {
        if self.delete_usages.is_empty() {
            return question.to_string();
        }
        let t = texts(self.settings.language);
        let list = Usage::list(&self.delete_usages);
        format!("{question}\n\n{}", fill(t.prj_breaks_delete, &[&list]))
    }

    fn render_group_dialogs(&mut self, ctx: &egui::Context, deferred: &mut Deferred) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let group_name = |app: &Self, id: Uuid| {
            app.active_session()
                .and_then(|s| s.db.as_ref())
                .and_then(|db| db.root.find_group_by_uuid(id))
                .map_or_else(String::new, |g| g.name.clone())
        };

        if let Some(sess) = self.sessions.get_mut(self.active_tab)
            && let Some(ref mut name) = sess.new_group_prompt
        {
            match name_dialog(ctx, t.add_group, t.btn_add, name, &palette, t) {
                DialogResult::Open => {}
                DialogResult::Cancelled => sess.new_group_prompt = None,
                DialogResult::Confirmed => {
                    let name = name.trim().to_string();
                    sess.new_group_prompt = None;
                    if let Some(ref mut db) = sess.db {
                        let parent_id = match &sess.sidebar_filter {
                            SidebarFilter::Group(id) if *id != db.meta.recycle_bin_uuid => *id,
                            _ => db.root.uuid,
                        };
                        if let Some(parent) = db.root.find_group_by_uuid_mut(parent_id) {
                            let group = Group::new(name);
                            sess.collapsed_groups.remove(&parent_id);
                            sess.sidebar_filter = SidebarFilter::Group(group.uuid);
                            parent.children.push(group);
                            sess.mark_dirty();
                        }
                    }
                }
            }
        }

        if let Some(id) = self.pending_group_rename {
            match name_dialog(
                ctx,
                t.grp_rename,
                t.grp_rename,
                &mut self.group_rename_buf,
                &palette,
                t,
            ) {
                DialogResult::Open => {}
                DialogResult::Cancelled => self.pending_group_rename = None,
                DialogResult::Confirmed => {
                    self.pending_group_rename = None;
                    let name = std::mem::take(&mut self.group_rename_buf);
                    deferred.db = Some(VaultDbAction::RenameGroup(id, name.trim().to_string()));
                }
            }
        }

        if let Some(id) = self.pending_group_delete {
            let title = format!("{} “{}”", t.grp_delete, group_name(self, id));
            match confirm_dialog(
                ctx,
                "group_dialog",
                &title,
                &self.with_usages(t.grp_delete_confirm),
                [t.cancel, t.grp_delete],
                &palette,
            ) {
                DialogResult::Open => {}
                DialogResult::Cancelled => self.pending_group_delete = None,
                DialogResult::Confirmed => {
                    self.pending_group_delete = None;
                    deferred.db = Some(VaultDbAction::DeleteGroup(id));
                }
            }
        }

        if self.pending_empty_trash {
            match confirm_dialog(
                ctx,
                "group_dialog",
                t.trash_empty,
                t.trash_empty_confirm,
                [t.cancel, t.trash_empty],
                &palette,
            ) {
                DialogResult::Open => {}
                DialogResult::Cancelled => self.pending_empty_trash = false,
                DialogResult::Confirmed => {
                    self.pending_empty_trash = false;
                    deferred.db = Some(VaultDbAction::EmptyTrash);
                }
            }
        }

        if let Some(id) = self.pending_entry_delete {
            let title = self
                .active_session()
                .and_then(|s| s.db.as_ref())
                .and_then(|db| db.root.find_entry_by_uuid(id))
                .map(|e| e.title.clone());
            // Another tab came in front meanwhile: the question no longer makes sense.
            let Some(title) = title else {
                self.pending_entry_delete = None;
                return;
            };
            let db = self.active_session().and_then(|s| s.db.as_ref());
            let permanent =
                db.is_some_and(|db| !db.meta.recycle_bin_enabled || db.is_in_recycle_bin(id));
            let (label, question) = if permanent {
                (t.ins_delete_perm, t.ins_delete_perm_confirm)
            } else {
                (t.prj_trash, t.prj_trash_confirm)
            };
            let body = self.with_usages(&fill(question, &[&title]));
            let answers = [t.cancel, label];
            match confirm_dialog(ctx, "entry_delete", label, &body, answers, &palette) {
                DialogResult::Open => {}
                DialogResult::Cancelled => self.pending_entry_delete = None,
                DialogResult::Confirmed => {
                    self.pending_entry_delete = None;
                    deferred.db = Some(if permanent {
                        VaultDbAction::DeleteEntryPermanent(id)
                    } else {
                        VaultDbAction::TrashEntry(id)
                    });
                }
            }
        }
    }

    // ------------------------------------------------------------- entry list

    fn render_entry_list(&mut self, ui: &mut egui::Ui, deferred: &mut Deferred) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let row_height = match self.settings.density {
            UiDensity::Compact => 46.0,
            UiDensity::Standard => 56.0,
            UiDensity::Comfortable => 64.0,
        };
        let reveal_default = !self.settings.mask_passwords_by_default;
        let Some(sess) = self.sessions.get_mut(self.active_tab) else {
            return;
        };
        // Move the database out for the frame so rows can borrow it while the session is updated.
        let Some(db) = sess.db.take() else {
            return;
        };
        ui.add_space(16.0);
        let in_trash = !db.meta.recycle_bin_uuid.is_nil()
            && sess.sidebar_filter == SidebarFilter::Group(db.meta.recycle_bin_uuid);
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let filter_active = matches!(
                    sess.sidebar_filter,
                    SidebarFilter::TotpOnly
                        | SidebarFilter::WeakOrReused
                        | SidebarFilter::ExpiredOnly
                );
                let color = if filter_active {
                    palette.warning
                } else {
                    palette.accent
                };
                let button =
                    icon_button_colored(ui, Icon::Filter, &palette, color, t.list_sort_filter);
                // Stays open so an order, a direction and a filter can be set in one go.
                egui::Popup::menu(&button)
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                    .show(|ui| render_sort_menu(ui, sess, t));
                if in_trash && icon_button(ui, Icon::Trash, &palette, t.trash_empty).clicked() {
                    self.pending_empty_trash = true;
                }
                if in_trash
                    && icon_button(ui, Icon::Refresh, &palette, t.trash_restore_all).clicked()
                {
                    deferred.db = Some(VaultDbAction::RestoreAllTrash);
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(
                        egui::Label::new(
                            semibold_text(filter_title(&sess.sidebar_filter, &db, t), 21.0)
                                .color(palette.text_primary),
                        )
                        .truncate(),
                    );
                });
            });
        });
        ui.add_space(8.0);

        // After the filter menu, so that its changes choose the selection of this very frame.
        let search_ctx = sess
            .search_ctx
            .take()
            .unwrap_or_else(|| SearchContext::from_database(&db));
        let rows = visible_rows(sess, &db, &search_ctx);
        let selection_moved = sync_selection(sess, &rows, reveal_default);

        if rows.is_empty() {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                let has_query = !sess.search_query.trim().is_empty();
                let message = if has_query {
                    fill(t.list_no_match, &[&sess.search_query.trim()])
                } else {
                    t.list_empty.to_string()
                };
                ui.label(RichText::new(message).color(palette.text_muted));
                ui.add_space(10.0);
                if has_query {
                    if accent_button(ui, Some(Icon::Close), t.search_clear, &palette).clicked() {
                        sess.search_query.clear();
                    }
                } else if !in_trash {
                    if matches!(
                        sess.sidebar_filter,
                        SidebarFilter::AllEntries | SidebarFilter::Group(_)
                    ) {
                        if accent_button(ui, Some(Icon::Plus), t.tb_add_entry, &palette).clicked() {
                            deferred.action = Some(PaletteAction::AddEntry);
                        }
                    } else if accent_button(ui, Some(Icon::Layers), t.all_entries, &palette)
                        .clicked()
                    {
                        sess.sidebar_filter = SidebarFilter::AllEntries;
                    }
                }
            });
        }

        ui.spacing_mut().item_spacing.y = 3.0;
        let mut area = egui::ScrollArea::vertical()
            .id_salt("entry_rows")
            .auto_shrink([false, false]);
        if selection_moved {
            area = area.vertical_scroll_offset(0.0);
        }
        match sess.links.scroll_to.take() {
            Some(ListScroll::Offset(offset)) => area = area.vertical_scroll_offset(offset),
            Some(ListScroll::Selection) => {
                let index = rows
                    .iter()
                    .position(|(_, e)| Some(e.uuid) == sess.selected_entry);
                let top = index.unwrap_or(0) as f32 * (row_height + ui.spacing().item_spacing.y);
                let height = ui.available_height();
                // Rows already on screen stay where they are.
                if top < sess.links.scroll || top + row_height > sess.links.scroll + height {
                    area = area.vertical_scroll_offset((top - height / 3.0).max(0.0));
                }
            }
            None => {}
        }
        let shown = area.show_rows(ui, row_height, rows.len(), |ui, range| {
            for (group, entry) in &rows[range] {
                let group_name = group.rsplit('/').next().unwrap_or(group);
                let hide_group =
                    group_name.is_empty() || matches!(sess.sidebar_filter, SidebarFilter::Group(_));
                let subtitle = match (hide_group, entry.username.is_empty()) {
                    (true, false) => entry.username.clone(),
                    (false, false) => format!("{group_name} · {}", entry.username),
                    (_, true) => group_name.to_string(),
                };
                let warning = if entry.times.is_expired() {
                    Some(t.warn_expired)
                } else if reused_query().matches(group, entry, &search_ctx) {
                    Some(t.warn_reused)
                } else if weak_query().matches(group, entry, &search_ctx) {
                    Some(t.warn_weak)
                } else {
                    None
                };
                let icon = if sess.sidebar_filter == SidebarFilter::NotesOnly {
                    Icon::Note
                } else {
                    entry_icon(entry)
                };
                let response = ui
                    .push_id(entry.uuid, |ui| {
                        entry_row(
                            ui,
                            &EntryRow {
                                icon,
                                title: &entry.title,
                                subtitle: &subtitle,
                                selected: sess.selected_entry == Some(entry.uuid),
                                warning,
                            },
                            row_height,
                            &palette,
                        )
                    })
                    .inner;
                let response = if !in_trash && !sess.sidebar_collapsed {
                    let response = response.interact(Sense::drag());
                    if let Some(drag) = Drag::start(&response, &db, entry.uuid) {
                        sess.drag = Some(drag);
                        ui.ctx().request_repaint();
                    }
                    response
                } else {
                    response
                };
                // egui pairs any two quick clicks: a click elsewhere followed by one here
                // must select the entry, not open it.
                let was_selected = sess.selected_entry == Some(entry.uuid);
                if response.clicked() || response.secondary_clicked() {
                    sess.select_entry(Some(entry.uuid), reveal_default);
                }
                if response.double_clicked() && was_selected {
                    deferred.action = Some(PaletteAction::EditEntry);
                }
                response.context_menu(|ui| {
                    entry_menu(ui, &db, entry, t, deferred);
                });
            }
        });
        sess.links.scroll = shown.state.clamped_offset().y;
        drop(rows);
        sess.search_ctx = Some(search_ctx);
        sess.db = Some(db);
    }

    // ----------------------------------------------------------- entry detail

    fn render_detail(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, deferred: &mut Deferred) {
        let lang = self.settings.language;
        let t = texts(lang);
        let palette = self.palette;
        let reveal_default = !self.settings.mask_passwords_by_default;
        let Some(sess) = self.sessions.get_mut(self.active_tab) else {
            return;
        };
        let Some(db) = sess.db.take() else {
            return;
        };
        let selected = sess
            .selected_entry
            .and_then(|id| db.root.find_entry_by_uuid(id));
        if let Some(entry) = selected {
            // Focus, text selection and disclosure state never carry over between entries.
            ui.push_id(entry.uuid, |ui| {
                let mut view = DetailView {
                    sess,
                    db: &db,
                    entry,
                    t,
                    lang,
                    palette,
                    reveal_default,
                    deferred,
                };
                view.show(ui, ctx);
            });
        } else {
            ui.add_space(120.0);
            ui.vertical_centered(|ui| {
                draw_icon(ui, Icon::Key, 34.0, palette.text_muted);
                ui.add_space(8.0);
                ui.label(RichText::new(t.inspector_empty).color(palette.text_muted));
            });
        }
        if let Some(sess) = self.sessions.get_mut(self.active_tab) {
            sess.db = Some(db);
        }
    }
}

/// Everything needed to render one selected entry.
struct DetailView<'a> {
    sess: &'a mut VaultSession,
    db: &'a Database,
    entry: &'a Entry,
    t: &'static Texts,
    lang: Language,
    palette: VaultPalette,
    reveal_default: bool,
    deferred: &'a mut Deferred,
}

impl DetailView<'_> {
    fn show(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if let Some(from) = links::way_back(self.sess)
            && let Some(from) = self.db.root.find_entry_by_uuid(from)
        {
            let label = fill(self.t.lnk_back, &[&from.title]);
            let back = accent_button(ui, Some(Icon::ArrowLeft), &label, &self.palette);
            if back.on_hover_text("Alt+←").clicked() {
                self.deferred.link = Some(LinkAction::Back);
            }
            ui.add_space(4.0);
        }
        self.breadcrumb(ui);
        ui.add_space(6.0);
        self.title(ui);
        self.banners(ui);
        ui.add_space(12.0);
        // Sections that cannot be read are left alone: their fields are simply not grouped.
        let layout = EntryLayout::of(self.entry).unwrap_or_default();
        self.credentials(ui, ctx, &layout);
        self.attributes(ui, &layout);
        let link = links::show(ui, self.db, self.entry, &self.palette, self.t);
        self.deferred.link = self.deferred.link.take().or(link);
        self.attachments(ui);
        self.notes(ui);

        ui.add_space(18.0);
        let modified = self.entry.times.last_modification_time.date_and_minutes();
        ui.label(
            RichText::new(fill(
                self.t.ins_modified_history,
                &[&modified, &self.entry.history.len()],
            ))
            .size(12.0)
            .color(self.palette.text_muted),
        );
    }

    /// Full group path, so context survives a hidden sidebar. Every segment is clickable.
    fn breadcrumb(&mut self, ui: &mut egui::Ui) {
        let Some(path) = self.db.root.entry_group_path(self.entry.uuid) else {
            return;
        };
        let palette = self.palette;
        let mut target = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let mut segment = |ui: &mut egui::Ui, name: &str, filter: SidebarFilter| {
                let label =
                    egui::Label::new(RichText::new(name).size(13.0).color(palette.text_muted))
                        .selectable(false)
                        .sense(Sense::click());
                if ui
                    .add(label)
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    target = Some(filter);
                }
            };
            if path.is_empty() {
                segment(ui, &self.db.root.name, SidebarFilter::AllEntries);
            }
            for (i, (id, name)) in path.iter().enumerate() {
                if i > 0 {
                    draw_icon(ui, Icon::ChevronRight, 12.0, palette.text_muted);
                }
                segment(ui, name, SidebarFilter::Group(*id));
            }
        });
        if let Some(filter) = target {
            self.sess.sidebar_filter = filter;
        }
    }

    fn title(&mut self, ui: &mut egui::Ui) {
        let (t, palette) = (self.t, self.palette);
        let name = semibold_text(&self.entry.title, 27.0).color(palette.text_primary);
        let name = |ui: &mut egui::Ui| {
            ui.add(egui::Label::new(name.clone()).wrap());
        };
        // A narrow pane gives the title a line of its own rather than breaking it inside words.
        let narrow = ui.available_width() < 270.0;
        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                let more = icon_button(ui, Icon::More, &palette, t.more_actions);
                egui::Popup::menu(&more).show(|ui| {
                    entry_menu(ui, self.db, self.entry, t, self.deferred);
                });
                if accent_button(ui, Some(Icon::Edit), t.btn_edit, &palette)
                    .on_hover_text(t.edit_entry)
                    .clicked()
                {
                    self.deferred.action = Some(PaletteAction::EditEntry);
                }
                if !narrow {
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        name(ui);
                    });
                }
            });
        });
        if narrow {
            name(ui);
        }
        if !self.entry.tags.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                for tag in &self.entry.tags {
                    let text = RichText::new(format!("#{tag}"))
                        .size(13.0)
                        .color(palette.text_muted);
                    let label = egui::Label::new(text)
                        .selectable(false)
                        .sense(Sense::click());
                    if ui
                        .add(label)
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(self.t.tag_filter_tip)
                        .clicked()
                    {
                        self.sess.sidebar_filter = SidebarFilter::Tag(tag.clone());
                        self.sess.tags_expanded = true;
                    }
                }
            });
        }
    }

    /// Trash state and security findings, each with its next step.
    fn banners(&mut self, ui: &mut egui::Ui) {
        let (t, palette, id) = (self.t, self.palette, self.entry.uuid);
        if self.db.is_in_recycle_bin(id) {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                draw_icon(ui, Icon::Trash, 16.0, palette.warning);
                ui.colored_label(palette.warning, t.ins_in_trash);
                if accent_button(ui, None, t.ins_restore, &palette).clicked() {
                    self.deferred.db = Some(VaultDbAction::RestoreEntry(id));
                }
                if ui
                    .button(RichText::new(t.ins_delete_perm).color(palette.danger))
                    .clicked()
                {
                    // Asks first, because the entry is already in the trash.
                    self.deferred.action = Some(PaletteAction::DeleteEntry);
                }
            });
            return;
        }

        let search_ctx = self
            .sess
            .search_ctx
            .get_or_insert_with(|| SearchContext::from_database(self.db));
        let findings: Vec<&str> = [
            (self.entry.times.is_expired(), t.warn_expired),
            (
                reused_query().matches("", self.entry, search_ctx),
                t.warn_reused,
            ),
            (
                weak_query().matches("", self.entry, search_ctx),
                t.warn_weak,
            ),
        ]
        .into_iter()
        .filter_map(|(hit, label)| hit.then_some(label))
        .collect();
        if findings.is_empty() {
            return;
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            draw_icon(ui, Icon::Warning, 16.0, palette.warning);
            ui.label(RichText::new(findings.join(" · ")).color(palette.warning));
            if ui.link(t.review_audit).clicked() {
                self.deferred.action = Some(PaletteAction::OpenSecurityAudit);
            }
        });
    }

    fn credentials(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, layout: &EntryLayout) {
        let (t, palette, entry) = (self.t, self.palette, self.entry);
        let totp = TotpConfig::from_entry(entry)
            .ok()
            .and_then(|cfg| cfg.generate_now().ok().map(|now| (cfg, now)));
        if entry.username.is_empty()
            && entry.password.is_empty()
            && entry.url.is_empty()
            && entry.additional_urls().next().is_none()
            && totp.is_none()
        {
            return;
        }
        if let Some(ref title) = layout.credentials {
            let title = section_label(title, t.lang);
            if !section_header(ui, "credentials", title, true, &palette) {
                return;
            }
            ui.add_space(4.0);
        }
        let name = |stored: &'_ Option<String>, usual: &'static str| match stored {
            Some(name) => standard_field_label(name, t.lang).to_string(),
            None => usual.to_string(),
        };
        let username_label = name(&layout.username, t.ins_username);
        let password_label = name(&layout.password, t.ins_password);
        let url_label = name(&layout.url, t.ins_url);

        card(ui, &palette, |ui| {
            let mut first = true;
            let mut divide = |ui: &mut egui::Ui| {
                if !std::mem::take(&mut first) {
                    card_divider(ui, &palette);
                }
            };

            if !entry.username.is_empty() {
                divide(ui);
                field_row(
                    ui,
                    1,
                    |ui| field_label(ui, &username_label, &palette),
                    |ui| value_label(ui, &entry.username, false),
                    |ui| {
                        if icon_button(ui, Icon::Copy, &palette, t.copy_username).clicked() {
                            self.deferred.copy = Some(("username", entry.username.clone()));
                        }
                    },
                );
            }

            if !entry.password.is_empty() {
                divide(ui);
                let revealed = self.sess.reveal_inspector_pw;
                field_row(
                    ui,
                    2,
                    |ui| {
                        ui.horizontal(|ui| {
                            field_label(ui, &password_label, &palette);
                            strength_label(ui, entry, self.lang, &palette);
                        });
                    },
                    |ui| secret_label(ui, entry.password.as_str(), revealed),
                    |ui| {
                        if icon_button(ui, Icon::Copy, &palette, t.copy_password).clicked() {
                            self.deferred.copy =
                                Some(("password", entry.password.as_str().to_string()));
                        }
                        if reveal_button(ui, revealed, t, &palette) {
                            self.sess.reveal_inspector_pw = !revealed;
                        }
                    },
                );
            }

            if let Some((cfg, (code, remaining))) = totp {
                ctx.request_repaint_after(Duration::from_secs(1));
                divide(ui);
                field_row(
                    ui,
                    2,
                    |ui| field_label(ui, t.ins_2fa, &palette),
                    |ui| {
                        ui.horizontal(|ui| {
                            let shown = if code.len() == 6 {
                                format!("{} {}", &code[..3], &code[3..])
                            } else {
                                code.clone()
                            };
                            ui.label(
                                semibold_text(shown, 21.0)
                                    .extra_letter_spacing(1.0)
                                    .color(palette.accent),
                            );
                            if !cfg.is_hotp() {
                                ui.add_space(4.0);
                                let color = if remaining <= 5 {
                                    palette.danger
                                } else {
                                    palette.accent
                                };
                                let fraction = remaining as f32 / cfg.period.max(1) as f32;
                                countdown_ring(ui, fraction, color, &palette);
                                ui.label(
                                    RichText::new(format!("{remaining} s"))
                                        .size(12.5)
                                        .color(palette.text_muted),
                                );
                            }
                        });
                    },
                    |ui| {
                        // Through the shared action: it also advances HOTP counters.
                        if icon_button(ui, Icon::Copy, &palette, t.copy_totp).clicked() {
                            self.deferred.action = Some(PaletteAction::CopyTotp);
                        }
                        if icon_button(ui, Icon::QrCode, &palette, t.ins_qr).clicked() {
                            self.sess.show_inspector_qr = !self.sess.show_inspector_qr;
                        }
                    },
                );
                if self.sess.show_inspector_qr {
                    self.qr_code(ui, ctx, &cfg.to_otpauth_uri());
                }
            }

            let urls = std::iter::once(entry.url.as_str())
                .chain(entry.additional_urls())
                .enumerate()
                .filter(|(_, url)| !url.is_empty());
            for (i, url) in urls {
                divide(ui);
                let label = match i {
                    0 => url_label.clone(),
                    _ => fill(t.ins_url_n, &[&(i + 1)]),
                };
                ui.push_id(("url", i), |ui| {
                    field_row(
                        ui,
                        1,
                        |ui| field_label(ui, &label, &palette),
                        |ui| {
                            // The shortcut only opens the first one.
                            let tip = if i == 0 { t.open_url } else { t.open_website };
                            if website_label(ui, url, tip, &palette) {
                                self.deferred.open_url = Some(url.to_string());
                            }
                        },
                        |ui| {
                            if icon_button(ui, Icon::Copy, &palette, t.copy_url).clicked() {
                                self.deferred.copy = Some(("URL", url.to_string()));
                            }
                        },
                    );
                });
            }
        });
    }

    fn qr_code(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, uri: &str) {
        let stale = self
            .sess
            .inspector_qr_cache
            .as_ref()
            .is_none_or(|(cached, _)| cached != uri);
        // Texture names are global in egui: keying by entry UUID prevents one tab's QR from
        // overwriting another's.
        let name = format!("inspector_qr_{}", self.entry.uuid.simple());
        if stale && let Ok(texture) = build_qr_texture(ctx, &name, uri) {
            self.sess.inspector_qr_cache = Some((uri.to_string(), texture));
        }
        if let Some((_, ref texture)) = self.sess.inspector_qr_cache {
            ui.add_space(4.0);
            ui.image((texture.id(), vec2(168.0, 168.0)));
            ui.add_space(12.0);
        }
    }

    /// Custom fields: Passkey card (if present), one card per section, then ungrouped fields.
    fn attributes(&mut self, ui: &mut egui::Ui, layout: &EntryLayout) {
        self.passkey_card(ui);
        let (t, entry) = (self.t, self.entry);
        for (index, section) in layout.sections.iter().enumerate() {
            // A field left empty is not stored, so there is nothing to show for it.
            let fields: Vec<&CustomAttribute> = section
                .fields
                .iter()
                .filter_map(|f| entry.custom_attributes.iter().find(|a| a.key == f.key))
                .collect();
            let title = section_label(&section.title, t.lang);
            self.attribute_card(ui, ("section", index), title, &fields);
        }
        let others: Vec<&CustomAttribute> = layout
            .outside(entry)
            .filter(|a| !crate::passkey::is_passkey_attribute(&a.key))
            .collect();
        self.attribute_card(ui, ("section", usize::MAX), t.ins_attrs, &others);
    }

    /// Dedicated read-only Passkey card when `KPEX_PASSKEY_*` attributes are present on the entry.
    fn passkey_card(&mut self, ui: &mut egui::Ui) {
        let Some(pk) = crate::passkey::PasskeyRecord::from_entry(self.entry) else {
            return;
        };
        let (t, palette) = (self.t, self.palette);
        ui.add_space(12.0);
        if !section_header(ui, ("passkey", 0usize), t.ins_passkey, true, &palette) {
            return;
        }
        ui.add_space(4.0);
        card(ui, &palette, |ui| {
            field_row(
                ui,
                0,
                |ui| field_label(ui, t.passkey_rp, &palette),
                |ui| {
                    ui.label(RichText::new(&pk.relying_party).color(palette.text_primary));
                },
                |_| {},
            );
            if !pk.username.is_empty() {
                card_divider(ui, &palette);
                field_row(
                    ui,
                    0,
                    |ui| field_label(ui, t.lbl_username, &palette),
                    |ui| {
                        ui.label(RichText::new(&pk.username).color(palette.text_primary));
                    },
                    |_| {},
                );
            }
            if let Some(alg) = pk.algorithm() {
                card_divider(ui, &palette);
                field_row(
                    ui,
                    0,
                    |ui| field_label(ui, t.passkey_alg, &palette),
                    |ui| {
                        ui.label(RichText::new(alg.label()).color(palette.text_muted));
                    },
                    |_| {},
                );
            }
            card_divider(ui, &palette);
            field_row(
                ui,
                1,
                |ui| field_label(ui, t.passkey_cred_id, &palette),
                |ui| {
                    ui.label(
                        RichText::new(&pk.credential_id)
                            .monospace()
                            .size(12.0)
                            .color(palette.text_muted),
                    );
                },
                |ui| {
                    let tip = fill(t.copy_named, &[&t.passkey_cred_id]);
                    if icon_button(ui, Icon::Copy, &palette, &tip).clicked() {
                        self.deferred.copy = Some(("passkey", pk.credential_id.clone()));
                    }
                },
            );
        });
    }

    fn attribute_card(
        &mut self,
        ui: &mut egui::Ui,
        id: (&str, usize),
        title: &str,
        fields: &[&CustomAttribute],
    ) {
        let (t, palette) = (self.t, self.palette);
        if fields.is_empty() {
            return;
        }
        ui.add_space(12.0);
        if !section_header(ui, id, title, true, &palette) {
            return;
        }
        ui.add_space(4.0);
        card(ui, &palette, |ui| {
            for (i, attr) in fields.iter().enumerate() {
                if i > 0 {
                    card_divider(ui, &palette);
                }
                let label = attribute_label(&attr.key, t.lang);
                let toggled = self.sess.toggled_attrs.contains(&attr.key);
                let revealed = !attr.protected || (toggled != self.reveal_default);
                ui.push_id(&attr.key, |ui| {
                    field_row(
                        ui,
                        1 + usize::from(attr.protected),
                        |ui| field_label(ui, label, &palette),
                        |ui| {
                            let value = attr.value.as_str();
                            if attr.protected {
                                secret_label(ui, value, revealed);
                            } else if website_label(ui, value, t.open_website, &palette) {
                                self.deferred.open_url = Some(value.to_string());
                            }
                        },
                        |ui| {
                            let tip = fill(t.copy_named, &[&label]);
                            if icon_button(ui, Icon::Copy, &palette, &tip).clicked() {
                                self.deferred.copy =
                                    Some(("attribute", attr.value.as_str().to_string()));
                            }
                            if attr.protected && reveal_button(ui, revealed, t, &palette) {
                                if toggled {
                                    self.sess.toggled_attrs.remove(&attr.key);
                                } else {
                                    self.sess.toggled_attrs.insert(attr.key.clone());
                                }
                            }
                        },
                    );
                });
            }
        });
    }

    fn attachments(&mut self, ui: &mut egui::Ui) {
        let (t, palette, entry) = (self.t, self.palette, self.entry);
        if entry.attachments.is_empty() {
            return;
        }
        ui.add_space(12.0);
        if !section_header(ui, "attachments", t.ins_attachments, true, &palette) {
            return;
        }
        ui.add_space(4.0);
        card(ui, &palette, |ui| {
            for (i, attachment) in entry.attachments.iter().enumerate() {
                if i > 0 {
                    card_divider(ui, &palette);
                }
                ui.push_id(i, |ui| {
                    field_row(
                        ui,
                        1,
                        |ui| value_label(ui, &attachment.name, false),
                        |ui| {
                            field_label(ui, &human_size(attachment.data.len()), &palette);
                        },
                        |ui| {
                            let tip = fill(t.save_named, &[&attachment.name]);
                            if icon_button(ui, Icon::Download, &palette, &tip).clicked() {
                                match save_attachment(attachment) {
                                    Ok(Some(dest)) => {
                                        self.deferred.status = Some(fill(
                                            t.st_exported,
                                            &[&attachment.name, &dest.display()],
                                        ));
                                    }
                                    Ok(None) => {}
                                    Err(e) => {
                                        self.deferred.status =
                                            Some(fill(t.st_attachment_failed, &[&e]));
                                    }
                                }
                            }
                        },
                    );
                });
            }
        });
    }

    fn notes(&mut self, ui: &mut egui::Ui) {
        let (t, palette, entry) = (self.t, self.palette, self.entry);
        if entry.notes.trim().is_empty() {
            return;
        }
        ui.add_space(12.0);
        let header_top = ui.cursor().min;
        let header_width = ui.available_width();
        let open = section_header(ui, "notes", t.ins_notes, true, &palette);
        // Registered after the header, so these win the click over the disclosure row.
        let actions_rect = egui::Rect::from_min_size(header_top, vec2(header_width, 38.0));
        let mut actions = ui.new_child(
            UiBuilder::new()
                .id_salt("notes_actions")
                .max_rect(actions_rect)
                .layout(Layout::right_to_left(Align::Center)),
        );
        if accent_button(&mut actions, None, t.edit_note, &palette).clicked() {
            self.deferred.action = Some(PaletteAction::EditEntry);
        }
        if open {
            let preview = self.sess.notes_markdown_preview;
            let (icon, tip) = if preview {
                (Icon::Code, t.md_show_source)
            } else {
                (Icon::Eye, t.md_show_preview)
            };
            if icon_button(&mut actions, icon, &palette, tip).clicked() {
                self.sess.notes_markdown_preview = !preview;
            }
        }
        if !open {
            return;
        }
        ui.add_space(4.0);
        egui::Frame::NONE
            .fill(palette.soft_surface())
            .stroke(egui::Stroke::new(1.0, palette.hairline()))
            .corner_radius(12.0)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if self.sess.notes_markdown_preview {
                    render_markdown_preview(ui, &entry.notes, &palette, "ins_notes_md");
                } else {
                    ui.label(RichText::new(&entry.notes).monospace().size(13.0));
                }
            });
    }
}

// ------------------------------------------------------------------- helpers

/// Group operation requested from the tree, opened as a dialog on the next frame.
enum GroupRequest {
    New(Option<Uuid>),
    Rename(Uuid),
    Delete(Uuid),
    EmptyTrash,
}

/// Shared raised-panel background with the subtle Relay diagonal gradient.
fn paint_panel(ui: &egui::Ui, palette: &VaultPalette) {
    let light = if palette.dark {
        mix(palette.bg_sidebar, palette.bg_surface, 0.28)
    } else {
        palette.bg_sidebar
    };
    let shade = mix(palette.bg_sidebar, palette.bg_canvas, 0.35);
    paint_gradient(ui.painter(), ui.max_rect(), light, shade);
}

#[expect(clippy::too_many_arguments)]
fn render_group(
    ui: &mut egui::Ui,
    group: &Group,
    recycle_bin: Uuid,
    depth: usize,
    filter: &mut SidebarFilter,
    collapsed: &mut HashSet<Uuid>,
    drag: &mut Option<Drag>,
    parent: Option<Uuid>,
    palette: &VaultPalette,
    t: &Texts,
    request: &mut Option<GroupRequest>,
) {
    let is_trash = !recycle_bin.is_nil() && group.uuid == recycle_bin;
    let expanded = !collapsed.contains(&group.uuid);
    let mut out = tree_row(
        ui,
        &TreeRow {
            icon: if is_trash { Icon::Trash } else { Icon::Folder },
            label: &group.name,
            depth,
            expanded: (!group.children.is_empty()).then_some(expanded),
            selected: *filter == SidebarFilter::Group(group.uuid),
            count: group.total_entry_count(),
        },
        palette,
    );
    let parent = parent.filter(|_| !is_trash);
    if let Some(from) = parent {
        out.row = out.row.interact(Sense::drag());
        if let Some(start) = Drag::group(&out.row, group.uuid, from) {
            *drag = Some(start);
            ui.ctx().request_repaint();
        }
    }
    // Pass no parent inside a dragged subtree or the recycle bin.
    let allowed =
        parent.is_some() && drag.as_ref().and_then(Drag::moving_group) != Some(group.uuid);
    if allowed
        && let Some(active) = drag.as_mut()
        && active.row(ui, &out.row, group, !expanded, palette)
    {
        collapsed.remove(&group.uuid);
    }
    if out.toggled {
        // Toggles the branch without changing the selection or marking the vault dirty.
        if expanded {
            collapsed.insert(group.uuid);
        } else {
            collapsed.remove(&group.uuid);
        }
    } else if out.row.clicked() {
        *filter = SidebarFilter::Group(group.uuid);
    }
    out.row.context_menu(|ui| {
        menu_spacing(ui);
        if is_trash {
            if menu_item(ui, true, Icon::Trash, t.trash_empty) {
                *request = Some(GroupRequest::EmptyTrash);
            }
            return;
        }
        if menu_item(ui, true, Icon::Plus, t.add_group) {
            *request = Some(GroupRequest::New(Some(group.uuid)));
        }
        if menu_item(ui, true, Icon::Edit, t.grp_rename) {
            *request = Some(GroupRequest::Rename(group.uuid));
        }
        ui.separator();
        if menu_item(ui, true, Icon::Trash, t.grp_delete) {
            *request = Some(GroupRequest::Delete(group.uuid));
        }
    });
    if expanded {
        for child in &group.children {
            render_group(
                ui,
                child,
                recycle_bin,
                depth + 1,
                filter,
                collapsed,
                drag,
                allowed.then_some(group.uuid),
                palette,
                t,
                request,
            );
        }
    }
}

/// Tags of the vault in alphabetical order, ignoring case, with their entry counts.
type TagCounts = BTreeMap<(String, String), usize>;

fn tag_key(tag: &str) -> (String, String) {
    (tag.to_lowercase(), tag.to_string())
}

fn count_tags(entry: &Entry, counts: &mut TagCounts) {
    for (i, tag) in entry.tags.iter().enumerate() {
        // Another client may have stored the same tag twice on one entry.
        if !entry.tags[..i].contains(tag) {
            *counts.entry(tag_key(tag)).or_default() += 1;
        }
    }
}

/// Collapsible "Tags" branch below the group tree.
fn render_tags(
    ui: &mut egui::Ui,
    tags: &TagCounts,
    filter: &mut SidebarFilter,
    expanded: &mut bool,
    palette: &VaultPalette,
    t: &Texts,
) {
    let row = TreeRow {
        icon: Icon::Tag,
        label: t.nav_tags,
        depth: 0,
        expanded: Some(*expanded),
        selected: false,
        count: tags.len(),
    };
    let out = tree_row(ui, &row, palette);
    if out.toggled || out.row.clicked() {
        *expanded = !*expanded;
    }
    if !*expanded {
        return;
    }
    for ((_, tag), &count) in tags {
        let selected = matches!(filter, SidebarFilter::Tag(current) if current == tag);
        let row = TreeRow {
            icon: Icon::Tag,
            label: tag,
            depth: 1,
            expanded: None,
            selected,
            count,
        };
        if tree_row(ui, &row, palette).row.clicked() {
            *filter = SidebarFilter::Tag(tag.clone());
        }
    }
}

fn filter_title(filter: &SidebarFilter, db: &Database, t: &Texts) -> String {
    match filter {
        SidebarFilter::AllEntries => t.all_entries.to_string(),
        SidebarFilter::NotesOnly => t.notes_entries.to_string(),
        SidebarFilter::TotpOnly => t.totp_entries.to_string(),
        SidebarFilter::WeakOrReused => t.weak_entries.to_string(),
        SidebarFilter::ExpiredOnly => t.expired_entries.to_string(),
        SidebarFilter::Tag(tag) => format!("#{tag}"),
        SidebarFilter::Group(id) => db
            .root
            .find_group_by_uuid(*id)
            .map_or_else(|| t.all_entries.to_string(), |g| g.name.clone()),
    }
}

/// Entries matching the active filter and search, in display order.
fn visible_rows<'a>(
    sess: &VaultSession,
    db: &'a Database,
    search_ctx: &SearchContext,
) -> Vec<(String, &'a Entry)> {
    let query = SearchQuery::parse(&sess.search_query);
    let mut rows = match &sess.sidebar_filter {
        SidebarFilter::Group(id) => {
            let mut out = Vec::new();
            if let Some(group) = db.root.find_group_by_uuid(*id) {
                group.collect_entries(&group.name, &mut out);
            }
            out
        }
        _ => db.all_entries(false),
    };
    rows.retain(|(group, entry)| {
        let in_filter = match &sess.sidebar_filter {
            SidebarFilter::Tag(tag) => entry.tags.contains(tag),
            SidebarFilter::NotesOnly => !entry.notes.trim().is_empty(),
            SidebarFilter::TotpOnly => has_totp(entry),
            SidebarFilter::WeakOrReused => {
                weak_query().matches(group, entry, search_ctx)
                    || reused_query().matches(group, entry, search_ctx)
            }
            SidebarFilter::ExpiredOnly => entry.times.is_expired(),
            SidebarFilter::AllEntries | SidebarFilter::Group(_) => true,
        };
        in_filter && query.matches(group, entry, search_ctx)
    });
    match sess.sort_col {
        SortColumn::Title => rows.sort_by_cached_key(|(_, e)| e.title.to_lowercase()),
        SortColumn::Username => rows.sort_by_cached_key(|(_, e)| e.username.to_lowercase()),
        SortColumn::Url => rows.sort_by_cached_key(|(_, e)| e.url.to_lowercase()),
        SortColumn::Strength => rows.sort_by_cached_key(|(_, e)| {
            // Hundredths of a bit: an orderable key without comparing floats.
            (estimate_password(e.password.as_str()).entropy_bits * 100.0) as i64
        }),
        SortColumn::Modified => rows.sort_by_key(|(_, e)| e.times.last_modification_time),
    }
    if !sess.sort_asc {
        rows.reverse();
    }
    rows
}

/// Keeps the detail pane and the shortcuts on an entry the list shows: a new filter or search that
/// hides the selected entry moves to the first match. Returns whether it did.
fn sync_selection(sess: &mut VaultSession, rows: &[(String, &Entry)], reveal: bool) -> bool {
    let view = Some((sess.sidebar_filter.clone(), sess.search_query.clone()));
    let new_view = sess.synced_view != view;
    sess.synced_view = view;
    // Wait for the rebuilt list so a drop outside this filter never selects a hidden entry.
    if let Some(id) = sess.select_after_drop.take()
        && !new_view
        && rows.iter().any(|(_, e)| e.uuid == id)
    {
        sess.select_entry(Some(id), reveal);
    }
    let selected = sess.selected_entry;
    if selected.is_some_and(|id| rows.iter().any(|(_, e)| e.uuid == id)) {
        sess.selection_lost = false;
        return false;
    }
    if selected.is_none() && !new_view {
        return false;
    }
    // Without a new filter the entry was deleted, moved or edited out of the list, and without a
    // selection there is nothing to follow: selecting a row would put the next `Delete` on an
    // entry nobody chose. A search without any match only suspends the selection.
    let follow = new_view && (selected.is_some() || sess.selection_lost);
    let first = rows.first().filter(|_| follow).map(|(_, e)| e.uuid);
    sess.selection_lost = follow && first.is_none();
    sess.select_entry(first, reveal);
    first.is_some()
}

/// Drops the filter and the search when they would hide the entry that was just created.
pub(super) fn show_in_list(sess: &mut VaultSession, id: Uuid) {
    let Some(ref db) = sess.db else {
        return;
    };
    let rows = visible_rows(sess, db, &SearchContext::from_database(db));
    if !rows.iter().any(|(_, e)| e.uuid == id) {
        sess.sidebar_filter = SidebarFilter::AllEntries;
        sess.search_query.clear();
    }
}

fn render_sort_menu(ui: &mut egui::Ui, sess: &mut VaultSession, t: &Texts) {
    fn row(ui: &mut egui::Ui, icon: Icon, control: impl FnOnce(&mut egui::Ui)) {
        ui.horizontal(|ui| {
            draw_icon(ui, icon, 16.0, ui.visuals().text_color());
            control(ui);
        });
    }
    ui.label(RichText::new(t.list_sort_by).size(12.0));
    for (column, icon, label) in [
        (SortColumn::Title, Icon::Note, t.col_title),
        (SortColumn::Username, Icon::User, t.col_username),
        (SortColumn::Url, Icon::ExternalLink, t.col_url),
        (SortColumn::Strength, Icon::Shield, t.col_strength),
        (SortColumn::Modified, Icon::Clock, t.col_modified),
    ] {
        row(ui, icon, |ui| {
            ui.radio_value(&mut sess.sort_col, column, label);
        });
    }
    ui.separator();
    row(ui, Icon::ChevronUp, |ui| {
        ui.radio_value(&mut sess.sort_asc, true, t.list_ascending);
    });
    row(ui, Icon::ChevronDown, |ui| {
        ui.radio_value(&mut sess.sort_asc, false, t.list_descending);
    });
    ui.separator();
    ui.label(RichText::new(t.list_show_only).size(12.0));
    for (filter, icon, label) in [
        (SidebarFilter::TotpOnly, Icon::QrCode, t.totp_entries),
        (SidebarFilter::WeakOrReused, Icon::Warning, t.weak_entries),
        (SidebarFilter::ExpiredOnly, Icon::Clock, t.expired_entries),
    ] {
        let mut on = sess.sidebar_filter == filter;
        row(ui, icon, |ui| {
            if ui.checkbox(&mut on, label).clicked() {
                sess.sidebar_filter = if on {
                    filter
                } else {
                    SidebarFilter::AllEntries
                };
            }
        });
    }
}

/// Entry actions shared by the list context menu and the detail "more" menu.
fn entry_menu(ui: &mut egui::Ui, db: &Database, entry: &Entry, t: &Texts, deferred: &mut Deferred) {
    menu_spacing(ui);
    for (enabled, icon, label, action) in [
        (
            !entry.username.is_empty(),
            Icon::User,
            t.copy_username,
            PaletteAction::CopyUsername,
        ),
        (
            !entry.password.is_empty(),
            Icon::Key,
            t.copy_password,
            PaletteAction::CopyPassword,
        ),
        (
            has_totp(entry),
            Icon::Clock,
            t.copy_totp,
            PaletteAction::CopyTotp,
        ),
        (
            is_safe_http_url(&entry.url),
            Icon::ExternalLink,
            t.open_url,
            PaletteAction::OpenUrl,
        ),
        (
            true,
            Icon::Keyboard,
            t.perform_autotype,
            PaletteAction::PerformAutoType,
        ),
        (true, Icon::Edit, t.edit_entry, PaletteAction::EditEntry),
        (true, Icon::Copy, t.clone_entry, PaletteAction::CloneEntry),
        (
            links::supported(db.version),
            Icon::Attachment,
            t.lnk_menu,
            PaletteAction::LinkEntry,
        ),
        (
            true,
            Icon::Trash,
            t.delete_entry,
            PaletteAction::DeleteEntry,
        ),
    ] {
        if action == PaletteAction::EditEntry {
            submenu(ui, Icon::Code, t.ins_ref_menu, |ui| {
                if let Some(reference) = reference_menu(ui, db, entry, t) {
                    deferred.reference = Some(reference);
                }
            });
            ui.separator();
        }
        if action == PaletteAction::DeleteEntry {
            ui.separator();
        }
        if menu_item(ui, enabled, icon, &crate::i18n::shortcut_label(label)) {
            deferred.action = Some(action);
        }
    }
}

/// Copies an `rp://` reference to one field of `entry`, for `.env.rp` files and scripts.
fn reference_menu(ui: &mut egui::Ui, db: &Database, entry: &Entry, t: &Texts) -> Option<String> {
    let standard = [
        (Icon::Note, t.lbl_title_req, StandardField::Title),
        (Icon::User, t.ins_username, StandardField::UserName),
        (Icon::Key, t.ins_password, StandardField::Password),
        (Icon::ExternalLink, t.ins_url, StandardField::Url),
    ];
    let custom = entry
        .custom_attributes
        .iter()
        .filter(|a| custom_key_is_addressable(&a.key))
        .map(|a| {
            (
                Icon::Tag,
                a.key.as_str(),
                FieldSelector::Custom(a.key.clone()),
            )
        });
    let mut copied = None;
    for (icon, label, field) in standard
        .into_iter()
        .map(|(icon, label, field)| (icon, label, FieldSelector::Standard(field)))
        .chain(custom)
    {
        submenu(ui, icon, label, |ui| {
            let path = || Reference::path_to(db, entry.uuid, field.clone()).map(|r| r.to_string());
            if menu_item(ui, true, Icon::Folder, t.ins_ref_path) {
                copied = path();
            }
            if menu_item(ui, true, Icon::Key, t.ins_ref_uuid) {
                copied = Some(Reference::uuid_to(entry.uuid, field.clone()).to_string());
            }
            if menu_item(ui, true, Icon::Terminal, t.ins_ref_env) {
                copied = path().map(|r| format!("{}={r}", suggest_env_name(&entry.title, &field)));
            }
        });
    }
    copied
}

fn value_label(ui: &mut egui::Ui, value: &str, monospace: bool) {
    let mut text = RichText::new(value).size(15.0);
    if monospace {
        text = text.monospace();
    }
    ui.add(egui::Label::new(text).wrap());
}

/// Shows `value`, as a link when it is a web address; returns whether the link was clicked.
fn website_label(ui: &mut egui::Ui, value: &str, tip: &str, palette: &VaultPalette) -> bool {
    if !is_safe_http_url(value) {
        value_label(ui, value, false);
        return false;
    }
    let link = egui::Label::new(RichText::new(value).size(15.0).color(palette.accent))
        .selectable(false)
        .sense(Sense::click())
        .wrap();
    ui.add(link)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tip)
        .clicked()
}

/// Secret value; the mask has a constant length so it never leaks the real one.
fn secret_label(ui: &mut egui::Ui, value: &str, revealed: bool) {
    if revealed {
        value_label(ui, value, true);
    } else {
        ui.add(egui::Label::new(RichText::new("• • • • • • • • • •").size(15.0)).selectable(false));
    }
}

fn reveal_button(ui: &mut egui::Ui, revealed: bool, t: &Texts, palette: &VaultPalette) -> bool {
    let (icon, tip) = if revealed {
        (Icon::EyeOff, t.btn_hide)
    } else {
        (Icon::Eye, t.btn_show)
    };
    icon_button(ui, icon, palette, tip).clicked()
}

fn strength_label(ui: &mut egui::Ui, entry: &Entry, lang: Language, palette: &VaultPalette) {
    let estimate = estimate_password(entry.password.as_str());
    let name = estimate.level.label(lang);
    let color = match estimate.level {
        StrengthLevel::Strong | StrengthLevel::Excellent => palette.text_muted,
        level => strength_color(level, palette),
    };
    let text = RichText::new(format!("· {name}, {:.0} bits", estimate.entropy_bits))
        .size(12.5)
        .color(color);
    ui.add(egui::Label::new(text).truncate());
}

fn human_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Asks for a destination and writes the attachment; returns where, or `None` if cancelled. Only the file-name component of the stored
/// name is suggested, so a crafted vault cannot point the dialog at another directory.
fn save_attachment(attachment: &Attachment) -> std::io::Result<Option<std::path::PathBuf>> {
    let safe_name = std::path::Path::new(&attachment.name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment.bin");
    match rfd::FileDialog::new().set_file_name(safe_name).save_file() {
        Some(dest) => std::fs::write(&dest, &attachment.data).map(|()| Some(dest)),
        None => Ok(None),
    }
}

fn name_dialog(
    ctx: &egui::Context,
    title: &str,
    confirm: &str,
    name: &mut String,
    palette: &VaultPalette,
    t: &Texts,
) -> DialogResult {
    let (result, dismissed) = modal_dialog(ctx, "group_dialog", title, 340.0, palette, |ui| {
        let field = ui.add(
            egui::TextEdit::singleline(name)
                .hint_text(t.sidebar_group_hint)
                .desired_width(f32::INFINITY)
                .margin(egui::Margin::symmetric(10, 8)),
        );
        let submitted = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if !field.has_focus() && !submitted {
            field.request_focus();
        }
        let valid = !name.trim().is_empty();
        ui.add_space(14.0);
        let (ok, cancel) = dialog_buttons(ui, primary_button(confirm, palette), valid, palette, t);
        if (ok || submitted) && valid {
            DialogResult::Confirmed
        } else if cancel {
            DialogResult::Cancelled
        } else {
            DialogResult::Open
        }
    });
    match result {
        DialogResult::Open if dismissed => DialogResult::Cancelled,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::GuiCliArgs;

    /// Showcase app with three tagged entries in different groups, one of them in the trash.
    fn tagged_app(ctx: &egui::Context) -> RustPassApp {
        let mut app = RustPassApp::new_for_test(
            ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        let sess = app.active_session_mut().expect("session");
        let db = sess.db.as_mut().expect("unlocked");
        for (path, tags) in [
            ("Ops/One", vec!["rack", "Rack", "rack"]),
            ("Lab/Two", vec!["rack", "rack-b"]),
            ("Lab/Deleted", vec!["rack", "gone"]),
        ] {
            let mut entry = Entry::new(path.rsplit('/').next().unwrap());
            entry.tags = tags.into_iter().map(str::to_string).collect();
            let id = db.add_entry_at_path(path, entry).expect("add");
            if path.ends_with("Deleted") {
                db.delete_entry_by_uuid(id, false).expect("trash");
            }
        }
        sess.dirty = false;
        app
    }

    fn titles(sess: &VaultSession) -> Vec<String> {
        let db = sess.db.as_ref().expect("unlocked");
        visible_rows(sess, db, &SearchContext::from_database(db))
            .into_iter()
            .map(|(_, e)| e.title.clone())
            .collect()
    }

    fn render(ctx: &egui::Context, app: &mut RustPassApp) {
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
        output.textures_delta.clear();
    }

    #[test]
    fn inspector_and_history_show_dates_in_utc() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let xml = "<KeePassFile><Root><Group><Name>G</Name><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>\
             <Times><LastModificationTime>2026-12-24T10:20:30Z</LastModificationTime></Times>\
             <String><Key>Title</Key><Value>Dated</Value></String><History><Entry>\
             <Times><LastModificationTime>2025-01-02T03:04:05Z</LastModificationTime></Times>\
             </Entry></History></Entry></Group></Root></KeePassFile>";
        let entry = crate::io::import_keepass_xml(xml)
            .expect("xml")
            .root
            .entries
            .remove(0);
        let sess = app.active_session_mut().expect("session");
        sess.selected_entry = Some(entry.uuid);
        let db = sess.db.as_mut().expect("unlocked");
        db.root.entries.push(entry.clone());

        let painted = |app: &mut RustPassApp| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1600.0, 1200.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.render_frame(ui));
            output.textures_delta.clear();
            let mut texts = Vec::new();
            for clipped in &output.shapes {
                collect_text(&clipped.shape, &mut texts);
            }
            texts
        };
        let texts = painted(&mut app);
        assert!(
            texts.iter().any(|s| s.contains(" 2026-12-24 10:20 ")),
            "{texts:?}"
        );

        app.entry_editor
            .open_edit(&entry, crate::model::KdbxVersion::default());
        app.entry_editor.active_tab = crate::ui::modals::EditorTab::History;
        painted(&mut app);
        let texts = painted(&mut app);
        assert!(
            texts.iter().any(|s| s == "2025-01-02 03:04:05 UTC"),
            "{texts:?}"
        );
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.to_string()),
            egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect_text(s, out)),
            _ => {}
        }
    }

    #[test]
    fn sections_group_the_fields_and_damaged_ones_fall_back_to_a_list() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let layout = crate::template::TEMPLATES[1].layout();
        let mut shown = |edit: &dyn Fn(&mut Entry)| {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            let entry = db.resolve_entry_mut("Ops/One").unwrap();
            entry.username = "root".to_string();
            entry.set_custom_attribute("SSH host", "10.0.0.9", false);
            entry.set_custom_attribute("Rack unit", "42", false);
            edit(entry);
            sess.selected_entry = Some(entry.uuid);
            let mut texts = Vec::new();
            for _ in 0..3 {
                let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
                output.textures_delta.clear();
                texts.clear();
                for clipped in &output.shapes {
                    collect_text(&clipped.shape, &mut texts);
                }
            }
            assert!(
                !app.active_session().unwrap().dirty,
                "showing is not editing"
            );
            texts
        };
        let position = |texts: &[String], text: &str| texts.iter().position(|t| t == text);

        let texts = shown(&|entry| layout.store(entry));
        let order = [
            "iDRAC / IPMI",
            "root",
            "SSH access",
            "10.0.0.9",
            "Custom fields",
            "42",
        ];
        let places: Vec<_> = order.iter().map(|t| position(&texts, t)).collect();
        assert!(places.iter().all(Option::is_some), "{places:?}");
        assert!(places.is_sorted(), "{places:?}");
        assert_eq!(
            position(&texts, "RAID controller"),
            None,
            "nothing filled in"
        );

        let texts = shown(&|entry| {
            let stored = entry.custom_data.get_mut("RustPass.Layout").unwrap();
            stored.truncate(20);
        });
        assert_eq!(position(&texts, "SSH access"), None);
        assert!(position(&texts, "10.0.0.9").is_some() && position(&texts, "42").is_some());
    }

    #[test]
    fn tag_counts_ignore_duplicates_and_the_trash() {
        let ctx = egui::Context::default();
        let app = tagged_app(&ctx);
        let db = app.active_session().unwrap().db.as_ref().unwrap();
        let mut counts = TagCounts::new();
        for (_, entry) in db.all_entries(false) {
            count_tags(entry, &mut counts);
        }
        assert_eq!(counts.get(&tag_key("rack")), Some(&2));
        assert_eq!(counts.get(&tag_key("Rack")), Some(&1));
        assert_eq!(counts.get(&tag_key("rack-b")), Some(&1));
        assert_eq!(counts.get(&tag_key("gone")), None);
    }

    #[test]
    fn tag_filter_spans_groups_and_combines_with_search() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let sess = app.active_session_mut().unwrap();
        sess.sidebar_filter = SidebarFilter::Tag("rack".to_string());
        assert_eq!(titles(sess), ["One", "Two"]);
        sess.search_query = "two".to_string();
        assert_eq!(titles(sess), ["Two"]);
        sess.search_query.clear();
        sess.sidebar_filter = SidebarFilter::Tag("Rack".to_string());
        assert_eq!(titles(sess), ["One"], "tags are matched exactly");
    }

    #[test]
    fn removed_tag_falls_back_to_all_entries_without_marking_dirty() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        {
            let sess = app.active_session_mut().unwrap();
            sess.tags_expanded = true;
            sess.sidebar_filter = SidebarFilter::Tag("rack".to_string());
        }
        render(&ctx, &mut app);
        assert_eq!(
            app.active_session().unwrap().sidebar_filter,
            SidebarFilter::Tag("rack".to_string())
        );
        app.active_session_mut().unwrap().sidebar_filter = SidebarFilter::Tag("gone".to_string());
        render(&ctx, &mut app);
        let sess = app.active_session().unwrap();
        assert_eq!(sess.sidebar_filter, SidebarFilter::AllEntries);
        assert!(!sess.dirty, "browsing tags must not mark the vault dirty");
    }

    #[test]
    fn a_filter_that_hides_the_selected_entry_moves_the_selection() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        render(&ctx, &mut app);
        let id_of = |app: &RustPassApp, title: &str| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            let entries = db.all_entries(true);
            let found = entries.iter().find(|(_, e)| e.title == title);
            found.map(|(_, e)| e.uuid).expect("entry")
        };
        let search = |app: &mut RustPassApp, text: &str| {
            app.active_session_mut().unwrap().search_query = text.to_string();
            // The window draws many frames between two keystrokes.
            for _ in 0..3 {
                render(&ctx, app);
            }
            app.active_session().unwrap().selected_entry
        };
        let (one, two) = (id_of(&app, "One"), id_of(&app, "Two"));
        let sess = app.active_session_mut().unwrap();
        sess.selected_entry = Some(one);
        sess.reveal_inspector_pw = true;

        assert_eq!(search(&mut app, "one"), Some(one), "still listed: kept");
        assert!(app.active_session().unwrap().reveal_inspector_pw);
        let selected = search(&mut app, "two");
        let sess = app.active_session().unwrap();
        let db = sess.db.as_ref().unwrap();
        let rows = visible_rows(sess, db, &SearchContext::from_database(db));
        assert!(rows.iter().any(|(_, e)| e.uuid == two) && rows.iter().all(|(_, e)| e.uuid != one));
        assert_eq!(selected, Some(rows[0].1.uuid));
        assert!(!app.active_session().unwrap().reveal_inspector_pw);

        // A move outside the current results must not steal the selection.
        app.active_session_mut().unwrap().select_after_drop = Some(one);
        assert_eq!(search(&mut app, "two"), selected);
        assert!(app.active_session().unwrap().select_after_drop.is_none());

        // Nothing listed: copy, edit and delete have no target.
        assert_eq!(search(&mut app, "no such entry"), None);
        app.trigger_action(PaletteAction::EditEntry);
        app.trigger_action(PaletteAction::DeleteEntry);
        assert!(!app.entry_editor.open && app.pending_entry_delete.is_none());
        assert!(search(&mut app, "still no such entry").is_none());
        assert!(
            search(&mut app, "").is_some(),
            "back after a typing mistake"
        );

        // The same holds for the sidebar.
        let sess = app.active_session_mut().unwrap();
        sess.selected_entry = Some(two);
        sess.sidebar_filter = SidebarFilter::Tag("Rack".to_string());
        render(&ctx, &mut app);
        let sess = app.active_session().unwrap();
        assert_eq!(sess.selected_entry, Some(one));
        assert!(!sess.dirty, "browsing must not mark the vault dirty");
    }

    #[test]
    fn search_keeps_the_inspector_on_a_visible_entry() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let sess = app.active_session_mut().unwrap();
        let db = sess.db.as_ref().unwrap();
        let one = db.resolve_entry("Ops/One").unwrap().uuid;
        let two = db.resolve_entry("Lab/Two").unwrap().uuid;
        sess.select_entry(Some(two), false);
        sess.show_inspector_qr = true;
        let mut show = |query: &str, filter: SidebarFilter| {
            let sess = app.active_session_mut().unwrap();
            sess.search_query = query.to_string();
            sess.sidebar_filter = filter;
            render(&ctx, &mut app);
            let sess = app.active_session().unwrap();
            assert!(!sess.show_inspector_qr && !sess.dirty);
            sess.selected_entry
        };
        assert_eq!(show("title:One", SidebarFilter::AllEntries), Some(one));
        assert_eq!(show("zzznomatchxyz", SidebarFilter::AllEntries), None);
        assert_eq!(show("title:Two", SidebarFilter::AllEntries), Some(two));
        assert_eq!(show("", SidebarFilter::Tag("rack".into())), Some(two));
        assert_eq!(show("", SidebarFilter::Tag("Rack".into())), Some(one));
    }

    #[test]
    fn deleting_during_a_search_does_not_select_the_next_match() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        app.active_session_mut().unwrap().search_query = "tag:rack".to_string();
        render(&ctx, &mut app);
        let listed = titles(app.active_session().unwrap()).len();
        assert!(listed > 1);
        for _ in 0..3 {
            app.trigger_action(PaletteAction::DeleteEntry);
            render(&ctx, &mut app);
        }
        let sess = app.active_session().unwrap();
        assert_eq!(sess.selected_entry, None);
        assert_eq!(
            titles(sess).len(),
            listed - 1,
            "one deletion for one choice"
        );
    }

    #[test]
    fn an_entry_leaving_the_list_does_not_select_its_neighbour() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let sess = app.active_session_mut().unwrap();
        let bin = sess.db.as_ref().unwrap().meta.recycle_bin_uuid;
        sess.sidebar_filter = SidebarFilter::Group(bin);
        render(&ctx, &mut app);
        let trashed = app.active_session().unwrap().selected_entry;
        app.apply_db_action(VaultDbAction::RestoreEntry(trashed.expect("in the trash")));
        render(&ctx, &mut app);
        assert_eq!(app.active_session().unwrap().selected_entry, None);

        // Nor does browsing afterwards, even through a search without any match.
        for query in ["", "no such entry", "two"] {
            let sess = app.active_session_mut().unwrap();
            sess.sidebar_filter = SidebarFilter::AllEntries;
            sess.search_query = query.to_string();
            for _ in 0..3 {
                render(&ctx, &mut app);
            }
            assert_eq!(app.active_session().unwrap().selected_entry, None);
        }
    }

    #[test]
    fn a_new_entry_is_listed_even_when_the_search_would_hide_it() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let sess = app.active_session_mut().unwrap();
        sess.search_query = "two".to_string();
        let entry = Entry::new("Fresh");
        let id = entry.uuid;
        sess.db.as_mut().unwrap().root.entries.push(entry);
        sess.selected_entry = Some(id);
        show_in_list(sess, id);
        render(&ctx, &mut app);
        let sess = app.active_session().unwrap();
        assert_eq!(sess.selected_entry, Some(id));
        assert!(titles(sess).contains(&"Fresh".to_string()));
    }

    /// Presses and releases the pointer at `pos`, `time` seconds after the start.
    fn click(ctx: &egui::Context, app: &mut RustPassApp, pos: egui::Pos2, time: f64) {
        for (step, pressed) in [None, Some(true), Some(false)].into_iter().enumerate() {
            let event = match pressed {
                None => egui::Event::PointerMoved(pos),
                Some(pressed) => egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            };
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1240.0, 810.0),
                )),
                time: Some(time + step as f64 * 0.02),
                events: vec![event],
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.render_frame(ui));
            output.textures_delta.clear();
        }
    }

    #[test]
    fn columns_leave_room_for_the_detail_pane() {
        // Smallest window (920 px) at the largest text size (120 %).
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(920.0 / 1.2, 560.0 / 1.2),
            )),
            ..Default::default()
        };
        let mut left = 0.0;
        let mut output = ctx.run_ui(input, |ui| {
            let width = ui.available_width();
            let sidebar = column_max(ui, SIDEBAR_SHARE, 200.0, 420.0);
            ui.set_max_width(width - sidebar);
            left = width - sidebar - column_max(ui, LIST_SHARE, 200.0, 560.0);
        });
        output.textures_delta.clear();
        assert!(left >= 240.0, "only {left} px left for the entry");
    }

    #[test]
    fn two_quick_clicks_on_different_entries_do_not_open_the_editor() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let (first, second) = (egui::pos2(420.0, 145.0), egui::pos2(420.0, 263.0));
        click(&ctx, &mut app, first, 1.0);
        let before = app.active_session().unwrap().selected_entry;
        assert!(before.is_some());
        click(&ctx, &mut app, second, 1.12);
        assert_ne!(app.active_session().unwrap().selected_entry, before);
        assert!(!app.entry_editor.open, "these are two single clicks");

        click(&ctx, &mut app, second, 3.0);
        click(&ctx, &mut app, second, 3.12);
        assert!(app.entry_editor.open, "a real double-click opens the entry");
    }

    #[test]
    fn empty_states_show_actionable_ctas_and_omit_add_in_trash() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        let t = texts(app.settings.language);

        let painted = |app: &mut RustPassApp| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1400.0, 900.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.render_frame(ui));
            output.textures_delta.clear();
            let mut labels = Vec::new();
            for clipped in &output.shapes {
                collect_text(&clipped.shape, &mut labels);
            }
            labels
        };

        // 1. Search with no matches offers the clear-search CTA.
        app.active_session_mut().unwrap().search_query = "definitely-no-match-xyz".to_string();
        let labels = painted(&mut app);
        assert!(
            labels.iter().any(|l| l == t.search_clear),
            "expected clear-search CTA in {labels:?}"
        );

        // 2. Empty non-trash group offers the New entry CTA inside the list (header + list = 2).
        let empty_group_id = {
            let sess = app.active_session_mut().unwrap();
            sess.search_query.clear();
            let group = Group::new("Empty Group");
            let id = group.uuid;
            sess.db.as_mut().unwrap().root.children.push(group);
            sess.sidebar_filter = SidebarFilter::Group(id);
            id
        };
        let labels = painted(&mut app);
        let add_count_empty_group = labels.iter().filter(|l| *l == t.tb_add_entry).count();
        assert_eq!(
            add_count_empty_group, 2,
            "expected New entry CTA in empty group {empty_group_id} alongside header button"
        );

        // 3. Empty non-group filter offers the All entries reset CTA (sidebar + list = 2).
        app.active_session_mut().unwrap().sidebar_filter = SidebarFilter::ExpiredOnly;
        let labels = painted(&mut app);
        let all_entries_count = labels.iter().filter(|l| *l == t.all_entries).count();
        assert_eq!(
            all_entries_count, 2,
            "expected All entries CTA in empty Expired filter alongside sidebar row"
        );

        // 4. Empty recycle bin must NOT show a New entry CTA inside the list (header only = 1).
        {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            let _ = db.empty_recycle_bin();
            let bin = db.meta.recycle_bin_uuid;
            sess.sidebar_filter = SidebarFilter::Group(bin);
        }
        let labels = painted(&mut app);
        let add_count_empty_trash = labels.iter().filter(|l| *l == t.tb_add_entry).count();
        assert!(
            labels.iter().any(|l| l == t.list_empty),
            "expected empty label in trash"
        );
        assert_eq!(
            add_count_empty_trash, 1,
            "empty trash must not show New entry CTA inside the list"
        );
    }

    #[test]
    fn search_context_cache_populates_and_invalidates_on_mutation_and_lock() {
        let ctx = egui::Context::default();
        let mut app = tagged_app(&ctx);
        assert!(app.active_session().unwrap().search_ctx.is_none());

        render(&ctx, &mut app);
        assert!(
            app.active_session().unwrap().search_ctx.is_some(),
            "first frame populates cached SearchContext"
        );

        app.active_session_mut().unwrap().mark_dirty();
        assert!(
            app.active_session().unwrap().search_ctx.is_none(),
            "mark_dirty invalidates cached SearchContext"
        );

        render(&ctx, &mut app);
        assert!(app.active_session().unwrap().search_ctx.is_some());

        app.active_session_mut().unwrap().lock();
        assert!(
            app.active_session().unwrap().search_ctx.is_none(),
            "lock drops cached SearchContext"
        );
    }
}
