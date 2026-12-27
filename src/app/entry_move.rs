//! A drag is local to one unlocked tab. Neither the drag nor undo stores entry data.
use super::{RustPassApp, VaultSession, vault_view};
use crate::model::{Database, Group};
use crate::timestamp::Timestamp;
use crate::ui::{
    themes::VaultPalette,
    vectors::{Icon, paint_icon},
};
use eframe::egui::{self, Context, CursorIcon, Id, PointerButton, Response, Ui, vec2};
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Entry(Uuid),
    Group(Uuid),
}

#[derive(Clone, Copy)]
pub(super) struct Move {
    item: Item,
    from: Uuid,
    to: Uuid,
    index: usize,
}

fn in_bin(db: &Database, group: Uuid) -> bool {
    let bin = db.meta.recycle_bin_uuid;
    !bin.is_nil()
        && db
            .root
            .find_group_by_uuid(bin)
            .is_some_and(|g| g.find_group_by_uuid(group).is_some())
}

impl Move {
    // Validate both ends before removing anything. Names and paths can be ambiguous.
    fn apply(self, db: &mut Database) -> Option<Self> {
        if self.from == self.to || in_bin(db, self.from) || in_bin(db, self.to) {
            return None;
        }
        db.root.find_group_by_uuid(self.to)?;
        let root_id = db.root.uuid;
        let source = db.root.find_group_by_uuid_mut(self.from)?;
        let index = match self.item {
            Item::Entry(id) => {
                let index = source.entries.iter().position(|e| e.uuid == id)?;
                let mut entry = source.entries.remove(index);
                entry.times.location_changed = Timestamp::now();
                let dest = db
                    .root
                    .find_group_by_uuid_mut(self.to)
                    .expect("entries do not change the tree");
                dest.entries
                    .insert(self.index.min(dest.entries.len()), entry);
                index
            }
            Item::Group(id) => {
                let index = source.children.iter().position(|g| g.uuid == id)?;
                let branch = &source.children[index];
                // Never detach the destination or relocate the recycle bin with an ancestor.
                let bin = db.meta.recycle_bin_uuid;
                if id == root_id
                    || branch.find_group_by_uuid(self.to).is_some()
                    || (!bin.is_nil() && branch.find_group_by_uuid(bin).is_some())
                {
                    return None;
                }
                let mut group = source.children.remove(index);
                group.times.location_changed = Timestamp::now();
                if matches!(db.version, crate::model::KdbxVersion::V4_0 { minor: 1.. }) {
                    group.previous_parent_group = Some(self.from);
                }
                let dest = db
                    .root
                    .find_group_by_uuid_mut(self.to)
                    .expect("destination outside moved subtree");
                dest.children
                    .insert(self.index.min(dest.children.len()), group);
                index
            }
        };
        Some(Self {
            item: self.item,
            from: self.to,
            to: self.from,
            index,
        })
    }
}

pub(super) struct Drag {
    widget: Id,
    grab: egui::Vec2,
    item: Item,
    source: Uuid,
    hover: Option<(Uuid, f64)>,
    // Only a hit in the current UI pass can authorize a drop.
    target: Option<(u64, Uuid)>,
}

fn grab_position(row: egui::Rect, press: egui::Pos2) -> Option<egui::Vec2> {
    if !row.is_positive() || !row.is_finite() {
        return None;
    }
    Some((row.clamp(press) - row.min) / row.size())
}

fn scroll_impulse(clip: egui::Rect, y: f32) -> f32 {
    let edge = 28.0_f32.min(clip.height() * 0.5);
    (edge - (y - clip.top())).max(0.0) - (edge - (clip.bottom() - y)).max(0.0)
}

impl Drag {
    pub(super) fn start(response: &Response, db: &Database, entry: Uuid) -> Option<Self> {
        if !response.drag_started_by(PointerButton::Primary) {
            return None;
        }
        let source = db
            .root
            .entry_group_path(entry)?
            .last()
            .map_or(db.root.uuid, |g| g.0);
        if in_bin(db, source) {
            return None;
        }
        Self::begin(response, Item::Entry(entry), source)
    }

    pub(super) fn group(response: &Response, id: Uuid, parent: Uuid) -> Option<Self> {
        if !response.drag_started_by(PointerButton::Primary) {
            return None;
        }
        Self::begin(response, Item::Group(id), parent)
    }

    pub(super) fn moving_group(&self) -> Option<Uuid> {
        match self.item {
            Item::Group(id) => Some(id),
            Item::Entry(_) => None,
        }
    }

    pub(super) fn can_promote(&self, root: Uuid) -> bool {
        self.moving_group().is_some() && self.source != root
    }

    fn begin(response: &Response, item: Item, source: Uuid) -> Option<Self> {
        // Drag recognition happens after the pointer has moved away from the press.
        let press = response.ctx.input(|i| i.pointer.press_origin())?;
        let grab = grab_position(response.rect, press)?;
        Some(Self {
            widget: response.id,
            grab,
            item,
            source,
            hover: None,
            target: None,
        })
    }

    pub(super) fn row(
        &mut self,
        ui: &Ui,
        response: &Response,
        group: &Group,
        collapsed: bool,
        palette: &VaultPalette,
    ) -> bool {
        if !ui.rect_contains_pointer(response.rect) {
            return false;
        }
        let now = ui.input(|i| i.time);
        if self.hover.map(|h| h.0) != Some(group.uuid) {
            self.hover = Some((group.uuid, now));
        }
        self.target = Some((ui.ctx().cumulative_pass_nr(), group.uuid));
        if self.source != group.uuid {
            ui.painter().rect_stroke(
                response.rect,
                8.0,
                egui::Stroke::new(2.0, palette.accent),
                egui::StrokeKind::Inside,
            );
        }
        if collapsed && !group.children.is_empty() {
            let elapsed = now - self.hover.unwrap().1;
            if elapsed >= 0.6 {
                ui.ctx().request_repaint();
                return true;
            }
            ui.ctx()
                .request_repaint_after(Duration::from_secs_f64(0.6 - elapsed));
        }
        false
    }

    pub(super) fn scroll(ui: &Ui) {
        let clip = ui.clip_rect();
        if !ui.rect_contains_pointer(clip) {
            return;
        }
        let Some(p) = ui.ctx().pointer_hover_pos() else {
            return;
        };
        let velocity = scroll_impulse(clip, p.y);
        if velocity != 0.0 {
            ui.scroll_with_delta(vec2(
                0.0,
                velocity * 14.0 * ui.input(|i| i.stable_dt.min(0.05)),
            ));
            ui.ctx().request_repaint();
        }
    }

    fn preview(&self, ctx: &Context, db: &Database, palette: &VaultPalette) {
        let Some(p) = ctx.pointer_hover_pos() else {
            return;
        };
        let (title, icon) = match self.item {
            Item::Entry(id) => {
                let Some(entry) = db.root.find_entry_by_uuid(id) else {
                    return;
                };
                (entry.title.as_str(), vault_view::entry_icon(entry))
            }
            Item::Group(id) => {
                let Some(group) = db.root.find_group_by_uuid(id) else {
                    return;
                };
                (group.name.as_str(), Icon::Folder)
            }
        };
        ctx.set_cursor_icon(
            if self.target == Some((ctx.cumulative_pass_nr(), self.source)) {
                CursorIcon::NotAllowed
            } else {
                CursorIcon::Grabbing
            },
        );
        let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Tooltip, self.widget));
        let title = title.lines().next().unwrap_or_default();
        let mut text: String = title.chars().take(30).collect();
        if text.len() < title.len() {
            text.push('…');
        }
        let galley =
            painter.layout_no_wrap(text, egui::FontId::proportional(14.0), palette.text_primary);
        // Keep the same relative grip when the row shrinks to a preview.
        let bounds = ctx.content_rect();
        let size = vec2(galley.size().x + 46.0, 34.0);
        let origin = (p - self.grab * size)
            .min(bounds.max - size)
            .max(bounds.min);
        let rect = egui::Rect::from_min_size(origin, size);
        painter.rect_filled(rect, 8.0, palette.bg_elevated);
        painter.rect_stroke(
            rect,
            8.0,
            egui::Stroke::new(1.0, palette.accent),
            egui::StrokeKind::Inside,
        );
        paint_icon(
            &painter,
            egui::Rect::from_center_size(rect.left_center() + vec2(17.0, 0.0), vec2(17.0, 17.0)),
            icon,
            palette.accent,
        );
        painter.galley(
            rect.left_center() + vec2(32.0, -galley.size().y / 2.0),
            galley,
            palette.text_primary,
        );
    }
}

impl VaultSession {
    pub(super) fn finish_drag(&mut self, ctx: &Context, palette: &VaultPalette) -> Option<Move> {
        let mut drag = self.drag.take()?;
        // Cancel permanently on focus loss, Escape or lock. Never resume a
        // previous gesture when the window regains focus or the vault reopens.
        let Some(db) = self
            .db
            .as_ref()
            .filter(|_| ctx.input(|i| i.focused && !i.key_pressed(egui::Key::Escape)))
        else {
            if ctx.is_being_dragged(drag.widget) {
                ctx.stop_dragging();
            }
            return None;
        };
        let target = drag
            .target
            .filter(|(pass, _)| *pass == ctx.cumulative_pass_nr())
            .map(|(_, id)| id);
        if ctx.input(|i| i.pointer.primary_released()) && ctx.drag_stopped_id() == Some(drag.widget)
        {
            // Releasing over empty space or the recycle bin cancels quietly.
            let to = target?;
            return Some(Move {
                item: drag.item,
                from: drag.source,
                to,
                index: usize::MAX,
            });
        }
        if ctx.is_being_dragged(drag.widget) && ctx.input(|i| i.pointer.primary_down()) {
            if target.is_none() {
                drag.hover = None;
            }
            drag.preview(ctx, db, palette);
            self.drag = Some(drag);
        }
        None
    }
}

impl RustPassApp {
    pub(super) fn move_item(&mut self, action: Move, undo: bool) {
        let t = crate::i18n::texts(self.settings.language);
        let Some(sess) = self.active_session_mut() else {
            return;
        };
        let Some(db) = sess.db.as_mut() else { return };
        let Some(reverse) = action.apply(db) else {
            return;
        };
        let saved = sess.path.is_some();
        if matches!(action.item, Item::Group(_)) {
            sess.collapsed_groups.remove(&action.to);
        }
        sess.mark_dirty();
        if !undo && let Item::Entry(entry) = action.item {
            sess.select_after_drop = Some(entry);
        }
        sess.undo_move = (!undo).then_some(reverse);
        self.status_message = if undo {
            t.st_move_undone
        } else if matches!(action.item, Item::Group(_)) {
            t.st_group_moved
        } else {
            t.st_moved
        }
        .to_string();
        if saved && self.settings.auto_save_on_change {
            self.save_active_vault(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;

    #[test]
    fn drag_geometry_handles_empty_rows_and_short_lists() {
        let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(100., 20.));
        for size in [vec2(0., 20.), vec2(100., 0.)] {
            assert!(grab_position(egui::Rect::from_min_size(rect.min, size), rect.min).is_none());
        }
        assert_eq!(grab_position(rect, rect.center()), Some(vec2(0.5, 0.5)));
        assert_eq!(scroll_impulse(rect, 1.), 9.);
        assert_eq!(scroll_impulse(rect, 10.), 0.);
        assert_eq!(scroll_impulse(rect, 19.), -9.);
    }

    #[test]
    fn move_by_id_preserves_duplicate_titles_history_and_order() {
        let mut db = Database::new("Example");
        let mut entry = Entry::new("Same");
        entry.push_history_snapshot(5);
        let mut dest = Group::new("Same");
        dest.children.push(Group::new("Nested"));
        let to = dest.children[0].uuid;
        db.root.children.push(dest);
        let action = Move {
            item: Item::Entry(entry.uuid),
            from: db.root.uuid,
            to,
            index: usize::MAX,
        };
        db.root.entries = vec![Entry::new("Same"), entry, Entry::new("Same")];
        let mut original = db.root.entries.clone();
        let reverse = action.apply(&mut db).unwrap();
        assert_eq!(db.root.entries.len(), 2);
        assert!(action.apply(&mut db).is_none());
        reverse.apply(&mut db).unwrap();
        original[1].times.location_changed = db.root.entries[1].times.location_changed;
        assert_eq!(db.root.entries, original);
    }

    #[test]
    fn invalid_targets_never_remove_the_entry() {
        let mut db = Database::new("Example");
        let bin = db.ensure_recycle_bin();
        let child = Group::new("Nested");
        let nested = child.uuid;
        db.root
            .find_group_by_uuid_mut(bin)
            .unwrap()
            .children
            .push(child);
        db.root.entries.push(Entry::new("Example"));
        let entry = db.root.entries[0].uuid;
        for to in [db.root.uuid, bin, nested, Uuid::new_v4()] {
            let action = Move {
                item: Item::Entry(entry),
                from: db.root.uuid,
                to,
                index: 0,
            };
            assert!(action.apply(&mut db).is_none());
            assert_eq!(db.root.entries[0].uuid, entry);
        }
    }
    #[test]
    fn folder_move_preserves_subtree_and_rejects_cycles_and_trash() {
        let mut db = Database::new("Example");
        db.version = crate::model::KdbxVersion::V4_0 { minor: 1 };
        let mut folder = Group::new("Same");
        let mut child = Group::new("Nested");
        child.entries.push(Entry::new("Server"));
        let nested = child.uuid;
        folder.children.push(child);
        let dest = Group::new("Same");
        let action = Move {
            item: Item::Group(folder.uuid),
            from: db.root.uuid,
            to: dest.uuid,
            index: usize::MAX,
        };
        db.root.children = vec![folder.clone(), dest];
        let bin = db.ensure_recycle_bin();
        let original = db.root.clone();
        for to in [folder.uuid, nested, bin, db.root.uuid, Uuid::new_v4()] {
            assert!(Move { to, ..action }.apply(&mut db).is_none());
            assert_eq!(db.root, original);
        }
        assert!(
            Move {
                item: Item::Group(bin),
                ..action
            }
            .apply(&mut db)
            .is_none()
        );
        let undo = action.apply(&mut db).unwrap();
        let moved = &db.root.children[0].children[0];
        assert_eq!(moved.previous_parent_group, Some(action.from));
        assert_eq!(moved.children, folder.children);
        undo.apply(&mut db).unwrap();
        assert_eq!(db.root.children[0].uuid, folder.uuid);
        assert_eq!(db.root.children[0].previous_parent_group, Some(action.to));
        assert_eq!(db.root.children[0].children, folder.children);
    }
}
