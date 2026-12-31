//! Shared interface building blocks: semibold text, icon buttons, navigation rows, two-line
//! list rows, credential field rows and cards.
//!
//! Every custom-painted control reports an accessible name and shows a focus ring, so it behaves
//! like a regular `egui` button for keyboard and screen-reader users.

use crate::ui::fonts::semibold;
use crate::ui::themes::{VaultPalette, mix};
use crate::ui::vectors::{Icon, paint_icon};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Galley, Layout, Mesh, Rect,
    Response, RichText, Role, Sense, Shape, Stroke, StrokeKind, Ui, UiBuilder, Vec2, WidgetInfo,
    epaint::Vertex, pos2, vec2,
};
use std::sync::Arc;

/// Semibold text at `size`, tightened slightly the way large Inter titles are meant to be set.
#[must_use]
pub fn semibold_text(text: impl Into<String>, size: f32) -> RichText {
    let spacing = if size >= 18.0 { -size * 0.025 } else { 0.0 };
    RichText::new(text)
        .size(size)
        .family(semibold())
        .extra_letter_spacing(spacing)
}

/// Fills `rect` with a diagonal two-color gradient.
pub fn paint_gradient(
    painter: &egui::Painter,
    rect: Rect,
    top_left: Color32,
    bottom_right: Color32,
) {
    let middle = mix(top_left, bottom_right, 0.5);
    let mut mesh = Mesh::default();
    mesh.vertices.extend([
        Vertex::untextured(rect.left_top(), top_left),
        Vertex::untextured(rect.right_top(), middle),
        Vertex::untextured(rect.left_bottom(), middle),
        Vertex::untextured(rect.right_bottom(), bottom_right),
    ]);
    mesh.indices.extend([0, 1, 2, 2, 1, 3]);
    painter.add(Shape::mesh(mesh));
}

/// Lays out `text` on a single line, eliding it with `…` beyond `width`.
fn elided(ui: &Ui, text: &str, font: FontId, color: Color32, width: f32) -> Arc<Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(0.0));
    ui.painter().layout_job(job)
}

fn focus_ring(ui: &Ui, response: &Response, rect: Rect, radius: f32, palette: &VaultPalette) {
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect,
            radius,
            Stroke::new(1.5, palette.accent),
            StrokeKind::Inside,
        );
    }
}

/// Frameless square icon button with a tooltip that doubles as its accessible name.
pub fn icon_button(ui: &mut Ui, icon: Icon, palette: &VaultPalette, tooltip: &str) -> Response {
    icon_button_colored(ui, icon, palette, palette.accent, tooltip)
}

/// [`icon_button`] with an explicit glyph color.
pub fn icon_button_colored(
    ui: &mut Ui,
    icon: Icon,
    palette: &VaultPalette,
    color: Color32,
    tooltip: &str,
) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::click());
    if response.hovered() {
        ui.painter().rect_filled(rect, 8.0, palette.selection_bg);
    }
    focus_ring(ui, &response, rect, 8.0, palette);
    paint_icon(ui.painter(), rect.shrink(6.5), icon, color);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, tooltip));
    response.on_hover_text(tooltip)
}

/// Text button drawn in the accent color, with an optional leading icon and no resting frame.
pub fn accent_button(
    ui: &mut Ui,
    icon: Option<Icon>,
    label: &str,
    palette: &VaultPalette,
) -> Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::new(14.0, semibold()),
        palette.accent,
    );
    let icon_w = if icon.is_some() { 24.0 } else { 0.0 };
    let size = vec2(galley.size().x + icon_w + 18.0, 32.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    if response.hovered() {
        ui.painter().rect_filled(rect, 8.0, palette.bg_elevated);
    }
    focus_ring(ui, &response, rect, 8.0, palette);
    let mut x = rect.left() + 9.0;
    if let Some(icon) = icon {
        let icon_rect =
            Rect::from_center_size(pos2(x + 8.5, rect.center().y), egui::Vec2::splat(17.0));
        paint_icon(ui.painter(), icon_rect, icon, palette.accent);
        x += icon_w;
    }
    let text_pos = pos2(x, rect.center().y - galley.size().y * 0.5);
    ui.painter().galley(text_pos, galley, palette.accent);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, label));
    response
}

/// Filled call-to-action button.
pub fn primary_button<'a>(label: &str, palette: &VaultPalette) -> egui::Button<'a> {
    egui::Button::new(semibold_text(label, 14.0).color(palette.on_accent))
        .fill(palette.accent)
        .stroke(Stroke::NONE)
        .corner_radius(9.0)
        .min_size(vec2(96.0, 36.0))
}

/// Outlined companion of [`primary_button`] (cancel, back).
pub fn secondary_button<'a>(label: &str, palette: &VaultPalette) -> egui::Button<'a> {
    egui::Button::new(RichText::new(label).size(14.0).color(palette.text_primary))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0, palette.border))
        .corner_radius(9.0)
        .min_size(vec2(84.0, 36.0))
}

/// One accessible target for the fingerprint, label and arrow. Keep its bounds
/// fixed while the system dialog owns authentication and cancellation.
pub(crate) fn biometric_button(
    ui: &mut Ui,
    label: &str,
    instruction: &str,
    icon: Icon,
    waiting: bool,
    palette: &VaultPalette,
) -> Response {
    let sense = if waiting {
        Sense::hover()
    } else {
        Sense::click()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 72.0), sense);
    let enabled = !waiting && ui.is_enabled();
    let highlighted = waiting || (enabled && (response.hovered() || response.has_focus()));
    let painter = ui.painter();
    let fill = if highlighted {
        palette.bg_elevated
    } else {
        palette.bg_surface
    };
    let border = if highlighted {
        palette.accent
    } else {
        palette.border
    };
    painter.rect(
        rect,
        10.0,
        fill,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    focus_ring(ui, &response, rect, 10.0, palette);
    let center = rect.left_center() + vec2(39.0, 0.0);
    painter.circle_filled(center, 25.0, mix(fill, palette.accent, 0.12));
    paint_icon(
        painter,
        Rect::from_center_size(center, Vec2::splat(36.0)),
        icon,
        palette.accent,
    );
    let text = if waiting { instruction } else { label };
    let galley = painter.layout(
        text.to_owned(),
        FontId::new(15.0, semibold()),
        palette.text_primary,
        (rect.width() - 122.0).max(1.0),
    );
    painter.galley(
        rect.left_center() + vec2(78.0, -galley.size().y / 2.0),
        galley,
        palette.text_primary,
    );
    let end = Rect::from_center_size(rect.right_center() - vec2(25.0, 0.0), Vec2::splat(19.0));
    if waiting {
        egui::Spinner::new().color(palette.accent).paint_at(ui, end);
    } else {
        paint_icon(painter, end, Icon::ChevronRight, palette.accent);
    }
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, text));
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// Full-width sidebar destination: icon, semibold label, optional trailing count.
pub fn nav_row(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    selected: bool,
    count: Option<usize>,
    palette: &VaultPalette,
) -> Response {
    let height = ui.spacing().interact_size.y + 16.0;
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    paint_row_background(ui, &response, rect, selected, palette);
    let icon_rect = Rect::from_center_size(
        pos2(rect.left() + 21.0, rect.center().y),
        egui::Vec2::splat(18.0),
    );
    paint_icon(ui.painter(), icon_rect, icon, palette.accent);
    let count_w = paint_count(ui, rect, count, palette);
    let text = elided(
        ui,
        label,
        FontId::new(14.5, semibold()),
        palette.text_primary,
        rect.width() - 52.0 - count_w,
    );
    let pos = pos2(rect.left() + 43.0, rect.center().y - text.size().y * 0.5);
    ui.painter().galley(pos, text, palette.text_primary);
    response.widget_info(|| WidgetInfo::selected(Role::Button, true, selected, label));
    response
}

/// Paints a muted right-aligned count and returns the width it occupies.
fn paint_count(ui: &Ui, rect: Rect, count: Option<usize>, palette: &VaultPalette) -> f32 {
    count.map_or(0.0, |n| {
        let painted = ui.painter().text(
            rect.right_center() - vec2(12.0, 0.0),
            Align2::RIGHT_CENTER,
            n.to_string(),
            FontId::proportional(12.0),
            palette.text_muted,
        );
        painted.width() + 12.0
    })
}

fn paint_row_background(
    ui: &Ui,
    response: &Response,
    rect: Rect,
    selected: bool,
    palette: &VaultPalette,
) {
    if selected {
        ui.painter().rect_filled(rect, 9.0, palette.selection_bg);
    } else if response.hovered() {
        ui.painter().rect_filled(rect, 9.0, palette.bg_elevated);
    }
    focus_ring(ui, response, rect, 9.0, palette);
}

/// One group in the KDBX tree.
pub struct TreeRow<'a> {
    pub icon: Icon,
    pub label: &'a str,
    pub depth: usize,
    /// `Some(expanded)` for groups that have children.
    pub expanded: Option<bool>,
    pub selected: bool,
    pub count: usize,
}

/// Responses of a [`tree_row`]: the chevron never changes the selection.
pub struct TreeRowResponse {
    pub toggled: bool,
    pub row: Response,
}

/// Renders a group row with an independent expand/collapse chevron.
pub fn tree_row(ui: &mut Ui, row: &TreeRow<'_>, palette: &VaultPalette) -> TreeRowResponse {
    let height = ui.spacing().interact_size.y + 11.0;
    let (full, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let indent = (row.depth as f32 * 16.0).min(full.width() * 0.5);
    let rect = Rect::from_min_max(pos2(full.left() + indent, full.top()), full.max);

    // The row is registered first so the chevron, on top of it, wins the click.
    let row_id = ui.scope_id().with(("tree_row", ui.next_auto_id()));
    let response = ui.interact(rect, row_id, Sense::click());
    paint_row_background(ui, &response, rect, row.selected, palette);

    let mut toggled = false;
    if let Some(expanded) = row.expanded {
        let chevron_rect = Rect::from_min_size(rect.min, vec2(26.0, rect.height()));
        let chevron = ui.interact(chevron_rect, row_id.with("chevron"), Sense::click());
        toggled = chevron.clicked();
        let color = if chevron.hovered() {
            palette.accent
        } else {
            palette.text_primary
        };
        let icon = if expanded {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        };
        focus_ring(ui, &chevron, chevron_rect, 8.0, palette);
        paint_icon(
            ui.painter(),
            Rect::from_center_size(chevron_rect.center(), egui::Vec2::splat(14.0)),
            icon,
            color,
        );
        chevron.widget_info(|| {
            WidgetInfo::selected(Role::DisclosureTriangle, true, expanded, row.label)
        });
    }

    paint_icon(
        ui.painter(),
        Rect::from_center_size(
            pos2(rect.left() + 36.0, rect.center().y),
            egui::Vec2::splat(17.0),
        ),
        row.icon,
        palette.accent,
    );
    let count_w = paint_count(ui, rect, Some(row.count), palette);
    let family = if row.selected {
        semibold()
    } else {
        FontFamily::Proportional
    };
    let text = elided(
        ui,
        row.label,
        FontId::new(14.0, family),
        palette.text_primary,
        rect.width() - 60.0 - count_w,
    );
    let was_elided = text.elided;
    let pos = pos2(rect.left() + 52.0, rect.center().y - text.size().y * 0.5);
    ui.painter().galley(pos, text, palette.text_primary);
    response.widget_info(|| WidgetInfo::selected(Role::Button, true, row.selected, row.label));
    let response = if was_elided {
        response.on_hover_text(row.label)
    } else {
        response
    };
    TreeRowResponse {
        toggled,
        row: response,
    }
}

/// Two-line entry in the center list.
pub struct EntryRow<'a> {
    pub icon: Icon,
    pub title: &'a str,
    pub subtitle: &'a str,
    pub selected: bool,
    /// Warning glyph and its explanation (weak, reused or expired entries).
    pub warning: Option<&'a str>,
}

/// Renders an [`EntryRow`] of the given `height`.
pub fn entry_row(ui: &mut Ui, row: &EntryRow<'_>, height: f32, palette: &VaultPalette) -> Response {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    paint_row_background(ui, &response, rect, row.selected, palette);
    paint_icon(
        ui.painter(),
        Rect::from_center_size(
            pos2(rect.left() + 24.0, rect.center().y),
            egui::Vec2::splat(21.0),
        ),
        row.icon,
        palette.accent,
    );

    let mut right = rect.right() - 12.0;
    if row.warning.is_some() {
        let r = Rect::from_center_size(pos2(right - 8.0, rect.center().y), vec2(16.0, 16.0));
        paint_icon(ui.painter(), r, Icon::Warning, palette.warning);
        right = r.left() - 6.0;
    }

    let left = rect.left() + 47.0;
    let title = elided(
        ui,
        row.title,
        FontId::new(14.5, semibold()),
        palette.text_primary,
        right - left,
    );
    let sub_color = if row.selected {
        palette.text_primary
    } else {
        palette.text_muted
    };
    let subtitle = elided(
        ui,
        row.subtitle,
        FontId::proportional(12.5),
        sub_color,
        right - left,
    );
    let gap = if row.subtitle.is_empty() { 0.0 } else { 3.0 };
    let block = title.size().y + gap + if gap > 0.0 { subtitle.size().y } else { 0.0 };
    let top = rect.center().y - block * 0.5;
    let sub_y = top + title.size().y + gap;
    ui.painter()
        .galley(pos2(left, top), title, palette.text_primary);
    if gap > 0.0 {
        ui.painter().galley(pos2(left, sub_y), subtitle, sub_color);
    }

    response.widget_info(|| {
        let label = match row.warning {
            Some(w) => format!("{}, {}, {w}", row.title, row.subtitle),
            None => format!("{}, {}", row.title, row.subtitle),
        };
        WidgetInfo::selected(Role::ListItem, true, row.selected, label)
    });
    match row.warning {
        Some(w) => response.on_hover_text(w),
        None => response,
    }
}

/// Rounded card used for groups of related fields.
pub fn card<R>(ui: &mut Ui, palette: &VaultPalette, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::NONE
        .fill(palette.bg_surface)
        .stroke(Stroke::new(1.0, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(16, 3))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            add(ui)
        })
        .inner
}

/// Hairline between two rows of a [`card`].
pub fn card_divider(ui: &mut Ui, palette: &VaultPalette) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, palette.hairline());
}

/// Label-over-value row with right-aligned, vertically centered actions.
///
/// `actions` is laid out right to left, so its first widget ends up at the right edge and lines
/// up with the same action in neighbouring rows.
pub fn field_row(
    ui: &mut Ui,
    action_count: usize,
    label: impl FnOnce(&mut Ui),
    value: impl FnOnce(&mut Ui),
    actions: impl FnOnce(&mut Ui),
) {
    let origin = ui.cursor().min;
    let full_w = ui.available_width();
    let actions_w = action_count as f32 * 34.0;
    let pad = ui.spacing().button_padding.y + 5.0;

    let text_rect = Rect::from_min_size(
        origin + vec2(0.0, pad),
        vec2((full_w - actions_w - 8.0).max(60.0), f32::INFINITY),
    );
    let mut text_ui = ui.new_child(
        UiBuilder::new()
            .id_salt("text")
            .max_rect(text_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    text_ui.spacing_mut().item_spacing.y = 3.0;
    label(&mut text_ui);
    value(&mut text_ui);
    let height = (text_ui.min_rect().height() + 2.0 * pad).max(40.0);

    let row = Rect::from_min_size(origin, vec2(full_w, height));
    if action_count > 0 {
        let actions_rect = Rect::from_min_max(pos2(row.right() - actions_w, row.top()), row.max);
        let mut actions_ui = ui.new_child(
            UiBuilder::new()
                .id_salt("actions")
                .max_rect(actions_rect)
                .layout(Layout::right_to_left(Align::Center)),
        );
        actions_ui.spacing_mut().item_spacing.x = 4.0;
        actions(&mut actions_ui);
    }
    ui.allocate_rect(row, Sense::hover());
}

/// Small muted caption above a value.
pub fn field_label(ui: &mut Ui, text: &str, palette: &VaultPalette) {
    ui.label(RichText::new(text).size(12.5).color(mix(
        palette.text_muted,
        palette.text_primary,
        0.35,
    )));
}

/// Full-width framed text input with an optional trailing icon button.
///
/// Returns the text response and whether the trailing button was clicked.
pub fn input_field(
    ui: &mut Ui,
    value: &mut String,
    masked: bool,
    hint: &str,
    trailing: Option<(Icon, &str)>,
    palette: &VaultPalette,
) -> (Response, bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::hover());
    let background = ui.painter().add(Shape::Noop);
    let mut inner = ui.new_child(
        UiBuilder::new()
            .max_rect(Rect::from_min_max(
                pos2(rect.left() + 13.0, rect.top()),
                pos2(rect.right() - 6.0, rect.bottom()),
            ))
            .layout(Layout::right_to_left(Align::Center)),
    );
    inner.spacing_mut().item_spacing.x = 4.0;
    let clicked =
        trailing.is_some_and(|(icon, tip)| icon_button(&mut inner, icon, palette, tip).clicked());
    let response = inner.add(
        egui::TextEdit::singleline(value)
            .password(masked)
            .frame(egui::Frame::NONE)
            .desired_width(f32::INFINITY)
            .align(Align2::LEFT_CENTER)
            .hint_text(RichText::new(hint).color(palette.text_muted)),
    );
    let stroke = if response.has_focus() {
        Stroke::new(1.5, palette.accent)
    } else {
        Stroke::new(1.0, palette.border)
    };
    ui.painter().set(
        background,
        egui::epaint::RectShape::new(
            rect,
            CornerRadius::same(8),
            mix(palette.bg_canvas, palette.text_primary, 0.04),
            stroke,
            StrokeKind::Inside,
        ),
    );
    (response, clicked)
}

/// Gives the keyboard to a text box and selects its `text`, so typing replaces it.
pub fn focus_selected(ui: &Ui, field: &Response, text: &str) {
    field.request_focus();
    let mut state = egui::text_edit::TextEditState::load(ui.ctx(), field.id).unwrap_or_default();
    let end = egui::text::CCursor::new(text.chars().count());
    let all = egui::text::CCursorRange::two(egui::text::CCursor::new(0), end);
    state.cursor.set_char_range(Some(all));
    state.store(ui.ctx(), field.id);
}

/// Shared settings navigation and fixed footer. The body scrolls independently per page.
pub(super) fn settings_panes<P: Copy + PartialEq, R>(
    ui: &mut Ui,
    palette: &VaultPalette,
    pages: &[(P, Icon, &str)],
    current: P,
    body: impl FnOnce(&mut Ui, P) -> R,
    footer: impl FnOnce(&mut Ui, R),
) {
    let height = (ui.ctx().content_rect().height() - 144.0).clamp(200.0, 488.0);
    let width = ui.available_width();
    let side = (width * 0.24).clamp(158.0, 192.0);
    let gap = 16.0;
    let main = (width - side - gap).max(300.0);
    let mut index = pages.iter().position(|item| item.0 == current).unwrap_or(0);
    ui.spacing_mut().item_spacing.x = gap;
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(vec2(side, height), Layout::top_down(Align::Min), |ui| {
            ui.set_width(side);
            ui.set_height(height);
            egui::ScrollArea::vertical()
                .id_salt("settings_nav")
                .show(ui, |ui| {
                    for (i, &(_, icon, title)) in pages.iter().enumerate() {
                        if nav_row(ui, icon, title, i == index, None, palette).clicked() {
                            index = i;
                        }
                    }
                });
        });
        let (page, _, title) = pages[index];
        ui.allocate_ui_with_layout(vec2(main, height), Layout::top_down(Align::Min), |ui| {
            egui::Frame::NONE
                .fill(palette.bg_canvas)
                .corner_radius(10.0)
                .inner_margin(16.0)
                .show(ui, |ui| {
                    ui.set_width(main - 32.0);
                    ui.set_height(height - 32.0);
                    ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                    ui.label(semibold_text(title, 19.0).color(palette.text_primary));
                    card_divider(ui, palette);
                    let body_height = (ui.available_height() - 48.0).max(70.0);
                    let result = egui::ScrollArea::vertical()
                        .id_salt(("settings_body", index))
                        .auto_shrink([false, false])
                        .max_height(body_height)
                        .show(ui, |ui| ui.push_id(index, |ui| body(ui, page)).inner);
                    footer(ui, result.inner);
                });
        });
    });
}

/// Keep the native button's sizing, keyboard input and accessibility. Paint
/// the background behind its label once the current pointer state is known.
fn settings_action(
    ui: &mut Ui,
    button: egui::Button<'_>,
    palette: &VaultPalette,
    primary: bool,
    enabled: bool,
) -> bool {
    let background = ui.painter().add(Shape::Noop);
    let button = button.fill(Color32::TRANSPARENT).stroke(Stroke::NONE);
    let response = ui.add_enabled(enabled, button);
    let (fill, stroke) = if !response.enabled() {
        (mix(palette.bg_canvas, palette.accent, 0.32), Stroke::NONE)
    } else {
        let down = response.is_pointer_button_down_on();
        let hot = response.hovered() || response.has_focus() || down;
        if response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if primary {
            let shade = if palette.dark {
                Color32::WHITE
            } else {
                Color32::BLACK
            };
            let fill = if down {
                mix(palette.accent, shade, 0.48)
            } else if hot {
                mix(palette.accent, shade, 0.32)
            } else {
                palette.accent
            };
            (fill, Stroke::NONE)
        } else if hot {
            let weight = if down { 0.24 } else { 0.13 };
            let fill = mix(palette.bg_canvas, palette.accent, weight);
            (fill, Stroke::new(1.0, palette.accent))
        } else {
            (Color32::TRANSPARENT, Stroke::new(1.0, palette.border))
        }
    };
    ui.painter().set(
        background,
        egui::epaint::RectShape::new(
            response.rect,
            CornerRadius::same(9),
            fill,
            stroke,
            StrokeKind::Inside,
        ),
    );
    focus_ring(ui, &response, response.rect.expand(2.0), 11.0, palette);
    response.clicked()
}

pub(super) fn settings_secondary(ui: &mut Ui, label: &str, palette: &VaultPalette) -> bool {
    settings_action(ui, secondary_button(label, palette), palette, false, true)
}

/// Reserve the actions first so long translations cannot push them off screen.
pub(super) fn settings_footer(
    ui: &mut Ui,
    palette: &VaultPalette,
    hint: &str,
    confirm: &str,
    cancel: Option<&str>,
    enabled: bool,
) -> (bool, bool) {
    let size = vec2(ui.available_width(), 40.0);
    ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), |ui| {
        let ok = settings_action(ui, primary_button(confirm, palette), palette, true, enabled);
        let cancelled = cancel.is_some_and(|label| settings_secondary(ui, label, palette));
        if !hint.is_empty() {
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let text = RichText::new(hint).size(13.0).color(palette.text_muted);
                ui.add(egui::Label::new(text).truncate())
                    .on_hover_text(hint);
            });
        }
        (ok, cancelled)
    })
    .inner
}

pub(super) fn setting(
    ui: &mut Ui,
    title: &str,
    hint: &str,
    control_width: f32,
    palette: &VaultPalette,
    control: impl FnOnce(&mut Ui),
) {
    setting_row(
        ui,
        semibold_text(title, 15.0),
        hint,
        control_width,
        palette,
        control,
    );
}

fn setting_row(
    ui: &mut Ui,
    title: RichText,
    hint: &str,
    control_width: f32,
    palette: &VaultPalette,
    control: impl FnOnce(&mut Ui),
) {
    ui.add_space(5.0);
    let width = ui.available_width();
    let label_width = (width - control_width - ui.spacing().item_spacing.x).max(80.0);
    ui.horizontal_top(|ui| {
        let layout = if hint.is_empty() {
            Layout::left_to_right(Align::Center)
        } else {
            Layout::top_down(Align::Min)
        };
        let labels = ui.allocate_ui_with_layout(vec2(label_width, 32.0), layout, |ui| {
            ui.set_width(label_width);
            ui.spacing_mut().item_spacing.y = 4.0;
            let label = title.color(palette.text_primary);
            ui.add(egui::Label::new(label).selectable(false).wrap());
            if !hint.is_empty() {
                let text = RichText::new(hint).size(13.0).color(palette.text_muted);
                ui.add(egui::Label::new(text).selectable(false).wrap());
            }
        });
        let size = vec2(control_width, labels.response.rect.height().max(32.0));
        ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), control);
    });
    ui.add_space(5.0);
}

pub(super) fn switch(
    ui: &mut Ui,
    value: &mut bool,
    title: &str,
    hint: &str,
    palette: &VaultPalette,
) {
    switch_row(ui, value, title, palette, |ui| {
        setting(ui, title, hint, 46.0, palette, |ui| {
            ui.allocate_space(vec2(42.0, 24.0));
        });
    });
}

/// Subordinate preference with an inset caption and the same switch column as its parent.
pub(super) fn nested_switch(
    ui: &mut Ui,
    value: &mut bool,
    title: &str,
    hint: &str,
    icon: Icon,
    palette: &VaultPalette,
) {
    switch_row(ui, value, title, palette, |ui| {
        let frame = egui::Frame::NONE
            .fill(mix(palette.bg_canvas, palette.accent, 0.06))
            .corner_radius(8.0)
            // Extend the tint into the preferences gutter without moving the switch.
            .inner_margin(egui::Margin {
                left: 36,
                right: 12,
                ..Default::default()
            })
            .outer_margin(egui::Margin {
                right: -12,
                ..Default::default()
            })
            .show(ui, |ui| {
                setting_row(ui, semibold_text(title, 14.0), hint, 46.0, palette, |ui| {
                    ui.allocate_space(vec2(42.0, 24.0));
                });
            });
        let center = frame.response.rect.left_top() + vec2(18.0, 14.0);
        paint_icon(
            ui.painter(),
            Rect::from_center_size(center, Vec2::splat(16.0)),
            icon,
            palette.accent,
        );
    });
}

fn switch_row(
    ui: &mut Ui,
    value: &mut bool,
    title: &str,
    palette: &VaultPalette,
    contents: impl FnOnce(&mut Ui),
) {
    // A single accessible target covers both the caption and the switch.
    let row = ui.scope_builder(UiBuilder::new().sense(Sense::click()), contents);
    let mut response = row.response.on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.clicked() {
        *value = !*value;
        response.mark_changed();
    }
    response.widget_info(|| WidgetInfo::selected(Role::CheckBox, ui.is_enabled(), *value, title));
    let center = response.rect.right_center() - vec2(21.0, 0.0);
    let rect = Rect::from_center_size(center, vec2(42.0, 24.0));
    let t = ui.ctx().animate_bool_with_time(response.id, *value, 0.12);
    let track = mix(palette.border, palette.accent, t);
    let thumb = mix(palette.text_primary, palette.on_accent, t);
    let x = rect.left() + 12.0 + t * 18.0;
    ui.painter().rect_filled(rect, 12.0, track);
    ui.painter().circle_filled(pos2(x, center.y), 9.0, thumb);
    if response.has_focus() || response.hovered() {
        ui.painter().rect_stroke(
            rect.expand(2.0),
            14.0,
            Stroke::new(1.0, palette.accent),
            StrokeKind::Outside,
        );
    }
}

/// Centered modal with a title and a close button, shared by every dialog.
///
/// Returns the content result and whether the user dismissed the dialog (close button, `Escape`
/// or a click outside).
pub fn modal_dialog<R>(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    width: f32,
    palette: &VaultPalette,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, bool) {
    let (result, closed, dismissed) = dialog(ctx, id, (title, "Esc", None), width, palette, add);
    (result, closed || dismissed)
}

/// [`modal_dialog`] for a form: only its close button leaves it, so `Escape` or a click outside
/// cannot throw away what was typed. `labels` are the title and the name of the close button.
pub fn form_dialog<R>(
    ctx: &egui::Context,
    id: &str,
    labels: (&str, &str),
    width: f32,
    palette: &VaultPalette,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, bool) {
    let (result, closed, _) = dialog(ctx, id, (labels.0, labels.1, None), width, palette, add);
    (result, closed)
}

pub(crate) fn entry_dialog<R>(
    ctx: &egui::Context,
    labels: (&str, &str),
    entry: &str,
    width: f32,
    palette: &VaultPalette,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, bool) {
    let (result, closed, _) = dialog(
        ctx,
        "entry_editor",
        (labels.0, labels.1, Some(entry)),
        width,
        palette,
        add,
    );
    (result, closed)
}

/// Returns the content result, whether the close button was clicked, and whether `Escape` or a
/// click outside asked to leave.
fn dialog<R>(
    ctx: &egui::Context,
    id: &str,
    (title, close, subtitle): (&str, &str, Option<&str>),
    width: f32,
    palette: &VaultPalette,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, bool, bool) {
    let frame = egui::Frame::popup(&ctx.global_style())
        .fill(palette.bg_sidebar)
        .corner_radius(14.0)
        .inner_margin(20.0);
    let modal = egui::Modal::new(egui::Id::unique(("rustpass_dialog", id)))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(width.min(ctx.content_rect().width() - 72.0));
            let closed = ui
                .horizontal(|ui| {
                    if let Some(name) = subtitle {
                        let (tile, _) = ui.allocate_exact_size(vec2(40., 40.), Sense::hover());
                        ui.painter().rect_filled(tile, 10., palette.bg_surface);
                        ui.painter().rect_stroke(
                            tile,
                            10.,
                            Stroke::new(1., palette.border),
                            egui::StrokeKind::Inside,
                        );
                        paint_icon(
                            ui.painter(),
                            Rect::from_center_size(tile.center(), vec2(22., 22.)),
                            Icon::Key,
                            palette.accent,
                        );
                        ui.add_space(6.);
                        let width = (ui.available_width() - 50.).max(1.);
                        ui.vertical(|ui| {
                            ui.set_width(width);
                            ui.spacing_mut().item_spacing.y = 1.;
                            ui.add(
                                egui::Label::new(
                                    semibold_text(title, 19.).color(palette.text_primary),
                                )
                                .truncate(),
                            );
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(name)
                                        .size(13.)
                                        .color(palette.text_muted),
                                )
                                .truncate(),
                            );
                        });
                    } else {
                        ui.label(semibold_text(title, 19.0).color(palette.text_primary));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        icon_button(ui, Icon::Close, palette, close).clicked()
                    })
                    .inner
                })
                .inner;
            ui.add_space(8.0);
            (add(ui), closed)
        });
    let dismissed = modal.should_close();
    let (result, closed) = modal.inner;
    (result, closed, dismissed)
}

/// Right-aligned `[cancel] [confirm]`; returns which one was clicked.
pub fn dialog_buttons(
    ui: &mut egui::Ui,
    confirm: egui::Button<'_>,
    enabled: bool,
    palette: &VaultPalette,
    t: &crate::i18n::Texts,
) -> (bool, bool) {
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let ok = ui.add_enabled(enabled, confirm).clicked();
            let cancel = ui.add(secondary_button(t.cancel, palette)).clicked();
            (ok, cancel)
        })
        .inner
    })
    .inner
}

/// Answer given to a small dialog, once per frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogResult {
    Open,
    Cancelled,
    Confirmed,
}

/// Asks before something is lost. `labels` are the safe answer and the destructive one: the safe
/// one holds the keyboard, so `Enter` and `Escape` never destroy anything.
pub fn confirm_dialog(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    body: &str,
    labels: [&str; 2],
    palette: &VaultPalette,
) -> DialogResult {
    let ((answer, focus), dismissed) = modal_dialog(ctx, id, title, 340.0, palette, |ui| {
        ui.label(RichText::new(body).color(palette.text_muted));
        ui.add_space(14.0);
        let row = vec2(ui.available_width(), 36.0);
        ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
            let button =
                secondary_button(labels[1], palette).stroke(Stroke::new(1.0, palette.danger));
            let confirm = ui.add(button);
            let cancel = ui.add(secondary_button(labels[0], palette));
            if !confirm.has_focus() && !cancel.has_focus() {
                cancel.request_focus();
            }
            for button in [&confirm, &cancel] {
                focus_ring(ui, button, button.rect, 9.0, palette);
            }
            let answer = if confirm.clicked() {
                DialogResult::Confirmed
            } else if cancel.clicked() {
                DialogResult::Cancelled
            } else {
                DialogResult::Open
            };
            (answer, [confirm.id, cancel.id])
        })
        .inner
    });
    let answer = match answer {
        DialogResult::Open if dismissed => DialogResult::Cancelled,
        other => other,
    };
    if answer != DialogResult::Open {
        // The keyboard goes back at once: the next shortcut must not wait for another frame.
        ctx.memory_mut(|m| focus.iter().for_each(|&id| m.surrender_focus(id)));
    }
    answer
}

/// One form line: a fixed-width label, then the control filling the rest of the line.
pub fn form_row<R>(
    ui: &mut Ui,
    label: &str,
    palette: &VaultPalette,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(150.0, 40.0), Sense::hover());
        let text = elided(
            ui,
            label,
            FontId::proportional(14.0),
            palette.text_primary,
            rect.width() - 8.0,
        );
        let pos = pos2(rect.left(), rect.center().y - text.size().y / 2.0);
        ui.painter().galley(pos, text, palette.text_primary);
        add(ui)
    })
    .inner
}

/// Row of mutually exclusive choices; returns the newly clicked one.
pub fn segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    current: T,
    choices: &[(T, &str)],
    palette: &VaultPalette,
) -> Option<T> {
    let mut clicked = None;
    // Wraps in a narrow dialog instead of pushing it wider than the window.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for &(value, label) in choices {
            let selected = value == current;
            let text = RichText::new(label).size(13.5).color(if selected {
                palette.text_primary
            } else {
                palette.text_muted
            });
            let button = egui::Button::selectable(selected, text)
                .corner_radius(8.0)
                .min_size(vec2(0.0, 30.0));
            if ui.add(button).clicked() && !selected {
                clicked = Some(value);
            }
        }
    });
    clicked
}

/// Collapsible section title with a chevron; returns whether the section is open.
pub fn section_header(
    ui: &mut Ui,
    id_salt: impl egui::AsIdSalt,
    title: &str,
    default_open: bool,
    palette: &VaultPalette,
) -> bool {
    let id = ui.make_persistent_id(id_salt);
    let mut open = ui
        .data_mut(|d| d.get_persisted::<bool>(id))
        .unwrap_or(default_open);
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 38.0), Sense::click());
    if response.clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_persisted(id, open));
    }
    if response.hovered() {
        ui.painter().rect_filled(rect, 8.0, palette.bg_elevated);
    }
    focus_ring(ui, &response, rect, 8.0, palette);
    let chevron = if open {
        Icon::ChevronDown
    } else {
        Icon::ChevronRight
    };
    paint_icon(
        ui.painter(),
        Rect::from_center_size(pos2(rect.left() + 13.0, rect.center().y), vec2(16.0, 16.0)),
        chevron,
        palette.text_primary,
    );
    let text = elided(
        ui,
        title,
        FontId::new(16.0, semibold()),
        palette.text_primary,
        rect.width() - 40.0,
    );
    let pos = pos2(rect.left() + 32.0, rect.center().y - text.size().y * 0.5);
    ui.painter().galley(pos, text, palette.text_primary);
    response.widget_info(|| WidgetInfo::selected(Role::DisclosureTriangle, true, open, title));
    open
}

/// Circular countdown: a muted track with the remaining fraction in `color`.
pub fn countdown_ring(ui: &mut Ui, fraction: f32, color: Color32, palette: &VaultPalette) {
    let (rect, _) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::hover());
    let radius = 8.5;
    ui.painter().circle_stroke(
        rect.center(),
        radius,
        Stroke::new(2.4, mix(palette.bg_surface, color, 0.28)),
    );
    let fraction = fraction.clamp(0.0, 1.0);
    let steps = (fraction * 40.0).ceil() as usize;
    if steps > 0 {
        let points = (0..=steps)
            .map(|i| {
                let a = -std::f32::consts::FRAC_PI_2
                    - fraction * std::f32::consts::TAU * i as f32 / steps as f32;
                rect.center() + vec2(a.cos(), a.sin()) * radius
            })
            .collect();
        ui.painter()
            .add(Shape::line(points, Stroke::new(2.4, color)));
    }
}

pub(crate) fn menu_spacing(ui: &mut egui::Ui) {
    ui.spacing_mut().button_padding.y = 5.0;
}

// Reserve a fixed icon column without depending on spaces or a symbol font.
fn menu_label(ui: &egui::Ui, label: &str) -> egui::text::LayoutJob {
    use egui::text::{LayoutJob, TextFormat};
    let mut job = LayoutJob::default();
    let font = egui::TextStyle::Button.resolve(ui.style());
    job.append(
        label,
        23.0,
        TextFormat::simple(font, ui.visuals().text_color()),
    );
    job
}

fn menu_icon(ui: &egui::Ui, row: &egui::Response, icon: Icon) {
    let center = row.rect.left_center() + vec2(ui.spacing().button_padding.x + 8.0, 0.0);
    let color = if row.hovered() || row.has_focus() {
        ui.visuals().strong_text_color()
    } else {
        ui.visuals().text_color()
    };
    let opacity = if row.enabled() { 0.85 } else { 0.35 };
    paint_icon(
        ui.painter(),
        Rect::from_center_size(center, vec2(16.0, 16.0)),
        icon,
        color.gamma_multiply(opacity),
    );
}

pub(crate) fn submenu(ui: &mut egui::Ui, icon: Icon, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    let title = menu_label(ui, label);
    let row = ui.menu_button(title, |ui| {
        menu_spacing(ui);
        add(ui);
    });
    menu_icon(ui, &row.response, icon);
}

pub(crate) fn menu_item(ui: &mut egui::Ui, enabled: bool, icon: Icon, label: &str) -> bool {
    let button = egui::Button::new(menu_label(ui, label));
    let row = ui.add_enabled(enabled, button);
    menu_icon(ui, &row, icon);
    if row.clicked() {
        ui.close();
    }
    row.clicked()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::ThemeChoice;
    use crate::ui::themes::resolve_palette;

    #[test]
    fn fingerprint_and_label_activate_once_and_waiting_blocks_reentry() {
        let ctx = egui::Context::default();
        crate::ui::fonts::configure_fonts(&ctx);
        let palette = resolve_palette(ThemeChoice::RelayDark);
        let mut bounds = None;
        for (x, waiting) in [(39.0, false), (135.0, false), (39.0, true)] {
            let mut clicks = 0;
            let mut pos = egui::Pos2::ZERO;
            for pressed in [None, Some(true), Some(false), None] {
                let mut input = egui::RawInput::default();
                if let Some(pressed) = pressed {
                    input.events.push(egui::Event::PointerMoved(pos));
                    input.events.push(egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    });
                }
                let mut output = ctx.run_ui(input, |ui| {
                    ui.set_width(400.0);
                    let response = biometric_button(
                        ui,
                        "Unlock with Touch ID",
                        "Rest your finger on the Touch ID sensor",
                        Icon::Fingerprint,
                        waiting,
                        &palette,
                    );
                    assert_eq!(*bounds.get_or_insert(response.rect), response.rect);
                    pos = response.rect.left_center() + vec2(x, 0.0);
                    clicks += usize::from(response.clicked());
                });
                output.textures_delta.clear();
            }
            assert_eq!(clicks, usize::from(!waiting));
        }
    }

    #[test]
    fn clicking_the_switch_caption_toggles_exactly_once() {
        let ctx = egui::Context::default();
        crate::ui::fonts::configure_fonts(&ctx);
        let palette = resolve_palette(ThemeChoice::RelayDark);
        let mut value = false;
        let mut pos = egui::Pos2::ZERO;
        for pressed in [None, Some(true), Some(false), None] {
            let mut input = egui::RawInput::default();
            if let Some(pressed) = pressed {
                input.events.push(egui::Event::PointerMoved(pos));
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                });
            }
            let mut output = ctx.run_ui(input, |ui| {
                ui.set_width(360.0);
                pos = ui.next_widget_position() + vec2(12.0, 18.0);
                switch(ui, &mut value, "Auto-save", "", &palette);
            });
            output.textures_delta.clear();
        }
        assert!(value);
    }

    /// WCAG relative-luminance contrast ratio.
    fn contrast(a: Color32, b: Color32) -> f32 {
        let lum = |c: Color32| {
            let ch = |v: u8| {
                let v = f32::from(v) / 255.0;
                if v <= 0.040_45 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
        };
        let (x, y) = (lum(a) + 0.05, lum(b) + 0.05);
        x.max(y) / x.min(y)
    }

    #[test]
    fn relay_gallery_themes_meet_wcag_aa_on_every_surface() {
        for choice in [
            ThemeChoice::RelayDark,
            ThemeChoice::WorkspaceLight,
            ThemeChoice::SolarizedDark,
            ThemeChoice::ObsidianDark,
        ] {
            let p = resolve_palette(choice);
            for bg in [p.bg_canvas, p.bg_sidebar, p.bg_surface, p.selection_bg] {
                for (name, fg) in [
                    ("text", p.text_primary),
                    ("muted", p.text_muted),
                    ("accent", p.accent),
                    ("warning", p.warning),
                ] {
                    let ratio = contrast(fg, bg);
                    assert!(ratio >= 4.5, "{choice:?} {name} on {bg:?}: {ratio:.2}");
                }
            }
            assert!(
                contrast(p.on_accent, p.accent) >= 4.5,
                "{choice:?} on_accent"
            );
        }
    }

    #[test]
    fn tree_chevron_toggles_without_selecting_the_group() {
        let palette = resolve_palette(ThemeChoice::RelayDark);
        let ctx = egui::Context::default();
        crate::ui::fonts::configure_fonts(&ctx);
        let run = |events: Vec<egui::Event>| {
            let mut seen = (false, false, Rect::NOTHING);
            let input = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                let row = TreeRow {
                    icon: Icon::Folder,
                    label: "Work",
                    depth: 1,
                    expanded: Some(true),
                    selected: false,
                    count: 3,
                };
                let out = tree_row(ui, &row, &palette);
                seen = (out.toggled, out.row.clicked(), out.row.rect);
            });
            output.textures_delta.clear();
            seen
        };
        let click = |pos: egui::Pos2| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            run(vec![egui::Event::PointerMoved(pos)]);
            run(vec![button(true)]);
            let (toggled, clicked, _) = run(vec![button(false)]);
            (toggled, clicked)
        };
        run(vec![]);
        let (_, _, rect) = run(vec![]);
        assert_eq!(
            click(rect.left_center() + vec2(12.0, 0.0)),
            (true, false),
            "chevron"
        );
        assert_eq!(
            click(rect.center() + vec2(20.0, 0.0)),
            (false, true),
            "label"
        );
    }
}
