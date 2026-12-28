//! Edit placeholders only. The draft remains the sole source of truth.
use super::*;
use crate::autotype::DEFAULT_AUTOTYPE_SEQUENCE;
use crate::model::CustomAttribute;
use crate::ui::vectors::paint_icon;
use egui::{Key, Rect, Sense, Stroke, StrokeKind, Ui, vec2};

#[derive(Clone, Copy)]
enum Source {
    Existing(usize),
    Field(usize),
    Token(&'static str),
    Delay(u32),
}

enum Edit {
    Insert(Source, usize),
    Remove(usize),
}

// Keep every byte of recognized tokens, including aliases and case. Leave literals,
// escaped braces, malformed sequences and unfamiliar syntax to the raw editor.
fn split(raw: &str) -> Option<Vec<&str>> {
    let mut rest = raw;
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let (inner, tail) = rest.strip_prefix('{')?.split_once('}')?;
        if inner.contains('{') || inner.trim().is_empty() || parts.len() >= 128 {
            return None;
        }
        parts.push(&rest[..rest.len() - tail.len()]);
        rest = tail;
    }
    Some(parts)
}

fn apply(parts: &[&str], change: Edit, fields: &[CustomAttribute]) -> Option<String> {
    let mut out = parts.to_vec();
    let added;
    match change {
        Edit::Remove(i) => {
            out.get(i)?;
            out.remove(i);
        }
        Edit::Insert(source, mut at) => {
            if at > out.len() {
                return None;
            }
            let token = match source {
                Source::Existing(i) => {
                    out.get(i)?;
                    if i < at {
                        at -= 1;
                    }
                    out.remove(i)
                }
                Source::Field(i) => {
                    let name = &fields.get(i)?.key;
                    if !valid_name(name) {
                        return None;
                    }
                    added = format!("{{S:{name}}}");
                    &added
                }
                Source::Token(raw) => raw,
                Source::Delay(ms) => {
                    added = format!("{{DELAY={ms}}}");
                    &added
                }
            };
            out.insert(at, token);
        }
    }
    Some(out.concat())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name == name.trim() && !name.contains(['{', '}', '\n', '\r'])
}

fn style(token: &str, p: &VaultPalette, t: &Texts) -> (String, Icon, Color32) {
    let name = token[1..token.len() - 1].trim();
    let key = if p.dark {
        Color32::from_rgb(175, 200, 255)
    } else {
        Color32::from_rgb(38, 76, 143)
    };
    let custom = if p.dark {
        Color32::from_rgb(219, 181, 248)
    } else {
        Color32::from_rgb(100, 55, 135)
    };
    let upper = name.to_ascii_uppercase();
    match upper.as_str() {
        "USER" | "USERNAME" => (t.lbl_username.into(), Icon::User, p.accent),
        "PASS" | "PASSWORD" => (t.lbl_password.into(), Icon::Key, p.accent),
        "TITLE" => (t.lbl_title_req.into(), Icon::Note, p.accent),
        "URL" => ("URL".into(), Icon::ExternalLink, p.accent),
        "TIMEOTP" | "TOTP" => ("OTP".into(), Icon::Clock, p.accent),
        "TAB" => ("Tab".into(), Icon::Exit, key),
        "ENTER" | "RETURN" => ("Enter".into(), Icon::ArrowLeft, key),
        _ if upper.starts_with("S:") => (name[2..].trim().into(), Icon::Lock, custom),
        _ if upper.starts_with("DELAY=") || upper.starts_with("DELAY ") => (
            format!("{} {} ms", t.seq_delay, name[6..].trim()),
            Icon::Clock,
            p.warning,
        ),
        _ => (name.into(), Icon::Keyboard, key),
    }
}

fn chip(
    ui: &mut Ui,
    token: &str,
    source: Source,
    p: &VaultPalette,
    t: &Texts,
) -> (egui::Response, bool) {
    let (mut label, icon, color) = style(token, p, t);
    if matches!(source, Source::Delay(_)) {
        label = t.seq_delay.into();
    }
    let existing = matches!(source, Source::Existing(_));
    let mut job = egui::text::LayoutJob::simple_singleline(
        label.clone(),
        egui::FontId::proportional(13.),
        color,
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(184.);
    let text = ui.painter().layout_job(job);
    let size = vec2(text.size().x + if existing { 58. } else { 38. }, 34.);
    let (rect, r) = ui.allocate_exact_size(size, Sense::click_and_drag());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), &label));
    r.dnd_set_drag_payload(source);
    let active = r.hovered() || r.has_focus() || r.dragged();
    let bg = mix(p.bg_canvas, color, if active { 0.21 } else { 0.08 });
    let edge = if active {
        color
    } else {
        mix(p.bg_canvas, color, 0.42)
    };
    ui.painter().rect_filled(rect, 6., bg);
    ui.painter()
        .rect_stroke(rect, 6., Stroke::new(1., edge), StrokeKind::Inside);
    let left = rect.left_center();
    paint_icon(
        ui.painter(),
        Rect::from_center_size(left + vec2(15., 0.), vec2(14., 14.)),
        icon,
        color,
    );
    ui.painter()
        .galley(left + vec2(28., -text.size().y * 0.5), text, color);
    let mut remove = false;
    if existing {
        let close = Rect::from_center_size(rect.right_center() - vec2(14., 0.), vec2(23., 28.));
        let x = ui
            .interact(close, r.id.with("remove"), Sense::click())
            .on_hover_text(t.btn_remove);
        x.widget_info(|| {
            egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), t.btn_remove)
        });
        paint_icon(
            ui.painter(),
            Rect::from_center_size(close.center(), vec2(14., 14.)),
            Icon::Close,
            if x.hovered() || x.has_focus() {
                p.danger
            } else {
                color
            },
        );
        remove = x.clicked();
    }
    if r.dragged()
        && let Some(pos) = ui.ctx().pointer_hover_pos()
    {
        let painter = ui
            .ctx()
            .layer_painter(egui::LayerId::new(egui::Order::Tooltip, r.id));
        let preview = Rect::from_center_size(pos, size);
        painter.rect_filled(preview, 6., p.bg_elevated);
        painter.text(
            pos,
            egui::Align2::CENTER_CENTER,
            label.chars().take(26).collect::<String>(),
            egui::FontId::proportional(13.),
            color,
        );
    }
    (r, remove)
}

fn row(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        ui.add_sized(
            [100., 34.],
            egui::Label::new(RichText::new(label).size(13.).weak()).wrap(),
        );
        ui.horizontal_wrapped(add);
    });
}

pub(super) fn show_with_fields(
    ui: &mut Ui,
    sequence: &mut String,
    palette: &VaultPalette,
    t: &Texts,
    fields: &[CustomAttribute],
) {
    ui.weak(t.seq_intro);
    ui.add_space(6.);
    ui.horizontal(|ui| {
        ui.label(semibold_text(t.seq_heading, 15.));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if accent_button(ui, Some(Icon::Refresh), t.seq_default, palette).clicked() {
                sequence.clear();
            }
        });
    });
    let raw = if sequence.trim().is_empty() {
        DEFAULT_AUTOTYPE_SEQUENCE
    } else {
        sequence.as_str()
    };
    if let Some(parts) = split(raw) {
        let mut change = None;
        let mut slots = Vec::new();
        let frame = egui::Frame::NONE
            .inner_margin(12)
            .fill(palette.bg_canvas)
            .corner_radius(10)
            .stroke(Stroke::new(1., palette.border));
        let zone = frame
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    for (i, part) in parts.iter().enumerate() {
                        let (r, remove) = chip(ui, part, Source::Existing(i), palette, t);
                        slots.push((r.rect, r.id));
                        if r.clicked() {
                            r.request_focus();
                        }
                        if remove
                            || (r.has_focus()
                                && ui.input(|i| {
                                    i.key_pressed(Key::Delete) || i.key_pressed(Key::Backspace)
                                }))
                        {
                            change = Some(Edit::Remove(i));
                        } else if r.has_focus() {
                            ui.memory_mut(|m| {
                                m.set_focus_lock_filter(
                                    r.id,
                                    egui::EventFilter {
                                        horizontal_arrows: true,
                                        ..Default::default()
                                    },
                                )
                            });
                            if i > 0 && ui.input(|i| i.key_pressed(Key::ArrowLeft)) {
                                change = Some(Edit::Insert(Source::Existing(i), i - 1));
                            } else if i + 1 < parts.len()
                                && ui.input(|i| i.key_pressed(Key::ArrowRight))
                            {
                                change = Some(Edit::Insert(Source::Existing(i), i + 2));
                            }
                        }
                    }
                });
            })
            .response;
        if let Some(source) = zone.dnd_hover_payload::<Source>()
            && let Some(pos) = ui.ctx().pointer_hover_pos()
        {
            let at = slots
                .iter()
                .position(|(r, _)| pos.y < r.top() || (pos.y <= r.bottom() && pos.x < r.center().x))
                .unwrap_or(slots.len());
            let x = slots.get(at).map_or_else(
                || slots.last().unwrap().0.right_center() + vec2(3., 0.),
                |(r, _)| r.left_center() - vec2(3., 0.),
            );
            ui.painter().vline(
                x.x,
                x.y - 16.0..=x.y + 16.0,
                Stroke::new(2., palette.accent),
            );
            if zone.dnd_release_payload::<Source>().is_some() {
                change = Some(Edit::Insert(*source, at));
            }
        }
        ui.weak(t.seq_help);
        ui.add_space(6.);
        let mut add = |ui: &mut Ui, token: &str, source: Source| {
            if chip(ui, token, source, palette, t).0.clicked() {
                change = Some(Edit::Insert(source, parts.len()));
            }
        };
        egui::Frame::NONE
            .inner_margin(12)
            .fill(palette.bg_surface)
            .corner_radius(10)
            .stroke(Stroke::new(1., palette.border))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                row(ui, t.seq_fields, |ui| {
                    for token in ["{USERNAME}", "{PASSWORD}", "{TOTP}", "{URL}", "{TITLE}"] {
                        add(ui, token, Source::Token(token));
                    }
                });
                card_divider(ui, palette);
                row(ui, t.seq_keys, |ui| {
                    for token in ["{TAB}", "{ENTER}"] {
                        add(ui, token, Source::Token(token));
                    }
                });
                card_divider(ui, palette);
                row(ui, t.seq_timing, |ui| {
                    let id = ui.scope_id().with("delay_ms");
                    let mut ms = ui.data(|d| d.get_temp::<u32>(id)).unwrap_or(500);
                    add(ui, "{DELAY=500}", Source::Delay(ms));
                    if ui
                        .add(
                            egui::DragValue::new(&mut ms)
                                .range(0..=10_000)
                                .suffix(" ms"),
                        )
                        .changed()
                    {
                        ui.data_mut(|d| d.insert_temp(id, ms));
                    }
                });
                if fields.iter().any(|f| valid_name(&f.key)) {
                    card_divider(ui, palette);
                    row(ui, t.ins_attrs, |ui| {
                        for (i, f) in fields.iter().enumerate() {
                            if valid_name(&f.key) {
                                add(ui, &format!("{{S:{}}}", f.key), Source::Field(i));
                            }
                        }
                    });
                }
            });
        if let Some(edit) = change {
            if let Edit::Insert(Source::Existing(from), at) = &edit {
                let to = *at - usize::from(from < at);
                if let Some((_, id)) = slots.get(to) {
                    ui.memory_mut(|m| m.request_focus(*id));
                }
            }
            if let Some(new) = apply(&parts, edit, fields) {
                *sequence = new;
            }
        }
    } else {
        ui.weak(t.seq_complex);
    }
    egui::CollapsingHeader::new(RichText::new(t.seq_raw).color(palette.accent)).show(ui, |ui| {
        ui.add(
            egui::TextEdit::multiline(sequence)
                .font(egui::TextStyle::Monospace)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .hint_text(DEFAULT_AUTOTYPE_SEQUENCE),
        );
        if sequence.trim().is_empty() {
            ui.weak(t.seq_empty);
        }
        ui.weak(t.ed_at_placeholders);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorder_keeps_exact_placeholders_and_aliases() {
        let seq = "{user}{TAB}{ s:Mixed Case }{Return}";
        let parts = split(seq).unwrap();
        assert_eq!(parts.concat(), seq);
        let moved = apply(&parts, Edit::Insert(Source::Existing(0), 3), &[]).unwrap();
        assert_eq!(moved, "{TAB}{ s:Mixed Case }{user}{Return}");
        let restored = apply(
            &split(&moved).unwrap(),
            Edit::Insert(Source::Existing(2), 0),
            &[],
        )
        .unwrap();
        assert_eq!(restored, seq);
    }

    #[test]
    fn literal_and_escaped_input_stays_in_the_raw_editor() {
        for raw in [
            "literal{TAB}",
            "{{TAB}}",
            "{TAB} ",
            "{USER",
            "{TAB}{{}",
            "{ }",
        ] {
            assert!(split(raw).is_none());
        }
    }

    #[test]
    fn inserts_only_placeholders_and_removes_one_step() {
        let fields = [CustomAttribute {
            key: "Recovery token".to_owned(),
            value: "dummy".into(),
            protected: true,
        }];
        let seq = apply(
            &["{USER}", "{TAB}"],
            Edit::Insert(Source::Field(0), 1),
            &fields,
        )
        .unwrap();
        assert_eq!(seq, "{USER}{S:Recovery token}{TAB}");
        assert_eq!(
            apply(&split(&seq).unwrap(), Edit::Remove(1), &[]).unwrap(),
            "{USER}{TAB}"
        );
        assert_eq!(
            apply(&[], Edit::Insert(Source::Delay(500), 0), &[]).unwrap(),
            "{DELAY=500}"
        );
        assert!(!valid_name("name}{ENTER"));
    }
}
