//! UTC calendar for the draft entry. Browsing a month never edits the timestamp.
use super::*;
use crate::timestamp::Timestamp;

const DAY: i64 = 86_400;

fn enabled_date(expiry: Timestamp, creation: Timestamp, now: Timestamp) -> Timestamp {
    if expiry == creation || expiry == Timestamp::UNIX_EPOCH {
        Timestamp::from_unix_seconds(now.unix_seconds() + 30 * DAY).unwrap_or(now)
    } else {
        expiry
    }
}

fn choose(previous: Timestamp, month: i32, day: i32) -> Option<Timestamp> {
    let year = month / 12;
    let number = month % 12 + 1;
    let date = format!("{year:04}-{number:02}-{day:02}");
    with_date(previous, &date)
}

fn with_date(previous: Timestamp, date: &str) -> Option<Timestamp> {
    if date == previous.date() {
        return Some(previous);
    }
    let iso = previous.iso8601();
    let (_, time) = iso.split_once('T')?;
    Timestamp::parse_rfc3339(&format!("{date}T{time}"))
}

fn initial_month(date: Timestamp) -> i32 {
    let iso = date.date();
    let mut parts = iso.rsplitn(3, '-');
    let _ = parts.next();
    let month = parts
        .next()
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(1);
    let year = parts
        .next()
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(1);
    year.clamp(1, 9999) * 12 + month - 1
}

const CELL: f32 = 38.;
const GAP: f32 = 2.;
const WIDTH: f32 = 7. * CELL + 6. * GAP;

fn date_field(
    ui: &mut egui::Ui,
    date: Timestamp,
    palette: &VaultPalette,
    t: &Texts,
) -> egui::Response {
    use crate::ui::vectors::paint_icon;
    use egui::{Align2, FontId, Rect, Vec2, vec2};
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), 40.), egui::Sense::click());
    let active = response.hovered()
        || response.has_focus()
        || egui::Popup::is_id_open(ui.ctx(), egui::Popup::default_response_id(&response));
    let ink = if active {
        palette.accent
    } else {
        palette.border
    };
    let painter = ui.painter_at(rect);
    painter.rect(
        rect,
        8.,
        palette.bg_canvas,
        (1., ink),
        egui::StrokeKind::Inside,
    );
    let left = rect.left_center();
    let right = rect.right_center();
    paint_icon(
        &painter,
        Rect::from_center_size(left + vec2(21., 0.), Vec2::splat(18.)),
        Icon::Calendar,
        palette.accent,
    );
    paint_icon(
        &painter,
        Rect::from_center_size(right - vec2(19., 0.), Vec2::splat(16.)),
        Icon::ChevronDown,
        palette.accent,
    );
    let stamp = date.date_and_seconds();
    painter.text(
        left + vec2(39., 0.),
        Align2::LEFT_CENTER,
        date.date(),
        FontId::proportional(14.),
        palette.text_primary,
    );
    if rect.width() >= 238.
        && let Some((_, time)) = stamp.split_once(' ')
    {
        painter.text(
            right - vec2(36., 0.),
            Align2::RIGHT_CENTER,
            format!("{time} UTC"),
            FontId::proportional(13.),
            palette.text_muted,
        );
    }
    let label = format!("{} · {stamp} UTC", t.lbl_expires);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &label));
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(label)
}

pub(super) fn show(
    ui: &mut egui::Ui,
    expires: &mut bool,
    expiry: &mut Timestamp,
    creation: Timestamp,
    palette: &VaultPalette,
    t: &Texts,
) {
    let caption = if *expires { "" } else { t.ed_enable_expiry };
    let toggle = ui
        .checkbox(expires, caption)
        .on_hover_text(t.ed_enable_expiry);
    toggle.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::CheckBox, true, *expires, t.ed_enable_expiry)
    });
    if toggle.changed() {
        if *expires {
            *expiry = enabled_date(*expiry, creation, Timestamp::now());
        }
        ui.ctx().request_repaint();
        return;
    }
    if !*expires {
        return;
    }
    let button = date_field(ui, *expiry, palette, t);
    let id = button.id.with("visible_month");
    if button.clicked() {
        ui.data_mut(|data| data.insert_temp(id, initial_month(*expiry)));
    }
    let frame = egui::Frame::popup(ui.style())
        .fill(palette.bg_surface)
        .stroke((1., palette.border))
        .corner_radius(12.)
        .inner_margin(12);
    egui::Popup::from_toggle_button_response(&button)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .frame(frame)
        .width(WIDTH + 26.)
        .show(|ui| {
            let mut month = ui
                .data(|data| data.get_temp::<i32>(id))
                .unwrap_or_else(|| initial_month(*expiry));
            if let Some(chosen) = calendar(ui, *expiry, &mut month, Timestamp::now(), palette, t) {
                *expiry = chosen;
                ui.close();
            }
            ui.data_mut(|data| data.insert_temp(id, month));
        });
}

fn header(ui: &mut egui::Ui, month: &mut i32, palette: &VaultPalette, t: &Texts) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.;
        if ui
            .add_enabled_ui(*month > 12, |ui| {
                icon_button(ui, Icon::ChevronLeft, palette, t.expiry_previous)
            })
            .inner
            .clicked()
        {
            *month -= 1;
        }
        let name = t
            .expiry_months
            .split_whitespace()
            .nth((*month % 12) as usize)
            .unwrap_or_default();
        let font = egui::FontId::new(16., crate::ui::fonts::semibold());
        let galley = ui
            .painter()
            .layout_no_wrap(name.to_owned(), font, palette.text_primary);
        let size = egui::vec2(WIDTH - 60., 30.);
        ui.allocate_ui_with_layout(
            size,
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_size(size);
                ui.add_space((size.x - galley.size().x - 49.) / 2.);
                ui.label(galley);
                ui.add_space(6.);
                let mut year = *month / 12;
                let value = egui::DragValue::new(&mut year)
                    .range(1..=9999)
                    .speed(0.1)
                    .update_while_editing(false);
                if ui
                    .add_sized([54., 28.], value)
                    .on_hover_text(t.expiry_year)
                    .changed()
                {
                    *month = year * 12 + *month % 12;
                }
            },
        );
        if ui
            .add_enabled_ui(*month < 119_999, |ui| {
                icon_button(ui, Icon::ChevronRight, palette, t.expiry_next)
            })
            .inner
            .clicked()
        {
            *month += 1;
        }
    });
}

fn calendar(
    ui: &mut egui::Ui,
    expiry: Timestamp,
    month: &mut i32,
    today: Timestamp,
    palette: &VaultPalette,
    t: &Texts,
) -> Option<Timestamp> {
    ui.set_width(WIDTH);
    ui.spacing_mut().item_spacing = egui::vec2(GAP, GAP);
    header(ui, month, palette, t);
    ui.add_space(6.);
    card_divider(ui, palette);
    ui.horizontal(|ui| {
        for name in t.expiry_week.split_whitespace() {
            ui.add_sized(
                [CELL, 30.],
                egui::Label::new(semibold_text(name, 12.).color(palette.text_muted)),
            );
        }
    });
    let first = choose(expiry, *month, 1)?;
    // Monday is column zero. The Unix epoch was a Thursday.
    let offset = (first.unix_seconds().div_euclid(DAY) + 3).rem_euclid(7) as i32;
    let days = (28..=31)
        .rev()
        .find(|&day| choose(expiry, *month, day).is_some())?;
    let mut selection = None;
    let now = today.date();
    // Reserve six weeks so an upward-opening popup keeps its arrows under the pointer.
    for row in 0..6 {
        ui.horizontal(|ui| {
            for col in 0..7 {
                let day = row * 7 + col + 1 - offset;
                let size = egui::vec2(CELL, 32.);
                if !(1..=days).contains(&day) {
                    ui.allocate_space(size);
                    continue;
                }
                let Some(candidate) = choose(expiry, *month, day) else {
                    continue;
                };
                let selected = candidate == expiry;
                let current = candidate.date() == now;
                let text = if selected {
                    semibold_text(day.to_string(), 14.).color(palette.on_accent)
                } else if current {
                    semibold_text(day.to_string(), 14.).color(palette.accent)
                } else {
                    RichText::new(day.to_string())
                        .size(14.)
                        .color(palette.text_primary)
                };
                let mut button = egui::Button::new(text)
                    .corner_radius(8.)
                    .frame_when_inactive(selected || current);
                if selected {
                    button = button.fill(palette.accent).stroke(egui::Stroke::NONE);
                } else if current {
                    button = button.stroke((1., palette.accent));
                }
                let response = ui.add_sized(size, button);
                response.widget_info(|| {
                    egui::WidgetInfo::selected(egui::Role::Button, true, selected, candidate.date())
                });
                if response.clicked() {
                    selection = Some(candidate);
                }
            }
        });
    }
    ui.add_space(6.);
    card_divider(ui, palette);
    ui.add_space(4.);
    ui.horizontal(|ui| {
        if accent_button(ui, None, t.expiry_today, palette).clicked() {
            selection = with_date(expiry, &now);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(format!("{} UTC", expiry.date_and_seconds()))
                    .size(12.)
                    .color(palette.text_muted),
            );
        });
    });
    selection
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_opens_and_selects_a_day_without_changing_time() {
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::apply_theme(&ctx, crate::settings::ThemeChoice::RelayDark);
        let mut enabled = true;
        let mut date = Timestamp::parse_rfc3339("2027-01-28T13:39:11Z").unwrap();
        let mut frame = |events| {
            let input = egui::RawInput {
                events,
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(800., 600.),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                ui.set_width(650.);
                ui.add_space(480.);
                form_row(ui, "Expires", &palette, |ui| {
                    show(
                        ui,
                        &mut enabled,
                        &mut date,
                        Timestamp::UNIX_EPOCH,
                        &palette,
                        texts(Language::English),
                    )
                });
            });
            output.textures_delta.clear();
            output.shapes
        };
        for _ in 0..3 {
            frame(vec![]);
        }
        let locate = |shapes: &[egui::epaint::ClippedShape], target: &str| {
            shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(text) if text.galley.text() == target => {
                        Some(text.pos + text.galley.size() * 0.5)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {target}"))
        };
        let field = locate(&frame(vec![]), "2027-01-28");
        let mut click = |pos: egui::Pos2| {
            frame(vec![egui::Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                frame(vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                }]);
            }
            for _ in 0..3 {
                frame(vec![]);
            }
            frame(vec![])
        };
        let mut shapes = click(field);
        // The popup opens above the field. Keep clicking the same points across
        // four-, five- and six-week months, allowing the popup to settle each time.
        let y = locate(&shapes, "January").y;
        let prev = egui::pos2(locate(&shapes, "Mo").x, y);
        let next = egui::pos2(locate(&shapes, "Su").x, y);
        for (pos, months) in [
            (next, ["February", "March", "April", "May"]),
            (prev, ["April", "March", "February", "January"]),
        ] {
            for name in months {
                shapes = click(pos);
                assert_eq!(locate(&shapes, name).y, y, "{name}");
            }
        }
        click(locate(&shapes, "29"));
        assert_eq!(date.iso8601(), "2027-01-29T13:39:11Z");
    }

    #[test]
    fn calendar_aligns_weekdays_and_fits_each_language() {
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::apply_theme(&ctx, crate::settings::ThemeChoice::RelayDark);
        let expiry = Timestamp::parse_rfc3339("2027-01-28T13:39:11Z").unwrap();
        let today = Timestamp::parse_rfc3339("2027-01-22T12:00:00Z").unwrap();
        for &lang in Language::ALL {
            let t = texts(lang);
            assert_eq!(t.expiry_months.split_whitespace().count(), 12);
            assert_eq!(t.expiry_week.split_whitespace().count(), 7);
            for index in 0..12 {
                let mut month = initial_month(expiry) + index;
                let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                    assert!(calendar(ui, expiry, &mut month, today, &palette, t).is_none());
                });
                output.textures_delta.clear();
                let locate = |label: &str| {
                    output
                        .shapes
                        .iter()
                        .find_map(|shape| match &shape.shape {
                            egui::Shape::Text(text) if text.galley.text() == label => {
                                Some(egui::Rect::from_min_size(text.pos, text.galley.size()))
                            }
                            _ => None,
                        })
                        .unwrap_or_else(|| panic!("missing {label}"))
                };
                let name = locate(
                    t.expiry_months
                        .split_whitespace()
                        .nth(index as usize)
                        .unwrap(),
                );
                let year = locate("2027");
                assert!(
                    ((name.left() + year.right() - WIDTH) / 2.).abs() < 5.,
                    "{name:?} {year:?}"
                );
                assert!(locate(t.expiry_today).right() < locate("2027-01-28 13:39:11 UTC").left());
                if index == 0 {
                    for (i, weekday) in t.expiry_week.split_whitespace().enumerate() {
                        let x = locate(weekday).center().x;
                        let day = locate(&(i + 4).to_string());
                        assert!((day.center().x - x).abs() < 1.5, "{weekday} {x} {day:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn calendar_preserves_utc_time_and_rejects_invalid_days() {
        let date = Timestamp::parse_rfc3339("2024-02-01T03:04:05Z").unwrap();
        let month = initial_month(date);
        assert_eq!(
            choose(date, month, 29).unwrap().iso8601(),
            "2024-02-29T03:04:05Z"
        );
        assert!(choose(date, month + 12, 29).is_none());
        assert_eq!(choose(date, month, 1), Some(date));
    }

    #[test]
    fn only_unset_dates_receive_a_new_deadline() {
        let created = Timestamp::from_unix_seconds(DAY).unwrap();
        let now = Timestamp::from_unix_seconds(3 * DAY).unwrap();
        for unset in [created, Timestamp::UNIX_EPOCH] {
            assert_eq!(enabled_date(unset, created, now).unix_seconds(), 33 * DAY);
        }
        let old = Timestamp::from_unix_seconds(2 * DAY).unwrap();
        assert_eq!(enabled_date(old, created, now), old);
    }
}
