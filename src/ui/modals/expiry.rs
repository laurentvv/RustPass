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

pub(super) fn show(
    ui: &mut egui::Ui,
    expires: &mut bool,
    expiry: &mut Timestamp,
    creation: Timestamp,
    palette: &VaultPalette,
    t: &Texts,
) {
    ui.horizontal_wrapped(|ui| {
        if ui.checkbox(expires, t.ed_enable_expiry).changed() && *expires {
            *expiry = enabled_date(*expiry, creation, Timestamp::now());
        }
        if !*expires {
            return;
        }
        let button = ui.add(
            egui::Button::new(format!("{} UTC  ▾", expiry.date_and_seconds()))
                .min_size(egui::vec2(0., 30.)),
        );
        let id = button.id.with("visible_month");
        if button.clicked() {
            ui.data_mut(|data| data.insert_temp(id, initial_month(*expiry)));
        }
        egui::Popup::from_toggle_button_response(&button)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .width(256.)
            .show(|ui| {
                let mut month = ui
                    .data(|data| data.get_temp::<i32>(id))
                    .unwrap_or_else(|| initial_month(*expiry));
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(month > 12, egui::Button::new("‹"))
                        .on_hover_text(t.expiry_previous)
                        .clicked()
                    {
                        month -= 1;
                    }
                    let mut year = month / 12;
                    if ui
                        .add(egui::DragValue::new(&mut year).range(1..=9999))
                        .on_hover_text(t.expiry_year)
                        .changed()
                    {
                        month = year * 12 + month % 12;
                    }
                    ui.strong(format!("/ {:02}", month % 12 + 1));
                    if ui
                        .add_enabled(month < 119_999, egui::Button::new("›"))
                        .on_hover_text(t.expiry_next)
                        .clicked()
                    {
                        month += 1;
                    }
                });
                ui.data_mut(|data| data.insert_temp(id, month));
                let Some(first) = choose(*expiry, month, 1) else {
                    return;
                };
                // The Unix epoch was a Thursday. Weeks here start on Monday.
                let offset = (first.unix_seconds().div_euclid(DAY) + 3).rem_euclid(7) as i32;
                let cell = egui::vec2(32., 28.);
                ui.spacing_mut().item_spacing = egui::vec2(4., 2.);
                ui.horizontal(|ui| {
                    for name in t.expiry_week.split_whitespace() {
                        ui.add_sized(
                            cell,
                            egui::Label::new(RichText::new(name).color(palette.text_muted)),
                        );
                    }
                });
                for row in 0..6 {
                    ui.horizontal(|ui| {
                        for col in 0..7 {
                            let day = row * 7 + col + 1 - offset;
                            if day >= 1
                                && let Some(candidate) = choose(*expiry, month, day)
                            {
                                if ui
                                    .add_sized(
                                        cell,
                                        egui::Button::selectable(
                                            candidate == *expiry,
                                            day.to_string(),
                                        ),
                                    )
                                    .clicked()
                                {
                                    *expiry = candidate;
                                    ui.close();
                                }
                            } else {
                                ui.allocate_space(cell);
                            }
                        }
                    });
                }
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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
