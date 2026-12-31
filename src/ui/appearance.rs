//! Application preferences. Vault-specific options stay in the database dialog.

use crate::i18n::{Language, Texts};
use crate::settings::{AppSettings, ThemeChoice, UiDensity};
use crate::ui::themes::{VaultPalette, concrete_theme, resolve_palette};
use crate::ui::vectors::{Icon, paint_icon};
use crate::ui::widgets::{
    card_divider, icon_button, modal_dialog, nested_switch, segmented, semibold_text, setting,
    settings_footer, settings_panes, settings_secondary, switch,
};
use eframe::egui::{
    self, Align, Align2, FontId, Layout, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui,
    Vec2, WidgetInfo, accesskit::Role, pos2, vec2,
};

/// Maximum cards per row. Narrow windows wrap instead of clipping the labels.
const COLUMNS: usize = 4;
const TEXT_SIZES: std::ops::RangeInclusive<u16> = 90..=120;
const TEXT_SIZE_STEP: u16 = 10;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    General,
    Appearance,
    Security,
    Privacy,
    Shortcuts,
    About,
}

#[derive(Default)]
pub struct Preferences {
    pub page: Page,
    query: String,
}

/// Returns (settings changed, open the active database settings).
pub fn show_preferences(
    ctx: &egui::Context,
    open: &mut bool,
    state: &mut Preferences,
    unlocked: bool,
    settings: &mut AppSettings,
    palette: &VaultPalette,
    t: &Texts,
) -> (bool, bool) {
    if !*open {
        return (false, false);
    }
    let snapshot = |s: &AppSettings| {
        (
            (
                s.theme,
                s.density,
                s.font_scale_pct,
                s.language,
                s.follow_system_language,
            ),
            (
                s.auto_save_on_change,
                s.auto_lock_idle_seconds,
                s.lock_on_session_lock,
                s.lock_on_suspend,
                s.quick_unlock_enabled,
                s.allow_mac_password,
                s.browser_integration_enabled,
                s.global_autotype_enabled,
                s.clipboard_clear_seconds,
                s.mask_passwords_by_default,
                s.screen_privacy,
            ),
        )
    };
    let before = snapshot(settings);
    let pages = [
        (Page::General, Icon::Sliders, t.prefs_general),
        (Page::Appearance, Icon::Palette, t.appearance_title),
        (Page::Security, Icon::Shield, t.prefs_security),
        (Page::Privacy, Icon::EyeOff, t.privacy_title),
        (Page::Shortcuts, Icon::Keyboard, t.prefs_shortcuts),
        (Page::About, Icon::Info, t.prefs_about),
    ];
    let mut vault = false;
    let mut done = false;
    let (_, dismissed) = modal_dialog(ctx, "preferences", t.prefs_title, 880.0, palette, |ui| {
        settings_panes(
            ui,
            palette,
            &pages,
            state.page,
            |ui, page| {
                if state.page != page {
                    state.page = page;
                    state.query.clear();
                }
                vault = show_page(ui, state, unlocked, settings, palette, t);
                page
            },
            |ui, page| {
                let hint = match page {
                    Page::Shortcuts | Page::About => "",
                    _ => t.prefs_live,
                };
                done = settings_footer(ui, palette, hint, t.btn_done, None, true).0;
            },
        );
    });
    if done || dismissed || vault {
        *open = false;
        state.query.clear();
    }
    (before != snapshot(settings), vault)
}

fn touch_id_settings(ui: &mut Ui, settings: &mut AppSettings, palette: &VaultPalette, t: &Texts) {
    switch(
        ui,
        &mut settings.quick_unlock_enabled,
        t.prefs_touch_id,
        t.prefs_touch_id_hint,
        palette,
    );
    if settings.quick_unlock_enabled {
        nested_switch(
            ui,
            &mut settings.allow_mac_password,
            t.prefs_mac_password,
            t.prefs_mac_password_hint,
            Icon::Key,
            palette,
        );
    }
}

fn show_page(
    ui: &mut Ui,
    state: &mut Preferences,
    unlocked: bool,
    settings: &mut AppSettings,
    palette: &VaultPalette,
    t: &Texts,
) -> bool {
    let mut vault = false;
    // Leave room for the floating scrollbar without shifting controls when it appears.
    if matches!(state.page, Page::General | Page::Security | Page::Privacy) {
        ui.set_width((ui.available_width() - 16.0).max(1.0));
    }
    match state.page {
        Page::General => {
            setting(ui, t.prefs_language, "", 160.0, palette, |ui| {
                language_picker(ui, settings, &mut state.query, t);
            });
            card_divider(ui, palette);
            switch(
                ui,
                &mut settings.auto_save_on_change,
                t.prefs_auto,
                t.prefs_save_hint,
                palette,
            );
            card_divider(ui, palette);
            let label = t.prefs_vault;
            let hint = if unlocked {
                t.prefs_vault_hint
            } else {
                t.prefs_unlock
            };
            vault = vault_row(ui, label, hint, unlocked, palette);
        }
        Page::Appearance => {
            appearance_page(ui, settings, palette, t);
            ui.add_space(8.0);
            if settings_secondary(ui, t.prefs_reset, palette) {
                restore_defaults(settings);
            }
        }
        Page::Security => {
            let off = t.prefs_off;
            timer(
                ui,
                t.prefs_idle,
                &mut settings.auto_lock_idle_seconds,
                &[
                    (60, "1 min"),
                    (300, "5 min"),
                    (600, "10 min"),
                    (900, "15 min"),
                    (1800, "30 min"),
                    (0, off),
                ],
                t.prefs_manual,
                palette,
            );
            card_divider(ui, palette);
            if cfg!(any(
                target_os = "windows",
                target_os = "linux",
                target_os = "macos"
            )) {
                switch(
                    ui,
                    &mut settings.lock_on_session_lock,
                    t.prefs_lock_session,
                    t.prefs_lock_session_hint,
                    palette,
                );
                card_divider(ui, palette);
                switch(
                    ui,
                    &mut settings.lock_on_suspend,
                    t.prefs_lock_suspend,
                    t.prefs_lock_suspend_hint,
                    palette,
                );
                card_divider(ui, palette);
            }
            if cfg!(target_os = "macos") {
                touch_id_settings(ui, settings, palette, t);
                card_divider(ui, palette);
            } else if cfg!(any(windows, target_os = "linux")) {
                let (label, hint) = if cfg!(target_os = "linux") {
                    (t.prefs_fingerprint, t.prefs_fingerprint_hint)
                } else {
                    (t.prefs_quick_unlock, t.prefs_quick_unlock_hint)
                };
                switch(ui, &mut settings.quick_unlock_enabled, label, hint, palette);
                card_divider(ui, palette);
            }
            switch(
                ui,
                &mut settings.browser_integration_enabled,
                t.prefs_browser,
                t.prefs_browser_hint,
                palette,
            );
            card_divider(ui, palette);
            if cfg!(windows) {
                switch(
                    ui,
                    &mut settings.global_autotype_enabled,
                    t.prefs_global_autotype,
                    t.prefs_global_autotype_hint,
                    palette,
                );
                card_divider(ui, palette);
            }
            timer(
                ui,
                t.prefs_clipboard,
                &mut settings.clipboard_clear_seconds,
                &[
                    (10, "10 s"),
                    (12, "12 s"),
                    (30, "30 s"),
                    (60, "60 s"),
                    (0, off),
                ],
                t.prefs_clip_hint,
                palette,
            );
            card_divider(ui, palette);
            switch(
                ui,
                &mut settings.mask_passwords_by_default,
                t.prefs_mask,
                "",
                palette,
            );
        }
        Page::Privacy => {
            if cfg!(any(target_os = "windows", target_os = "macos")) {
                let hint = if cfg!(target_os = "macos") {
                    t.privacy_macos
                } else {
                    t.privacy_warning
                };
                switch(
                    ui,
                    &mut settings.screen_privacy,
                    t.privacy_request,
                    hint,
                    palette,
                );
            } else {
                ui.label(RichText::new(t.privacy_unsupported).color(palette.text_muted));
            }
        }
        Page::Shortcuts => super::modals::shortcuts_content(ui, t.lang),
        Page::About => super::modals::about_content(ui, palette, t),
    }
    vault
}

fn vault_row(ui: &mut Ui, label: &str, hint: &str, unlocked: bool, palette: &VaultPalette) -> bool {
    ui.add_enabled_ui(unlocked, |ui| {
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), 64.0), Sense::click());
        response.widget_info(|| WidgetInfo::selected(Role::Button, unlocked, false, label));
        let painter = ui.painter();
        if response.hovered() || response.has_focus() {
            painter.rect_filled(rect, 8.0, palette.bg_surface);
        }
        let center = rect.center().y;
        paint_icon(
            painter,
            Rect::from_center_size(pos2(rect.left() + 15.0, center), Vec2::splat(22.0)),
            Icon::Database,
            palette.accent,
        );
        let x = rect.left() + 38.0;
        painter.text(
            pos2(x, center - 10.0),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(15.0),
            palette.text_primary,
        );
        painter.text(
            pos2(x, center + 11.0),
            Align2::LEFT_CENTER,
            hint,
            FontId::proportional(13.0),
            palette.text_muted,
        );
        if unlocked {
            paint_icon(
                painter,
                Rect::from_center_size(pos2(rect.right() - 14.0, center), Vec2::splat(16.0)),
                Icon::ChevronRight,
                palette.text_muted,
            );
        }
        response.clicked()
    })
    .inner
}

fn language_picker(ui: &mut Ui, settings: &mut AppSettings, query: &mut String, t: &Texts) {
    let system = t.system_language;
    let current = if settings.follow_system_language {
        system
    } else {
        settings.language.label()
    };
    let popup = egui::ComboBox::from_id_salt("language")
        .width(158.0)
        .height(270.0)
        .selected_text(current)
        .show_ui(ui, |ui| {
            ui.set_min_width(174.0);
            if Language::ALL.len() > 6 {
                let hint = t.prefs_find_language;
                ui.add(
                    egui::TextEdit::singleline(query)
                        .hint_text(hint)
                        .desired_width(174.0),
                );
            }
            let filter = query.trim().to_lowercase();
            if (cfg!(target_os = "macos") || settings.follow_system_language)
                && system.to_lowercase().contains(&filter)
                && ui
                    .selectable_label(settings.follow_system_language, system)
                    .clicked()
            {
                settings.follow_system_language = true;
                settings.language = Language::system_default();
                ui.close();
            }
            for &choice in Language::ALL {
                if choice.label().to_lowercase().contains(&filter)
                    && ui
                        .selectable_label(
                            !settings.follow_system_language && choice == settings.language,
                            choice.label(),
                        )
                        .clicked()
                {
                    settings.follow_system_language = false;
                    settings.language = choice;
                    ui.close();
                }
            }
        });
    if popup.inner.is_none() {
        query.clear();
    }
}

fn timer(
    ui: &mut Ui,
    title: &str,
    value: &mut u64,
    choices: &[(u64, &str)],
    warning: &str,
    palette: &VaultPalette,
) {
    let selected = choices
        .iter()
        .find(|(seconds, _)| seconds == &*value)
        .map_or_else(|| format!("{} s", *value), |(_, label)| (*label).to_owned());
    let hint = if *value == 0 { warning } else { "" };
    setting(ui, title, hint, 128.0, palette, |ui| {
        egui::ComboBox::from_id_salt(title)
            .width(126.0)
            .selected_text(selected)
            .show_ui(ui, |ui| {
                for &(seconds, label) in choices {
                    if ui.selectable_value(value, seconds, label).clicked() {
                        ui.close();
                    }
                }
            });
    });
}

fn appearance_page(ui: &mut Ui, settings: &mut AppSettings, palette: &VaultPalette, t: &Texts) {
    // The floating scrollbar overlays the viewport. Keep the whole page clear
    // of its expanded track, even when changing text size makes it appear.
    ui.set_width((ui.available_width() - 18.0).max(1.0));
    ui.add_space(6.0);
    ui.scope(|ui| theme_grid(ui, &mut settings.theme, palette));
    ui.add_space(8.0);
    card_divider(ui, palette);
    let mut follow = settings.theme == ThemeChoice::FollowSystem;
    switch(
        ui,
        &mut follow,
        t.appearance_follow_system,
        t.appearance_follow_hint,
        palette,
    );
    if follow != (settings.theme == ThemeChoice::FollowSystem) {
        settings.theme = with_system_theme(settings.theme, follow);
    }
    let choices = [
        (UiDensity::Compact, t.density_compact),
        (UiDensity::Standard, t.density_standard),
        (UiDensity::Comfortable, t.density_comfortable),
    ];
    ui.label(semibold_text(t.density_menu, 15.0).color(palette.text_primary));
    if let Some(density) = segmented(ui, settings.density, &choices, palette) {
        settings.density = density;
    }
    setting(ui, t.font_size_menu, "", 148.0, palette, |ui| {
        ui.allocate_ui_with_layout(
            vec2(144.0, 32.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                text_size_stepper(ui, &mut settings.font_scale_pct, palette, t);
            },
        );
    });
}

/// Turning the system theme off keeps the theme currently on screen.
fn with_system_theme(current: ThemeChoice, follow: bool) -> ThemeChoice {
    if follow {
        ThemeChoice::FollowSystem
    } else {
        concrete_theme(current)
    }
}

/// Restore only the visual preferences.
fn restore_defaults(settings: &mut AppSettings) {
    let defaults = AppSettings::default();
    settings.theme = defaults.theme;
    settings.density = defaults.density;
    settings.font_scale_pct = defaults.font_scale_pct;
}

const CARD_GAP: f32 = 12.0;
const CARD_INSET: f32 = 3.0;

fn theme_grid_size(available: f32) -> (usize, f32) {
    let usable = (available - 2.0 * CARD_INSET).max(1.0);
    let columns = ((usable + CARD_GAP) / (120.0 + CARD_GAP)).floor() as usize;
    let columns = columns.clamp(1, COLUMNS);
    let width = (usable - CARD_GAP * (columns - 1) as f32) / columns as f32;
    (columns, width.floor().max(1.0))
}

fn theme_grid(ui: &mut Ui, theme: &mut ThemeChoice, palette: &VaultPalette) {
    let (columns, width) = theme_grid_size(ui.available_width());
    let shown = concrete_theme(*theme);
    let choices: Vec<ThemeChoice> = ThemeChoice::ALL
        .into_iter()
        .filter(|c| *c != ThemeChoice::FollowSystem)
        .collect();
    ui.spacing_mut().item_spacing = vec2(CARD_GAP, 12.0);
    for row in choices.chunks(columns) {
        ui.horizontal_top(|ui| {
            ui.add_space(CARD_INSET);
            for &choice in row {
                if theme_card(ui, choice, choice == shown, width, palette).clicked() {
                    *theme = choice;
                }
            }
        });
    }
}

/// Miniature of the main window painted with the colors of `choice`, above its name.
fn theme_card(
    ui: &mut Ui,
    choice: ThemeChoice,
    selected: bool,
    width: f32,
    palette: &VaultPalette,
) -> Response {
    const PREVIEW_H: f32 = 76.0;
    let label = ui.painter().layout(
        choice.label().to_owned(),
        FontId::proportional(13.0),
        palette.text_primary,
        (width - 4.0).max(1.0),
    );
    let height = PREVIEW_H + 10.0 + label.size().y;
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    response
        .widget_info(|| WidgetInfo::selected(Role::RadioButton, true, selected, choice.label()));
    let p = resolve_palette(choice);
    let preview = Rect::from_min_size(rect.min, vec2(width, PREVIEW_H));
    let painter = ui.painter();

    painter.rect_filled(preview, 9.0, p.bg_canvas);
    let sidebar = Rect::from_min_size(preview.min, vec2(width * 0.28, PREVIEW_H));
    let rounded_left = egui::CornerRadius {
        nw: 9,
        sw: 9,
        ne: 0,
        se: 0,
    };
    painter.rect_filled(sidebar, rounded_left, p.bg_sidebar);
    let bar = |x: f32, y: f32, w: f32, h: f32, color| {
        let min = preview.min + vec2(width * x, y);
        painter.rect_filled(Rect::from_min_size(min, vec2(width * w, h)), h * 0.5, color);
    };
    for i in 0..4 {
        let y = 14.0 + i as f32 * 14.0;
        bar(0.05, y, 0.04, 4.0, p.accent);
        bar(0.11, y, 0.12, 4.0, p.text_muted);
    }
    let list_row = Rect::from_min_size(
        preview.min + vec2(width * 0.31, 24.0),
        vec2(width * 0.27, 15.0),
    );
    painter.rect_filled(list_row, 4.0, p.selection_bg);
    for i in 0..4 {
        let color = if i == 1 { p.text_primary } else { p.text_muted };
        bar(0.34, 14.0 + i as f32 * 15.0, 0.19, 4.0, color);
    }
    let detail = Rect::from_min_size(
        preview.min + vec2(width * 0.62, 24.0),
        vec2(width * 0.33, 38.0),
    );
    painter.rect(
        detail,
        5.0,
        p.bg_surface,
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    bar(0.62, 12.0, 0.2, 5.0, p.text_primary);
    bar(0.66, 33.0, 0.22, 4.0, p.text_primary);
    bar(0.66, 48.0, 0.14, 6.0, p.accent);

    let stroke = if selected || response.has_focus() {
        Stroke::new(2.0, palette.accent)
    } else if response.hovered() {
        Stroke::new(1.0, palette.accent)
    } else {
        Stroke::new(1.0, palette.border)
    };
    painter.rect_stroke(preview, 9.0, stroke, StrokeKind::Outside);

    if selected {
        // Keep the full caption width available regardless of selection.
        let center = preview.right_top() + vec2(-14.0, 14.0);
        painter.circle_filled(center, 10.0, palette.accent);
        let icon = Rect::from_center_size(center, Vec2::splat(14.0));
        paint_icon(painter, icon, Icon::Check, palette.on_accent);
    }
    let origin = preview.left_bottom() + vec2(2.0, 7.0);
    painter.galley(origin, label, palette.text_primary);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn text_size_stepper(ui: &mut Ui, pct: &mut u16, palette: &VaultPalette, t: &Texts) {
    let (min, max) = (*TEXT_SIZES.start(), *TEXT_SIZES.end());
    ui.add_enabled_ui(*pct > min, |ui| {
        if icon_button(ui, Icon::Minus, palette, t.font_size_smaller).clicked() {
            *pct = pct.saturating_sub(TEXT_SIZE_STEP).max(min);
        }
    });
    ui.add_sized(
        vec2(52.0, 30.0),
        egui::Label::new(
            RichText::new(format!("{pct} %"))
                .size(14.0)
                .color(palette.text_primary),
        ),
    );
    ui.add_enabled_ui(*pct < max, |ui| {
        if icon_button(ui, Icon::Plus, palette, t.font_size_larger).clicked() {
            *pct = (*pct + TEXT_SIZE_STEP).min(max);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Language, texts};

    #[test]
    fn mac_password_is_nested_under_enabled_touch_id() {
        let ctx = egui::Context::default();
        crate::ui::fonts::configure_fonts(&ctx);
        for &lang in Language::ALL {
            let t = texts(lang);
            for enabled in [false, true] {
                let mut settings = AppSettings {
                    quick_unlock_enabled: enabled,
                    in_memory: true,
                    ..Default::default()
                };
                let palette = resolve_palette(ThemeChoice::RelayDark);
                let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                    ui.set_width(420.0);
                    touch_id_settings(ui, &mut settings, &palette, t);
                });
                output.textures_delta.clear();
                let location = |label: &str| {
                    output.shapes.iter().find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.text() == label => Some(text.pos),
                        _ => None,
                    })
                };
                let parent = location(t.prefs_touch_id).unwrap();
                let child = location(t.prefs_mac_password);
                assert_eq!(child.is_some(), enabled);
                if let Some(child) = child {
                    assert!(child.x > parent.x && child.y > parent.y);
                    let tracks: Vec<_> = output
                        .shapes
                        .iter()
                        .filter_map(|shape| match &shape.shape {
                            egui::Shape::Rect(r) if r.rect.size() == vec2(42.0, 24.0) => {
                                Some(r.rect)
                            }
                            _ => None,
                        })
                        .collect();
                    assert_eq!(tracks.len(), 2);
                    assert_eq!(tracks[0].right(), tracks[1].right());
                    let background = output
                        .shapes
                        .iter()
                        .find_map(|shape| match &shape.shape {
                            egui::Shape::Rect(r)
                                if r.rect.contains(child) && r.rect.height() < 200.0 =>
                            {
                                Some(r.rect)
                            }
                            _ => None,
                        })
                        .expect("nested row background");
                    assert!(background.right() - tracks[1].right() >= 12.0);
                }
                assert!(!settings.allow_mac_password);
            }
        }
    }

    #[test]
    fn theme_grid_reserves_space_for_outlines_and_wraps_narrow_rows() {
        assert_eq!(theme_grid_size(527.0).0, 4);
        assert_eq!(theme_grid_size(480.0).0, 3);
        for available in 100..=800 {
            let available = available as f32;
            let (columns, width) = theme_grid_size(available);
            let gaps = (columns - 1) as f32 * CARD_GAP;
            assert!(width * columns as f32 + gaps + 2.0 * CARD_INSET <= available);
        }
    }

    #[test]
    fn leaving_the_system_theme_keeps_the_visible_one() {
        assert_eq!(
            with_system_theme(ThemeChoice::ObsidianDark, true),
            ThemeChoice::FollowSystem
        );
        let kept = with_system_theme(ThemeChoice::FollowSystem, false);
        assert_ne!(kept, ThemeChoice::FollowSystem);
        assert_eq!(kept, concrete_theme(ThemeChoice::FollowSystem));
    }

    #[test]
    fn restoring_defaults_only_touches_the_appearance() {
        let mut settings = AppSettings {
            theme: ThemeChoice::ClassicLight,
            density: UiDensity::Compact,
            font_scale_pct: 120,
            language: Language::French,
            clipboard_clear_seconds: 42,
            ..AppSettings::default()
        };
        restore_defaults(&mut settings);
        assert_eq!(settings.theme, ThemeChoice::RelayDark);
        assert_eq!(settings.density, UiDensity::Standard);
        assert_eq!(settings.font_scale_pct, 100);
        assert_eq!(settings.language, Language::French);
        assert_eq!(settings.clipboard_clear_seconds, 42);
    }

    #[test]
    fn opening_the_dialog_changes_nothing() {
        let ctx = egui::Context::default();
        crate::ui::fonts::configure_fonts(&ctx);
        for choice in ThemeChoice::ALL {
            let mut settings = AppSettings {
                theme: choice,
                font_scale_pct: 95,
                clipboard_clear_seconds: 42,
                auto_lock_idle_seconds: 777,
                in_memory: true,
                ..AppSettings::default()
            };
            let (mut open, palette) = (true, resolve_palette(choice));
            for (language, page) in
                [Language::English, Language::French]
                    .into_iter()
                    .flat_map(|lang| {
                        [
                            Page::General,
                            Page::Appearance,
                            Page::Security,
                            Page::Privacy,
                            Page::Shortcuts,
                            Page::About,
                        ]
                        .map(|p| (lang, p))
                    })
            {
                settings.language = language;
                let mut state = Preferences {
                    page,
                    ..Preferences::default()
                };
                let mut changed = false;
                let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                    let (edited, requested) = show_preferences(
                        &ui.ctx().clone(),
                        &mut open,
                        &mut state,
                        false,
                        &mut settings,
                        &palette,
                        texts(language),
                    );
                    assert!(!requested);
                    changed |= edited;
                });
                output.textures_delta.clear();
                assert!(!changed && open);
                assert_eq!(settings.clipboard_clear_seconds, 42);
                assert_eq!(settings.auto_lock_idle_seconds, 777);
            }
            assert_eq!((settings.theme, settings.font_scale_pct), (choice, 95));
        }
    }
}
