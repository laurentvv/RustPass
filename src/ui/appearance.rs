//! Application preferences. Vault-specific options stay in the database dialog.

use crate::i18n::{Language, Texts};
use crate::settings::{AppSettings, ThemeChoice, UiDensity};
use crate::ui::themes::{VaultPalette, concrete_theme, resolve_palette};
use crate::ui::vectors::{Icon, paint_icon};
use crate::ui::widgets::{
    card_divider, icon_button, modal_dialog, nav_row, primary_button, secondary_button, segmented,
    semibold_text,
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
            s.theme, s.density, s.font_scale_pct, s.language, s.follow_system_language,
            s.auto_save_on_change, s.auto_lock_idle_seconds, s.clipboard_clear_seconds,
            s.mask_passwords_by_default, s.screen_privacy,
        )
    };
    let before = snapshot(settings);
    let tr = |en: &'static str, fr: &'static str| {
        if t.lang == Language::French { fr } else { en }
    };
    let pages = [
        (Page::General, Icon::Sliders, tr("General", "Général")),
        (Page::Appearance, Icon::Palette, t.appearance_title),
        (Page::Security, Icon::Shield, tr("Security", "Sécurité")),
        (Page::Privacy, Icon::Eye, tr("Privacy", "Confidentialité")),
        (Page::Shortcuts, Icon::Keyboard, tr("Shortcuts", "Raccourcis")),
        (Page::About, Icon::Info, tr("About", "À propos")),
    ];
    let mut vault = false;
    let mut done = false;
    let (_, dismissed) = modal_dialog(
        ctx, "preferences", tr("Preferences", "Préférences"), 780.0, palette, |ui| {
            let height = (ctx.content_rect().height() - 144.0).clamp(200.0, 488.0);
            let width = ui.available_width();
            let side = (width * 0.24).clamp(158.0, 192.0);
            let gap = 16.0;
            let main = (width - side - gap).max(300.0);
            ui.spacing_mut().item_spacing.x = gap;
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(vec2(side, height), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(side);
                    ui.set_height(height);
                    egui::ScrollArea::vertical().id_salt("preferences_nav").show(ui, |ui| {
                        for (page, icon, title) in pages {
                            if nav_row(ui, icon, title, state.page == page, None, palette).clicked() {
                                state.page = page;
                                state.query.clear();
                            }
                        }
                    });
                });
                ui.allocate_ui_with_layout(vec2(main, height), Layout::top_down(Align::Min), |ui| {
                    egui::Frame::NONE.fill(palette.bg_canvas).corner_radius(10.0)
                    .inner_margin(16.0).show(ui, |ui| {
                        ui.set_width(main - 32.0);
                        ui.set_height(height - 32.0);
                        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                        let title = pages.iter().find(|item| item.0 == state.page).map_or("", |item| item.2);
                        ui.label(semibold_text(title, 19.0).color(palette.text_primary));
                        card_divider(ui, palette);
                        let body_height = (ui.available_height() - 48.0).max(70.0);
                        egui::ScrollArea::vertical()
                            .id_salt(("preferences_body", state.page as u8))
                            .auto_shrink([false, false])
                            .max_height(body_height)
                            .show(ui, |ui| {
                                ui.push_id(state.page as u8, |ui| {
                                    vault = show_page(ui, state, unlocked, settings, palette, t);
                                });
                            });
                        ui.horizontal(|ui| {
                            if !matches!(state.page, Page::Shortcuts | Page::About) {
                                ui.label(RichText::new(tr("Changes apply immediately", "Application immédiate")).small().color(palette.text_muted));
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                done = ui.add(primary_button(t.btn_done, palette)).clicked();
                            });
                        });
                    });
                });
            });
        },
    );
    if done || dismissed || vault {
        *open = false;
        state.query.clear();
    }
    (before != snapshot(settings), vault)
}

fn show_page(
    ui: &mut Ui,
    state: &mut Preferences,
    unlocked: bool,
    settings: &mut AppSettings,
    palette: &VaultPalette,
    t: &Texts,
) -> bool {
    let tr = |en: &'static str, fr: &'static str| {
        if t.lang == Language::French { fr } else { en }
    };
    let mut vault = false;
    match state.page {
        Page::General => {
            setting(ui, tr("Interface language", "Langue de l’interface"), "", 160.0, palette, |ui| {
                language_picker(ui, settings, &mut state.query, t.lang);
            });
            card_divider(ui, palette);
            switch(ui, &mut settings.auto_save_on_change,
                tr("Auto-save entries", "Enregistrement automatique"),
                tr("Save edits to the current file.", "Enregistrer les modifications dans le fichier actuel."), palette);
            card_divider(ui, palette);
            let label = tr("Vault settings", "Paramètres du coffre");
            let hint = if unlocked {
                tr("Database name and encryption", "Nom et chiffrement de la base")
            } else {
                tr("Unlock a vault to edit its settings.", "Déverrouillez un coffre pour modifier ses paramètres.")
            };
            vault = vault_row(ui, label, hint, unlocked, palette);
        }
        Page::Appearance => {
            appearance_page(ui, settings, palette, t);
            ui.add_space(8.0);
            if ui.add(secondary_button(tr("Reset appearance", "Réinitialiser l’apparence"), palette)).clicked() {
                restore_defaults(settings);
            }
        }
        Page::Security => {
            let off = tr("Off", "Désactivé");
            timer(ui, tr("Lock after inactivity", "Verrouiller après inactivité"),
                &mut settings.auto_lock_idle_seconds, &[
                    (60, "1 min"), (300, "5 min"), (600, "10 min"),
                    (900, "15 min"), (1800, "30 min"), (0, off),
                ], tr("Lock the vault manually.", "Verrouillez le coffre manuellement."), palette);
            card_divider(ui, palette);
            timer(ui, tr("Clear copied secrets", "Effacer les secrets copiés"),
                &mut settings.clipboard_clear_seconds, &[
                    (10, "10 s"), (12, "12 s"), (30, "30 s"), (60, "60 s"), (0, off),
                ], tr("Secrets may stay on the clipboard.", "Les secrets peuvent rester dans le presse-papiers."), palette);
            card_divider(ui, palette);
            switch(ui, &mut settings.mask_passwords_by_default,
                tr("Hide passwords by default", "Masquer les mots de passe par défaut"), "", palette);
        }
        Page::Privacy => {
            switch(ui, &mut settings.screen_privacy,
                tr("Request screen capture protection", "Demander la protection contre les captures"),
                tr("Some capture tools, including those on macOS, can ignore this request. The live window stays visible.",
                   "Certains outils, notamment sous macOS, peuvent ignorer cette demande. La fenêtre reste visible."), palette);
            card_divider(ui, palette);
            setting(ui, tr("Hide window contents", "Masquer le contenu"),
                tr("Cover the window without locking the vault.", "Masquer la fenêtre sans verrouiller le coffre."), 126.0, palette, |ui| {
                    ui.monospace(if cfg!(target_os = "macos") { "Cmd+Shift+Y" } else { "Ctrl+Shift+Y" });
                });
        }
        Page::Shortcuts => super::modals::shortcuts_content(ui, t.lang),
        Page::About => super::modals::about_content(ui, palette),
    }
    vault
}

fn setting(
    ui: &mut Ui,
    title: &str,
    hint: &str,
    control_width: f32,
    palette: &VaultPalette,
    control: impl FnOnce(&mut Ui),
) {
    ui.add_space(5.0);
    let width = ui.available_width();
    let label_width = (width - control_width - ui.spacing().item_spacing.x).max(80.0);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(vec2(label_width, 32.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(label_width);
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.label(semibold_text(title, 15.0).color(palette.text_primary));
            if !hint.is_empty() {
                ui.label(RichText::new(hint).size(13.0).color(palette.text_muted));
            }
        });
        ui.allocate_ui_with_layout(vec2(control_width, 32.0), Layout::right_to_left(Align::Center), control);
    });
    ui.add_space(5.0);
}

fn switch(ui: &mut Ui, value: &mut bool, title: &str, hint: &str, palette: &VaultPalette) {
    setting(ui, title, hint, 46.0, palette, |ui| {
        let (rect, mut response) = ui.allocate_exact_size(vec2(42.0, 24.0), Sense::click());
        if response.clicked() {
            *value = !*value;
            response.mark_changed();
        }
        response.widget_info(|| WidgetInfo::selected(Role::CheckBox, true, *value, title));
        let (track, thumb) = if *value {
            (palette.accent, palette.on_accent)
        } else {
            (palette.border, palette.text_primary)
        };
        let x = if *value { rect.right() - 12.0 } else { rect.left() + 12.0 };
        ui.painter().rect_filled(rect, 12.0, track);
        ui.painter().circle_filled(pos2(x, rect.center().y), 9.0, thumb);
        if response.has_focus() || response.hovered() {
            ui.painter().rect_stroke(rect.expand(2.0), 14.0, Stroke::new(1.0, palette.accent), StrokeKind::Outside);
        }
    });
}

fn vault_row(ui: &mut Ui, label: &str, hint: &str, unlocked: bool, palette: &VaultPalette) -> bool {
    ui.add_enabled_ui(unlocked, |ui| {
        let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 64.0), Sense::click());
        response.widget_info(|| WidgetInfo::selected(Role::Button, unlocked, false, label));
        let painter = ui.painter();
        if response.hovered() || response.has_focus() {
            painter.rect_filled(rect, 8.0, palette.bg_surface);
        }
        let center = rect.center().y;
        paint_icon(painter, Rect::from_center_size(pos2(rect.left() + 15.0, center), Vec2::splat(22.0)), Icon::Database, palette.accent);
        let x = rect.left() + 38.0;
        painter.text(pos2(x, center - 10.0), Align2::LEFT_CENTER, label, FontId::proportional(15.0), palette.text_primary);
        painter.text(pos2(x, center + 11.0), Align2::LEFT_CENTER, hint, FontId::proportional(13.0), palette.text_muted);
        if unlocked {
            paint_icon(painter, Rect::from_center_size(pos2(rect.right() - 14.0, center), Vec2::splat(16.0)), Icon::ChevronRight, palette.text_muted);
        }
        response.clicked()
    }).inner
}

fn language_picker(ui: &mut Ui, settings: &mut AppSettings, query: &mut String, lang: Language) {
    let french = lang == Language::French;
    let system = if french { "Langue du système" } else { "System default" };
    let current = if settings.follow_system_language { system } else { settings.language.label() };
    let popup = egui::ComboBox::from_id_salt("language")
        .width(158.0)
        .height(270.0)
        .selected_text(current)
        .show_ui(ui, |ui| {
            ui.set_min_width(174.0);
            if Language::ALL.len() > 6 {
                let hint = if french { "Rechercher une langue" } else { "Find a language" };
                ui.add(egui::TextEdit::singleline(query).hint_text(hint).desired_width(174.0));
            }
            let filter = query.trim().to_lowercase();
            if (cfg!(unix) || settings.follow_system_language)
                && system.to_lowercase().contains(&filter)
                && ui.selectable_label(settings.follow_system_language, system).clicked()
            {
                settings.follow_system_language = true;
                settings.language = Language::system_default();
                ui.close();
            }
            for &choice in Language::ALL {
                if choice.label().to_lowercase().contains(&filter)
                    && ui.selectable_label(!settings.follow_system_language && choice == settings.language, choice.label()).clicked()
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

fn timer(ui: &mut Ui, title: &str, value: &mut u64, choices: &[(u64, &str)], warning: &str, palette: &VaultPalette) {
    let selected = choices.iter().find(|(seconds, _)| seconds == &*value)
        .map_or_else(|| format!("{} s", *value), |(_, label)| (*label).to_owned());
    let hint = if *value == 0 { warning } else { "" };
    setting(ui, title, hint, 128.0, palette, |ui| {
        egui::ComboBox::from_id_salt(title).width(126.0).selected_text(selected).show_ui(ui, |ui| {
            for &(seconds, label) in choices {
                if ui.selectable_value(value, seconds, label).clicked() {
                    ui.close();
                }
            }
        });
    });
}

fn appearance_page(ui: &mut Ui, settings: &mut AppSettings, palette: &VaultPalette, t: &Texts) {
    ui.scope(|ui| theme_grid(ui, &mut settings.theme, palette));
    ui.add_space(8.0);
    card_divider(ui, palette);
    let mut follow = settings.theme == ThemeChoice::FollowSystem;
    switch(ui, &mut follow, t.appearance_follow_system, t.appearance_follow_hint, palette);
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
        ui.allocate_ui_with_layout(vec2(144.0, 32.0), Layout::left_to_right(Align::Center), |ui| {
            text_size_stepper(ui, &mut settings.font_scale_pct, palette, t);
        });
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

fn theme_grid(ui: &mut Ui, theme: &mut ThemeChoice, palette: &VaultPalette) {
    let gap = 12.0;
    let columns = ((ui.available_width() + gap) / 139.0).floor() as usize;
    let columns = columns.clamp(1, COLUMNS);
    let width = (ui.available_width() - gap * (columns as f32 - 1.0)) / columns as f32;
    let shown = concrete_theme(*theme);
    let choices: Vec<ThemeChoice> = ThemeChoice::ALL
        .into_iter()
        .filter(|c| *c != ThemeChoice::FollowSystem)
        .collect();
    ui.spacing_mut().item_spacing = vec2(gap, 10.0);
    for row in choices.chunks(columns) {
        ui.horizontal(|ui| {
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
    let (rect, response) = ui.allocate_exact_size(vec2(width, PREVIEW_H + 26.0), Sense::click());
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

    let mut text_x = rect.left() + 2.0;
    let text_y = preview.bottom() + 15.0;
    if selected {
        // A check mark besides the outline: the choice never relies on color alone.
        let icon = Rect::from_center_size(pos2(text_x + 7.0, text_y), Vec2::splat(14.0));
        paint_icon(painter, icon, Icon::Check, palette.accent);
        text_x += 19.0;
    }
    painter.text(
        pos2(text_x, text_y),
        Align2::LEFT_CENTER,
        choice.label(),
        FontId::proportional(13.0),
        palette.text_primary,
    );
    response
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
            for (language, page) in [Language::English, Language::French].into_iter().flat_map(|lang| {
                [Page::General, Page::Appearance, Page::Security, Page::Privacy, Page::Shortcuts, Page::About].map(|p| (lang, p))
            }) {
                settings.language = language;
                let mut state = Preferences { page, ..Preferences::default() };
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
