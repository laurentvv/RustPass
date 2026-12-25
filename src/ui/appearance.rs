//! Application preferences. Vault-specific options stay in the database dialog.

use crate::i18n::{Language, Texts};
use crate::settings::{AppSettings, ThemeChoice, UiDensity};
use crate::ui::themes::{VaultPalette, concrete_theme, resolve_palette};
use crate::ui::vectors::{Icon, paint_icon};
use crate::ui::widgets::{
    card_divider, form_row, icon_button, modal_dialog, primary_button, secondary_button, segmented,
};
use eframe::egui::{
    self, Align, Align2, FontId, Layout, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui,
    Vec2, WidgetInfo, accesskit::Role, pos2, vec2,
};

/// Theme cards per line. The first line holds the four themes of the Relay gallery.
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
}

pub fn show_preferences(
    ctx: &egui::Context,
    open: &mut bool,
    page: &mut Page,
    settings: &mut AppSettings,
    palette: &VaultPalette,
    t: &Texts,
) -> bool {
    if !*open {
        return false;
    }
    let snapshot = |s: &AppSettings| {
        (
            s.theme, s.density, s.font_scale_pct, s.language, s.auto_save_on_change,
            s.auto_lock_idle_seconds, s.clipboard_clear_seconds, s.mask_passwords_by_default,
            s.screen_privacy,
        )
    };
    let before = snapshot(settings);
    let tr = |en: &'static str, fr: &'static str| {
        if t.lang == Language::French { fr } else { en }
    };
    let pages = [
        (Page::General, tr("General", "Général")),
        (Page::Appearance, t.appearance_title),
        (Page::Security, tr("Security", "Sécurité")),
        (Page::Privacy, tr("Privacy", "Confidentialité")),
    ];
    let (done, dismissed) = modal_dialog(
        ctx,
        "preferences",
        tr("Preferences", "Préférences"),
        650.0,
        palette,
        |ui| {
            if let Some(next) = segmented(ui, *page, &pages, palette) {
                *page = next;
            }
            ui.add_space(12.0);
            let height = (ctx.content_rect().height() - 205.0).clamp(120.0, 366.0);
            egui::ScrollArea::vertical()
                .id_salt(("preferences", *page as u8))
                .auto_shrink([false, false])
                .max_height(height)
                .show(ui, |ui| {
                    let hint = |ui: &mut Ui, label: &str| {
                        ui.label(RichText::new(label).small().color(palette.text_muted));
                    };
                    let heading = |ui: &mut Ui, label: &str| {
                        ui.add_space(6.0);
                        ui.label(RichText::new(label).strong().size(16.0).color(palette.text_primary));
                        ui.add_space(4.0);
                    };
                    match *page {
                        Page::General => {
                            heading(ui, tr("Interface language", "Langue de l’interface"));
                            let languages = [
                                (Language::English, "English"),
                                (Language::French, "Français"),
                            ];
                            if let Some(lang) = segmented(ui, settings.language, &languages, palette) {
                                settings.language = lang;
                            }
                            ui.add_space(16.0);
                            heading(ui, tr("Saving entries", "Enregistrement des entrées"));
                            ui.checkbox(&mut settings.auto_save_on_change, tr(
                                "Save the vault automatically after entry changes",
                                "Enregistrer le coffre après chaque modification d’entrée",
                            ));
                            hint(ui, tr(
                                "Applies to entry edits in a vault that already has a file.",
                                "S’applique aux modifications dans un coffre déjà enregistré.",
                            ));
                            ui.add_space(16.0);
                            heading(ui, tr("Vault settings", "Paramètres du coffre"));
                            hint(ui, tr(
                                "To change encryption or the master password, open Vault settings in the sidebar of the unlocked vault.",
                                "Pour modifier le chiffrement ou le mot de passe maître, ouvrez les paramètres du coffre déverrouillé dans la barre latérale.",
                            ));
                        }
                        Page::Appearance => appearance_page(ui, settings, palette, t),
                        Page::Security => {
                            let off = tr("Off", "Désactivé");
                            heading(ui, tr("Lock after inactivity", "Verrouiller après inactivité"));
                            timer(ui, &mut settings.auto_lock_idle_seconds, &[
                                (60, "1 min"), (300, "5 min"), (600, "10 min"),
                                (900, "15 min"), (1800, "30 min"), (0, off),
                            ], palette);
                            if settings.auto_lock_idle_seconds == 0 {
                                hint(ui, tr("Remember to lock the vault manually.", "Pensez à verrouiller le coffre manuellement."));
                            }
                            ui.add_space(12.0);
                            heading(ui, tr("Clear copied secrets", "Effacer les secrets copiés"));
                            timer(ui, &mut settings.clipboard_clear_seconds, &[
                                (10, "10 s"), (12, "12 s"), (30, "30 s"), (60, "60 s"), (0, off),
                            ], palette);
                            hint(ui, if settings.clipboard_clear_seconds == 0 {
                                tr("Copied secrets may stay on the clipboard.", "Les secrets peuvent rester dans le presse-papiers.")
                            } else {
                                tr("Applies to the next secret you copy.", "S’applique au prochain secret copié.")
                            });
                            ui.add_space(12.0);
                            heading(ui, tr("Entry details", "Détails de l’entrée"));
                            ui.checkbox(&mut settings.mask_passwords_by_default, tr(
                                "Hide passwords by default", "Masquer les mots de passe par défaut",
                            ));
                        }
                        Page::Privacy => {
                            heading(ui, tr("Screen privacy", "Confidentialité de l’écran"));
                            ui.checkbox(&mut settings.screen_privacy, tr(
                                "Request exclusion from screenshots and recordings",
                                "Demander l’exclusion des captures et enregistrements",
                            ));
                            hint(ui, tr(
                                "Some capture tools, including those on macOS, can ignore this request. The live window stays visible.",
                                "Certains outils, notamment sous macOS, peuvent ignorer cette demande. La fenêtre reste visible.",
                            ));
                            ui.add_space(14.0);
                            heading(ui, tr("Manual cover preview", "Aperçu du masquage manuel"));
                            egui::Frame::NONE.fill(palette.bg_canvas).corner_radius(12.0)
                                .inner_margin(14.0).show(ui, |ui| {
                                    ui.vertical_centered(|ui| {
                                        let (rect, _) = ui.allocate_exact_size(vec2(28.0, 34.0), Sense::hover());
                                        crate::ui::vectors::paint_logo(ui.painter(), rect, palette.accent, palette.bg_canvas);
                                        ui.label(RichText::new("RustPass").strong().size(18.0));
                                        ui.label(RichText::new(tr("Protected", "Protégé")).color(palette.accent));
                                    });
                                });
                            ui.add_space(12.0);
                            let keys = if cfg!(target_os = "macos") { "Cmd+Shift+Y" } else { "Ctrl+Shift+Y" };
                            ui.label(format!("{}   {keys}", tr("Hide now", "Masquer maintenant")));
                            hint(ui, tr(
                                "Hide the window before sharing your screen. The cover does not lock the vault.",
                                "Masquez la fenêtre avant de partager votre écran. Le coffre reste déverrouillé.",
                            ));
                        }
                    }
                });
            ui.add_space(10.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let done = ui.add(primary_button(t.btn_done, palette)).clicked();
                if *page == Page::Appearance && ui.add(secondary_button(
                    tr("Reset appearance", "Réinitialiser l’apparence"), palette,
                )).clicked() {
                    restore_defaults(settings);
                }
                ui.label(RichText::new(tr("Changes apply immediately", "Application immédiate")).small().color(palette.text_muted));
                done
            }).inner
        },
    );
    if done || dismissed {
        *open = false;
    }
    before != snapshot(settings)
}

fn timer(ui: &mut Ui, value: &mut u64, choices: &[(u64, &str)], palette: &VaultPalette) {
    if let Some(seconds) = segmented(ui, *value, choices, palette) {
        *value = seconds;
    }
    // Keep non-preset durations from settings.json untouched until explicitly changed.
    if !choices.iter().any(|(seconds, _)| *seconds == *value) {
        ui.label(format!("{} s", *value));
    }
}

fn appearance_page(ui: &mut Ui, settings: &mut AppSettings, palette: &VaultPalette, t: &Texts) {
    // Scoped: the card spacing must not reach the rows below.
    ui.scope(|ui| theme_grid(ui, &mut settings.theme, palette));
    ui.add_space(8.0);
    card_divider(ui, palette);
    form_row(ui, t.appearance_follow_system, palette, |ui| {
        let mut follow = settings.theme == ThemeChoice::FollowSystem;
        if ui.checkbox(&mut follow, t.appearance_follow_hint).changed() {
            settings.theme = with_system_theme(settings.theme, follow);
        }
    });
    form_row(ui, t.density_menu, palette, |ui| {
        let choices = [
            (UiDensity::Compact, t.density_compact),
            (UiDensity::Standard, t.density_standard),
            (UiDensity::Comfortable, t.density_comfortable),
        ];
        if let Some(density) = segmented(ui, settings.density, &choices, palette) {
            settings.density = density;
        }
    });
    form_row(ui, t.font_size_menu, palette, |ui| {
        text_size_stepper(ui, &mut settings.font_scale_pct, palette, t);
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
    let width = (ui.available_width() - gap * (COLUMNS as f32 - 1.0)) / COLUMNS as f32;
    let shown = concrete_theme(*theme);
    let choices: Vec<ThemeChoice> = ThemeChoice::ALL
        .into_iter()
        .filter(|c| *c != ThemeChoice::FollowSystem)
        .collect();
    ui.spacing_mut().item_spacing = vec2(gap, 10.0);
    for row in choices.chunks(COLUMNS) {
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
            for (language, mut page) in [Language::English, Language::French].into_iter().flat_map(|lang| {
                [Page::General, Page::Appearance, Page::Security, Page::Privacy].map(|p| (lang, p))
            }) {
                let mut changed = false;
                let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                    changed |= show_preferences(
                        &ui.ctx().clone(),
                        &mut open,
                        &mut page,
                        &mut settings,
                        &palette,
                        texts(language),
                    );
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
