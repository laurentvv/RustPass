//! Visual themes and color tokens for the `RustPass` desktop interface.

use crate::generator::StrengthLevel;
use crate::settings::{ThemeChoice, UiDensity};
use crate::ui::fonts::semibold;
use eframe::egui::{self, Color32, CornerRadius, FontId, Stroke, TextStyle};

/// Resolved semantic color palette used by custom vault widgets.
#[derive(Debug, Clone, Copy)]
pub struct VaultPalette {
    pub dark: bool,
    pub bg_canvas: Color32,
    pub bg_sidebar: Color32,
    pub bg_surface: Color32,
    pub bg_elevated: Color32,
    pub selection_bg: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    /// Text and icons painted on top of `accent`.
    pub on_accent: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// Linear blend from `a` (`t = 0`) to `b` (`t = 1`), used for gradients and hairlines.
#[must_use]
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let ch = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    rgb(ch(a.r(), b.r()), ch(a.g(), b.g()), ch(a.b(), b.b()))
}

impl VaultPalette {
    /// Subtle separator between related rows inside a card.
    #[must_use]
    pub fn hairline(&self) -> Color32 {
        mix(self.bg_surface, self.border, 0.55)
    }

    /// Card fill for secondary blocks (notes, linked rows) that should recede behind credentials.
    #[must_use]
    pub fn soft_surface(&self) -> Color32 {
        if self.dark {
            mix(self.bg_surface, self.bg_canvas, 0.45)
        } else {
            self.bg_surface
        }
    }
}

/// Detects whether Windows 11/10 is currently in Light Mode (`AppsUseLightTheme == 1`).
#[must_use]
pub fn os_prefers_light() -> bool {
    #[cfg(windows)]
    {
        if let Ok(key) = windows_registry::CURRENT_USER
            .open(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            && let Ok(val) = key.get_u32("AppsUseLightTheme")
        {
            return val != 0;
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Theme actually shown for `choice`: `FollowSystem` becomes the matching light or dark theme.
#[must_use]
pub fn concrete_theme(choice: ThemeChoice) -> ThemeChoice {
    match choice {
        ThemeChoice::FollowSystem => {
            if os_prefers_light() {
                ThemeChoice::WorkspaceLight
            } else {
                ThemeChoice::RelayDark
            }
        }
        other => other,
    }
}

/// Resolves `ThemeChoice` (including `FollowSystem`) into a concrete `VaultPalette`.
#[must_use]
pub fn resolve_palette(choice: ThemeChoice) -> VaultPalette {
    match concrete_theme(choice) {
        ThemeChoice::EmeraldDark | ThemeChoice::FollowSystem => VaultPalette {
            dark: true,
            bg_canvas: rgb(13, 19, 23),
            bg_sidebar: rgb(17, 25, 31),
            bg_surface: rgb(22, 32, 39),
            bg_elevated: rgb(29, 42, 51),
            selection_bg: rgb(18, 74, 58),
            border: rgb(39, 56, 67),
            text_primary: rgb(232, 241, 245),
            text_muted: rgb(140, 163, 176),
            accent: rgb(16, 185, 129),
            on_accent: rgb(10, 18, 16),
            success: rgb(52, 211, 153),
            warning: rgb(245, 158, 11),
            danger: rgb(239, 68, 68),
        },
        ThemeChoice::RelayDark => VaultPalette {
            dark: true,
            bg_canvas: rgb(4, 19, 17),
            bg_sidebar: rgb(13, 34, 30),
            bg_surface: rgb(22, 58, 49),
            bg_elevated: rgb(20, 48, 41),
            selection_bg: rgb(23, 91, 66),
            border: rgb(64, 104, 94),
            text_primary: rgb(242, 252, 249),
            text_muted: rgb(187, 207, 202),
            accent: rgb(91, 243, 212),
            on_accent: rgb(4, 19, 17),
            success: rgb(91, 243, 170),
            warning: rgb(255, 208, 151),
            danger: rgb(255, 139, 139),
        },
        ThemeChoice::ObsidianDark => VaultPalette {
            dark: true,
            bg_canvas: rgb(21, 21, 29),
            bg_sidebar: rgb(41, 43, 51),
            bg_surface: rgb(63, 65, 77),
            bg_elevated: rgb(54, 56, 66),
            selection_bg: rgb(108, 76, 40),
            border: rgb(110, 112, 126),
            text_primary: rgb(245, 245, 248),
            text_muted: rgb(196, 197, 207),
            accent: rgb(250, 204, 68),
            on_accent: rgb(21, 21, 29),
            success: rgb(120, 224, 160),
            warning: rgb(255, 190, 120),
            danger: rgb(255, 160, 160),
        },
        ThemeChoice::FluentDark => VaultPalette {
            dark: true,
            bg_canvas: rgb(24, 24, 24),
            bg_sidebar: rgb(31, 31, 31),
            bg_surface: rgb(38, 38, 38),
            bg_elevated: rgb(46, 46, 46),
            selection_bg: rgb(28, 68, 98),
            border: rgb(58, 58, 58),
            text_primary: rgb(242, 242, 242),
            text_muted: rgb(162, 162, 162),
            accent: rgb(96, 205, 255),
            on_accent: rgb(10, 18, 16),
            success: rgb(108, 203, 95),
            warning: rgb(252, 225, 0),
            danger: rgb(255, 153, 164),
        },
        ThemeChoice::SolarizedDark => VaultPalette {
            dark: true,
            bg_canvas: rgb(0, 38, 49),
            bg_sidebar: rgb(4, 57, 68),
            bg_surface: rgb(11, 84, 93),
            bg_elevated: rgb(8, 70, 80),
            selection_bg: rgb(5, 84, 94),
            border: rgb(74, 134, 140),
            text_primary: rgb(253, 246, 227),
            text_muted: rgb(178, 197, 196),
            accent: rgb(46, 227, 232),
            on_accent: rgb(0, 38, 49),
            success: rgb(181, 214, 60),
            warning: rgb(255, 206, 92),
            danger: rgb(255, 160, 148),
        },
        ThemeChoice::WorkspaceLight => VaultPalette {
            dark: false,
            bg_canvas: rgb(255, 255, 255),
            bg_sidebar: rgb(237, 243, 250),
            bg_surface: rgb(255, 255, 255),
            bg_elevated: rgb(226, 235, 246),
            selection_bg: rgb(211, 230, 255),
            border: rgb(181, 203, 224),
            text_primary: rgb(16, 35, 68),
            text_muted: rgb(73, 97, 129),
            accent: rgb(20, 89, 196),
            on_accent: rgb(255, 255, 255),
            success: rgb(15, 118, 60),
            warning: rgb(147, 68, 0),
            danger: rgb(185, 28, 28),
        },
        ThemeChoice::FluentLight => VaultPalette {
            dark: false,
            bg_canvas: rgb(249, 250, 251),
            bg_sidebar: rgb(241, 245, 249),
            bg_surface: rgb(255, 255, 255),
            bg_elevated: rgb(236, 242, 248),
            selection_bg: rgb(208, 232, 250),
            border: rgb(214, 222, 230),
            text_primary: rgb(22, 30, 38),
            text_muted: rgb(94, 108, 124),
            accent: rgb(0, 103, 192),
            on_accent: Color32::WHITE,
            success: rgb(16, 124, 65),
            warning: rgb(180, 95, 6),
            danger: rgb(196, 43, 28),
        },
        ThemeChoice::ClassicLight => VaultPalette {
            dark: false,
            bg_canvas: rgb(246, 249, 248),
            bg_sidebar: rgb(236, 243, 240),
            bg_surface: rgb(255, 255, 255),
            bg_elevated: rgb(228, 238, 234),
            selection_bg: rgb(202, 242, 224),
            border: rgb(206, 220, 214),
            text_primary: rgb(20, 34, 28),
            text_muted: rgb(88, 110, 100),
            accent: rgb(5, 150, 105),
            on_accent: Color32::WHITE,
            success: rgb(5, 150, 105),
            warning: rgb(180, 83, 9),
            danger: rgb(185, 28, 28),
        },
    }
}

/// Applies `choice` with default density and 100% font scale.
pub fn apply_theme(ctx: &egui::Context, choice: ThemeChoice) -> VaultPalette {
    apply_appearance(ctx, choice, UiDensity::Standard, 100)
}

/// Applies `choice`, `density`, and `font_scale_pct` (`85..=125`) onto an `egui::Context`.
pub fn apply_appearance(
    ctx: &egui::Context,
    choice: ThemeChoice,
    density: UiDensity,
    font_scale_pct: u16,
) -> VaultPalette {
    let p = resolve_palette(choice);
    let mut v = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    v.panel_fill = p.bg_sidebar;
    v.window_fill = p.bg_sidebar;
    v.extreme_bg_color = p.bg_canvas;
    v.faint_bg_color = p.bg_elevated;
    v.selection.bg_fill = p.selection_bg;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.hyperlink_color = p.accent;
    v.override_text_color = Some(p.text_primary);
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(12);

    v.widgets.noninteractive.bg_fill = p.bg_surface;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_primary);

    // `bg_fill` paints checkboxes, radios and slider rails, which must stand out from menus.
    v.widgets.inactive.bg_fill = mix(p.bg_elevated, p.border, 0.75);
    v.widgets.inactive.weak_bg_fill = p.bg_elevated;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.inactive.corner_radius = CornerRadius::same(8);

    v.widgets.hovered.bg_fill = p.selection_bg;
    v.widgets.hovered.weak_bg_fill = p.selection_bg;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.hovered.corner_radius = CornerRadius::same(8);

    v.widgets.active.bg_fill = p.selection_bg;
    v.widgets.active.weak_bg_fill = p.selection_bg;
    v.widgets.active.bg_stroke = Stroke::new(1.5, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.active.corner_radius = CornerRadius::same(8);

    // Title bars and open combo boxes.
    v.widgets.open.bg_fill = p.bg_elevated;
    v.widgets.open.weak_bg_fill = p.bg_elevated;
    v.widgets.open.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.open.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.open.corner_radius = CornerRadius::same(8);

    // egui keeps one style per system theme and follows Windows by default: pin the one these
    // colors go to, or a dark palette shows dark text when Windows is in light mode.
    let base = if p.dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(base);
    ctx.set_visuals_of(base, v);

    // Interface zoom scales text, icons and spacing together, including explicitly sized text.
    // Only touch it when the preference changes so Ctrl+Plus / Ctrl+Minus are not overridden.
    let pct = font_scale_pct.clamp(85, 125);
    let applied_id = egui::Id::unique("rustpass_applied_font_scale");
    if ctx.data(|d| d.get_temp::<u16>(applied_id)) != Some(pct) {
        ctx.data_mut(|d| d.insert_temp(applied_id, pct));
        ctx.set_zoom_factor(f32::from(pct) / 100.0);
    }
    ctx.all_styles_mut(|style| {
        match density {
            UiDensity::Compact => {
                style.spacing.item_spacing = egui::vec2(6.0, 3.0);
                style.spacing.button_padding = egui::vec2(6.0, 2.0);
            }
            UiDensity::Standard => {
                style.spacing.item_spacing = egui::vec2(8.0, 5.0);
                style.spacing.button_padding = egui::vec2(8.0, 4.0);
            }
            UiDensity::Comfortable => {
                style.spacing.item_spacing = egui::vec2(10.0, 7.0);
                style.spacing.button_padding = egui::vec2(10.0, 6.0);
            }
        }
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(12.0));
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(13.0));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::new(19.0, semibold()));
    });

    p
}

/// Maps a `StrengthLevel` to its semantic badge color in `palette`.
#[must_use]
pub const fn strength_color(level: StrengthLevel, palette: &VaultPalette) -> Color32 {
    match level {
        StrengthLevel::VeryWeak => palette.danger,
        StrengthLevel::Weak => Color32::from_rgb(249, 115, 22),
        StrengthLevel::Fair => palette.warning,
        StrengthLevel::Strong => palette.success,
        StrengthLevel::Excellent => palette.accent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colors_do_not_depend_on_the_windows_theme() {
        for windows in [egui::Theme::Dark, egui::Theme::Light] {
            for choice in [ThemeChoice::RelayDark, ThemeChoice::WorkspaceLight] {
                let ctx = egui::Context::default();
                let palette = apply_appearance(&ctx, choice, UiDensity::Standard, 100);
                let input = egui::RawInput {
                    system_theme: Some(windows),
                    ..Default::default()
                };
                let mut output = ctx.run_ui(input, |ui| {
                    assert_eq!(ui.visuals().text_color(), palette.text_primary);
                    assert_eq!(ui.visuals().dark_mode, palette.dark);
                });
                output.textures_delta.clear();
            }
        }
    }
}
