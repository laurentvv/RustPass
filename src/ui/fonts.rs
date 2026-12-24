//! Typography setup: bundled `Inter` (regular + semibold) for the interface, native Windows
//! fonts as fallback for scripts Inter does not cover, and a native monospace for secrets.

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};
use std::path::Path;
use std::sync::Arc;

/// Font family name of the semibold interface weight (see [`semibold`]).
const SEMIBOLD_FAMILY: &str = "semibold";

/// Interface family used for titles, selected rows and primary actions.
///
/// `egui`'s `RichText::strong` only changes the text color, so a real second weight needs its
/// own family.
#[must_use]
pub fn semibold() -> FontFamily {
    FontFamily::Name(SEMIBOLD_FAMILY.into())
}

fn first_readable(candidates: &[&str]) -> Option<FontData> {
    candidates
        .iter()
        .find_map(|c| std::fs::read(Path::new(c)).ok())
        .map(FontData::from_owned)
}

/// Installs the interface fonts into `ctx`, keeping `eframe`'s built-in fonts as the last
/// fallback for symbols.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut add = |name: &str, data: FontData| {
        fonts.font_data.insert(name.to_string(), Arc::new(data));
    };

    add(
        "inter",
        FontData::from_static(include_bytes!("../../assets/fonts/Inter-Regular.ttf")),
    );
    add(
        "inter_semibold",
        FontData::from_static(include_bytes!("../../assets/fonts/Inter-SemiBold.ttf")),
    );
    let sys_ui = first_readable(&[
        r"C:\Windows\Fonts\SegUIVar.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
    ]);
    let has_sys_ui = sys_ui.is_some();
    if let Some(data) = sys_ui {
        add("sys_ui", data);
    }
    let sys_mono = first_readable(&[
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\CascadiaCode.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ]);
    let has_sys_mono = sys_mono.is_some();
    if let Some(data) = sys_mono {
        add("sys_mono", data);
    }

    let builtin = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let stack = |primary: &str| {
        let mut names = vec![primary.to_string()];
        if has_sys_ui {
            names.push("sys_ui".to_string());
        }
        names.extend(builtin.iter().cloned());
        names
    };
    fonts
        .families
        .insert(FontFamily::Proportional, stack("inter"));
    fonts.families.insert(semibold(), stack("inter_semibold"));
    if has_sys_mono && let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
        fam.insert(0, "sys_mono".to_string());
    }

    ctx.set_fonts(fonts);
}
