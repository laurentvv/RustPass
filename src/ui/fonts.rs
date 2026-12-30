//! Typography setup: bundled `Inter` (regular + semibold) for the interface, native system
//! fonts as fallback for scripts Inter does not cover (including CJK), and a native monospace
//! for secrets.

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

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

struct SystemFonts {
    ui: Option<Arc<FontData>>,
    mono: Option<Arc<FontData>>,
    cjk: Option<Arc<FontData>>,
    hangul: Option<Arc<FontData>>,
}

fn first_readable(candidates: &[PathBuf]) -> Option<Arc<FontData>> {
    candidates
        .iter()
        .find_map(|path| std::fs::read(path).ok())
        .map(|bytes| Arc::new(FontData::from_owned(bytes)))
}

#[cfg(target_os = "windows")]
fn windows_fonts_dir() -> PathBuf {
    std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Fonts")
}

#[cfg(target_os = "windows")]
fn load_system_fonts() -> SystemFonts {
    let dir = windows_fonts_dir();
    let paths = |names: &[&str]| names.iter().map(|n| dir.join(n)).collect::<Vec<_>>();
    SystemFonts {
        ui: first_readable(&paths(&["SegUIVar.ttf", "segoeui.ttf"])),
        mono: first_readable(&paths(&[
            "CascadiaMono.ttf",
            "CascadiaCode.ttf",
            "consola.ttf",
        ])),
        cjk: first_readable(&paths(&[
            "msyh.ttc",
            "msjh.ttc",
            "simsun.ttc",
            "YuGothR.ttc",
        ])),
        hangul: first_readable(&paths(&["malgun.ttf"])),
    }
}

#[cfg(target_os = "macos")]
fn load_system_fonts() -> SystemFonts {
    let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
    SystemFonts {
        ui: None,
        mono: None,
        cjk: first_readable(&paths(&[
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
            "/System/Library/Fonts/STHeiti Medium.ttc",
            "/System/Library/Fonts/Supplemental/Songti.ttc",
        ])),
        hangul: first_readable(&paths(&["/System/Library/Fonts/AppleSDGothicNeo.ttc"])),
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn load_system_fonts() -> SystemFonts {
    let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
    SystemFonts {
        ui: None,
        mono: None,
        cjk: first_readable(&paths(&[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/arphic/uming.ttc",
            "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        ])),
        hangul: first_readable(&paths(&[
            "/usr/share/fonts/truetype/unfonts-core/UnDotum.ttf",
            "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
        ])),
    }
}

fn system_fonts() -> &'static SystemFonts {
    static CACHE: OnceLock<SystemFonts> = OnceLock::new();
    CACHE.get_or_init(load_system_fonts)
}

/// Installs the interface fonts into `ctx`, keeping `eframe`'s built-in fonts as the last
/// fallback for symbols.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut add = |name: &str, data: Arc<FontData>| {
        fonts.font_data.insert(name.to_string(), data);
    };

    add(
        "inter",
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/Inter-Regular.ttf"
        ))),
    );
    add(
        "inter_semibold",
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/Inter-SemiBold.ttf"
        ))),
    );

    let sys = system_fonts();
    if let Some(data) = &sys.ui {
        add("sys_ui", Arc::clone(data));
    }
    if let Some(data) = &sys.mono {
        add("sys_mono", Arc::clone(data));
    }
    if let Some(data) = &sys.cjk {
        add("sys_cjk", Arc::clone(data));
    }
    if let Some(data) = &sys.hangul {
        add("sys_hangul", Arc::clone(data));
    }

    let builtin = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let stack = |primary: &str| {
        let mut names = vec![primary.to_string()];
        if sys.ui.is_some() {
            names.push("sys_ui".to_string());
        }
        if sys.cjk.is_some() {
            names.push("sys_cjk".to_string());
        }
        if sys.hangul.is_some() {
            names.push("sys_hangul".to_string());
        }
        names.extend(builtin.iter().cloned());
        names
    };
    fonts
        .families
        .insert(FontFamily::Proportional, stack("inter"));
    fonts.families.insert(semibold(), stack("inter_semibold"));
    if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
        if sys.mono.is_some() {
            fam.insert(0, "sys_mono".to_string());
        }
        if sys.cjk.is_some() {
            fam.push("sys_cjk".to_string());
        }
        if sys.hangul.is_some() {
            fam.push("sys_hangul".to_string());
        }
    }

    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, FontId, ImeEvent, RawInput, TextEdit};

    #[test]
    fn cjk_glyphs_resolve_when_system_cjk_font_is_available() {
        let ctx = egui::Context::default();
        configure_fonts(&ctx);

        let sys = system_fonts();
        #[cfg(target_os = "windows")]
        assert!(
            sys.cjk.is_some(),
            "Windows should load a system CJK fallback font (e.g. msyh.ttc)"
        );

        if sys.cjk.is_none() {
            return;
        }

        let mut out = ctx.run_ui(RawInput::default(), |ui| {
            let families = [FontFamily::Proportional, semibold(), FontFamily::Monospace];
            for family in families {
                let font_id = FontId::new(14.0, family.clone());
                ui.fonts_mut(|f| {
                    let unknown = f.glyph_width(&font_id, '\u{FFFF}');
                    for ch in ['中', '文', '密', '碼', 'の', 'ア'] {
                        let w = f.glyph_width(&font_id, ch);
                        assert!(
                            w > 0.0 && (w - unknown).abs() > 0.01,
                            "missing glyph for '{ch}' in {family:?} (width={w}, unknown={unknown})"
                        );
                    }
                    if sys.hangul.is_some() {
                        let w = f.glyph_width(&font_id, '한');
                        assert!(
                            w > 0.0 && (w - unknown).abs() > 0.01,
                            "missing Hangul glyph in {family:?} (width={w}, unknown={unknown})"
                        );
                    }
                });
            }
        });
        out.textures_delta.clear();
    }

    #[test]
    fn ime_preedit_commit_and_paste_insert_chinese_text() {
        let ctx = egui::Context::default();
        configure_fonts(&ctx);

        let mut value = String::new();
        let id = egui::Id::unique("cjk_ime_field");

        let mut run = |events: Vec<Event>, focus: bool| {
            let input = RawInput {
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                let resp = ui.add(TextEdit::singleline(&mut value).id(id));
                if focus {
                    resp.request_focus();
                }
            });
            out.textures_delta.clear();
            out.platform_output.ime.is_some()
        };

        // Focus once, then simulate an IME composition + commit + clipboard paste.
        let _ = run(vec![], true);
        let ime_enabled = run(
            vec![Event::Ime(ImeEvent::Preedit {
                text: "zhongwen".to_string(),
                active_range_chars: None,
            })],
            false,
        );
        assert!(ime_enabled, "focused TextEdit must expose IME output");
        let _ = run(
            vec![
                Event::Ime(ImeEvent::Commit("中文密码".to_string())),
                Event::Paste("测试".to_string()),
            ],
            false,
        );

        assert_eq!(value, "中文密码测试");
    }
}
