//! Visual cover. Never treat this as vault locking or proof of capture exclusion.
use super::RustPassApp;
use crate::i18n::Language;
use crate::ui::vectors::paint_logo;
use eframe::egui::{self, Key, KeyboardShortcut, Modifiers, RichText, vec2};

#[derive(Default)]
pub(super) struct Privacy {
    pub(super) hidden: bool,
    requested: Option<bool>,
}

impl Privacy {
    fn update(&mut self, enabled: bool, focused: bool, hide: bool) -> Option<bool> {
        self.hidden |= hide || (enabled && !focused);
        if self.requested == Some(enabled) {
            return None;
        }
        self.requested = Some(enabled);
        Some(enabled)
    }
}

impl RustPassApp {
    pub(super) fn poll_privacy(&mut self, ctx: &egui::Context) {
        let hide = ctx.input_mut(|i| {
            i.consume_shortcut(&KeyboardShortcut::new(
                Modifiers::COMMAND | Modifiers::SHIFT,
                Key::Y,
            ))
        });
        let focused = ctx.input(|i| i.focused);
        if let Some(enabled) = self.privacy.update(self.settings.screen_privacy, focused, hide) {
            // Best effort only. Modern macOS capture clients can ignore this request.
            ctx.send_viewport_cmd(egui::ViewportCommand::ContentProtected(enabled));
        }
    }

    pub(super) fn privacy_menu(&mut self, ui: &mut egui::Ui) {
        let fr = matches!(self.settings.language, Language::French);
        let (menu, option, help, hide) = if fr {
            ("Confidentialité", "Masquer la fenêtre quand elle perd le focus",
             "Les captures restent possibles. Masquez la fenêtre avant de partager votre écran.",
             "Masquer maintenant")
        } else {
            ("Privacy", "Hide when RustPass loses focus",
             "Screen capture may still work. Hide the window before sharing your screen.",
             "Hide now")
        };
        ui.menu_button(menu, |ui| {
            ui.set_max_width(300.0);
            if ui.checkbox(&mut self.settings.screen_privacy, option).changed() {
                self.settings.save();
                ui.ctx().request_repaint();
            }
            ui.label(RichText::new(help).small().color(self.palette.text_muted));
            ui.separator();
            let keys = if cfg!(target_os = "macos") { "Cmd+Shift+Y" } else { "Ctrl+Shift+Y" };
            if ui.button(format!("{hide}    {keys}")).clicked() {
                self.privacy.hidden = true;
                ui.close();
                ui.ctx().request_repaint();
            }
        });
    }

    pub(super) fn render_privacy(&mut self, root: &mut egui::Ui) {
        let palette = self.palette;
        let (title, hint, show) = match self.settings.language {
            Language::French => ("Protégé", "Contenu masqué", "Afficher RustPass"),
            Language::English => ("Protected", "Window contents hidden", "Show RustPass"),
        };
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(palette.bg_canvas))
            .show(root, |ui| {
                #[cfg(target_os = "macos")]
                if !ui.ctx().input(|i| i.viewport().fullscreen == Some(true)) {
                    let mut row = ui.max_rect();
                    row.max.y = row.min.y + 34.0 / ui.ctx().zoom_factor();
                    self.paint_mac_title(ui, row);
                }
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.5 - 104.0).max(0.0));
                    let (logo, _) = ui.allocate_exact_size(vec2(54.0, 64.0), egui::Sense::hover());
                    paint_logo(ui.painter(), logo, palette.accent, palette.bg_canvas);
                    ui.add_space(12.0);
                    ui.label(RichText::new("RustPass").strong().size(24.0).color(palette.text_primary));
                    ui.label(RichText::new(title).size(17.0).color(palette.accent));
                    ui.label(RichText::new(hint).small().color(palette.text_muted));
                    ui.add_space(14.0);
                    if ui.button(show).clicked() && ui.ctx().input(|i| i.focused) {
                        self.privacy.hidden = false;
                        ui.ctx().request_repaint();
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::Privacy;

    #[test]
    fn focus_cannot_reveal_a_hidden_window() {
        let mut state = Privacy::default();
        assert_eq!(state.update(true, true, false), Some(true));
        assert!(!state.hidden);
        assert_eq!(state.update(true, false, false), None);
        assert!(state.hidden);
        state.update(true, true, false);
        assert!(state.hidden);
        assert_eq!(state.update(false, true, false), Some(false));
        assert!(state.hidden);
    }

    #[test]
    fn manual_cover_works_with_automatic_cover_off() {
        let mut state = Privacy::default();
        state.update(false, false, false);
        assert!(!state.hidden);
        state.update(false, true, true);
        assert!(state.hidden);
    }
}
