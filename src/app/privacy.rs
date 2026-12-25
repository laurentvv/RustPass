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
    fn update(&mut self, enabled: bool, hide: bool) -> Option<bool> {
        // Focus is initially unset on some desktops. Only an explicit user
        // action may cover the live window, independently of capture policy.
        self.hidden |= hide;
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
        if let Some(enabled) = self.privacy.update(self.settings.screen_privacy, hide) {
            // Best effort only. Modern macOS capture clients can ignore this request.
            ctx.send_viewport_cmd(egui::ViewportCommand::ContentProtected(enabled));
        }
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
    fn capture_preference_never_covers_the_live_window() {
        for enabled in [true, false] {
            let mut state = Privacy::default();
            assert_eq!(state.update(enabled, false), Some(enabled));
            assert!(!state.hidden);
            assert_eq!(state.update(enabled, false), None);
            assert!(!state.hidden);
            assert_eq!(state.update(!enabled, false), Some(!enabled));
            assert!(!state.hidden);
        }
    }

    #[test]
    fn manual_cover_stays_until_explicitly_dismissed() {
        let mut state = Privacy::default();
        state.update(false, true);
        assert!(state.hidden);
        state.update(true, false);
        assert!(state.hidden);
        state.hidden = false;
        state.update(true, false);
        assert!(!state.hidden);
    }
}
