//! Request capture exclusion without changing the live window or handling shortcuts.
use super::RustPassApp;
use eframe::egui;

#[derive(Default)]
pub(super) struct Privacy {
    // Requested state only. The platform does not report capture success.
    requested: Option<bool>,
}

impl Privacy {
    fn update(&mut self, enabled: bool) -> Option<bool> {
        if self.requested == Some(enabled) {
            return None;
        }
        self.requested = Some(enabled);
        Some(enabled)
    }
}

impl RustPassApp {
    pub(super) fn poll_privacy(&mut self, ctx: &egui::Context) {
        if let Some(enabled) = self.privacy.update(self.settings.screen_privacy) {
            #[cfg(all(target_os = "macos", feature = "macos-protected-capture"))]
            super::macos_capture::set(ctx, enabled);
            #[cfg(not(all(target_os = "macos", feature = "macos-protected-capture")))]
            ctx.send_viewport_cmd(egui::ViewportCommand::ContentProtected(enabled));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Privacy;

    #[test]
    fn request_capture_policy_at_startup_and_only_when_it_changes() {
        for enabled in [true, false] {
            let mut state = Privacy::default();
            assert_eq!(state.update(enabled), Some(enabled));
            assert_eq!(state.update(enabled), None);
            assert_eq!(state.update(!enabled), Some(!enabled));
            assert_eq!(state.update(!enabled), None);
            assert_eq!(state.update(enabled), Some(enabled));
        }
    }
}
