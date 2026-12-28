//! Global Auto-Type hotkey integration and instant keyboard entry picker modal.

use super::RustPassApp;
use crate::autotype::global::{GlobalAutoTypeTrigger, GlobalHotkeyWatcher, restore_window_focus};
use crate::autotype::matcher::{AutoTypeMatch, match_window_title};
use crate::autotype::{compile_autotype_sequence, execute_autotype};
use crate::i18n::{fill, texts};
use crate::ui::widgets::{modal_dialog, primary_button, secondary_button};
use eframe::egui::{self, Align, Key, Layout, RichText};
use std::time::Instant;

struct AutoTypePicker {
    window_title: String,
    target_window: Option<isize>,
    matches: Vec<AutoTypeMatch>,
    selected: usize,
}

/// Manages the optional global hotkey listener and multi-match picker modal.
#[derive(Default)]
pub(super) struct GlobalAutoTypeState {
    watcher: Option<GlobalHotkeyWatcher>,
    attempted_start: bool,
    picker: Option<AutoTypePicker>,
}

impl GlobalAutoTypeState {
    pub(super) fn sync(&mut self, enabled: bool, in_memory: bool, ctx: &egui::Context) {
        if in_memory {
            return;
        }
        if !enabled {
            self.watcher = None;
            self.attempted_start = false;
            return;
        }
        if self.watcher.is_some() || self.attempted_start {
            return;
        }
        self.attempted_start = true;
        let wake_ctx = ctx.clone();
        self.watcher = GlobalHotkeyWatcher::start(move || wake_ctx.request_repaint());
    }

    pub(super) fn has_picker(&self) -> bool {
        self.picker.is_some()
    }
}

impl RustPassApp {
    /// Syncs the global hotkey watcher and handles any triggered Global Auto-Type events.
    pub(super) fn poll_global_autotype(&mut self, ctx: &egui::Context) {
        self.global_autotype.sync(
            self.settings.global_autotype_enabled,
            self.settings.in_memory,
            ctx,
        );

        let triggers = self
            .global_autotype
            .watcher
            .as_ref()
            .map(GlobalHotkeyWatcher::drain)
            .unwrap_or_default();

        for trigger in triggers {
            self.handle_global_autotype_trigger(trigger, ctx);
        }
    }

    fn handle_global_autotype_trigger(
        &mut self,
        trigger: GlobalAutoTypeTrigger,
        ctx: &egui::Context,
    ) {
        let mut all_matches = Vec::new();
        for (tab, sess) in self.sessions.iter().enumerate() {
            if let Some(ref db) = sess.db {
                all_matches.extend(match_window_title(db, tab, &trigger.window_title));
            }
        }

        let t = texts(self.settings.language);
        match all_matches.len() {
            0 => {
                self.status_message = fill(t.st_global_autotype_none, &[&trigger.window_title]);
            }
            1 => {
                let chosen = all_matches.remove(0);
                self.run_matched_autotype(&chosen, None);
            }
            _ => {
                self.global_autotype.picker = Some(AutoTypePicker {
                    window_title: trigger.window_title,
                    target_window: trigger.target_window,
                    matches: all_matches,
                    selected: 0,
                });
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
        }
    }

    fn run_matched_autotype(&mut self, chosen: &AutoTypeMatch, restore_target: Option<isize>) {
        let t = texts(self.settings.language);
        let compiled = self
            .sessions
            .get(chosen.tab)
            .and_then(|s| s.db.as_ref())
            .and_then(|db| db.root.find_entry_by_uuid(chosen.entry_uuid))
            .map(|e| compile_autotype_sequence(e, Some(&chosen.sequence)));

        match compiled {
            Some(Ok(actions)) => {
                // Run focus restoration + keystroke injection off the UI thread so egui never freezes.
                std::thread::spawn(move || {
                    if restore_target.is_some() {
                        let _ = restore_window_focus(restore_target);
                    }
                    let _ = execute_autotype(&actions, false);
                });
                self.last_autotype = Some(Instant::now());
                self.status_message = t.st_autotype_done.to_string();
            }
            Some(Err(e)) => {
                self.status_message = fill(t.st_autotype_failed, &[&e]);
            }
            None => {
                self.status_message = fill(t.st_autotype_failed, &[&"entry no longer available"]);
            }
        }
    }

    /// Renders the instant keyboard picker when multiple entries match the active window title.
    pub(super) fn render_autotype_picker_modal(&mut self, ctx: &egui::Context) {
        let Some(mut picker) = self.global_autotype.picker.take() else {
            return;
        };

        // Instant keyboard navigation (no animation per AGENTS.md).
        if ctx.input(|i| i.key_pressed(Key::ArrowDown)) && !picker.matches.is_empty() {
            picker.selected = (picker.selected + 1) % picker.matches.len();
        }
        if ctx.input(|i| i.key_pressed(Key::ArrowUp)) && !picker.matches.is_empty() {
            picker.selected = picker
                .selected
                .checked_sub(1)
                .unwrap_or(picker.matches.len() - 1);
        }
        let mut confirm = ctx.input(|i| i.key_pressed(Key::Enter));
        let mut cancel = false;

        let t = texts(self.settings.language);
        let palette = self.palette;
        let win_title = picker.window_title.clone();
        let ((), dismissed) = modal_dialog(
            ctx,
            "global_autotype_picker",
            t.autotype_picker_title,
            500.0,
            &palette,
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(fill(t.autotype_picker_body, &[&win_title]))
                            .color(palette.text_muted),
                    )
                    .wrap(),
                );
                ui.add_space(10.0);
                for (idx, m) in picker.matches.iter().enumerate() {
                    let is_sel = idx == picker.selected;
                    let label = if m.username.is_empty() {
                        m.title.clone()
                    } else {
                        format!("{} — {}", m.title, m.username)
                    };
                    let resp = ui.selectable_label(is_sel, label);
                    if resp.clicked() {
                        picker.selected = idx;
                    }
                    if resp.double_clicked() {
                        picker.selected = idx;
                        confirm = true;
                    }
                }
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(primary_button(t.autotype_picker_type, &palette))
                            .clicked()
                        {
                            confirm = true;
                        }
                        if ui.add(secondary_button(t.cancel, &palette)).clicked() {
                            cancel = true;
                        }
                    });
                });
            },
        );

        if confirm {
            if let Some(chosen) = picker.matches.get(picker.selected).cloned() {
                self.run_matched_autotype(&chosen, picker.target_window);
            }
        } else if !cancel && !dismissed {
            self.global_autotype.picker = Some(picker);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::GuiCliArgs;
    use crate::i18n::Language;
    use crate::model::Entry;
    use std::sync::mpsc;

    #[test]
    fn global_autotype_trigger_handles_zero_and_multiple_matches() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        // Add a second GitHub entry so "GitHub" produces 2 matches and opens the picker.
        {
            let db = app.active_session_mut().unwrap().db.as_mut().unwrap();
            let mut e2 = Entry::new("GitHub Personal");
            e2.username = "personal".into();
            e2.url = "https://github.com".into();
            db.root.entries.push(e2);
        }

        let (tx, rx) = mpsc::channel();
        app.global_autotype.watcher = Some(GlobalHotkeyWatcher::from_receiver(rx));

        // 0 matches -> status message, no picker
        tx.send(GlobalAutoTypeTrigger {
            window_title: "Unrelated Notepad Window".into(),
            target_window: None,
        })
        .unwrap();
        app.poll_global_autotype(&ctx);
        assert!(!app.global_autotype.has_picker());

        // 2 matches -> opens picker modal, renders cleanly in EN/FR/LT
        tx.send(GlobalAutoTypeTrigger {
            window_title: "Sign in to github.com - Chrome".into(),
            target_window: None,
        })
        .unwrap();
        app.poll_global_autotype(&ctx);
        assert!(app.global_autotype.has_picker());
        assert_eq!(
            app.global_autotype.picker.as_ref().unwrap().matches.len(),
            2
        );

        for &lang in Language::ALL {
            app.settings.language = lang;
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                app.render_autotype_picker_modal(ui.ctx());
            });
            out.textures_delta.clear();
        }
    }
}
