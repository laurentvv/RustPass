//! Start screens: recent databases, unlock, create, and the locked tab.

use super::{BackgroundVaultOp, RustPassApp, WelcomeMode};
use crate::biometric::{BiometricError, QuickUnlockPolicy};
use crate::crypto::kdf::MasterCredentials;
use crate::crypto::keyfile::write_new_keyfile;
use crate::generator::estimate_password;
use crate::i18n::{Language, texts};
use crate::model::Database;
use crate::ui::themes::{VaultPalette, mix, strength_color};
use crate::ui::vectors::{Icon, paint_icon};
use crate::ui::widgets::{
    input_field, nav_row, paint_gradient, primary_button, secondary_button, section_header,
    semibold_text,
};
use eframe::egui::{self, Align, Key, Layout, RichText, Sense, vec2};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

impl RustPassApp {
    pub(super) fn render_welcome_screen(&mut self, root_ui: &mut egui::Ui) {
        let palette = self.palette;
        egui::Panel::left("rustpass_recent_databases")
            .resizable(false)
            .exact_size(280.0)
            .show_separator_line(false)
            .frame(egui::Frame::NONE)
            .show(root_ui, |ui| {
                paint_gradient(
                    ui.painter(),
                    ui.max_rect(),
                    if palette.dark {
                        mix(palette.bg_sidebar, palette.bg_surface, 0.4)
                    } else {
                        palette.bg_sidebar
                    },
                    palette.bg_sidebar,
                );
                egui::Frame::NONE
                    .inner_margin(egui::Margin::symmetric(12, 18))
                    .show(ui, |ui| self.render_recent_databases(ui));
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(palette.bg_canvas))
            .show(root_ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.welcome_mode {
                        WelcomeMode::UnlockExisting => self.render_unlock_form(ui),
                        WelcomeMode::CreateNew => self.render_create_form(ui),
                    });
            });
    }

    fn render_recent_databases(&mut self, ui: &mut egui::Ui) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        egui::Panel::bottom("rustpass_welcome_demo")
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ui, |ui| {
                if nav_row(ui, Icon::Eye, t.wl_showcase_open, false, None, &palette)
                    .on_hover_text(t.wl_showcase_blurb)
                    .clicked()
                {
                    self.open_showcase_demo_vault();
                }
            });

        ui.horizontal(|ui| {
            ui.add_space(10.0);
            ui.label(semibold_text(t.recent_databases, 19.0).color(palette.text_primary));
        });
        ui.add_space(8.0);
        ui.spacing_mut().item_spacing.y = 2.0;

        let recents = self.settings.recent_databases.clone();
        if recents.is_empty() {
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                ui.label(RichText::new(t.wl_no_recents).color(palette.text_muted));
            });
        }
        let unlocking = self.welcome_mode == WelcomeMode::UnlockExisting;
        for (i, path) in recents.iter().take(8).enumerate() {
            let full = path.display().to_string();
            let selected = unlocking && self.welcome_db_path == full;
            let clicked = ui
                .push_id(i, |ui| {
                    nav_row(
                        ui,
                        Icon::Database,
                        &file_name(path),
                        selected,
                        None,
                        &palette,
                    )
                    .on_hover_text(&full)
                    .clicked()
                })
                .inner;
            if clicked {
                self.show_unlock_form(full);
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);
        if nav_row(ui, Icon::Folder, t.wl_open_other, false, None, &palette).clicked() {
            self.prompt_open_file_dialog();
            self.welcome_error = None;
        }
        if nav_row(ui, Icon::Plus, t.wl_create, !unlocking, None, &palette).clicked() {
            self.wipe_welcome_passwords();
            self.welcome_db_path.clear();
            self.welcome_error = None;
            self.welcome_mode = WelcomeMode::CreateNew;
        }
    }

    fn show_unlock_form(&mut self, path: String) {
        self.wipe_welcome_passwords();
        self.welcome_error = None;
        self.welcome_db_path = path;
        self.welcome_mode = WelcomeMode::UnlockExisting;
    }

    fn wipe_welcome_passwords(&mut self) {
        self.welcome_pw.zeroize();
        self.welcome_pw_confirm.zeroize();
        self.welcome_show_pw = false;
    }

    fn render_unlock_form(&mut self, ui: &mut egui::Ui) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let has_path = !self.welcome_db_path.trim().is_empty();
        let title = if has_path {
            file_name(Path::new(self.welcome_db_path.trim()))
        } else {
            t.wl_unlock_title.to_string()
        };
        centered_column(ui, 400.0, |ui| {
            unlock_heading(ui, &title, &palette);
            ui.add_space(18.0);

            form_label(ui, t.wl_db_file, &palette);
            if input_field(
                ui,
                &mut self.welcome_db_path,
                false,
                r"D:\Vaults\passwords.kdbx",
                Some((Icon::Folder, t.btn_browse)),
                &palette,
            )
            .1
            {
                self.prompt_open_file_dialog();
            }
            ui.add_space(10.0);

            form_label(ui, t.master_password, &palette);
            let (field, toggled) = password_field(
                ui,
                &mut self.welcome_pw,
                self.welcome_show_pw,
                self.settings.language,
                &palette,
            );
            if toggled {
                self.welcome_show_pw = !self.welcome_show_pw;
            }
            if has_path {
                focus_when_shown(ui, &field, &self.welcome_db_path);
            }
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            ui.add_space(6.0);
            self.render_key_file(ui, false);
            self.render_form_error(ui);
            ui.add_space(12.0);

            let clicked = self.submit_button(ui, t.unlock_button, true).clicked();
            if (clicked || enter) && self.bg_op.is_none() {
                self.start_welcome_op();
            }
        });
    }

    fn render_create_form(&mut self, ui: &mut egui::Ui) {
        let t = texts(self.settings.language);
        let lang = self.settings.language;
        let palette = self.palette;
        egui::Frame::NONE
            .inner_margin(egui::Margin {
                left: 44,
                right: 32,
                top: 30,
                bottom: 28,
            })
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(640.0));
                ui.label(semibold_text(t.wl_create, 27.0).color(palette.text_primary));
                ui.add_space(14.0);

                form_label(ui, t.dbs_vault_name, &palette);
                input_field(ui, &mut self.welcome_vault_name, false, "", None, &palette);
                ui.add_space(12.0);

                form_label(ui, t.wl_save_as, &palette);
                if input_field(
                    ui,
                    &mut self.welcome_db_path,
                    false,
                    r"D:\Vaults\passwords.kdbx",
                    Some((Icon::Folder, t.btn_browse)),
                    &palette,
                )
                .1 && let Some(path) = rfd::FileDialog::new()
                    .add_filter("KeePass Vault", &["kdbx"])
                    .set_file_name(suggested_file_name(&self.welcome_vault_name))
                    .save_file()
                {
                    self.welcome_db_path = path.display().to_string();
                }
                ui.add_space(12.0);

                let mut toggled = false;
                let show = self.welcome_show_pw;
                ui.columns(2, |cols| {
                    form_label(&mut cols[0], t.master_password, &palette);
                    toggled |=
                        password_field(&mut cols[0], &mut self.welcome_pw, show, lang, &palette).1;
                    form_label(&mut cols[1], t.confirm_password, &palette);
                    toggled |= password_field(
                        &mut cols[1],
                        &mut self.welcome_pw_confirm,
                        show,
                        lang,
                        &palette,
                    )
                    .1;
                });
                if toggled {
                    self.welcome_show_pw = !show;
                }
                if !self.welcome_pw.is_empty() {
                    let estimate = estimate_password(&self.welcome_pw);
                    let name = estimate.level.label(lang);
                    ui.label(
                        RichText::new(format!("{name}, {:.0} bits", estimate.entropy_bits))
                            .size(12.5)
                            .color(strength_color(estimate.level, &palette)),
                    );
                }
                ui.add_space(8.0);
                self.render_key_file(ui, true);
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);
                ui.label(RichText::new(t.wl_no_recovery).color(palette.text_muted));
                self.render_form_error(ui);
                ui.add_space(14.0);

                let row = vec2(ui.available_width(), 36.0);
                ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                    if self.submit_button(ui, t.create_button, false).clicked() {
                        self.start_welcome_op();
                    }
                    if ui.add(secondary_button(t.cancel, &palette)).clicked() {
                        self.show_unlock_form(String::new());
                    }
                });
            });
    }

    /// Collapsed by default: most vaults only use a password.
    fn render_key_file(&mut self, ui: &mut egui::Ui, creating: bool) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let default_open = !self.welcome_keyfile_path.is_empty();
        if !section_header(ui, "key_file", t.key_file_optional, default_open, &palette) {
            return;
        }
        if input_field(
            ui,
            &mut self.welcome_keyfile_path,
            false,
            t.wl_keyfile_hint,
            Some((Icon::Folder, t.btn_select)),
            &palette,
        )
        .1 && let Some(path) = rfd::FileDialog::new().pick_file()
        {
            self.welcome_keyfile_path = path.display().to_string();
        }
        if creating
            && ui.button(t.wl_new_keyx).clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_file_name("vault.keyx")
                .save_file()
        {
            match write_new_keyfile(&path, true) {
                Ok(_) => self.welcome_keyfile_path = path.display().to_string(),
                Err(e) => self.welcome_error = Some(e.to_string()),
            }
        }
    }

    fn render_form_error(&self, ui: &mut egui::Ui) {
        if let Some(ref error) = self.welcome_error {
            ui.add_space(6.0);
            error_line(ui, error, &self.palette);
        }
    }

    /// Primary action, replaced by a progress line while a key derivation is running.
    fn submit_button(&self, ui: &mut egui::Ui, label: &str, full_width: bool) -> egui::Response {
        if self.bg_op.is_some() {
            return ui
                .horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(&self.status_message).color(self.palette.text_muted));
                })
                .response;
        }
        let button = primary_button(label, &self.palette);
        if full_width {
            // `add_sized` centers the label; `min_size` alone would keep it at the left edge.
            ui.add_sized(vec2(ui.available_width(), 42.0), button)
        } else {
            ui.add(button)
        }
    }

    pub(super) fn render_locked_tab_screen(&mut self, root_ui: &mut egui::Ui) {
        let lang = self.settings.language;
        let t = texts(lang);
        let palette = self.palette;
        let busy = self.bg_op.is_some();
        let mut show_pw = self.welcome_show_pw;
        let mut unlock = false;
        let waiting_for_biometrics = matches!(
            &self.bg_op,
            Some(BackgroundVaultOp::QuickUnlockTab { tab, .. }) if *tab == self.active_tab
        );
        let mut quick_unlock = false;
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(palette.bg_canvas))
            .show(root_ui, |ui| {
                let Some(sess) = self.sessions.get_mut(self.active_tab) else {
                    return;
                };
                let path = sess.path.clone().unwrap_or_default();
                centered_column(ui, 400.0, |ui| {
                    unlock_heading(ui, &file_name(&path), &palette);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(path.display().to_string()).color(palette.text_muted),
                        );
                    });
                    ui.add_space(18.0);
                    form_label(ui, t.master_password, &palette);
                    let (field, toggled) =
                        password_field(ui, &mut sess.unlock_pw_buf, show_pw, lang, &palette);
                    if toggled {
                        show_pw = !show_pw;
                    }
                    focus_when_shown(ui, &field, &path.display().to_string());
                    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                    if let Some(ref key_file) = sess.credentials.keyfile_path {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            crate::ui::vectors::draw_icon(ui, Icon::Key, 15.0, palette.text_muted);
                            ui.label(RichText::new(file_name(key_file)).color(palette.text_muted));
                        });
                    }
                    if let Some(ref error) = sess.unlock_error {
                        ui.add_space(6.0);
                        error_line(ui, error, &palette);
                    }
                    ui.add_space(14.0);
                    let size = vec2(ui.available_width(), 42.0);
                    let clicked = ui
                        .add_enabled_ui(!busy, |ui| {
                            ui.add_sized(size, primary_button(t.unlock_button, &palette))
                        })
                        .inner
                        .clicked();
                    unlock = (clicked || enter) && !busy;
                    let mac_password = sess
                        .sealed_quick_unlock
                        .as_ref()
                        .is_some_and(|token| token.policy == QuickUnlockPolicy::MacUserPresence);
                    if (waiting_for_biometrics || self.biometric_probe.available || mac_password)
                        && sess
                            .sealed_quick_unlock
                            .as_ref()
                            .is_some_and(|s| s.is_valid_for(&path, std::time::Instant::now()))
                    {
                        ui.add_space(8.0);
                        let response = ui
                            .add_enabled_ui(!busy || waiting_for_biometrics, |ui| {
                                let (label, instruction, icon) = if mac_password {
                                    (
                                        t.mac_password_button,
                                        t.mac_password_waiting,
                                        Icon::Fingerprint,
                                    )
                                } else if cfg!(target_os = "macos") {
                                    (t.touch_id_button, t.touch_id_waiting, Icon::Fingerprint)
                                } else if cfg!(target_os = "linux") {
                                    (
                                        t.fingerprint_button,
                                        t.fingerprint_waiting,
                                        Icon::Fingerprint,
                                    )
                                } else {
                                    (t.quick_unlock_button, t.hello_waiting, Icon::Hello)
                                };
                                crate::ui::widgets::biometric_button(
                                    ui,
                                    label,
                                    instruction,
                                    icon,
                                    waiting_for_biometrics,
                                    &palette,
                                )
                            })
                            .inner;
                        quick_unlock = response.clicked() && !busy;
                        if cfg!(target_os = "linux")
                            && waiting_for_biometrics
                            && let Some(BackgroundVaultOp::QuickUnlockTab { cancelled, .. }) =
                                &self.bg_op
                            && ui
                                .vertical_centered(|ui| ui.button(t.cancel))
                                .inner
                                .clicked()
                        {
                            cancelled.store(true, std::sync::atomic::Ordering::Release);
                        }
                    }
                    if busy && !waiting_for_biometrics {
                        ui.add_space(8.0);
                        ui.vertical_centered(|ui| ui.spinner());
                    }
                });
            });
        self.welcome_show_pw = show_pw;
        if quick_unlock {
            self.start_tab_quick_unlock();
        } else if unlock {
            self.start_tab_unlock();
        }
    }

    pub(super) fn start_tab_quick_unlock(&mut self) {
        if self.bg_op.is_some() {
            return;
        }
        let tab = self.active_tab;
        let Some(sess) = self.sessions.get_mut(tab) else {
            return;
        };
        let Some(path) = sess.path.clone() else {
            return;
        };
        let Some(sealed) = sess.sealed_quick_unlock.clone() else {
            return;
        };
        let keyfile = sess.credentials.keyfile_path.clone();
        let token_id = sealed.token_id;
        let verifier = std::sync::Arc::clone(&self.biometric);
        let t = texts(self.settings.language);
        let prompt = crate::i18n::fill(t.quick_unlock_prompt, &[&file_name(&path)]);
        sess.unlock_error = None;
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let signal = cancelled.clone();
        let handle = std::thread::spawn(move || {
            let key = sealed.authenticate(verifier.as_ref(), &path, &prompt, &signal)?;
            let creds = MasterCredentials::from_composite_key(&key).with_keyfile_path(keyfile);
            let (db, fp) = Database::open_with_fingerprint(&path, &creds)
                .map_err(|e| BiometricError::Failed(e.to_string()))?;
            if db.root.uuid != sealed.database_id() {
                return Err(BiometricError::VaultMismatch);
            }
            Ok((db, creds, fp))
        });
        self.bg_op = Some(BackgroundVaultOp::QuickUnlockTab {
            tab,
            token_id,
            cancelled,
            handle,
        });
        self.welcome_show_pw = false;
        self.status_message = t.busy_biometric.to_string();
    }

    pub(super) fn start_tab_unlock(&mut self) {
        let tab = self.active_tab;
        let Some(sess) = self.sessions.get_mut(tab) else {
            return;
        };
        let Some(path) = sess.path.clone() else {
            return;
        };
        let keyfile = sess.credentials.keyfile_path.clone();
        let password = if sess.unlock_pw_buf.is_empty() && keyfile.is_some() {
            None
        } else {
            Some(std::mem::take(&mut sess.unlock_pw_buf))
        };
        sess.unlock_error = None;
        let handle = std::thread::spawn(move || {
            MasterCredentials::new(password, keyfile.as_deref())
                .and_then(|c| {
                    Database::open_with_fingerprint(&path, &c).map(|(db, fp)| (db, c, fp))
                })
                .map_err(|e| e.to_string())
        });
        self.bg_op = Some(BackgroundVaultOp::UnlockTab { tab, handle });
        self.welcome_show_pw = false;
        self.status_message = texts(self.settings.language).busy_opening.to_string();
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into(),
    )
}

/// File name proposed for a new vault: its name without characters Windows forbids.
fn suggested_file_name(vault_name: &str) -> String {
    let clean: String = vault_name
        .chars()
        .filter(|c| !c.is_control() && !r#"<>:"/\|?*"#.contains(*c))
        .collect();
    let clean = clean.trim().trim_end_matches('.');
    let stem = if clean.is_empty() { "passwords" } else { clean };
    PathBuf::from(format!("{stem}.kdbx")).display().to_string()
}

fn centered_column(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
    let top = ((ui.clip_rect().height() - 470.0) * 0.5).clamp(24.0, 120.0);
    ui.add_space(top);
    ui.horizontal(|ui| {
        let side = ((ui.available_width() - width) * 0.5).max(16.0);
        ui.add_space(side);
        ui.vertical(|ui| {
            ui.set_width(width);
            add(ui);
        });
    });
}

fn unlock_heading(ui: &mut egui::Ui, title: &str, palette: &VaultPalette) {
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(68.0, 68.0), Sense::hover());
        ui.painter()
            .circle_filled(rect.center(), 34.0, palette.selection_bg);
        paint_icon(ui.painter(), rect.shrink(20.0), Icon::Lock, palette.accent);
        ui.add_space(8.0);
        ui.label(semibold_text(title, 25.0).color(palette.text_primary));
    });
}

fn form_label(ui: &mut egui::Ui, text: &str, palette: &VaultPalette) {
    ui.label(semibold_text(text, 13.5).color(palette.text_primary));
}

fn error_line(ui: &mut egui::Ui, error: &str, palette: &VaultPalette) {
    ui.horizontal_top(|ui| {
        crate::ui::vectors::draw_icon(ui, Icon::Warning, 16.0, palette.danger);
        ui.add(egui::Label::new(RichText::new(error).color(palette.danger)).wrap());
    });
}

/// Gives the keyboard to the master password when the unlock screen of `vault` appears.
///
/// Only then: a text box the user is typing in, such as the path, keeps the keyboard.
fn focus_when_shown(ui: &egui::Ui, field: &egui::Response, vault: &str) {
    let (key, vault) = (egui::Id::unique("unlock_shown"), egui::Id::unique(vault));
    let now = ui.ctx().cumulative_pass_nr();
    let last = ui.data_mut(|d| {
        let last: Option<(egui::Id, u64)> = d.get_temp(key);
        d.insert_temp(key, (vault, now));
        last
    });
    let appeared = last.is_none_or(|(shown, pass)| shown != vault || pass + 1 < now);
    if appeared && ui.memory(|m| m.focused().is_none()) {
        field.request_focus();
    }
}

/// Password input with its own visibility toggle; returns whether the toggle was clicked.
fn password_field(
    ui: &mut egui::Ui,
    value: &mut String,
    visible: bool,
    lang: Language,
    palette: &VaultPalette,
) -> (egui::Response, bool) {
    let t = texts(lang);
    let toggle = if visible {
        (Icon::EyeOff, t.btn_hide)
    } else {
        (Icon::Eye, t.btn_show)
    };
    input_field(ui, value, !visible, "", Some(toggle), palette)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_file_names_are_valid_on_windows() {
        assert_eq!(suggested_file_name("Homelab"), "Homelab.kdbx");
        assert_eq!(suggested_file_name(r"..\a/b:c?."), "..abc.kdbx");
        assert_eq!(suggested_file_name(" ?? "), "passwords.kdbx");
    }
}
