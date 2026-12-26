//! Unified application header (brand, search, primary actions), main menu and status line.

use super::{BackgroundVaultOp, PendingClose, RustPassApp, SidebarFilter};
use crate::i18n::{fill, texts};
use crate::io::{ExportFormat, import_csv_into, import_keepass_xml};
use crate::model::Database;
use crate::settings::ThemeChoice;
use crate::ui::palette::PaletteAction;
use crate::ui::themes::{apply_appearance, mix};
use crate::ui::vectors::{Icon, paint_icon, paint_logo};
use crate::ui::widgets::{accent_button, icon_button, paint_gradient, semibold_text};
use eframe::egui::{
    self, Align, FontId, Key, Layout, Rect, RichText, Sense, Stroke, UiBuilder, pos2, vec2,
};
use std::time::Instant;

const HEADER_HEIGHT: f32 = 58.0;

impl RustPassApp {
    // Keep the native title generic so that macOS window lists never expose a vault path.
    #[cfg(target_os = "macos")]
    pub(super) fn paint_mac_title(&self, ui: &egui::Ui, rect: Rect) {
        use egui::text::{LayoutJob, TextFormat};

        let zoom = ui.ctx().zoom_factor();
        let width = rect.width() - 200.0 / zoom;
        if width <= 0.0 || rect.height() <= 0.0 {
            return;
        }
        let t = texts(self.settings.language);
        let detail = self.active_session().map(|session| {
            if session.db.is_none() {
                return t.mac_locked.to_owned();
            }
            let mut name = session
                .path
                .as_deref()
                .and_then(|path| path.file_name())
                .map(|file| file.to_string_lossy().into_owned())
                .unwrap_or_else(|| t.mac_untitled.to_owned());
            name.retain(|c| {
                !c.is_control() && !matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            });
            if session.dirty {
                name.push_str(" •");
            }
            name
        });

        let mut job = LayoutJob::default();
        job.wrap.max_width = width;
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
        let font = FontId::proportional(13.0 / zoom);
        let primary = self.palette.text_primary;
        let muted = self.palette.text_muted;
        if let Some(label) = detail {
            job.append("RustPass — ", 0.0, TextFormat::simple(font.clone(), muted));
            job.append(&label, 0.0, TextFormat::simple(font, primary));
        } else {
            job.append("RustPass", 0.0, TextFormat::simple(font, primary));
        }
        let galley = ui.painter().layout_job(job);
        let at = rect.center() - galley.size() * 0.5;
        ui.painter()
            .with_clip_rect(rect)
            .galley(at, galley, primary);
    }

    /// Header plus, when several vaults are open, the vault tab strip.
    pub(super) fn render_top_bars(&mut self, root_ui: &mut egui::Ui, ctx: &egui::Context) {
        let palette = self.palette;
        // AppKit keeps the title and traffic lights at native scale. Reserve
        // their row independently of RustPass text zoom, except in full screen.
        #[cfg(target_os = "macos")]
        let title_inset = if ctx.input(|i| i.viewport().fullscreen == Some(true)) {
            0.0
        } else {
            34.0 / ctx.zoom_factor()
        };
        #[cfg(not(target_os = "macos"))]
        let title_inset = 0.0;

        egui::Panel::top("rustpass_header")
            .exact_size(HEADER_HEIGHT + title_inset)
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(root_ui, |ui| {
                let rect = ui.max_rect();
                paint_gradient(ui.painter(), rect, palette.bg_sidebar, palette.bg_canvas);
                ui.painter().hline(
                    rect.x_range(),
                    rect.bottom() - 0.5,
                    Stroke::new(1.0, mix(palette.bg_canvas, palette.border, 0.45)),
                );
                #[cfg(target_os = "macos")]
                let toolbar = Rect::from_min_max(rect.min + vec2(0.0, title_inset), rect.max);
                #[cfg(not(target_os = "macos"))]
                let toolbar = rect;
                #[cfg(target_os = "macos")]
                self.paint_mac_title(ui, Rect::from_min_max(rect.min, toolbar.right_top()));
                self.render_header(ui, ctx, toolbar.shrink2(vec2(16.0, 0.0)));
            });

        if self.sessions.len() > 1 {
            egui::Panel::top("rustpass_vault_tabs")
                .frame(
                    egui::Frame::NONE
                        .fill(palette.bg_canvas)
                        .inner_margin(egui::Margin::symmetric(16, 5)),
                )
                .show(root_ui, |ui| self.render_vault_tabs(ui));
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, rect: Rect) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let unlocked = self.active_session().is_some_and(|s| s.db.is_some());

        // Left cluster: menu, brand, sidebar toggle.
        let mut left = ui.new_child(
            UiBuilder::new()
                .id_salt("left")
                .max_rect(rect)
                .layout(Layout::left_to_right(Align::Center)),
        );
        left.spacing_mut().item_spacing.x = 8.0;
        let menu = icon_button(&mut left, Icon::Menu, &palette, t.main_menu);
        egui::Popup::menu(&menu).show(|ui| {
            ui.set_min_width(212.0);
            self.render_main_menu(ui);
        });
        let (logo, _) = left.allocate_exact_size(vec2(24.0, 30.0), Sense::hover());
        paint_logo(left.painter(), logo, palette.accent, palette.bg_sidebar);
        left.label(semibold_text("RustPass", 21.0).color(palette.text_primary));
        if unlocked && let Some(sess) = self.active_session_mut() {
            let tip = if sess.sidebar_collapsed {
                t.tb_show_tree
            } else {
                t.tb_hide_tree
            };
            if icon_button(&mut left, Icon::Sidebar, &palette, tip).clicked() {
                sess.sidebar_collapsed = !sess.sidebar_collapsed;
            }
        }
        let left_end = left.min_rect().right();

        // Right cluster, laid out from the window edge.
        let mut right = ui.new_child(
            UiBuilder::new()
                .id_salt("right")
                .max_rect(rect)
                .layout(Layout::right_to_left(Align::Center)),
        );
        right.spacing_mut().item_spacing.x = 4.0;
        if unlocked && icon_button(&mut right, Icon::Lock, &palette, t.lock_vault).clicked() {
            self.lock_active_vault();
        }
        let (theme_icon, theme_tip, next_theme) = if palette.dark {
            (Icon::Sun, t.switch_to_light, ThemeChoice::WorkspaceLight)
        } else {
            (Icon::Moon, t.switch_to_dark, ThemeChoice::RelayDark)
        };
        if icon_button(&mut right, theme_icon, &palette, theme_tip).clicked() {
            self.settings.theme = next_theme;
            self.apply_and_save_appearance(ctx);
        }
        if icon_button(&mut right, Icon::Settings, &palette, t.prefs_title).clicked() {
            self.trigger_action(PaletteAction::OpenAppearance);
        }
        if unlocked {
            if accent_button(&mut right, Some(Icon::Plus), t.tb_add_entry, &palette)
                .on_hover_text(t.add_entry)
                .clicked()
            {
                self.trigger_action(PaletteAction::AddEntry);
            }
            if self.active_session().is_some_and(|s| s.dirty)
                && accent_button(&mut right, Some(Icon::Save), t.tb_save, &palette)
                    .on_hover_text(t.save_database)
                    .clicked()
            {
                self.save_active_vault(false);
            }
        }
        let right_start = right.min_rect().left();

        if self.active_session().is_some_and(|s| s.db.is_some()) {
            // Centered in the window when there is room, otherwise in the remaining gap.
            let gap = Rect::from_x_y_ranges(
                (left_end + 20.0)..=(right_start - 20.0).max(left_end + 20.0),
                rect.y_range(),
            );
            let width = gap.width().min(600.0);
            let center_x = rect
                .center()
                .x
                .min(gap.right() - width * 0.5)
                .max(gap.left() + width * 0.5);
            let field = Rect::from_center_size(pos2(center_x, rect.center().y), vec2(width, 38.0));
            self.render_search_field(ui, field);
        }
    }

    fn render_search_field(&mut self, ui: &mut egui::Ui, rect: Rect) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let focus_requested = std::mem::take(&mut self.focus_search_next);
        let Some(sess) = self.active_session_mut() else {
            return;
        };
        let scope = match (&sess.sidebar_filter, sess.db.as_ref()) {
            (SidebarFilter::Group(gid), Some(db)) => {
                db.root.find_group_by_uuid(*gid).map(|g| g.name.clone())
            }
            (SidebarFilter::NotesOnly, _) => Some(t.notes_entries.to_string()),
            (SidebarFilter::Tag(tag), _) => Some(format!("#{tag}")),
            _ => None,
        };
        let hint = scope.map_or_else(
            || t.search_placeholder.to_string(),
            |name| fill(t.search_in_scope, &[&name]),
        );

        let id = ui.make_persistent_id("vault_search");
        let focused = ui.memory(|m| m.has_focus(id));
        let stroke = if focused {
            Stroke::new(1.5, palette.accent)
        } else {
            Stroke::new(1.0, mix(palette.bg_canvas, palette.border, 0.7))
        };
        ui.painter().rect(
            rect,
            10.0,
            mix(palette.bg_canvas, palette.text_primary, 0.06),
            stroke,
            egui::StrokeKind::Inside,
        );
        let icon_rect =
            Rect::from_center_size(pos2(rect.left() + 21.0, rect.center().y), vec2(17.0, 17.0));
        paint_icon(ui.painter(), icon_rect, Icon::Search, palette.text_muted);

        let mut field = ui.new_child(
            UiBuilder::new()
                .id_salt("search")
                .max_rect(Rect::from_min_max(
                    pos2(rect.left() + 40.0, rect.top()),
                    pos2(rect.right() - 6.0, rect.bottom()),
                ))
                .layout(Layout::right_to_left(Align::Center)),
        );
        let mut clear = false;
        if sess.search_query.is_empty() {
            let hint = field.painter().layout_no_wrap(
                crate::i18n::shortcut_label("Ctrl+F"),
                FontId::proportional(11.0),
                palette.text_muted,
            );
            let (badge, _) =
                field.allocate_exact_size(hint.size() + vec2(12.0, 6.0), Sense::hover());
            field.painter().rect_filled(
                badge,
                5.0,
                mix(palette.bg_canvas, palette.text_primary, 0.10),
            );
            let at = badge.center() - hint.size() * 0.5;
            field.painter().galley(at, hint, palette.text_muted);
        } else if icon_button(&mut field, Icon::Close, &palette, t.search_clear).clicked() {
            clear = true;
        }
        let response = field.add(
            egui::TextEdit::singleline(&mut sess.search_query)
                .id(id)
                .frame(egui::Frame::NONE)
                .desired_width(f32::INFINITY)
                .align(egui::Align2::LEFT_CENTER)
                .hint_text(RichText::new(hint).color(palette.text_muted)),
        );
        if focus_requested {
            response.request_focus();
        }
        if response.lost_focus() && field.input(|i| i.key_pressed(Key::Escape)) {
            clear = true;
        }
        if clear {
            sess.search_query.clear();
        }
        response.on_hover_text(t.search_help);
    }

    fn render_vault_tabs(&mut self, ui: &mut egui::Ui) {
        let t = texts(self.settings.language);
        let palette = self.palette;
        let mut close = None;
        egui::ScrollArea::horizontal().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for i in 0..self.sessions.len() {
                    let title = self.sessions[i].tab_title();
                    let label = semibold_text(title, 13.0).color(palette.text_primary);
                    if ui
                        .add(egui::Button::selectable(i == self.active_tab, label))
                        .clicked()
                    {
                        self.active_tab = i;
                    }
                    if icon_button(ui, Icon::Close, &palette, t.close_vault).clicked() {
                        close = Some(i);
                    }
                }
                if icon_button(ui, Icon::Plus, &palette, t.open_database).clicked() {
                    self.prompt_open_file_dialog();
                }
            });
        });
        if let Some(i) = close {
            self.request_close(PendingClose::Tab(i));
        }
    }

    pub(super) fn apply_and_save_appearance(&mut self, ctx: &egui::Context) {
        self.palette = apply_appearance(
            ctx,
            self.settings.theme,
            self.settings.density,
            self.settings.font_scale_pct,
        );
        self.settings.save();
    }

    fn render_main_menu(&mut self, ui: &mut egui::Ui) {
        let t = texts(self.settings.language);
        let unlocked = self.active_session().is_some_and(|s| s.db.is_some());

        let selected = unlocked
            && self
                .active_session()
                .is_some_and(|s| s.selected_entry.is_some());
        menu_spacing(ui);
        submenu(ui, Icon::Database, t.menu_database, |ui| {
            self.render_database_menu(ui, unlocked)
        });
        submenu(ui, Icon::Key, t.menu_entries, |ui| {
            if menu_item(ui, unlocked, Icon::Plus, t.add_entry) {
                self.trigger_action(PaletteAction::AddEntry);
            }
            for (icon, label, action) in [
                (Icon::Edit, t.edit_entry, PaletteAction::EditEntry),
                (Icon::Copy, t.clone_entry, PaletteAction::CloneEntry),
                (Icon::Attachment, t.lnk_menu, PaletteAction::LinkEntry),
                (Icon::Trash, t.delete_entry, PaletteAction::DeleteEntry),
            ] {
                if menu_item(ui, selected, icon, label) {
                    self.trigger_action(action);
                }
            }
            ui.separator();
            for (icon, label, action) in [
                (Icon::User, t.copy_username, PaletteAction::CopyUsername),
                (Icon::Key, t.copy_password, PaletteAction::CopyPassword),
                (Icon::Clock, t.copy_totp, PaletteAction::CopyTotp),
                (Icon::ExternalLink, t.open_url, PaletteAction::OpenUrl),
                (
                    Icon::Keyboard,
                    t.perform_autotype,
                    PaletteAction::PerformAutoType,
                ),
            ] {
                if menu_item(ui, selected, icon, label) {
                    self.trigger_action(action);
                }
            }
        });
        submenu(ui, Icon::Terminal, t.menu_tools, |ui| {
            if menu_item(ui, true, Icon::Dice, t.password_generator) {
                self.generator_modal.open = true;
            }
            if menu_item(ui, unlocked, Icon::Shield, t.security_audit) {
                self.trigger_action(PaletteAction::OpenSecurityAudit);
            }
            if menu_item(ui, unlocked, Icon::Layers, t.prj_menu) {
                self.trigger_action(PaletteAction::OpenProjects);
            }
            if menu_item(ui, true, Icon::Search, t.command_palette) {
                self.cmd_palette.show();
            }
        });
        ui.separator();
        if menu_item(ui, true, Icon::Settings, t.prefs_menu) {
            self.trigger_action(PaletteAction::OpenAppearance);
        }
        submenu(ui, Icon::Help, t.menu_help, |ui| {
            if menu_item(ui, true, Icon::Keyboard, t.shortcuts_help) {
                self.show_shortcuts = true;
            }
            if menu_item(ui, true, Icon::Info, t.about) {
                self.show_about = true;
            }
        });
        if menu_item(ui, true, Icon::Exit, t.quit) {
            self.request_close(PendingClose::Quit);
        }
    }

    fn render_database_menu(&mut self, ui: &mut egui::Ui, unlocked: bool) {
        let t = texts(self.settings.language);
        if menu_item(ui, true, Icon::Plus, t.new_database) {
            self.request_close(PendingClose::NewVault);
        }
        if menu_item(ui, true, Icon::Folder, t.open_database) {
            self.prompt_open_file_dialog();
        }
        if menu_item(ui, unlocked, Icon::Save, t.save_database) {
            self.save_active_vault(false);
        }
        if menu_item(ui, unlocked, Icon::Edit, t.save_as) {
            self.save_active_vault(true);
        }
        ui.separator();
        if menu_item(ui, unlocked, Icon::Settings, t.db_settings) {
            self.trigger_action(PaletteAction::OpenDbSettings);
        }
        if menu_item(ui, unlocked, Icon::Merge, t.merge_kdbx) {
            self.merge_from_dialog();
        }
        ui.separator();
        if menu_item(ui, unlocked, Icon::Download, t.import_csv) {
            self.import_csv_dialog();
        }
        if menu_item(ui, unlocked, Icon::Download, t.import_xml) {
            self.import_xml_dialog();
        }
        for (label, format, ext) in [
            (t.export_csv, ExportFormat::Csv, "csv"),
            (t.export_xml, ExportFormat::Xml, "xml"),
            (t.export_html, ExportFormat::Html, "html"),
        ] {
            if menu_item(ui, unlocked, Icon::Upload, label) {
                self.pending_export = Some((format, ext));
            }
        }
        ui.separator();
        if menu_item(ui, unlocked, Icon::Lock, t.lock_vault) {
            self.lock_active_vault();
        }
        if menu_item(ui, !self.sessions.is_empty(), Icon::Close, t.close_vault) {
            self.request_close(PendingClose::Tab(self.active_tab));
        }
    }

    fn merge_from_dialog(&mut self) {
        let Some(src_path) = rfd::FileDialog::new()
            .add_filter("KeePass Vault", &["kdbx"])
            .pick_file()
        else {
            return;
        };
        if self.bg_op.is_some() {
            self.status_message = texts(self.settings.language).st_busy.to_string();
            return;
        }
        let Some(creds) = self
            .active_session()
            .filter(|s| s.db.is_some())
            .map(|s| s.credentials.clone())
        else {
            self.status_message = texts(self.settings.language).st_merge_no_vault.to_string();
            return;
        };
        let src = src_path.clone();
        let handle =
            std::thread::spawn(move || Database::open(&src, &creds).map_err(|e| e.to_string()));
        self.bg_op = Some(BackgroundVaultOp::MergeFrom { src_path, handle });
        self.status_message = texts(self.settings.language).busy_merging.to_string();
    }

    fn import_csv_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV", &["csv"])
            .pick_file()
        else {
            return;
        };
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) => {
                self.status_message = fill(
                    texts(self.settings.language).st_import_failed,
                    &[&"CSV", &e],
                );
                return;
            }
        };
        let t = texts(self.settings.language);
        self.status_message = match self.active_session_mut() {
            Some(sess) if sess.db.is_some() => {
                let db = sess.db.as_mut().expect("checked by the guard");
                match import_csv_into(db, &raw) {
                    Ok(n) => {
                        if n > 0 {
                            sess.mark_dirty();
                        }
                        fill(t.st_imported, &[&n, &"CSV"])
                    }
                    Err(e) => fill(t.st_import_failed, &[&"CSV", &e]),
                }
            }
            _ => t.st_no_vault.to_string(),
        };
    }

    fn import_xml_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("XML", &["xml"])
            .pick_file()
        else {
            return;
        };
        let parsed = std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|raw| import_keepass_xml(&raw).map_err(|e| e.to_string()));
        let t = texts(self.settings.language);
        self.status_message = match (parsed, self.active_session_mut()) {
            (Ok(src), Some(sess)) if sess.db.is_some() => {
                let db = sess.db.as_mut().expect("checked by the guard");
                let report = db.merge_from(&src, false);
                if !report.is_empty() {
                    sess.mark_dirty();
                }
                fill(t.st_imported, &[&report.entries_added.len(), &"XML"])
            }
            (Ok(_), _) => t.st_no_vault.to_string(),
            (Err(e), _) => fill(t.st_import_failed, &[&"XML", &e]),
        };
    }

    /// Slim status line: last action, clipboard countdown, vault format.
    pub(super) fn render_status_bar(&mut self, root_ui: &mut egui::Ui) {
        let mut undo = None;
        let t = texts(self.settings.language);
        let palette = self.palette;
        let muted = |s: String| RichText::new(s).size(12.0).color(palette.text_muted);
        egui::Panel::bottom("rustpass_statusbar")
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(palette.bg_canvas)
                    .inner_margin(egui::Margin::symmetric(16, 5)),
            )
            .show(root_ui, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(db) = self.active_session().and_then(|s| s.db.as_ref()) {
                        ui.label(muted(format!(
                            "{} · {} · {}",
                            db.version.label(),
                            db.cipher.name(),
                            db.kdf.summary()
                        )));
                    }
                    if let Some(ref guard) = self.clipboard_guard {
                        let remaining = guard
                            .deadline
                            .saturating_duration_since(Instant::now())
                            .as_secs_f32();
                        let total = self.settings.clipboard_clear_seconds.max(1) as f32;
                        ui.add_space(8.0);
                        ui.label(
                            muted(format!(
                                "{} {:.0} s",
                                t.clipboard_clearing_in,
                                remaining.ceil()
                            ))
                            .color(palette.warning),
                        );
                        crate::ui::widgets::countdown_ring(
                            ui,
                            remaining / total,
                            palette.warning,
                            &palette,
                        );
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        if let Some(session) = self.active_session()
                            && !session.saving
                            && session.db.is_some()
                            && let Some(action) = session.undo_move
                            && ui.small_button(t.undo_move).clicked()
                        {
                            undo = Some(action);
                        }
                        let status = if self.status_message.is_empty() {
                            t.st_ready
                        } else {
                            &self.status_message
                        };
                        ui.add(egui::Label::new(muted(status.to_string())).truncate());
                    });
                });
            });
        if let Some(action) = undo {
            self.move_entry(action, true);
        }
    }
}

fn menu_spacing(ui: &mut egui::Ui) {
    ui.spacing_mut().button_padding.y = 5.0;
}

// Reserve a fixed icon column without depending on spaces or a symbol font.
fn menu_label(ui: &egui::Ui, label: &str) -> egui::text::LayoutJob {
    use egui::text::{LayoutJob, TextFormat};
    let label = crate::i18n::shortcut_label(label);
    let mut job = LayoutJob::default();
    let font = egui::TextStyle::Button.resolve(ui.style());
    job.append(
        &label,
        23.0,
        TextFormat::simple(font, ui.visuals().text_color()),
    );
    job
}

fn menu_icon(ui: &egui::Ui, row: &egui::Response, icon: Icon) {
    let center = row.rect.left_center() + vec2(ui.spacing().button_padding.x + 8.0, 0.0);
    let color = if row.hovered() || row.has_focus() {
        ui.visuals().strong_text_color()
    } else {
        ui.visuals().text_color()
    };
    let opacity = if row.enabled() { 0.85 } else { 0.35 };
    paint_icon(
        ui.painter(),
        Rect::from_center_size(center, vec2(16.0, 16.0)),
        icon,
        color.gamma_multiply(opacity),
    );
}

fn submenu(ui: &mut egui::Ui, icon: Icon, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    let title = menu_label(ui, label);
    let row = ui.menu_button(title, |ui| {
        menu_spacing(ui);
        add(ui);
    });
    menu_icon(ui, &row.response, icon);
}

fn menu_item(ui: &mut egui::Ui, enabled: bool, icon: Icon, label: &str) -> bool {
    let button = egui::Button::new(menu_label(ui, label));
    let row = ui.add_enabled(enabled, button);
    menu_icon(ui, &row, icon);
    if row.clicked() {
        ui.close();
    }
    row.clicked()
}
