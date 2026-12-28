//! Instant Command Palette (`Ctrl+Shift+P`) for keyboard-first vault workflows.

use crate::i18n::{Language, fill, texts};
use crate::ui::themes::VaultPalette;
use crate::ui::widgets::{input_field, modal_dialog};
use eframe::egui::{self, Key, RichText};

/// Action dispatched when the user triggers an item in the Command Palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteAction {
    NewDatabase,
    OpenDatabase,
    SaveDatabase,
    LockVault,
    AddEntry,
    EditEntry,
    CloneEntry,
    LinkEntry,
    BackFromLink,
    DeleteEntry,
    CopyUsername,
    CopyPassword,
    CopyTotp,
    OpenUrl,
    PerformAutoType,
    OpenGenerator,
    OpenSecurityAudit,
    OpenProjects,
    OpenDbSettings,
    ExportCsv,
    ExportXml,
    ExportHtml,
    OpenAppearance,
    ToggleLanguage,
    ShowShortcuts,
}

struct PaletteItem {
    action: PaletteAction,
    label: fn(&crate::i18n::Texts) -> &'static str,
    shortcut: &'static str,
}

const ITEMS: &[PaletteItem] = &[
    PaletteItem {
        action: PaletteAction::AddEntry,
        label: |t| t.command_add_entry,
        shortcut: "Ctrl+I",
    },
    PaletteItem {
        action: PaletteAction::EditEntry,
        label: |t| t.command_edit_entry,
        shortcut: "Ctrl+E",
    },
    PaletteItem {
        action: PaletteAction::CopyPassword,
        label: |t| t.command_copy_password,
        shortcut: "Ctrl+C",
    },
    PaletteItem {
        action: PaletteAction::CopyUsername,
        label: |t| t.command_copy_username,
        shortcut: "Ctrl+B",
    },
    PaletteItem {
        action: PaletteAction::CopyTotp,
        label: |t| t.command_copy_totp,
        shortcut: "Ctrl+T",
    },
    PaletteItem {
        action: PaletteAction::PerformAutoType,
        label: |t| t.command_perform_auto_type,
        shortcut: "Ctrl+V",
    },
    PaletteItem {
        action: PaletteAction::OpenUrl,
        label: |t| t.command_open_url,
        shortcut: "Ctrl+U",
    },
    PaletteItem {
        action: PaletteAction::CloneEntry,
        label: |t| t.command_clone_entry,
        shortcut: "Ctrl+K",
    },
    PaletteItem {
        action: PaletteAction::LinkEntry,
        label: |t| t.command_link_entry,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::BackFromLink,
        label: |t| t.command_back_from_link,
        shortcut: "Alt+Left",
    },
    PaletteItem {
        action: PaletteAction::DeleteEntry,
        label: |t| t.command_delete_entry,
        shortcut: "Del",
    },
    PaletteItem {
        action: PaletteAction::OpenGenerator,
        label: |t| t.command_open_generator,
        shortcut: "Ctrl+G",
    },
    PaletteItem {
        action: PaletteAction::OpenSecurityAudit,
        label: |t| t.command_open_security_audit,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::OpenProjects,
        label: |t| t.command_open_projects,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::OpenDbSettings,
        label: |t| t.command_open_db_settings,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::NewDatabase,
        label: |t| t.command_new_database,
        shortcut: "Ctrl+N",
    },
    PaletteItem {
        action: PaletteAction::OpenDatabase,
        label: |t| t.command_open_database,
        shortcut: "Ctrl+O",
    },
    PaletteItem {
        action: PaletteAction::SaveDatabase,
        label: |t| t.command_save_database,
        shortcut: "Ctrl+S",
    },
    PaletteItem {
        action: PaletteAction::LockVault,
        label: |t| t.command_lock_vault,
        shortcut: "Ctrl+L",
    },
    PaletteItem {
        action: PaletteAction::ExportCsv,
        label: |t| t.command_export_csv,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::ExportXml,
        label: |t| t.command_export_xml,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::ExportHtml,
        label: |t| t.command_export_html,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::OpenAppearance,
        label: |t| t.prefs_command,
        shortcut: "Ctrl+,",
    },
    PaletteItem {
        action: PaletteAction::ToggleLanguage,
        label: |t| t.command_toggle_language,
        shortcut: "",
    },
    PaletteItem {
        action: PaletteAction::ShowShortcuts,
        label: |t| t.command_show_shortcuts,
        shortcut: "F1",
    },
];

/// Interactive state for the `Ctrl+Shift+P` Command Palette modal.
#[derive(Debug, Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub selected_index: usize,
    pub focus_requested: bool,
}

impl CommandPaletteState {
    /// Opens and resets the Command Palette.
    pub fn show(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected_index = 0;
        self.focus_requested = true;
    }

    /// Renders the Command Palette window and returns a chosen `PaletteAction` if triggered.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        lang: Language,
    ) -> Option<PaletteAction> {
        if !self.open {
            return None;
        }

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.open = false;
            return None;
        }

        let q_lower = self.query.trim().to_lowercase();
        let filtered: Vec<&PaletteItem> = ITEMS
            .iter()
            .filter(|item| {
                if q_lower.is_empty() {
                    return true;
                }
                let lbl = (item.label)(texts(lang));
                lbl.to_lowercase().contains(&q_lower)
                    || item.shortcut.to_lowercase().contains(&q_lower)
                    || crate::i18n::shortcut_label(item.shortcut)
                        .to_lowercase()
                        .contains(&q_lower)
            })
            .collect();

        if self.selected_index >= filtered.len() {
            self.selected_index = 0;
        }

        let moved = ctx.input(|i| i.key_pressed(Key::ArrowDown) || i.key_pressed(Key::ArrowUp));
        if ctx.input(|i| i.key_pressed(Key::ArrowDown)) && !filtered.is_empty() {
            self.selected_index = (self.selected_index + 1) % filtered.len();
        }
        if ctx.input(|i| i.key_pressed(Key::ArrowUp)) && !filtered.is_empty() {
            self.selected_index = self
                .selected_index
                .checked_sub(1)
                .unwrap_or(filtered.len() - 1);
        }

        let mut chosen = None;
        let t = texts(lang);

        let ((), dismissed) = modal_dialog(
            ctx,
            "command_palette",
            t.palette_title,
            520.0,
            palette,
            |ui| {
                let (edit, _) =
                    input_field(ui, &mut self.query, false, t.palette_hint, None, palette);
                if self.focus_requested {
                    edit.request_focus();
                    self.focus_requested = false;
                }

                if ctx.input(|i| i.key_pressed(Key::Enter))
                    && let Some(item) = filtered.get(self.selected_index)
                {
                    chosen = Some(item.action);
                }

                ui.add_space(6.0);
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    // The window keeps its size while the query narrows the list.
                    .min_scrolled_height(300.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if filtered.is_empty() {
                            ui.add_space(8.0);
                            ui.weak(fill(t.list_no_match, &[&self.query.trim()]));
                        }
                        for (idx, item) in filtered.iter().enumerate() {
                            let is_sel = idx == self.selected_index;
                            let lbl = (item.label)(texts(lang));
                            ui.horizontal(|ui| {
                                let resp =
                                    ui.selectable_label(is_sel, RichText::new(lbl).size(13.5));
                                if !item.shortcut.is_empty() {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new(crate::i18n::shortcut_label(
                                                    item.shortcut,
                                                ))
                                                .monospace()
                                                .size(11.5)
                                                .weak(),
                                            );
                                        },
                                    );
                                }
                                if is_sel && moved {
                                    resp.scroll_to_me(None);
                                }
                                if resp.clicked() {
                                    chosen = Some(item.action);
                                }
                            });
                        }
                    });
            },
        );

        if chosen.is_some() || dismissed {
            self.open = false;
        }
        chosen
    }
}
