//! Projects of this computer whose `.env.rp` file uses the open vault.
//!
//! Everything shown here comes from the local approvals and from the env files: names, references
//! and status codes, never a field value.

use super::links::LinkAction;
use super::{RustPassApp, VaultSession};
use crate::i18n::{Language, Texts, fill, texts};
use crate::model::Database;
use crate::reference::profile::{
    Profile, ProfileStore, Usage, approve, plain_path, search_references, suggest_references,
    update_env_text, write_atomic,
};
use crate::reference::{
    CheckStatus, DEFAULT_ENV_FILE, EnvBinding, ParseError, check_bindings, check_reference,
    parse_env_file, parse_reference,
};
use crate::ui::themes::VaultPalette;
use crate::ui::vectors::Icon;
use crate::ui::widgets::{
    accent_button, card, card_divider, dialog_buttons, field_label, field_row, icon_button,
    input_field, modal_dialog, primary_button, semibold_text,
};
use eframe::egui::{self, RichText};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Most references offered at once for a variable.
const MAX_OFFERED: usize = 30;

/// One variable of a project.
struct Variable {
    name: String,
    /// `None` when the env file holds something else, which may be a secret typed in clear.
    reference: Option<String>,
    status: CheckStatus,
    /// Entry it takes its value from, when it is in the vault.
    entry: Option<Uuid>,
}

struct Project {
    path: PathBuf,
    profile: String,
    variables: Vec<Variable>,
    /// Why the env file could not be read.
    problem: Option<String>,
}

/// Choice of another field for a variable.
struct Rebind {
    project: PathBuf,
    profile: String,
    variable: String,
    current: String,
    query: String,
    /// The search takes the keyboard when the dialog opens.
    focus: bool,
    selected: Option<String>,
    error: Option<String>,
}

/// Dialog state. It belongs to one vault tab and disappears with it.
pub(super) struct ProjectView {
    session: Uuid,
    projects: Vec<Project>,
    error: Option<String>,
    rebind: Option<Rebind>,
}

/// What the user asked for in the list.
enum Asked {
    Open(Uuid),
    Rebind(usize, usize),
}

impl Project {
    fn read(db: &Database, profile: &Profile, t: &Texts) -> Self {
        let env_file = profile.project.join(DEFAULT_ENV_FILE);
        let text = std::fs::read_to_string(&env_file);
        let (bindings, problem) = match text.map(|text| parse_env_file(&text)) {
            Ok(Ok(bindings)) => (bindings, None),
            Ok(Err(e)) => (Vec::new(), Some(e.to_string())),
            Err(_) => (
                Vec::new(),
                Some(fill(t.prj_no_env, &[&plain_path(&env_file)])),
            ),
        };
        let report = check_bindings(db, &bindings, Some(profile));
        let mut variables: Vec<Variable> = bindings
            .iter()
            .zip(report.results)
            .map(|(b, result)| Variable {
                name: b.name.clone(),
                reference: match parse_reference(&b.value) {
                    Err(ParseError::NotAReference) => None,
                    _ => Some(b.value.clone()),
                },
                status: result.status,
                entry: profile.entry_of(db, &b.name, &b.value),
            })
            .collect();
        let assigned = |name: &str| bindings.iter().any(|b: &EnvBinding| b.name == name);
        for (name, approved) in &profile.bindings {
            if !assigned(name) {
                variables.push(Variable {
                    name: name.clone(),
                    reference: Some(approved.reference.clone()),
                    status: CheckStatus::Unbound,
                    entry: profile.entry_of(db, name, &approved.reference),
                });
            }
        }
        Self {
            path: profile.project.clone(),
            profile: profile.name.clone(),
            variables,
            problem,
        }
    }
}

impl ProjectView {
    fn read(store: Option<&Path>, sess: &VaultSession, db: &Database, t: &Texts) -> Self {
        let mut view = Self {
            session: sess.id,
            projects: Vec::new(),
            error: None,
            rebind: None,
        };
        match store.map(ProfileStore::load) {
            Some(Ok(store)) => {
                let profiles = store.of_database(db.root.uuid);
                view.projects = profiles.map(|p| Project::read(db, p, t)).collect();
            }
            Some(Err(e)) => view.error = Some(e.to_string()),
            None => {}
        }
        view
    }

    fn list(&self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) -> Option<Asked> {
        let mut asked = None;
        let muted = |text: &str| RichText::new(text).size(12.5).color(palette.text_muted);
        ui.add(egui::Label::new(muted(t.prj_hint)).wrap());
        if let Some(ref error) = self.error {
            ui.add_space(8.0);
            ui.colored_label(palette.danger, error);
        } else if self.projects.is_empty() {
            ui.add_space(12.0);
            ui.label(t.prj_none);
        }
        for (p, project) in self.projects.iter().enumerate() {
            ui.add_space(12.0);
            let folder = project.path.file_name().unwrap_or_default();
            let name = format!("{} · {}", folder.to_string_lossy(), project.profile);
            ui.label(semibold_text(&name, 15.0).color(palette.text_primary));
            ui.add(egui::Label::new(muted(&plain_path(&project.path))).truncate());
            if let Some(ref problem) = project.problem {
                ui.colored_label(palette.warning, problem);
            }
            if project.variables.is_empty() {
                continue;
            }
            ui.add_space(4.0);
            card(ui, palette, |ui| {
                for (v, variable) in project.variables.iter().enumerate() {
                    if v > 0 {
                        card_divider(ui, palette);
                    }
                    ui.push_id((p, v), |ui| {
                        let mut open = false;
                        let mut rebind = false;
                        field_row(
                            ui,
                            2,
                            |ui| {
                                ui.horizontal(|ui| {
                                    field_label(ui, &variable.name, palette);
                                    let color = if variable.status == CheckStatus::Ok {
                                        palette.success
                                    } else {
                                        palette.warning
                                    };
                                    let label = status_label(variable.status, t.lang);
                                    ui.label(RichText::new(label).size(12.5).color(color))
                                        .on_hover_text(variable.status.code());
                                });
                            },
                            |ui| {
                                let text = match variable.reference {
                                    Some(ref reference) => RichText::new(reference),
                                    None => muted(t.prj_not_reference),
                                };
                                ui.add(egui::Label::new(text).truncate());
                            },
                            |ui| {
                                let tip = fill(t.prj_rebind, &[&variable.name]);
                                rebind = icon_button(ui, Icon::Edit, palette, &tip).clicked();
                                if variable.entry.is_some() {
                                    let icon = Icon::ExternalLink;
                                    let tip = fill(t.prj_open, &[&variable.name]);
                                    open = icon_button(ui, icon, palette, &tip).clicked();
                                }
                            },
                        );
                        if rebind {
                            asked = Some(Asked::Rebind(p, v));
                        }
                        if let Some(id) = variable.entry.filter(|_| open) {
                            asked = Some(Asked::Open(id));
                        }
                    });
                }
            });
        }
        asked
    }
}

impl Rebind {
    /// Returns whether the choice was confirmed, and whether it was given up.
    fn ui(
        &mut self,
        ui: &mut egui::Ui,
        db: &Database,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> (bool, bool) {
        let (field, _) = input_field(ui, &mut self.query, false, t.prj_search, None, palette);
        if std::mem::take(&mut self.focus) {
            field.request_focus();
        }
        if field.changed() {
            self.selected = None;
        }
        ui.add_space(8.0);
        let mut offered = if self.query.trim().is_empty() {
            suggest_references(db, &self.variable, MAX_OFFERED)
        } else {
            search_references(db, &self.query, MAX_OFFERED)
        };
        // The reference of the env file may only need an approval.
        if self.query.trim().is_empty() && check_reference(db, &self.current) == CheckStatus::Ok {
            offered.retain(|r| *r != self.current);
            offered.insert(0, self.current.clone());
        }
        egui::ScrollArea::vertical()
            .id_salt("rebind_offers")
            .max_height((ui.ctx().content_rect().height() - 380.0).clamp(90.0, 300.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for reference in &offered {
                    let selected = self.selected.as_ref() == Some(reference);
                    let label = egui::Button::selectable(selected, reference).truncate();
                    if ui.add(label).clicked() {
                        self.selected = Some(reference.clone());
                    }
                }
                if offered.is_empty() {
                    ui.label(RichText::new(t.prj_no_field).color(palette.text_muted));
                }
            });
        ui.add_space(10.0);
        let folder = plain_path(&self.project);
        let note = fill(t.prj_rebind_note, &[&self.variable, &folder]);
        let note = RichText::new(note).size(12.5).color(palette.text_muted);
        ui.add(egui::Label::new(note).wrap());
        if let Some(ref error) = self.error {
            ui.colored_label(palette.danger, error);
        }
        ui.add_space(10.0);
        let button = primary_button(t.prj_confirm, palette);
        dialog_buttons(ui, button, self.selected.is_some(), palette, t)
    }

    /// Writes the reference in the env file, then approves it.
    fn save(&self, store_path: &Path, db: &Database) -> Result<(), String> {
        let Some(ref reference) = self.selected else {
            return Err(String::new());
        };
        let approval = approve(db, reference).map_err(|s| s.code().to_string())?;
        // Read again: the command line may have changed the approvals meanwhile.
        let mut store = ProfileStore::load(store_path).map_err(|e| e.to_string())?;
        let found = store.find(&self.project, &self.profile);
        let mut profile = found.cloned().ok_or(CheckStatus::Unapproved.code())?;
        if profile.database_id != db.root.uuid {
            return Err(CheckStatus::EntryChanged.code().to_string());
        }
        let env_file = self.project.join(DEFAULT_ENV_FILE);
        let text = match std::fs::read_to_string(&env_file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.to_string()),
        };
        if !text.trim().is_empty() {
            parse_env_file(&text).map_err(|e| e.to_string())?;
        }
        let change = [(self.variable.clone(), reference.clone())];
        // If only this first write succeeds, the variable is reported as unapproved.
        write_atomic(&env_file, &update_env_text(&text, &change)).map_err(|e| e.to_string())?;
        profile.bindings.insert(self.variable.clone(), approval);
        store.insert(profile);
        store.save(store_path).map_err(|e| e.to_string())
    }
}

impl RustPassApp {
    pub(super) fn open_project_view(&mut self) {
        let t = texts(self.settings.language);
        self.project_view = self.sessions.get(self.active_tab).and_then(|sess| {
            let store = self.profile_store.as_deref();
            Some(ProjectView::read(store, sess, sess.db.as_ref()?, t))
        });
    }

    pub(super) fn render_project_view(&mut self, ctx: &egui::Context) {
        let (palette, t) = (self.palette, texts(self.settings.language));
        let Some(ref mut view) = self.project_view else {
            return;
        };
        let sess = self.sessions.get(self.active_tab);
        let sess = sess.filter(|s| s.id == view.session);
        let Some(db) = sess.and_then(|s| s.db.as_ref()) else {
            self.project_view = None;
            return;
        };
        if let Some(ref mut rebind) = view.rebind {
            let title = fill(t.prj_rebind, &[&rebind.variable]);
            let ((ok, cancel), dismissed) =
                modal_dialog(ctx, "project_rebind", &title, 640.0, &palette, |ui| {
                    rebind.ui(ui, db, &palette, t)
                });
            if ok && let Some(store) = self.profile_store.clone() {
                match rebind.save(&store, db) {
                    Ok(()) => {
                        self.status_message = fill(t.st_rebound, &[&rebind.variable]);
                        self.open_project_view();
                    }
                    Err(e) => rebind.error = Some(fill(t.st_action_failed, &[&e])),
                }
            } else if cancel || dismissed {
                view.rebind = None;
            }
            return;
        }
        let height = (ctx.content_rect().height() - 190.0).max(120.0);
        let ((asked, refresh), dismissed) =
            modal_dialog(ctx, "projects", t.prj_title, 760.0, &palette, |ui| {
                let list = egui::ScrollArea::vertical()
                    .max_height(height)
                    .show(ui, |ui| {
                        let margin = egui::Margin {
                            right: 12,
                            ..egui::Margin::ZERO
                        };
                        let frame = egui::Frame::NONE.inner_margin(margin);
                        frame.show(ui, |ui| view.list(ui, &palette, t)).inner
                    });
                ui.add_space(8.0);
                let refresh = accent_button(ui, Some(Icon::Refresh), t.prj_refresh, &palette);
                (list.inner, refresh.clicked())
            });
        match asked {
            Some(Asked::Open(id)) => {
                self.project_view = None;
                self.apply_link_action(LinkAction::Open(id));
            }
            Some(Asked::Rebind(p, v)) => {
                let project = &view.projects[p];
                let variable = &project.variables[v];
                view.rebind = Some(Rebind {
                    project: project.path.clone(),
                    profile: project.profile.clone(),
                    variable: variable.name.clone(),
                    current: variable.reference.clone().unwrap_or_default(),
                    query: String::new(),
                    focus: true,
                    selected: None,
                    error: None,
                });
            }
            None if refresh => self.open_project_view(),
            None if dismissed => self.project_view = None,
            None => {}
        }
    }

    /// Variables of local projects that rely on one of `entries` of the active vault.
    ///
    /// Damaged approvals count as none here: the project view is where they are reported.
    pub(super) fn usages_of(&self, entries: &[Uuid]) -> Vec<Usage> {
        let db = self.active_session().and_then(|s| s.db.as_ref());
        let store = self.profile_store.as_deref().map(ProfileStore::load);
        match (db, store) {
            (Some(db), Some(Ok(store))) => {
                let profiles = store.of_database(db.root.uuid);
                let usages = profiles.flat_map(|profile| {
                    // Without a readable env file, the approvals still tell.
                    let env_file = profile.project.join(DEFAULT_ENV_FILE);
                    let text = std::fs::read_to_string(env_file).unwrap_or_default();
                    let env = parse_env_file(&text).unwrap_or_default();
                    profile.usages(db, &env, entries)
                });
                usages.collect()
            }
            _ => Vec::new(),
        }
    }
}

/// What a status code means, in a few words.
const fn status_label(status: CheckStatus, lang: Language) -> &'static str {
    let (en, fr) = match status {
        CheckStatus::Ok => ("Ready", "Prêt"),
        CheckStatus::Empty => ("Empty field", "Champ vide"),
        CheckStatus::MissingEntry => ("Entry not found", "Entrée introuvable"),
        CheckStatus::MissingField => ("Field not found", "Champ introuvable"),
        CheckStatus::AmbiguousEntry => ("Several entries match", "Plusieurs entrées possibles"),
        CheckStatus::AmbiguousField => ("Several fields match", "Plusieurs champs possibles"),
        CheckStatus::InRecycleBin => ("In the trash", "Dans la corbeille"),
        CheckStatus::InvalidReference => ("Invalid reference", "Référence invalide"),
        CheckStatus::UnsupportedField => ("Unsupported field", "Champ non pris en charge"),
        CheckStatus::Unapproved => ("Not approved yet", "Pas encore approuvé"),
        CheckStatus::EntryChanged => ("Another entry took its place", "Remplacée par une autre"),
        CheckStatus::Unbound => ("Not in the env file", "Absente du fichier"),
        CheckStatus::OptionalUnset => ("Optional, not set", "Facultative, non définie"),
        CheckStatus::InvalidValue => ("Unexpected value", "Valeur inattendue"),
    };
    match lang {
        Language::English => en,
        Language::French => fr,
    }
}
