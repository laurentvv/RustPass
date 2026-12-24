//! Modal dialogs for `RustPass`: Entry Editor (with TOTP + QR, Custom Attributes, Attachments,
//! Auto-Type, History), Password/Diceware Generator, Security Health Audit, Database Settings,
//! Keyboard Shortcuts (`F1`), and About.

use crate::crypto::kdf::calibrate_argon2id;
use crate::generator::{
    DicewareOptions, PasswordEstimate, PasswordGeneratorOptions, estimate_password,
};
use crate::health::{AuditReport, FindingKind};
use crate::i18n::{Language, Texts, fill, texts};
use crate::model::{
    Argon2Variant, Attachment, CipherAlgorithm, CustomAttribute, Database, Entry, KdbxVersion,
    KdfConfig, ProtectedString,
};
use crate::template::{EntryTemplate, FieldKind, TemplateField};
use crate::totp::TotpConfig;
use crate::totp::qr::QrMatrix;
use crate::ui::markdown::render_markdown_preview;
use crate::ui::themes::{VaultPalette, mix, strength_color};
use crate::ui::vectors::Icon;
use crate::ui::widgets::{
    DialogResult, accent_button, confirm_dialog, dialog_buttons, form_dialog, form_row,
    icon_button, input_field, modal_dialog, primary_button, segmented, semibold_text,
};
use eframe::egui::{self, Color32, ColorImage, RichText, TextureHandle, TextureOptions};
use std::collections::BTreeSet;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Height of the General tab of a plain login, the tallest common content of the editor.
const EDITOR_BODY_HEIGHT: f32 = 504.0;

/// Active tab inside the Entry Editor modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EditorTab {
    #[default]
    General,
    Totp,
    Attributes,
    Attachments,
    AutoType,
    History,
}

/// View mode for the `Notes` field in the Entry Editor modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotesEditorMode {
    #[default]
    Source,
    Preview,
    Split,
}

/// Editable draft state for creating or modifying a vault `Entry`.
pub struct EntryEditorModal {
    pub open: bool,
    pub is_new: bool,
    pub target_group_uuid: Uuid,
    pub draft: Entry,
    pub password_plain: String,
    pub show_password: bool,
    pub otp_raw: String,
    pub tags_csv: String,
    pub active_tab: EditorTab,
    pub notes_mode: NotesEditorMode,
    pub new_attr_key: String,
    pub new_attr_val: String,
    pub new_attr_protected: bool,
    pub qr_cache: Option<(String, TextureHandle)>,
    pub error_msg: Option<String>,
    /// Fields of the template a new entry was started from.
    template: Option<ActiveTemplate>,
    /// Protected template fields currently shown in clear.
    revealed: BTreeSet<&'static str>,
    /// Whether the title takes the keyboard on the next frame.
    focus_title: bool,
    opened: Option<DraftSnapshot>,
    /// Whether the editor is asking what to do with a changed draft.
    confirm_discard: bool,
}

/// Fields of the chosen template in the language used when the entry was started.
struct ActiveTemplate {
    username: Option<&'static str>,
    password: Option<&'static str>,
    url: Option<&'static str>,
    /// Title of the section made of the standard credential fields, if the template has one.
    credentials: Option<&'static str>,
    /// Custom attributes by section title.
    sections: Vec<(&'static str, Vec<TemplateField>)>,
    lang: Language,
}

/// Heading above the fields of one template section.
fn section_title(ui: &mut egui::Ui, title: &str, palette: &VaultPalette) {
    ui.add_space(6.0);
    ui.label(semibold_text(title, 14.5).color(palette.text_primary));
}

impl ActiveTemplate {
    fn contains_key(&self, key: &str) -> bool {
        let mut fields = self.sections.iter().flat_map(|(_, fields)| fields);
        fields.any(|f| f.key() == key)
    }
}

impl Default for EntryEditorModal {
    fn default() -> Self {
        Self {
            open: false,
            is_new: true,
            target_group_uuid: Uuid::nil(),
            draft: Entry::new(""),
            password_plain: String::new(),
            show_password: false,
            otp_raw: String::new(),
            tags_csv: String::new(),
            active_tab: EditorTab::General,
            notes_mode: NotesEditorMode::Source,
            new_attr_key: String::new(),
            new_attr_val: String::new(),
            new_attr_protected: true,
            qr_cache: None,
            error_msg: None,
            template: None,
            revealed: BTreeSet::new(),
            focus_title: false,
            opened: None,
            confirm_discard: false,
        }
    }
}

/// What the editor held when it opened, to tell whether closing it would lose something.
#[derive(PartialEq)]
struct DraftSnapshot {
    entry: Entry,
    password: Zeroizing<String>,
    otp: Zeroizing<String>,
    tags: String,
}

/// Removes the website fields that were added but never filled in.
fn drop_empty_websites(entry: &mut Entry) {
    entry
        .custom_attributes
        .retain(|a| !a.value.is_empty() || !a.is_additional_url());
}

/// Outcome returned when the user submits the Entry Editor modal.
pub struct SavedEntryPayload {
    pub is_new: bool,
    pub target_group_uuid: Uuid,
    pub entry: Entry,
}

impl EntryEditorModal {
    /// Opens the modal to create a brand-new entry inside `group_uuid`.
    pub fn open_new(
        &mut self,
        group_uuid: Uuid,
        default_username: &str,
        gen_opts: &PasswordGeneratorOptions,
    ) {
        let mut entry = Entry::new("");
        entry.username = default_username.to_string();
        let initial_pw = gen_opts
            .generate()
            .map_or_else(|_| String::new(), |p| p.as_str().to_string());
        self.open = true;
        self.is_new = true;
        self.target_group_uuid = group_uuid;
        self.draft = entry;
        self.password_plain = initial_pw;
        self.show_password = false;
        self.otp_raw.clear();
        self.tags_csv.clear();
        self.active_tab = EditorTab::General;
        self.qr_cache = None;
        self.error_msg = None;
        self.template = None;
        self.revealed.clear();
        self.notes_mode = NotesEditorMode::Source;
        self.focus_title = self.is_new;
        self.opened = Some(self.snapshot());
    }

    fn snapshot(&self) -> DraftSnapshot {
        let mut entry = self.draft.clone();
        drop_empty_websites(&mut entry);
        DraftSnapshot {
            entry,
            password: Zeroizing::new(self.password_plain.clone()),
            otp: Zeroizing::new(self.otp_raw.clone()),
            tags: self.tags_csv.clone(),
        }
    }

    /// Whether closing now would lose something typed since the editor opened.
    pub(crate) fn has_unsaved_draft(&self) -> bool {
        self.open
            && (!self.new_attr_key.trim().is_empty()
                || !self.new_attr_val.is_empty()
                || self.opened.as_ref() != Some(&self.snapshot()))
    }

    /// Asks what to do with a changed draft; `false` when there is none to lose.
    pub(crate) fn keep_unsaved_draft(&mut self) -> bool {
        self.confirm_discard = self.has_unsaved_draft();
        self.confirm_discard
    }

    /// Whether the question about a changed draft is on screen.
    pub(crate) fn asks_to_discard(&self) -> bool {
        self.confirm_discard
    }

    /// Stands in for [`Self::ui`] while the vault of the draft is locked: shows nothing of the
    /// entry, keeps a changed draft and forgets an unchanged one.
    pub(crate) fn ui_hidden(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        t: &'static Texts,
    ) {
        if !self.has_unsaved_draft() {
            self.close();
            return;
        }
        self.show_password = false;
        self.revealed.clear();
        self.qr_cache = None;
        self.ask_to_discard(ctx, palette, t, t.ed_hidden_draft);
    }

    /// Shows the question about a changed draft, when there is one to answer.
    fn ask_to_discard(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        t: &'static Texts,
        body: &str,
    ) {
        if !self.confirm_discard {
            return;
        }
        match confirm_dialog(
            ctx,
            "discard_draft",
            t.ed_discard_title,
            body,
            [t.ed_keep_editing, t.ed_discard],
            palette,
        ) {
            DialogResult::Open => {}
            DialogResult::Cancelled => self.confirm_discard = false,
            DialogResult::Confirmed => self.close(),
        }
    }

    /// Prepares the new entry opened by [`Self::open_new`] with the fields of `template`.
    pub fn apply_template(&mut self, template: &EntryTemplate, lang: Language) {
        self.draft.icon_id = template.icon_id;
        if !template.suggest_credentials {
            self.draft.username.clear();
            zeroize::Zeroize::zeroize(&mut self.password_plain);
        }
        let name = |kind| template.standard_label(kind).map(|l| l.get(lang));
        let mut active = ActiveTemplate {
            username: name(FieldKind::Username),
            password: name(FieldKind::Password),
            url: name(FieldKind::Url),
            credentials: template.credentials_title().map(|l| l.get(lang)),
            sections: Vec::new(),
            lang,
        };
        for section in template.sections {
            let fields: Vec<_> = section
                .fields
                .iter()
                .filter(|f| f.kind.is_custom())
                .copied()
                .collect();
            for field in &fields {
                self.draft.custom_attributes.push(CustomAttribute {
                    key: field.key().to_string(),
                    value: ProtectedString::new(""),
                    protected: field.kind.is_secret(),
                });
            }
            if !fields.is_empty() {
                active.sections.push((section.title.get(lang), fields));
            }
        }
        self.template = Some(active);
        self.opened = Some(self.snapshot());
    }

    /// Opens the modal to edit an existing `entry`.
    pub fn open_edit(&mut self, entry: &Entry) {
        self.open = true;
        self.is_new = false;
        self.target_group_uuid = Uuid::nil();
        self.draft = entry.clone();
        self.password_plain = entry.password.as_str().to_string();
        self.show_password = false;
        self.otp_raw = entry
            .otp
            .as_ref()
            .map_or_else(String::new, |o| o.as_str().to_string());
        self.tags_csv = entry.tags.join(", ");
        self.active_tab = EditorTab::General;
        self.qr_cache = None;
        self.error_msg = None;
        self.template = None;
        self.revealed.clear();
        self.notes_mode = NotesEditorMode::Source;
        self.focus_title = self.is_new;
        self.opened = Some(self.snapshot());
    }

    /// Renders the Entry Editor window and returns `Some(SavedEntryPayload)` when saved.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        t: &'static Texts,
        gen_opts: &PasswordGeneratorOptions,
    ) -> Option<SavedEntryPayload> {
        if !self.open {
            return None;
        }

        let title = if self.is_new {
            t.ed_new_title
        } else {
            t.ed_edit_title
        };
        let body_height = (ctx.content_rect().height() - 236.0).max(160.0);
        // A click outside or Escape must not throw away what was typed: only the close and
        // cancel buttons leave the editor, after a question when the draft changed.
        let ((committed, cancelled), closed) = form_dialog(
            ctx,
            "entry_editor",
            (title, t.ed_close),
            740.0,
            palette,
            |ui| {
                let attributes = format!(
                    "{} ({})",
                    t.ed_tab_attributes,
                    self.draft.custom_attributes.len()
                );
                let attachments = format!(
                    "{} ({})",
                    t.ed_tab_attachments,
                    self.draft.attachments.len()
                );
                let history = format!("{} ({})", t.ed_tab_history, self.draft.history.len());
                let tabs = [
                    (EditorTab::General, t.ed_tab_general),
                    (EditorTab::Totp, t.ed_tab_totp),
                    (EditorTab::Attributes, attributes.as_str()),
                    (EditorTab::Attachments, attachments.as_str()),
                    (EditorTab::AutoType, t.ed_tab_autotype),
                    (EditorTab::History, history.as_str()),
                ];
                let shown = if self.is_new { &tabs[..5] } else { &tabs[..] };
                if let Some(tab) = segmented(ui, self.active_tab, shown, palette) {
                    self.active_tab = tab;
                }
                ui.add_space(8.0);

                egui::ScrollArea::vertical()
                    .id_salt(("entry_editor_tab", self.active_tab as u8))
                    .max_height(body_height)
                    .min_scrolled_height(body_height.min(420.0))
                    .show(ui, |ui| {
                        egui::Frame::NONE
                            .inner_margin(egui::Margin {
                                right: 12,
                                ..egui::Margin::ZERO
                            })
                            .show(ui, |ui| {
                                // Same height for every tab, so the tab bar stays under the cursor.
                                ui.set_min_height(body_height.min(EDITOR_BODY_HEIGHT));
                                match self.active_tab {
                                    EditorTab::General => {
                                        self.ui_general(ui, palette, t, gen_opts);
                                    }
                                    EditorTab::Totp => self.ui_totp(ctx, ui, palette, t),
                                    EditorTab::Attributes => self.ui_attributes(ui, palette, t),
                                    EditorTab::Attachments => self.ui_attachments(ui, palette, t),
                                    EditorTab::AutoType => self.ui_autotype(ui, t),
                                    EditorTab::History => self.ui_history(ui, t),
                                }
                            });
                    });

                if let Some(ref err) = self.error_msg {
                    ui.add_space(6.0);
                    ui.colored_label(palette.danger, err);
                }
                ui.add_space(12.0);
                let save = primary_button(t.ed_save_entry, palette);
                let (save, cancel) = dialog_buttons(ui, save, true, palette, t);
                let committed = if save { self.commit(t) } else { None };
                (committed, cancel)
            },
        );

        if committed.is_some() || ((cancelled || closed) && !self.keep_unsaved_draft()) {
            self.close();
        }
        let name = match self.draft.title.trim() {
            "" => title,
            name => name,
        };
        let body = fill(t.ed_discard_body, &[&name]);
        self.ask_to_discard(ctx, palette, t, &body);
        committed
    }

    /// Closes the editor and wipes every plaintext secret it held.
    fn close(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password_plain);
        zeroize::Zeroize::zeroize(&mut self.otp_raw);
        zeroize::Zeroize::zeroize(&mut self.new_attr_val);
        self.new_attr_key.clear();
        self.new_attr_protected = true;
        self.opened = None;
        self.confirm_discard = false;
        self.draft = Entry::new("");
        self.template = None;
        self.revealed.clear();
        self.open = false;
    }

    /// Validates the draft and turns it into a saved entry, or explains what is wrong.
    pub(crate) fn commit(&mut self, t: &'static Texts) -> Option<SavedEntryPayload> {
        if self.draft.title.trim().is_empty() {
            self.error_msg = Some(t.ed_title_required.to_string());
            return None;
        }
        let mut entry = self.draft.clone();
        entry.title = entry.title.trim().to_string();
        entry.password = ProtectedString::new(self.password_plain.clone());
        entry.tags = self
            .tags_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        drop_empty_websites(&mut entry);
        if let Some(ref template) = self.template {
            entry
                .custom_attributes
                .retain(|a| !a.value.is_empty() || !template.contains_key(&a.key));
        }
        let seed = self.otp_raw.trim();
        entry.otp = if seed.is_empty() {
            None
        } else {
            match TotpConfig::parse(seed) {
                Ok(mut cfg) => {
                    if cfg.issuer.is_empty() {
                        cfg.issuer.clone_from(&entry.title);
                    }
                    if cfg.account.is_empty() {
                        cfg.account.clone_from(&entry.username);
                    }
                    Some(ProtectedString::new(cfg.to_otpauth_uri()))
                }
                Err(e) => {
                    self.error_msg = Some(e.to_string());
                    return None;
                }
            }
        };
        Some(SavedEntryPayload {
            is_new: self.is_new,
            target_group_uuid: self.target_group_uuid,
            entry,
        })
    }

    fn ui_general(
        &mut self,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &'static Texts,
        gen_opts: &PasswordGeneratorOptions,
    ) {
        let names = self.template.as_ref();
        let username_label = names.and_then(|n| n.username).unwrap_or(t.lbl_username);
        let password_label = names.and_then(|n| n.password).unwrap_or(t.lbl_password);
        let url_label = names.and_then(|n| n.url).unwrap_or(t.ins_url);

        form_row(ui, t.lbl_title_req, palette, |ui| {
            let (field, _) = input_field(ui, &mut self.draft.title, false, "", None, palette);
            if self.focus_title {
                field.request_focus();
                self.focus_title = false;
            }
        });
        if let Some(title) = names.and_then(|n| n.credentials) {
            section_title(ui, title, palette);
        }
        form_row(ui, username_label, palette, |ui| {
            input_field(ui, &mut self.draft.username, false, "", None, palette);
        });
        form_row(ui, password_label, palette, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icon_button(ui, Icon::Dice, palette, t.btn_generate).clicked()
                    && let Ok(pw) = gen_opts.generate()
                {
                    zeroize::Zeroize::zeroize(&mut self.password_plain);
                    self.password_plain = pw.as_str().to_string();
                }
                let (icon, tip) = if self.show_password {
                    (Icon::EyeOff, t.btn_hide)
                } else {
                    (Icon::Eye, t.btn_show)
                };
                let masked = !self.show_password;
                let (_, toggled) = input_field(
                    ui,
                    &mut self.password_plain,
                    masked,
                    "",
                    Some((icon, tip)),
                    palette,
                );
                self.show_password ^= toggled;
            });
        });
        if !self.password_plain.is_empty() {
            let est = estimate_password(&self.password_plain);
            let color = strength_color(est.level, palette);
            form_row(ui, t.lbl_entropy, palette, |ui| {
                let fraction = (est.entropy_bits / 110.0).clamp(0.0, 1.0) as f32;
                strength_bar(ui, 220.0, fraction, color, palette);
                ui.colored_label(
                    color,
                    format!("{} · {:.0} bits", est.level.label(t.lang), est.entropy_bits),
                );
            });
        }
        form_row(ui, url_label, palette, |ui| {
            let hint = "https://example.com";
            input_field(ui, &mut self.draft.url, false, hint, None, palette);
        });
        self.ui_additional_urls(ui, palette, t);

        self.ui_template_fields(ui, palette, t);

        form_row(ui, t.lbl_tags, palette, |ui| {
            let hint = "infra, prod, ssh";
            input_field(ui, &mut self.tags_csv, false, hint, None, palette);
        });
        form_row(ui, t.lbl_expires, palette, |ui| {
            ui.checkbox(&mut self.draft.times.expires, t.ed_enable_expiry);
        });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(t.lbl_notes).size(14.0));
            ui.add_space(8.0);
            let modes = [
                (NotesEditorMode::Source, t.md_source),
                (NotesEditorMode::Preview, t.md_preview),
                (NotesEditorMode::Split, t.md_split),
            ];
            if let Some(mode) = segmented(ui, self.notes_mode, &modes, palette) {
                self.notes_mode = mode;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(t.md_html_disabled)
                        .size(11.5)
                        .color(palette.text_muted),
                );
            });
        });
        ui.add_space(4.0);
        match self.notes_mode {
            NotesEditorMode::Source => notes_source(ui, &mut self.draft.notes),
            NotesEditorMode::Preview => {
                notes_preview(ui, &self.draft.notes, palette, "ed_md_preview");
            }
            NotesEditorMode::Split => ui.columns(2, |cols| {
                notes_source(&mut cols[0], &mut self.draft.notes);
                notes_preview(&mut cols[1], &self.draft.notes, palette, "ed_md_split");
            }),
        }
    }

    /// Websites besides the main one, stored the way `KeePassXC` does.
    fn ui_additional_urls(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        let mut removed = None;
        let mut number = 1;
        for (index, attr) in self.draft.custom_attributes.iter_mut().enumerate() {
            if !attr.is_additional_url() {
                continue;
            }
            number += 1;
            let label = crate::i18n::fill(t.ins_url_n, &[&number]);
            form_row(ui, &label, palette, |ui| {
                let mut value = attr.value.as_str().to_string();
                let remove = Some((Icon::Trash, t.ed_remove_url));
                let (field, clicked) = input_field(ui, &mut value, false, "", remove, palette);
                if field.changed() {
                    attr.value = ProtectedString::new(value);
                }
                if clicked {
                    removed = Some(index);
                }
            });
        }
        if let Some(index) = removed {
            self.draft.custom_attributes.remove(index);
        }
        form_row(ui, "", palette, |ui| {
            if accent_button(ui, Some(Icon::Plus), t.ed_add_url, palette).clicked() {
                self.draft.add_additional_url("");
            }
        });
    }

    /// Extra fields of the chosen template, grouped by section.
    fn ui_template_fields(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        let Some(ref template) = self.template else {
            return;
        };
        for (title, fields) in &template.sections {
            section_title(ui, title, palette);
            for field in fields {
                let (key, kind) = (field.key(), field.kind);
                let Some(attr) = self
                    .draft
                    .custom_attributes
                    .iter_mut()
                    .find(|a| a.key == key)
                else {
                    continue;
                };
                let mut value = Zeroizing::new(attr.value.as_str().to_string());
                let revealed = self.revealed.contains(key);
                let masked = kind.is_secret() && !revealed;
                let mut toggled = false;
                let changed = form_row(ui, field.label.get(template.lang), palette, |ui| {
                    if matches!(kind, FieldKind::Multiline | FieldKind::SecretMultiline) {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if kind.is_secret() {
                                let (icon, tip) = reveal_icon(revealed, t);
                                toggled = icon_button(ui, icon, palette, tip).clicked();
                            }
                            ui.add(
                                egui::TextEdit::multiline(&mut *value)
                                    .password(masked)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_rows(3)
                                    .desired_width(f32::INFINITY),
                            )
                        })
                        .inner
                    } else {
                        let trailing = kind.is_secret().then(|| reveal_icon(revealed, t));
                        let (field, clicked) =
                            input_field(ui, &mut value, masked, "", trailing, palette);
                        toggled = clicked;
                        field
                    }
                })
                .changed();
                if changed {
                    attr.value = ProtectedString::new(value.as_str());
                }
                if toggled && !self.revealed.remove(key) {
                    self.revealed.insert(key);
                }
            }
        }
        ui.add_space(6.0);
    }

    fn ui_totp(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &'static Texts,
    ) {
        ui.label(t.ed_totp_hint);
        ui.add(
            egui::TextEdit::singleline(&mut self.otp_raw)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(8.0);

        if !self.otp_raw.trim().is_empty() {
            match TotpConfig::parse(&self.otp_raw) {
                Ok(mut cfg) => {
                    if cfg.issuer.is_empty() {
                        cfg.issuer.clone_from(&self.draft.title);
                    }
                    if cfg.account.is_empty() {
                        cfg.account.clone_from(&self.draft.username);
                    }
                    if let Ok((code, rem)) = cfg.generate_now() {
                        ctx.request_repaint_after(std::time::Duration::from_secs(1));
                        ui.horizontal(|ui| {
                            ui.label(t.ed_live_code);
                            ui.label(
                                RichText::new(&code)
                                    .monospace()
                                    .size(22.0)
                                    .strong()
                                    .color(palette.accent),
                            );
                            ui.label(format!("({rem}s remaining)"));
                        });
                    }

                    let uri = cfg.to_otpauth_uri();
                    let need_rebuild = self
                        .qr_cache
                        .as_ref()
                        .is_none_or(|(cached_uri, _)| cached_uri != &uri);
                    let tex_name = format!("editor_qr_{}", self.draft.uuid.simple());
                    if need_rebuild && let Ok(tex) = build_qr_texture(ctx, &tex_name, &uri) {
                        self.qr_cache = Some((uri, tex));
                    }
                    if let Some((_, ref tex)) = self.qr_cache {
                        ui.add_space(6.0);
                        ui.image((tex.id(), egui::vec2(168.0, 168.0)));
                    }
                }
                Err(e) => {
                    ui.colored_label(palette.danger, e.to_string());
                }
            }
        }
    }

    fn ui_attributes(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        let mut remove_idx = None;
        for (i, attr) in self.draft.custom_attributes.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut attr.key).desired_width(150.0));
                let mut val = Zeroizing::new(attr.value.as_str().to_string());
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut *val)
                            .password(attr.protected)
                            .desired_width(240.0),
                    )
                    .changed()
                {
                    attr.value = ProtectedString::new(val.as_str());
                }
                ui.checkbox(&mut attr.protected, t.ed_protected);
                if icon_button(ui, Icon::Trash, palette, t.btn_remove).clicked() {
                    remove_idx = Some(i);
                }
            });
        }
        if let Some(i) = remove_idx {
            self.draft.custom_attributes.remove(i);
        }

        ui.separator();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.new_attr_key)
                    .hint_text(t.ed_attr_name_hint)
                    .desired_width(150.0),
            );
            ui.add(
                // Hidden while it is typed, like the protected values above.
                egui::TextEdit::singleline(&mut self.new_attr_val)
                    .password(self.new_attr_protected)
                    .hint_text(t.ed_attr_value_hint)
                    .desired_width(220.0),
            );
            ui.checkbox(&mut self.new_attr_protected, t.ed_protected);
            if ui.button(t.btn_add).clicked() && !self.new_attr_key.trim().is_empty() {
                self.draft.custom_attributes.push(CustomAttribute {
                    key: self.new_attr_key.trim().to_string(),
                    value: ProtectedString::new(self.new_attr_val.clone()),
                    protected: self.new_attr_protected,
                });
                self.new_attr_key.clear();
                self.new_attr_val.clear();
            }
        });
    }

    fn ui_attachments(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        if ui.button(t.ed_attach_file).clicked()
            && let Some(path) = rfd::FileDialog::new().pick_file()
            && let Ok(data) = std::fs::read(&path)
        {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment.bin")
                .to_string();
            self.draft.attachments.push(Attachment {
                name,
                data,
                protected: true,
            });
        }
        ui.add_space(6.0);
        let mut rm = None;
        for (idx, att) in self.draft.attachments.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&att.name).strong());
                ui.label(format!("({} bytes)", att.data.len()));
                if icon_button(ui, Icon::Download, palette, t.btn_export).clicked()
                    && let Some(dest) = rfd::FileDialog::new().set_file_name(&att.name).save_file()
                    && let Err(e) = std::fs::write(&dest, &att.data)
                {
                    self.error_msg = Some(crate::i18n::fill(t.st_attachment_failed, &[&e]));
                }
                if icon_button(ui, Icon::Trash, palette, t.btn_remove).clicked() {
                    rm = Some(idx);
                }
            });
        }
        if let Some(i) = rm {
            self.draft.attachments.remove(i);
        }
    }

    fn ui_autotype(&mut self, ui: &mut egui::Ui, t: &'static Texts) {
        ui.checkbox(&mut self.draft.auto_type.enabled, t.ed_at_enable);
        ui.add_space(6.0);
        ui.label(t.ed_at_seq_label);
        ui.add(
            egui::TextEdit::singleline(&mut self.draft.auto_type.default_sequence)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(6.0);
        ui.weak(t.ed_at_placeholders);
    }

    fn ui_history(&mut self, ui: &mut egui::Ui, t: &'static Texts) {
        if self.draft.history.is_empty() {
            ui.weak(t.ed_no_history);
            return;
        }
        let mut restore_idx = None;
        for (i, snap) in self.draft.history.iter().enumerate().rev() {
            ui.horizontal(|ui| {
                let modified = snap.times.last_modification_time.date_and_seconds();
                ui.label(format!("{modified} UTC"));
                ui.label(crate::i18n::fill(
                    t.ed_history_line,
                    &[&snap.title, &snap.username],
                ));
                if ui.button(t.ed_restore).clicked() {
                    restore_idx = Some(i);
                }
            });
        }
        if let Some(idx) = restore_idx {
            // Full rollback: the snapshot is a complete entry clone, so restore every
            // field (tags, OTP seed, custom attributes, attachments, auto-type) — a
            // partial restore would silently keep the current values.
            let snap = self.draft.history[idx].clone();
            let keep_uuid = self.draft.uuid;
            let keep_history = std::mem::take(&mut self.draft.history);
            self.draft = snap;
            self.draft.uuid = keep_uuid; // identity must stay stable
            self.draft.history = keep_history;
            self.draft.times.touch_modified();
            self.password_plain = self.draft.password.as_str().to_string();
            self.otp_raw = self
                .draft
                .otp
                .as_ref()
                .map_or_else(String::new, |o| o.as_str().to_string());
            self.tags_csv = self.draft.tags.join(", ");
            // Show the restored fields; they are only kept once the entry is saved.
            self.active_tab = EditorTab::General;
        }
    }
}

/// Converts an `otpauth://` string into an `egui::TextureHandle` backed by our clean-room ISO 18004 encoder.
pub fn build_qr_texture(
    ctx: &egui::Context,
    name: &str,
    payload: &str,
) -> crate::error::Result<TextureHandle> {
    let qr = QrMatrix::encode(payload.as_bytes())?;
    let quiet = 3usize;
    let scale = 4usize;
    let dim = (qr.size + quiet * 2) * scale;
    let mut pixels = vec![Color32::WHITE; dim * dim];
    for my in 0..qr.size {
        for mx in 0..qr.size {
            if qr.get(mx, my) {
                let px0 = (mx + quiet) * scale;
                let py0 = (my + quiet) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        pixels[(py0 + dy) * dim + (px0 + dx)] = Color32::from_rgb(12, 18, 22);
                    }
                }
            }
        }
    }
    let img = ColorImage::new([dim, dim], pixels);
    Ok(ctx.load_texture(name, img, TextureOptions::NEAREST))
}

/// Standalone Password & Diceware Generator window.
pub struct GeneratorModal {
    pub open: bool,
    pub diceware_mode: bool,
    pub pw_opts: PasswordGeneratorOptions,
    pub dw_opts: DicewareOptions,
    pub current_output: String,
    /// Real entropy of `current_output` while it is an unedited passphrase.
    passphrase_bits: Option<f64>,
}

impl GeneratorModal {
    #[must_use]
    pub fn new(pw_opts: PasswordGeneratorOptions, dw_opts: DicewareOptions) -> Self {
        let initial = pw_opts
            .generate()
            .map_or_else(|_| String::new(), |p| p.as_str().to_string());
        Self {
            open: false,
            diceware_mode: false,
            pw_opts,
            dw_opts,
            current_output: initial,
            passphrase_bits: None,
        }
    }

    pub fn regenerate(&mut self) {
        self.passphrase_bits = None;
        if self.diceware_mode {
            if let Ok((phrase, bits)) = self.dw_opts.generate() {
                self.current_output = phrase.as_str().to_string();
                self.passphrase_bits = Some(bits);
            }
        } else if let Ok(pw) = self.pw_opts.generate() {
            self.current_output = pw.as_str().to_string();
        }
    }

    /// Renders the Generator window and returns `Some(secret_to_copy)` if the user clicks Copy.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> Option<String> {
        if !self.open {
            return None;
        }
        let mut copy_requested = None;
        let ((), dismissed) = modal_dialog(ctx, "generator", t.gen_title, 480.0, palette, |ui| {
            let modes = [(false, t.gen_mode_chars), (true, t.gen_mode_diceware)];
            if let Some(mode) = segmented(ui, self.diceware_mode, &modes, palette) {
                self.diceware_mode = mode;
                self.regenerate();
            }
            ui.add_space(6.0);
            let refresh = Some((Icon::Refresh, t.gen_regenerate));
            let (field, again) =
                input_field(ui, &mut self.current_output, false, "", refresh, palette);
            if field.changed() {
                self.passphrase_bits = None;
            }
            if again {
                self.regenerate();
            }

            let est = self.passphrase_bits.map_or_else(
                || estimate_password(&self.current_output),
                |bits| PasswordEstimate::from_known_entropy(&self.current_output, bits),
            );
            let color = strength_color(est.level, palette);
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let fraction = (est.entropy_bits / 120.0).clamp(0.0, 1.0) as f32;
                strength_bar(ui, 180.0, fraction, color, palette);
                ui.colored_label(
                    color,
                    format!("{} · {:.0} bits", est.level.label(t.lang), est.entropy_bits),
                )
                .on_hover_text(est.crack_time_display.as_str());
            });
            ui.add_space(6.0);

            let mut changed = false;
            if self.diceware_mode {
                form_row(ui, t.gen_words, palette, |ui| {
                    changed |= wide_slider(ui, &mut self.dw_opts.word_count, 3..=12);
                });
                form_row(ui, t.gen_separator, palette, |ui| {
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.dw_opts.separator)
                                .desired_width(60.0),
                        )
                        .changed();
                });
                changed |= ui
                    .checkbox(&mut self.dw_opts.capitalize, t.gen_capitalize)
                    .changed();
                changed |= ui
                    .checkbox(&mut self.dw_opts.include_number, t.gen_include_digits)
                    .changed();
            } else {
                form_row(ui, t.gen_length, palette, |ui| {
                    changed |= wide_slider(ui, &mut self.pw_opts.length, 6..=64);
                });
                ui.columns(2, |cols| {
                    let opts = &mut self.pw_opts;
                    changed |= cols[0].checkbox(&mut opts.uppercase, "A-Z").changed();
                    changed |= cols[0].checkbox(&mut opts.numbers, "0-9").changed();
                    changed |= cols[1].checkbox(&mut opts.lowercase, "a-z").changed();
                    changed |= cols[1].checkbox(&mut opts.special, "!@#$%").changed();
                });
                ui.add_space(6.0);
                changed |= ui
                    .checkbox(&mut self.pw_opts.exclude_similar, t.gen_no_lookalikes)
                    .changed();
                changed |= ui
                    .checkbox(&mut self.pw_opts.ensure_every_group, t.gen_every_class)
                    .changed();
            }
            if changed {
                self.regenerate();
            }

            ui.add_space(12.0);
            let (copy, cancel) =
                dialog_buttons(ui, primary_button(t.gen_copy, palette), true, palette, t);
            if copy {
                copy_requested = Some(self.current_output.clone());
            }
            if cancel {
                self.open = false;
            }
        });
        if dismissed {
            self.open = false;
        }
        copy_requested
    }
}

/// Slider filling the rest of a form line, with its value on the right.
fn wide_slider<N: egui::emath::Numeric>(
    ui: &mut egui::Ui,
    value: &mut N,
    range: std::ops::RangeInclusive<N>,
) -> bool {
    ui.spacing_mut().slider_width = (ui.available_width() - 64.0).max(80.0);
    ui.add(egui::Slider::new(value, range)).changed()
}

/// Thin horizontal meter used for password strength.
fn strength_bar(
    ui: &mut egui::Ui,
    width: f32,
    fraction: f32,
    color: Color32,
    palette: &VaultPalette,
) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 6.0), egui::Sense::hover());
    ui.painter().rect_filled(
        rect,
        3.0,
        mix(palette.bg_canvas, palette.text_primary, 0.16),
    );
    let filled =
        egui::Rect::from_min_size(rect.min, egui::vec2(rect.width() * fraction, rect.height()));
    ui.painter().rect_filled(filled, 3.0, color);
}

fn reveal_icon(revealed: bool, t: &'static Texts) -> (Icon, &'static str) {
    if revealed {
        (Icon::EyeOff, t.btn_hide)
    } else {
        (Icon::Eye, t.btn_show)
    }
}

fn notes_source(ui: &mut egui::Ui, notes: &mut String) {
    ui.add(
        egui::TextEdit::multiline(notes)
            .desired_rows(7)
            .margin(egui::Margin::symmetric(10, 8))
            .desired_width(f32::INFINITY),
    );
}

fn notes_preview(ui: &mut egui::Ui, notes: &str, palette: &VaultPalette, id: &str) {
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_size(egui::vec2(ui.available_width(), 126.0));
            egui::ScrollArea::vertical()
                .id_salt(id)
                .max_height(170.0)
                .show(ui, |ui| render_markdown_preview(ui, notes, palette, id));
        });
}

/// Vault Security Health Audit modal window.
#[derive(Default)]
pub struct SecurityAuditModal {
    pub open: bool,
    pub report: Option<AuditReport>,
    /// Last export outcome shown in the modal (no secrets involved).
    pub export_status: Option<String>,
}

impl SecurityAuditModal {
    /// Renders the Security Health report and returns `Some(entry_uuid)` if the user clicks a finding.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        lang: Language,
    ) -> Option<Uuid> {
        if !self.open {
            return None;
        }
        let mut open = self.open;
        let mut jump_uuid = None;
        let t = crate::i18n::texts(lang);

        let ((), dismissed) =
            modal_dialog(ctx, "security_audit", t.audit_title, 660.0, palette, |ui| {
                let Some(ref rep) = self.report else {
                    ui.label(t.audit_none);
                    return;
                };

                let score_col = if rep.health_score >= 85 {
                    palette.success
                } else if rep.health_score >= 60 {
                    palette.warning
                } else {
                    palette.danger
                };

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{}/100", rep.health_score))
                            .size(28.0)
                            .strong()
                            .color(score_col),
                    );
                    ui.vertical(|ui| {
                        let avg_bits = format!("{:.1}", rep.average_entropy_bits);
                        ui.label(crate::i18n::fill(
                            t.audit_summary,
                            &[&rep.total_entries, &avg_bits],
                        ));
                        ui.label(crate::i18n::fill(
                            t.audit_counts,
                            &[
                                &rep.weak_count,
                                &rep.reused_count,
                                &rep.expired_count,
                                &rep.http_count,
                                &rep.totp_enabled_count,
                            ],
                        ));
                    });
                });
                ui.horizontal(|ui| {
                    if ui.button(t.audit_export_csv).clicked()
                        && let Some(dest) = rfd::FileDialog::new()
                            .set_file_name("rustpass-audit.csv")
                            .save_file()
                    {
                        self.export_status =
                            match std::fs::write(&dest, crate::health::export_audit_csv(rep)) {
                                Ok(()) => Some(crate::i18n::fill(
                                    t.st_exported,
                                    &[&"CSV", &dest.display()],
                                )),
                                Err(e) => Some(crate::i18n::fill(t.st_export_failed, &[&e])),
                            };
                    }
                    if ui.button(t.audit_export_html).clicked()
                        && let Some(dest) = rfd::FileDialog::new()
                            .set_file_name("rustpass-audit.html")
                            .save_file()
                    {
                        self.export_status =
                            match std::fs::write(&dest, crate::health::export_audit_html(rep)) {
                                Ok(()) => Some(crate::i18n::fill(
                                    t.st_exported,
                                    &[&"HTML", &dest.display()],
                                )),
                                Err(e) => Some(crate::i18n::fill(t.st_export_failed, &[&e])),
                            };
                    }
                });
                if let Some(ref status) = self.export_status {
                    ui.weak(status);
                }

                ui.separator();

                if rep.findings.is_empty() {
                    ui.colored_label(palette.success, t.audit_clean);
                } else {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, true])
                        .min_scrolled_height(260.0)
                        .max_height(320.0)
                        .show(ui, |ui| {
                            for f in &rep.findings {
                                let sev_col = match f.kind {
                                    FindingKind::EmptyPassword | FindingKind::CompromisedHibp => {
                                        palette.danger
                                    }
                                    FindingKind::WeakPassword | FindingKind::ReusedPassword => {
                                        Color32::from_rgb(249, 115, 22)
                                    }
                                    FindingKind::MissingTwoFactor => palette.text_muted,
                                    _ => palette.warning,
                                };
                                let desc = match lang {
                                    Language::English => f.kind.label_en(),
                                    Language::French => f.kind.label_fr(),
                                };
                                ui.horizontal(|ui| {
                                    ui.colored_label(
                                        sev_col,
                                        RichText::new(format!(
                                            "[{}]",
                                            severity_label(f.kind.severity(), lang)
                                        ))
                                        .monospace()
                                        .strong(),
                                    );
                                    if ui.link(&f.entry_path).clicked() {
                                        jump_uuid = Some(f.entry_uuid);
                                    }
                                    ui.add(
                                        egui::Label::new(format!("{desc} ({})", f.detail))
                                            .truncate(),
                                    );
                                });
                            }
                        });
                }
            });
        if dismissed {
            open = false;
        }

        if jump_uuid.is_some() {
            open = false;
        }
        self.open = open;
        jump_uuid
    }
}

/// Database Security & Encryption Settings modal.
#[derive(Default)]
pub struct DbSettingsModal {
    pub open: bool,
    pub db_name: String,
    pub db_description: String,
    pub default_username: String,
    pub recycle_bin_enabled: bool,
    pub is_kdbx4: bool,
    pub cipher: CipherAlgorithm,
    pub argon2_mib: u64,
    pub argon2_iterations: u64,
    pub argon2_lanes: u32,
}

impl DbSettingsModal {
    pub fn load_from(&mut self, db: &Database) {
        self.open = true;
        self.db_name.clone_from(&db.meta.database_name);
        self.db_description
            .clone_from(&db.meta.database_description);
        self.default_username.clone_from(&db.meta.default_username);
        self.recycle_bin_enabled = db.meta.recycle_bin_enabled;
        self.is_kdbx4 = matches!(db.version, KdbxVersion::V4_0 { .. });
        self.cipher = db.cipher;
        match db.kdf {
            KdfConfig::Argon2 {
                memory_bytes,
                iterations,
                parallelism,
                ..
            } => {
                self.argon2_mib = (memory_bytes / (1024 * 1024)).max(8);
                self.argon2_iterations = iterations.max(1);
                self.argon2_lanes = parallelism.max(1);
            }
            KdfConfig::AesKdf { .. } => {
                self.argon2_mib = 64;
                self.argon2_iterations = 3;
                self.argon2_lanes = 4;
            }
        }
    }

    /// Renders the Database Settings window and returns `true` when applied onto `db`.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        db: &mut Database,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> bool {
        if !self.open {
            return false;
        }
        let mut applied = false;
        let mut cancelled = false;
        let mut open = self.open;

        let ((), dismissed) =
            modal_dialog(ctx, "vault_settings", t.dbs_title, 560.0, palette, |ui| {
                egui::Grid::new("db_settings_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label(t.dbs_vault_name);
                        ui.add(egui::TextEdit::singleline(&mut self.db_name).desired_width(320.0));
                        ui.end_row();

                        ui.label(t.dbs_description);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.db_description)
                                .desired_width(320.0),
                        );
                        ui.end_row();

                        ui.label(t.dbs_default_username);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.default_username)
                                .desired_width(320.0),
                        );
                        ui.end_row();

                        ui.label(t.dbs_format);
                        ui.horizontal(|ui| {
                            ui.selectable_value(&mut self.is_kdbx4, true, t.dbs_kdbx4);
                            ui.selectable_value(&mut self.is_kdbx4, false, t.dbs_kdbx3);
                        });
                        ui.end_row();

                        ui.label(t.dbs_cipher);
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut self.cipher,
                                CipherAlgorithm::ChaCha20,
                                "ChaCha20 (256-bit)",
                            );
                            ui.selectable_value(
                                &mut self.cipher,
                                CipherAlgorithm::Aes256Cbc,
                                "AES-256-CBC",
                            );
                        });
                        ui.end_row();

                        if self.is_kdbx4 {
                            ui.label(t.dbs_argon2_memory);
                            wide_slider(ui, &mut self.argon2_mib, 16..=512);
                            ui.end_row();

                            ui.label(t.dbs_argon2_iter);
                            wide_slider(ui, &mut self.argon2_iterations, 1..=32);
                            ui.end_row();

                            ui.label(t.dbs_argon2_lanes);
                            wide_slider(ui, &mut self.argon2_lanes, 1..=16);
                            ui.end_row();
                        }
                    });

                ui.add_space(6.0);
                ui.checkbox(&mut self.recycle_bin_enabled, t.dbs_recycle_bin);
                if self.is_kdbx4
                    && ui.button(t.dbs_benchmark).clicked()
                    && let Ok(KdfConfig::Argon2 {
                        memory_bytes,
                        iterations,
                        parallelism,
                        ..
                    }) = calibrate_argon2id(500)
                {
                    self.argon2_mib = memory_bytes / (1024 * 1024);
                    self.argon2_iterations = iterations;
                    self.argon2_lanes = parallelism;
                }

                ui.add_space(12.0);
                let apply = primary_button(t.dbs_apply, palette);
                let (apply, cancel) = dialog_buttons(ui, apply, true, palette, t);
                cancelled = cancel;
                if apply {
                    db.meta.database_name.clone_from(&self.db_name);
                    db.meta
                        .database_description
                        .clone_from(&self.db_description);
                    db.meta.default_username.clone_from(&self.default_username);
                    db.meta.recycle_bin_enabled = self.recycle_bin_enabled;
                    if self.is_kdbx4 {
                        db.version = KdbxVersion::V4_0 { minor: 0 };
                        db.cipher = self.cipher;
                        db.kdf = KdfConfig::Argon2 {
                            variant: Argon2Variant::Argon2id,
                            memory_bytes: self.argon2_mib * 1024 * 1024,
                            iterations: self.argon2_iterations,
                            parallelism: self.argon2_lanes,
                            version: 0x13,
                            salt: [0u8; 32],
                        };
                    } else {
                        db.version = KdbxVersion::V3_1;
                        db.cipher = CipherAlgorithm::Aes256Cbc;
                        db.kdf = KdfConfig::AesKdf {
                            rounds: 150_000,
                            seed: [0u8; 32],
                        };
                    }
                    applied = true;
                }
            });
        if dismissed {
            open = false;
        }

        if applied || cancelled {
            open = false;
        }
        self.open = open;
        applied
    }
}

/// Renders the Keyboard Shortcuts (`F1`) reference modal.
pub fn show_shortcuts_window(
    ctx: &egui::Context,
    open: &mut bool,
    palette: &VaultPalette,
    lang: Language,
) {
    let t = texts(lang);
    if !*open {
        return;
    }
    let ((), dismissed) = modal_dialog(ctx, "shortcuts", t.shortcuts_title, 480.0, palette, |ui| {
        let rows = [
            (
                "Ctrl + N",
                "Create New Encrypted KDBX Vault",
                "Créer un coffre KDBX chiffré",
            ),
            (
                "Ctrl + O",
                "Open Existing KDBX Vault",
                "Ouvrir un coffre KDBX",
            ),
            ("Ctrl + S", "Save Active Vault", "Enregistrer le coffre"),
            (
                "Ctrl + L",
                "Lock Active Vault Immediately",
                "Verrouiller le coffre",
            ),
            ("Ctrl + W", "Close Active Vault Tab", "Fermer le coffre"),
            ("Ctrl + I", "Add New Entry", "Nouvelle entrée"),
            ("Ctrl + E", "Edit Selected Entry", "Modifier l’entrée"),
            ("Ctrl + K", "Clone Selected Entry", "Dupliquer l’entrée"),
            (
                "Delete",
                "Delete Selected Entry (Recycle Bin)",
                "Placer l’entrée dans la corbeille",
            ),
            (
                "Ctrl + B",
                "Copy Username (timed auto-clear)",
                "Copier le nom d’utilisateur (effacement auto)",
            ),
            (
                "Ctrl + C",
                "Copy Password (timed auto-clear)",
                "Copier le mot de passe (effacement auto)",
            ),
            (
                "Ctrl + T",
                "Copy Current 2FA / TOTP Code",
                "Copier le code à usage unique",
            ),
            (
                "Ctrl + U",
                "Open Login URL in Default Browser",
                "Ouvrir le site dans le navigateur",
            ),
            (
                "Ctrl + V",
                "Perform Auto-Type into Previous Window",
                "Saisie automatique dans la fenêtre précédente",
            ),
            ("Ctrl + F", "Focus Structured Search Bar", "Rechercher"),
            (
                "Ctrl + G",
                "Open Password & Diceware Generator",
                "Ouvrir le générateur",
            ),
            (
                "Ctrl + Shift + P",
                "Open Command Palette",
                "Ouvrir la palette de commandes",
            ),
            ("F1", "Show Keyboard Shortcuts", "Afficher les raccourcis"),
        ];
        egui::Grid::new("shortcuts_ref_grid")
            .num_columns(2)
            .spacing([20.0, 5.0])
            .striped(true)
            .show(ui, |ui| {
                for (k, en, fr) in rows {
                    let desc = match lang {
                        Language::English => en,
                        Language::French => fr,
                    };
                    ui.label(RichText::new(k).monospace().strong());
                    ui.label(desc);
                    ui.end_row();
                }
            });
    });
    if dismissed {
        *open = false;
    }
}

/// Severity of an audit finding, as shown in the interface (exports keep the English code).
fn severity_label(code: &'static str, lang: Language) -> &'static str {
    match (lang, code) {
        (Language::French, "CRITICAL") => "CRITIQUE",
        (Language::French, "HIGH") => "ÉLEVÉ",
        (Language::French, "MEDIUM") => "MOYEN",
        _ => code,
    }
}

/// Renders the About dialog.
pub fn show_about_window(
    ctx: &egui::Context,
    open: &mut bool,
    palette: &VaultPalette,
    lang: Language,
) {
    let t = texts(lang);
    if !*open {
        return;
    }
    let ((), dismissed) = modal_dialog(ctx, "about", t.about_title, 480.0, palette, |ui| {
        ui.label(
            RichText::new(format!("RustPass v{}", env!("CARGO_PKG_VERSION")))
                .size(20.0)
                .strong()
                .color(palette.accent),
        );
        ui.add_space(4.0);
        ui.label(
            "Clean-room MIT-licensed KDBX 4.0 & 3.1 password manager in 100% safe-first Rust.",
        );
        ui.add_space(8.0);
        ui.label("• KDF: Argon2id / Argon2d / AES-KDF");
        ui.label("• Encryption: ChaCha20 (256-bit) & AES-256-CBC + HMAC-SHA-256 Block Stream");
        ui.label("• 2FA: RFC 6238 TOTP (SHA-1/256/512), Steam Guard & ISO/IEC 18004 QR");
        ui.label("• Memory Hygiene: Zeroize-on-drop secrets & timed clipboard auto-clear");
        ui.add_space(6.0);
        ui.weak("Interoperable with KeePassXC 2.8.0 · Companion binaries: rustpass-cli & rustpass-proxy");
    });
    if dismissed {
        *open = false;
    }
}
