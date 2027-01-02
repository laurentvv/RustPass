//! Modal dialogs for `RustPass`: Entry Editor (with TOTP + QR, Custom Attributes, Attachments,
//! Auto-Type, History), Password/Diceware Generator, Security Health Audit, Database Settings,
//! Keyboard Shortcuts (`F1`), and About.

use crate::crypto::kdf::calibrate_argon2id;
use crate::generator::{
    DicewareOptions, PasswordEstimate, PasswordGeneratorOptions, estimate_password,
};
use crate::health::{AuditReport, FindingKind};
use crate::i18n::{Language, Texts, fill, texts};
use crate::layout::{Field, Layout, LineKind};
use crate::model::{
    Argon2Variant, Attachment, CipherAlgorithm, CustomAttribute, Database, Entry, KdbxVersion,
    KdfConfig, ProtectedString,
};
use crate::reference::profile::Usage;
use crate::template::{CustomTemplate, standard_field_label};
use crate::totp::TotpConfig;
use crate::totp::qr::QrMatrix;
use crate::ui::layout_editor::{Change, FieldEffect, LayoutEditor, Target};
mod attachments;
mod expiry;
mod live_notes;
mod master_password;
mod sequence;
use crate::ui::themes::{VaultPalette, mix, strength_color};
use crate::ui::vectors::Icon;
use crate::ui::widgets::{
    DialogResult, accent_button, card_divider, confirm_dialog, dialog_buttons, entry_dialog,
    form_row, icon_button, input_field, modal_dialog, primary_button, segmented, semibold_text,
    settings_footer, settings_panes, settings_secondary, switch,
};
use crate::ui::widgets::{card, nav_row};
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

/// Editable draft state for creating or modifying a vault `Entry`.
pub struct EntryEditorModal {
    pub open: bool,
    pub is_new: bool,
    pub target_group_uuid: Uuid,
    pub draft: Entry,
    pub password_plain: String,
    pub show_password: bool,
    pub otp_raw: String,
    pub(crate) copy_code: Option<Zeroizing<String>>,
    pub tags_csv: String,
    pub active_tab: EditorTab,
    attachment_preview: Option<attachments::Preview>,
    /// Whether the notes take the whole General tab.
    pub(crate) notes_large: bool,
    /// Whether the one-time code secret and its QR code are on screen.
    show_otp: bool,
    pub qr_cache: Option<(String, TextureHandle)>,
    pub error_msg: Option<String>,
    /// Sections of the entry, or of the template a new entry was started from.
    layout: Layout,
    sections: SectionSupport,
    layout_editor: LayoutEditor,
    pending_section: Option<String>,
    /// Custom fields the entry had when it was opened: they stay even when emptied.
    original_keys: BTreeSet<String>,
    /// Custom fields typed on several lines without a section telling so.
    multiline: BTreeSet<String>,
    /// Protected custom fields currently shown in clear.
    revealed: BTreeSet<String>,
    /// Whether the title takes the keyboard on the next frame.
    focus_title: bool,
    opened: Option<DraftSnapshot>,
    /// Project variables that rely on this entry and work today.
    used_by: Vec<Usage>,
    /// Variables the draft would break, while the editor asks about them.
    confirm_broken: Option<String>,
    /// Whether the editor is asking what to do with a changed draft.
    confirm_discard: bool,
}

/// What the editor may do with the sections of the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SectionSupport {
    #[default]
    Editable,
    /// The vault format has no place for them.
    Kdbx3,
    /// Damaged or from a newer version: shown as plain fields and left alone.
    Unreadable,
}

fn empty_attribute(field: &Field) -> CustomAttribute {
    CustomAttribute {
        key: field.key.clone(),
        value: ProtectedString::new(""),
        protected: field.kind.is_secret(),
    }
}

fn field_kind(protected: bool, multiline: bool) -> LineKind {
    match (protected, multiline) {
        (false, false) => LineKind::Text,
        (true, false) => LineKind::Secret,
        (false, true) => LineKind::Multiline,
        (true, true) => LineKind::SecretMultiline,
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
            copy_code: None,
            tags_csv: String::new(),
            active_tab: EditorTab::General,
            attachment_preview: None,
            notes_large: false,
            show_otp: false,
            qr_cache: None,
            error_msg: None,
            layout: Layout::default(),
            sections: SectionSupport::default(),
            layout_editor: LayoutEditor::default(),
            pending_section: None,
            original_keys: BTreeSet::new(),
            multiline: BTreeSet::new(),
            revealed: BTreeSet::new(),
            focus_title: false,
            opened: None,
            used_by: Vec::new(),
            confirm_broken: None,
            confirm_discard: false,
        }
    }
}

/// What the editor held when it opened, to tell whether closing it would lose something.
#[derive(PartialEq)]
struct DraftSnapshot {
    entry: Entry,
    layout: Layout,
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
        version: KdbxVersion,
    ) {
        let mut entry = Entry::new("");
        entry.username = default_username.to_string();
        let initial_pw = gen_opts
            .generate()
            .map_or_else(|_| String::new(), |p| p.as_str().to_string());
        self.open = true;
        self.is_new = true;
        // No project relies on an entry that does not exist yet.
        self.used_by.clear();
        self.confirm_broken = None;
        self.target_group_uuid = group_uuid;
        self.draft = entry;
        self.password_plain = initial_pw;
        self.show_password = false;
        self.show_otp = false;
        self.otp_raw.clear();
        self.tags_csv.clear();
        self.active_tab = EditorTab::General;
        self.qr_cache = None;
        self.error_msg = None;
        self.load_layout(version);
        self.attachment_preview = None;
        self.notes_large = false;
        self.focus_title = self.is_new;
        self.opened = Some(self.snapshot());
    }

    fn snapshot(&self) -> DraftSnapshot {
        let mut entry = self.draft.clone();
        drop_empty_websites(&mut entry);
        DraftSnapshot {
            entry,
            layout: self.layout.clone(),
            password: Zeroizing::new(self.password_plain.clone()),
            otp: Zeroizing::new(self.otp_raw.clone()),
            tags: self.tags_csv.clone(),
        }
    }

    /// Whether closing now would lose something typed since the editor opened.
    pub(crate) fn has_unsaved_draft(&self) -> bool {
        self.open
            && (self
                .pending_section
                .as_ref()
                .is_some_and(|name| !name.trim().is_empty())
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
        self.show_otp = false;
        self.revealed.clear();
        self.qr_cache = None;
        self.attachment_preview = None;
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

    /// Reads the sections of the draft and forgets the previous entry.
    fn load_layout(&mut self, version: KdbxVersion) {
        self.pending_section = None;
        self.layout_editor = LayoutEditor::default();
        self.revealed.clear();
        let attributes = &self.draft.custom_attributes;
        self.original_keys = attributes.iter().map(|a| a.key.clone()).collect();
        let several_lines = attributes
            .iter()
            .filter(|a| a.value.as_str().contains('\n'));
        self.multiline = several_lines.map(|a| a.key.clone()).collect();
        (self.layout, self.sections) = match (version, Layout::of(&self.draft)) {
            (KdbxVersion::V3_1, _) => (Layout::default(), SectionSupport::Kdbx3),
            (_, Ok(layout)) => (layout, SectionSupport::Editable),
            (_, Err(_)) => (Layout::default(), SectionSupport::Unreadable),
        };
        self.add_missing_fields();
    }

    /// Prepares the new entry opened by [`Self::open_new`] with the fields of `template`.
    pub fn apply_template(&mut self, template: CustomTemplate) {
        self.draft.icon_id = template.icon_id;
        if !template.suggest_credentials {
            self.draft.username.clear();
            zeroize::Zeroize::zeroize(&mut self.password_plain);
        }
        self.layout = template.layout;
        self.add_missing_fields();
    }

    /// Gives every field of the layout a value to edit.
    fn add_missing_fields(&mut self) {
        let attributes = &mut self.draft.custom_attributes;
        for field in self.layout.fields() {
            if !attributes.iter().any(|a| a.key == field.key) {
                attributes.push(empty_attribute(field));
            }
        }
        self.opened = Some(self.snapshot());
    }

    /// Opens the modal to edit an existing `entry`.
    pub fn open_edit(&mut self, entry: &Entry, version: KdbxVersion) {
        self.open = true;
        self.is_new = false;
        self.target_group_uuid = Uuid::nil();
        self.draft = entry.clone();
        self.password_plain = entry.password.as_str().to_string();
        self.show_password = false;
        self.show_otp = false;
        self.otp_raw = entry
            .otp
            .as_ref()
            .map_or_else(String::new, |o| o.as_str().to_string());
        self.tags_csv = entry.tags.join(", ");
        self.active_tab = EditorTab::General;
        self.qr_cache = None;
        self.error_msg = None;
        self.load_layout(version);
        self.attachment_preview = None;
        self.notes_large = false;
        self.focus_title = self.is_new;
        self.opened = Some(self.snapshot());
    }

    /// Warns before a change to the entry just opened breaks one of `usages`.
    pub fn warn_about(&mut self, mut usages: Vec<Usage>) {
        usages.retain(|u| !u.broken_by(&self.draft));
        self.used_by = usages;
    }

    /// Variables that `entry` would leave without a value, one per line.
    fn broken_by(&self, entry: &Entry) -> Option<String> {
        let broken = self.used_by.iter().filter(|u| u.broken_by(entry));
        let list = Usage::list(broken);
        (!list.is_empty()).then_some(list)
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
        let notes_only = self.notes_large && self.active_tab == EditorTab::General;
        // A click outside or Escape must not throw away what was typed: only the close and
        // cancel buttons leave the editor, after a question when the draft changed.
        let entry_name = match self.draft.title.trim() {
            "" => t.mac_untitled.to_owned(),
            name => name.to_owned(),
        };
        let ((committed, cancelled), closed) = entry_dialog(
            ctx,
            (title, t.ed_close),
            &entry_name,
            if notes_only { 1040.0 } else { 972.0 },
            palette,
            |ui| {
                let wide = ui.available_width() >= 850.0;
                let tabs = [
                    (EditorTab::General, Icon::User, t.ed_tab_general, None),
                    (EditorTab::Totp, Icon::Clock, t.ed_tab_totp, None),
                    (
                        EditorTab::Attributes,
                        Icon::Sliders,
                        t.ed_tab_attributes,
                        Some(self.draft.custom_attributes.len()),
                    ),
                    (
                        EditorTab::Attachments,
                        Icon::Attachment,
                        t.ed_tab_attachments,
                        Some(self.draft.attachments.len()),
                    ),
                    (EditorTab::AutoType, Icon::Keyboard, t.ed_tab_autotype, None),
                    (
                        EditorTab::History,
                        Icon::Refresh,
                        t.ed_tab_history,
                        Some(self.draft.history.len()),
                    ),
                ];
                let shown = if self.is_new { &tabs[..5] } else { &tabs[..] };
                let previous = self.active_tab;
                if !wide && !notes_only {
                    ui.horizontal_wrapped(|ui| {
                        for &(page, _, label, _) in shown {
                            ui.selectable_value(&mut self.active_tab, page, label);
                        }
                    });
                }
                ui.horizontal_top(|ui| {
                    if wide && !notes_only {
                        ui.vertical(|ui| {
                            ui.set_width(220.0);
                            for &(page, icon, label, count) in shown {
                                if nav_row(ui, icon, label, self.active_tab == page, count, palette)
                                    .clicked()
                                {
                                    self.active_tab = page;
                                }
                            }
                        });
                        ui.add_space(8.0);
                    }
                    if previous != self.active_tab {
                        self.attachment_preview = None;
                        self.show_otp = false;
                        self.qr_cache = None;
                        self.show_password = false;
                        self.revealed.clear();
                    }
                    ui.vertical(|ui| {
                        egui::Frame::NONE
                            .fill(palette.bg_canvas)
                            .corner_radius(10.0)
                            .inner_margin(14.0)
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                let h = body_height.min(if notes_only {
                                    900.0
                                } else {
                                    EDITOR_BODY_HEIGHT
                                });
                                egui::ScrollArea::vertical()
                                    .id_salt((
                                        "entry_editor_tab",
                                        self.active_tab as u8,
                                        notes_only,
                                    ))
                                    .max_height(h)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.set_width((ui.available_width() - 10.0).max(100.0));
                                        ui.spacing_mut().item_spacing = egui::vec2(8., 8.);
                                        match self.active_tab {
                                            EditorTab::General if notes_only => {
                                                self.ui_notes(ui, palette, t, h - 58.0)
                                            }
                                            EditorTab::General => {
                                                self.ui_general(ui, palette, t, gen_opts)
                                            }
                                            EditorTab::Totp => self.ui_totp(ctx, ui, palette, t),
                                            EditorTab::Attributes => {
                                                self.ui_attributes(ui, palette, t)
                                            }
                                            EditorTab::Attachments => {
                                                self.ui_attachments(ui, palette, t)
                                            }
                                            EditorTab::AutoType => {
                                                ui.checkbox(
                                                    &mut self.draft.auto_type.enabled,
                                                    t.ed_at_enable,
                                                );
                                                sequence::show_with_fields(
                                                    ui,
                                                    &mut self.draft.auto_type.default_sequence,
                                                    palette,
                                                    t,
                                                    &self.draft.custom_attributes,
                                                );
                                            }
                                            EditorTab::History => self.ui_history(ui, palette, t),
                                        }
                                    });
                            });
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

        let mut committed = committed;
        if let Some(ref saved) = committed
            && let Some(broken) = self.broken_by(&saved.entry)
        {
            self.confirm_broken = Some(broken);
            committed = None;
        }
        if let Some(ref broken) = self.confirm_broken {
            let body = fill(t.prj_breaks_edit, &[broken]);
            let answers = [t.ed_keep_editing, t.prj_save_anyway];
            match confirm_dialog(
                ctx,
                "breaks_projects",
                t.prj_breaks_title,
                &body,
                answers,
                palette,
            ) {
                DialogResult::Open => return None,
                DialogResult::Cancelled => {
                    self.confirm_broken = None;
                    return None;
                }
                DialogResult::Confirmed => committed = self.commit(t),
            }
            self.confirm_broken = None;
        }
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
        self.opened = None;
        self.confirm_discard = false;
        self.used_by.clear();
        self.confirm_broken = None;
        self.draft = Entry::new("");
        self.load_layout(KdbxVersion::default());
        self.attachment_preview = None;
        self.open = false;
    }

    /// Validates the draft and turns it into a saved entry, or explains what is wrong.
    pub(crate) fn commit(&mut self, t: &'static Texts) -> Option<SavedEntryPayload> {
        if self.draft.title.trim().is_empty() {
            self.error_msg = Some(t.ed_title_required.to_string());
            return None;
        }
        self.finish_section_name();
        // A name still being typed counts too.
        if self.layout_editor.is_renaming() {
            self.change_layout(Change::FinishRename, t);
            if self.error_msg.is_some() {
                return None;
            }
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
        // Fields left empty keep their place in the layout, but are not stored.
        entry.custom_attributes.retain(|a| {
            !a.value.is_empty()
                || self.layout.find(&a.key).is_none()
                || self.original_keys.contains(&a.key)
        });
        if self.sections == SectionSupport::Editable {
            let mut layout = self.layout.clone();
            // The title of a plain login says nothing: such an entry stays without layout.
            if layout.sections.is_empty() && layout.credentials.as_deref() == Some("Credentials") {
                layout.credentials = None;
            }
            if Layout::of(&entry).as_ref() != Ok(&layout) {
                layout.store(&mut entry);
            }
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
        let label = |name: &Option<String>, usual| match name {
            Some(name) => standard_field_label(name, t.lang).to_string(),
            None => usual,
        };
        let username_label = label(&self.layout.username, t.lbl_username.to_string());
        let password_label = label(&self.layout.password, t.lbl_password.to_string());
        let url_label = label(&self.layout.url, t.ins_url.to_string());

        if self.layout.credentials.is_some() {
            let editable = self.sections == SectionSupport::Editable;
            let (editor, target) = (&mut self.layout_editor, Target::Credentials);
            let change = editor.heading(ui, &self.layout, &target, editable, palette, t);
            if let Some(change) = change {
                self.change_layout(change, t);
            }
        }
        ui.columns(2, |cols| {
            cols[0].label(t.lbl_title_req);
            let (field, _) = input_field(
                &mut cols[0],
                &mut self.draft.title,
                false,
                "",
                None,
                palette,
            );
            if self.focus_title {
                field.request_focus();
                self.focus_title = false;
            }
            cols[1].label(username_label);
            input_field(
                &mut cols[1],
                &mut self.draft.username,
                false,
                "",
                None,
                palette,
            );
        });
        form_row(ui, &password_label, palette, |ui| {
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
        form_row(ui, &url_label, palette, |ui| {
            let hint = "https://example.com";
            input_field(ui, &mut self.draft.url, false, hint, None, palette);
        });
        self.ui_additional_urls(ui, palette, t);

        self.ui_notes(ui, palette, t, 166.0);

        form_row(ui, t.lbl_tags, palette, |ui| {
            let hint = "infra, prod, ssh";
            input_field(ui, &mut self.tags_csv, false, hint, None, palette);
        });
        form_row(ui, t.lbl_expires, palette, |ui| {
            let times = &mut self.draft.times;
            expiry::show(
                ui,
                &mut times.expires,
                &mut times.expiry_time,
                times.creation_time,
                palette,
                t,
            );
        });
    }

    /// Notes editor whose text area is at least `height` tall.
    fn ui_notes(
        &mut self,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &'static Texts,
        height: f32,
    ) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(t.lbl_notes).size(14.0));
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (icon, tip) = if self.notes_large {
                    (Icon::Shrink, t.md_shrink)
                } else {
                    (Icon::Expand, t.md_enlarge)
                };
                self.notes_large ^= icon_button(ui, icon, palette, tip).clicked();
                ui.label(
                    RichText::new(t.md_html_disabled)
                        .size(11.5)
                        .color(palette.text_muted),
                );
            });
        });
        ui.add_space(4.0);
        live_notes::show(
            ui,
            &mut self.draft.notes,
            palette,
            height,
            self.draft.uuid,
            t,
        );
    }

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

    // Ungrouped fields have no section record yet. Naming them creates one
    // ordinary layout section without touching the underlying KDBX strings.
    fn finish_section_name(&mut self) {
        let Some(name) = self.pending_section.take() else {
            return;
        };
        let title = name.trim();
        if title.is_empty() || self.sections != SectionSupport::Editable {
            return;
        }
        let fields: Vec<_> = self
            .layout
            .outside(&self.draft)
            .map(|a| Field {
                key: a.key.clone(),
                kind: field_kind(a.protected, self.multiline.contains(&a.key)),
            })
            .collect();
        if !fields.is_empty() {
            self.layout.sections.push(crate::layout::Section {
                title: title.to_owned(),
                fields,
            });
        }
    }

    /// Custom fields, grouped by section.
    fn ui_sections(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        let editable = self.sections == SectionSupport::Editable;
        let layout = self.layout.clone();
        let mut change = None;
        for (index, section) in layout.sections.iter().enumerate() {
            card(ui, palette, |ui| {
                ui.spacing_mut().item_spacing.y = 6.;
                let target = Target::Section(index);
                let heading = &mut self.layout_editor;
                change = change
                    .take()
                    .or(heading.heading(ui, &layout, &target, editable, palette, t));
                for field in &section.fields {
                    change = change
                        .take()
                        .or(self.ui_field(ui, &field.key, field.kind, palette, t));
                }
                ui.add_space(6.);
            });
        }

        let outside: Vec<String> = layout.outside(&self.draft).map(|a| a.key.clone()).collect();
        if !outside.is_empty() {
            let id = ui.make_persistent_id(("unassigned", self.draft.uuid));
            card(ui, palette, |ui| {
                ui.spacing_mut().item_spacing.y = 7.;
                ui.add_space(8.);
                ui.horizontal(|ui| {
                    if let Some(name) = &mut self.pending_section {
                        let (_, done) = super::layout_editor::section_input(
                            ui,
                            egui::TextEdit::singleline(name)
                                .id(id.with("name"))
                                .hint_text(t.lay_new_section)
                                .desired_width((ui.available_width() - 220.).clamp(70., 320.)),
                            palette,
                            t,
                        );
                        if done {
                            self.finish_section_name();
                        }
                        return;
                    } else if editable {
                        let title = ui
                            .add(
                                egui::Label::new(
                                    semibold_text(t.lay_no_section, 14.5)
                                        .color(palette.text_primary),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_cursor(egui::CursorIcon::Text)
                            .on_hover_text(t.lay_rename);
                        let pencil = icon_button(ui, Icon::Edit, palette, t.lay_rename);
                        if title.clicked() || pencil.clicked() {
                            self.pending_section = Some(String::new());
                            ui.ctx().memory_mut(|m| m.request_focus(id.with("name")));
                        }
                    } else {
                        ui.label(semibold_text(t.lay_no_section, 14.5).color(palette.text_primary));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if accent_button(ui, Some(Icon::Plus), t.lay_add_field, palette).clicked() {
                            change = Some(Change::AddField(None, LineKind::Secret));
                        }
                    });
                });
                for key in &outside {
                    let kind = if self.multiline.contains(key) {
                        LineKind::Multiline
                    } else {
                        LineKind::Text
                    };
                    change = change.take().or(self.ui_field(ui, key, kind, palette, t));
                }

                ui.add_space(6.);
            });
        } else if layout.sections.is_empty()
            && accent_button(ui, Some(Icon::Plus), t.lay_add_field, palette).clicked()
        {
            change = Some(Change::AddField(None, LineKind::Secret));
        }
        ui.add_space(4.0);
        let note = match self.sections {
            SectionSupport::Editable => {
                if accent_button(ui, Some(Icon::Plus), t.lay_add_section, palette).clicked() {
                    change = Some(Change::AddSection);
                }
                None
            }
            // Nothing to explain as long as there is nothing to lose.
            SectionSupport::Kdbx3 => Some(t.lay_kdbx3),
            SectionSupport::Unreadable => Some(t.lay_unreadable),
        };
        if let Some(note) = note {
            let text = RichText::new(note).size(12.5).color(palette.text_muted);
            ui.add(egui::Label::new(text).wrap());
        }
        ui.add_space(6.0);

        if let Some(change) = change {
            self.change_layout(change, t);
        }
    }

    /// Name, value and menu of one custom field.
    fn ui_field(
        &mut self,
        ui: &mut egui::Ui,
        key: &str,
        kind: LineKind,
        palette: &VaultPalette,
        t: &'static Texts,
    ) -> Option<Change> {
        let attributes = &mut self.draft.custom_attributes;
        let attr = attributes.iter_mut().find(|a| a.key == key)?;
        let mut value = Zeroizing::new(attr.value.as_str().to_string());
        let secret = attr.protected;
        let revealed = self.revealed.contains(key);
        let masked = secret && !revealed;
        let several_lines = kind.is_multiline() || self.multiline.contains(key);
        let editable = self.sections == SectionSupport::Editable;
        let (layout, editor) = (&self.layout, &mut self.layout_editor);
        let (mut change, mut toggled) = (None, false);
        let changed = ui
            .push_id(("field", key), |ui| {
                ui.horizontal(|ui| {
                    change = editor.field_name(ui, key, palette, t);
                    let right_to_left = egui::Layout::right_to_left(egui::Align::Center);
                    ui.with_layout(right_to_left, |ui| {
                        let menu = editor.field_menu(ui, layout, key, editable, palette, t);
                        let (lock, tip) = if secret {
                            (Icon::Lock, t.ed_unprotect)
                        } else {
                            (Icon::Unlock, t.ed_protect)
                        };
                        if crate::ui::widgets::icon_button_colored(
                            ui,
                            lock,
                            palette,
                            if secret {
                                palette.accent
                            } else {
                                palette.text_muted
                            },
                            tip,
                        )
                        .clicked()
                        {
                            attr.protected = !secret;
                            self.revealed.remove(key);
                        }
                        change = change.take().or(menu);
                        if several_lines {
                            if secret {
                                let (icon, tip) = reveal_icon(revealed, t);
                                toggled = icon_button(ui, icon, palette, tip).clicked();
                            }
                            return ui.add(
                                egui::TextEdit::multiline(&mut *value)
                                    .password(masked)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_rows(3)
                                    .desired_width(f32::INFINITY),
                            );
                        }
                        let trailing = secret.then(|| reveal_icon(revealed, t));
                        let hint = match kind {
                            LineKind::Website => "https://example.com",
                            _ => "",
                        };
                        let (field, clicked) =
                            input_field(ui, &mut value, masked, hint, trailing, palette);
                        toggled = clicked;
                        field
                    })
                    .inner
                })
                .inner
            })
            .inner
            .changed();
        if changed {
            attr.value = ProtectedString::new(value.as_str());
        }
        if toggled && !self.revealed.remove(key) {
            self.revealed.insert(key.to_string());
        }
        change
    }

    /// Applies a change of the sections and carries it over to the values.
    fn change_layout(&mut self, change: Change, t: &'static Texts) {
        // A click on another action can also end the active rename.
        if change != Change::FinishRename && self.layout_editor.is_renaming() {
            self.change_layout(Change::FinishRename, t);
            if self.error_msg.is_some() {
                return;
            }
        }
        self.error_msg = None;
        let attributes = &mut self.draft.custom_attributes;
        let moved = match &change {
            Change::MoveFieldTo(key, Some(_)) => Some(key.clone()),
            _ => None,
        };
        let removed = matches!(change, Change::RemoveSection(_));
        let taken = |name: &str| {
            let mut names = attributes.iter().map(|a| a.key.to_lowercase());
            names.any(|n| n == name.to_lowercase())
        };
        let before = self.layout.clone();
        let effect = self.layout_editor.apply(&mut self.layout, change, taken, t);
        match effect {
            Ok(FieldEffect::None) => {}
            Ok(FieldEffect::Added(field)) => attributes.push(empty_attribute(&field)),
            Ok(FieldEffect::Renamed { old, new }) => {
                if let Some(attr) = attributes.iter_mut().find(|a| a.key == old) {
                    attr.key.clone_from(&new);
                }
                for names in [&mut self.revealed, &mut self.multiline] {
                    if names.remove(&old) {
                        names.insert(new.clone());
                    }
                }
            }
            Ok(FieldEffect::Deleted(key)) => {
                attributes.retain(|a| a.key != key);
                self.revealed.remove(&key);
            }
            Err(message) => self.error_msg = Some(message),
        }
        // A field that joins a section keeps the way its value is typed.
        if let Some((s, f)) = moved.and_then(|key| self.layout.find(&key))
            && let field = &mut self.layout.sections[s].fields[f]
            && before.find(&field.key).is_none()
            && let Some(attr) = attributes.iter().find(|a| a.key == field.key)
        {
            field.kind = field_kind(attr.protected, self.multiline.contains(&field.key));
        }
        // Drop empty template placeholders only when removing their section.
        // Moving a single field to "No section" must keep even an empty row.
        if removed {
            for field in before
                .fields()
                .filter(|f| self.layout.find(&f.key).is_none())
            {
                if field.kind.is_multiline() {
                    self.multiline.insert(field.key.clone());
                }
                let kept = self.original_keys.contains(&field.key);
                attributes.retain(|a| a.key != field.key || kept || !a.value.is_empty());
            }
        }
    }

    fn ui_totp(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &'static Texts,
    ) {
        ui.label(semibold_text(t.ed_tab_totp, 21.));
        ui.weak(t.ed_code_intro);
        let config = |raw: &str| TotpConfig::parse(raw);
        if !self.otp_raw.trim().is_empty() {
            match config(&self.otp_raw) {
                Ok(cfg) => {
                    if let Ok((code, rem)) = cfg.generate_now() {
                        if !cfg.is_hotp() {
                            ctx.request_repaint_after(std::time::Duration::from_secs(1));
                        }
                        card(ui, palette, |ui| {
                            ui.add_space(14.);
                            let account = [&self.draft.title, &self.draft.username]
                                .into_iter()
                                .filter(|v| !v.is_empty())
                                .map(String::as_str)
                                .collect::<Vec<_>>()
                                .join(" · ");
                            ui.add(
                                egui::Label::new(
                                    RichText::new(if account.is_empty() {
                                        t.ed_live_code
                                    } else {
                                        &account
                                    })
                                    .color(palette.text_muted),
                                )
                                .truncate(),
                            );
                            ui.horizontal(|ui| {
                                let grouped = if code.len() == 6 && code.is_ascii() {
                                    format!("{} {}", &code[..3], &code[3..])
                                } else {
                                    code.clone()
                                };
                                ui.label(
                                    RichText::new(grouped)
                                        .monospace()
                                        .strong()
                                        .size(38.)
                                        .color(palette.accent),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if !cfg.is_hotp() {
                                            let (r, _) = ui.allocate_exact_size(
                                                egui::vec2(60., 60.),
                                                egui::Sense::hover(),
                                            );
                                            let center = r.center();
                                            let fraction = rem as f32 / cfg.period.max(1) as f32;
                                            ui.painter().circle_stroke(
                                                center,
                                                26.,
                                                egui::Stroke::new(4., palette.border),
                                            );
                                            let arc = (0..=64)
                                                .map(|k| {
                                                    center
                                                        + egui::Vec2::angled(
                                                            std::f32::consts::TAU
                                                                * (fraction * k as f32 / 64.
                                                                    - 0.25),
                                                        ) * 26.
                                                })
                                                .collect();
                                            ui.painter().add(egui::Shape::line(
                                                arc,
                                                egui::Stroke::new(4., palette.accent),
                                            ));
                                            ui.painter().text(
                                                center,
                                                egui::Align2::CENTER_CENTER,
                                                format!("{rem}s"),
                                                egui::FontId::proportional(14.),
                                                palette.text_primary,
                                            );
                                        }
                                        if icon_button(ui, Icon::Copy, palette, t.copy_totp)
                                            .clicked()
                                        {
                                            self.copy_code = Some(Zeroizing::new(code));
                                        }
                                    },
                                );
                            });
                            ui.add_space(8.);
                            card_divider(ui, palette);
                            ui.add_space(8.);
                            let kind = if cfg.is_hotp() {
                                "HOTP"
                            } else if cfg.steam {
                                "Steam Guard"
                            } else {
                                "TOTP"
                            };
                            let period = if cfg.is_hotp() {
                                String::new()
                            } else {
                                format!(" · {} s", cfg.period)
                            };
                            ui.weak(format!("{} · {}{}", kind, cfg.algorithm.as_str(), period));
                            ui.add_space(12.);
                        });
                    } else {
                        ui.colored_label(palette.danger, t.ed_code_invalid);
                    }
                }
                Err(_) => {
                    ui.colored_label(palette.danger, t.ed_code_invalid);
                }
            }
        }
        ui.add_space(10.);
        ui.label(semibold_text(t.ed_setup_key, 15.));
        ui.weak(t.ed_totp_hint);
        let tip = if self.show_otp {
            t.btn_hide
        } else {
            t.ed_totp_show
        };
        let trailing = Some((reveal_icon(self.show_otp, t).0, tip));
        let (_, toggled) =
            input_field(ui, &mut self.otp_raw, !self.show_otp, "", trailing, palette);
        self.show_otp ^= toggled;
        if !self.show_otp {
            self.qr_cache = None;
            return;
        }
        let Ok(mut cfg) = config(&self.otp_raw) else {
            self.qr_cache = None;
            return;
        };
        if cfg.issuer.is_empty() {
            cfg.issuer.clone_from(&self.draft.title);
        }
        if cfg.account.is_empty() {
            cfg.account.clone_from(&self.draft.username);
        }
        let uri = cfg.to_otpauth_uri();
        let need_rebuild = self
            .qr_cache
            .as_ref()
            .is_none_or(|(cached_uri, _)| cached_uri != &uri);
        let tex_name = format!("editor_qr_{}", self.draft.uuid.simple());
        if need_rebuild {
            self.qr_cache = build_qr_texture(ctx, &tex_name, &uri)
                .ok()
                .map(|tex| (uri, tex));
        }
        if let Some((_, ref tex)) = self.qr_cache {
            ui.add_space(6.0);
            ui.image((tex.id(), egui::vec2(168.0, 168.0)));
        }
    }

    fn ui_attributes(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        ui.label(semibold_text(t.ed_tab_attributes, 21.));
        ui.weak(t.ed_fields_intro);
        self.ui_sections(ui, palette, t);
    }

    fn ui_history(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &'static Texts) {
        if self.draft.history.is_empty() {
            ui.weak(t.ed_no_history);
            return;
        }
        let mut restore_idx = None;
        for (i, snap) in self.draft.history.iter().enumerate().rev() {
            let row = ui
                .horizontal_top(|ui| {
                    ui.add_space(24.);
                    ui.vertical(|ui| {
                        card(ui, palette, |ui| {
                            ui.add_space(6.);
                            ui.label(semibold_text(
                                format!(
                                    "{} UTC",
                                    snap.times.last_modification_time.date_and_seconds()
                                ),
                                14.,
                            ));
                            ui.label(fill(t.ed_history_line, &[&snap.title, &snap.username]));
                            if accent_button(ui, Some(Icon::Refresh), t.ed_restore, palette)
                                .clicked()
                            {
                                restore_idx = Some(i);
                            }
                            ui.add_space(6.);
                        })
                    });
                })
                .response
                .rect;
            let center = row.left_center() + egui::vec2(10., 0.);
            let top = if i + 1 == self.draft.history.len() {
                center.y
            } else {
                row.top() - 4.
            };
            let bottom = if i == 0 { center.y } else { row.bottom() + 4. };
            ui.painter().line_segment(
                [egui::pos2(center.x, top), egui::pos2(center.x, bottom)],
                egui::Stroke::new(1.5, palette.border),
            );
            ui.painter().circle_filled(center, 4., palette.accent);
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
            self.load_layout(if self.sections == SectionSupport::Kdbx3 {
                KdbxVersion::V3_1
            } else {
                KdbxVersion::default()
            });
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
                            t.audit_summary.select(rep.total_entries),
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
                                let desc = f.kind.label(t.lang);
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

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum VaultPage {
    #[default]
    General,
    Security,
    Connections,
}

// Older pairings included the short ID in the name. The detail row already shows it.
fn connection_label<'a>(name: &'a str, id: &str) -> &'a str {
    let suffix = format!(" · {id:.8}");
    name.strip_suffix(&suffix)
        .filter(|label| !label.trim().is_empty())
        .unwrap_or(name)
}

/// Database Security & Encryption Settings modal.
#[derive(Default)]
pub struct DbSettingsModal {
    browser_draft: crate::proxy::firefox_permissions::Draft,
    password: Option<master_password::PasswordDraft>,
    pub(crate) password_ready: bool,
    pub(crate) password_request: Option<(Zeroizing<String>, Zeroizing<String>)>,
    page: VaultPage,
    initial_tuning: (u64, u64, u32),
    pub open: bool,
    pub db_name: String,
    pub db_description: String,
    pub default_username: String,
    pub recycle_bin_enabled: bool,
    pub is_kdbx4: bool,
    /// Whether entries hold data that KDBX 3.1 cannot store.
    has_sections: bool,
    pub cipher: CipherAlgorithm,
    pub argon2_mib: u64,
    pub argon2_iterations: u64,
    pub argon2_lanes: u32,
}

impl DbSettingsModal {
    pub fn load_from(&mut self, db: &Database) {
        self.browser_draft = crate::proxy::firefox_permissions::Draft::load(db);
        self.password = None;
        self.password_request = None;
        self.open = true;
        self.db_name.clone_from(&db.meta.database_name);
        self.db_description
            .clone_from(&db.meta.database_description);
        self.default_username.clone_from(&db.meta.default_username);
        self.recycle_bin_enabled = db.meta.recycle_bin_enabled;
        self.is_kdbx4 = matches!(db.version, KdbxVersion::V4_0 { .. });
        let entries = db.all_entries(true);
        self.has_sections = entries.iter().any(|(_, e)| {
            let mut keys = e.custom_data.keys();
            keys.any(|k| k.starts_with(crate::layout::CUSTOM_DATA_PREFIX))
        });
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
        self.page = VaultPage::General;
        self.initial_tuning = self.tuning();
    }

    fn tuning(&self) -> (u64, u64, u32) {
        (self.argon2_mib, self.argon2_iterations, self.argon2_lanes)
    }

    fn has_changes(&self, db: &Database) -> bool {
        self.browser_draft.changed()
            || self.db_name != db.meta.database_name
            || self.db_description != db.meta.database_description
            || self.default_username != db.meta.default_username
            || self.recycle_bin_enabled != db.meta.recycle_bin_enabled
            || self.is_kdbx4 != matches!(db.version, KdbxVersion::V4_0 { .. })
            || (self.is_kdbx4 && (self.cipher != db.cipher || self.tuning() != self.initial_tuning))
    }

    /// Renders a draft. Only Apply writes to the active in-memory database.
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
        if let Some(draft) = &mut self.password {
            let (submit, cancel) = draft.render(ctx, palette, t, self.password_ready);
            if submit && !cancel {
                self.password_request = Some(draft.take());
                self.open = false;
            }
            if submit || cancel {
                self.password = None;
            }
            return false;
        }
        let pages = [
            (VaultPage::General, Icon::Sliders, t.prefs_general),
            (VaultPage::Security, Icon::Shield, t.prefs_security),
            (VaultPage::Connections, Icon::Monitor, t.dbs_connections),
        ];
        let (mut apply, mut cancel) = (false, false);
        let (_, dismissed) =
            modal_dialog(ctx, "vault_settings", t.dbs_title, 880.0, palette, |ui| {
                settings_panes(
                    ui,
                    palette,
                    &pages,
                    self.page,
                    |ui, page| {
                        self.page = page;
                        ui.set_width((ui.available_width() - 16.0).max(1.0));
                        match page {
                            VaultPage::General => self.general_page(ui, palette, t),
                            VaultPage::Security => self.security_page(ui, palette, t, db),
                            VaultPage::Connections => {
                                self.connections_page(ui, palette, t, db);
                            }
                        }
                        // Keep the warning visible if the user changes tabs before applying.
                        if !self.is_kdbx4 && self.has_sections {
                            let warning =
                                RichText::new(t.dbs_kdbx3_sections).color(palette.warning);
                            ui.add(egui::Label::new(warning).wrap());
                        }
                        if self.browser_draft.stale(db) {
                            ui.colored_label(palette.warning, t.dbs_firefox_changed);
                            false
                        } else {
                            self.has_changes(db)
                        }
                    },
                    |ui, changed| {
                        let hint = if changed { t.dbs_pending } else { "" };
                        (apply, cancel) = settings_footer(
                            ui,
                            palette,
                            hint,
                            t.dbs_apply,
                            Some(t.cancel),
                            changed,
                        );
                    },
                );
            });
        if dismissed || cancel || apply {
            self.open = false;
        }
        if apply && !cancel && !dismissed && self.browser_draft.apply(db) {
            self.apply_to(db);
            return true;
        }
        false
    }

    pub(crate) fn revoked_legacy_browser(&self) -> bool {
        self.browser_draft
            .connections
            .iter()
            .any(|c| !c.firefox && c.revoke)
    }

    fn connections_page(
        &mut self,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &Texts,
        db: &Database,
    ) {
        let draft = &mut self.browser_draft;
        let count = draft.connections.len();
        if count == 0 {
            ui.label(RichText::new(t.dbs_connections_empty).color(palette.text_muted));
            return;
        }
        let title = fill(t.dbs_connection_count, &[&count]);
        ui.label(semibold_text(title, 14.5).color(palette.text_primary));
        for connection in &mut draft.connections {
            card_divider(ui, palette);
            let id = &connection.id;
            ui.push_id(id, |ui| {
                let row = egui::vec2(ui.available_width(), 42.0);
                let layout = egui::Layout::right_to_left(egui::Align::Center);
                ui.allocate_ui_with_layout(row, layout, |ui| {
                    let action = if connection.revoke {
                        t.dbs_undo
                    } else {
                        t.dbs_revoke
                    };
                    if settings_secondary(ui, action, palette) {
                        connection.revoke = !connection.revoke;
                    }
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        let label = connection_label(&connection.name, id);
                        let name = semibold_text(label, 14.5).color(palette.text_primary);
                        ui.add(egui::Label::new(name).truncate())
                            .on_hover_text(&connection.name);
                        let kind = if connection.firefox {
                            "Firefox"
                        } else {
                            "KeePassXC-Browser"
                        };
                        let paired = match connection.created {
                            Some(time) => {
                                let stamp = format!("{} UTC", time.date_and_minutes());
                                fill(t.dbs_paired_at, &[&stamp])
                            }
                            None => t.dbs_paired_unknown.to_owned(),
                        };
                        let info = format!("{kind}  ·  ID {id:.8}  ·  {paired}");
                        ui.label(RichText::new(info).size(12.5).color(palette.text_muted))
                            .on_hover_text(id);
                    });
                });
                if connection.revoke {
                    ui.colored_label(palette.warning, t.dbs_connections_hint);
                } else if connection.firefox {
                    switch(
                        ui,
                        &mut connection.enabled,
                        t.dbs_firefox_search,
                        t.dbs_firefox_notice,
                        palette,
                    );
                    if !connection.grants.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(t.dbs_firefox_grants)
                                .size(12.5)
                                .color(palette.text_muted),
                        );
                        for grant in &mut connection.grants {
                            let grant_key = format!("{}\u{0}{}", grant.origin, grant.uuid);
                            ui.push_id(&grant_key, |ui| {
                                let action = if grant.revoke {
                                    t.dbs_undo
                                } else {
                                    t.dbs_revoke
                                };
                                let account = Uuid::parse_str(&grant.uuid)
                                    .ok()
                                    .and_then(|uuid| db.root.find_entry_by_uuid(uuid))
                                    .map(|entry| entry.title.as_str())
                                    .unwrap_or("");
                                let label = if account.is_empty() {
                                    format!("{}  ·  {}", grant.origin, &grant.uuid[..8])
                                } else {
                                    format!("{}  ·  {}", grant.origin, account)
                                };
                                let full = format!("{}  ·  {}", grant.origin, grant.uuid);
                                let row = egui::vec2(ui.available_width(), 30.0);
                                ui.allocate_ui_with_layout(
                                    row,
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if settings_secondary(ui, action, palette) {
                                            grant.revoke = !grant.revoke;
                                        }
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(label)
                                                    .size(12.5)
                                                    .color(palette.text_muted),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(full);
                                    },
                                );
                            });
                        }
                        if connection.grants.iter().any(|g| g.revoke) {
                            ui.colored_label(palette.warning, t.dbs_connections_hint);
                        }
                    }
                }
            });
        }
    }

    fn general_page(&mut self, ui: &mut egui::Ui, palette: &VaultPalette, t: &Texts) {
        for (label, value) in [
            (t.dbs_vault_name, &mut self.db_name),
            (t.dbs_description, &mut self.db_description),
            (t.dbs_default_username, &mut self.default_username),
        ] {
            ui.push_id(label, |ui| {
                let caption = ui.label(semibold_text(label, 14.5).color(palette.text_primary));
                let (field, _) = input_field(ui, value, false, "", None, palette);
                field.labelled_by(caption.id);
            });
            ui.add_space(4.0);
        }
        card_divider(ui, palette);
        switch(
            ui,
            &mut self.recycle_bin_enabled,
            t.dbs_recycle_bin,
            "",
            palette,
        );
    }

    fn security_page(
        &mut self,
        ui: &mut egui::Ui,
        palette: &VaultPalette,
        t: &Texts,
        db: &Database,
    ) {
        let ready = self.password_ready && !self.has_changes(db);
        ui.add_enabled_ui(ready, |ui| {
            if settings_secondary(ui, t.dbs_change_password, palette) {
                self.password = Some(master_password::PasswordDraft::default());
            }
        });
        if !ready {
            ui.label(RichText::new(t.dbs_save_first).color(palette.text_muted));
        }
        ui.add_space(6.0);
        card_divider(ui, palette);
        ui.add_space(6.0);
        ui.label(semibold_text(t.dbs_format, 14.5).color(palette.text_primary));
        let current = match db.version {
            KdbxVersion::V4_0 { minor } if minor != 0 => format!("KDBX 4.{minor}"),
            _ => t.dbs_kdbx4.to_owned(),
        };
        let formats = [(true, current.as_str()), (false, t.dbs_kdbx3)];
        if let Some(v4) = segmented(ui, self.is_kdbx4, &formats, palette) {
            self.is_kdbx4 = v4;
        }
        ui.add_space(4.0);
        ui.label(semibold_text(t.dbs_cipher, 14.5).color(palette.text_primary));
        if !self.is_kdbx4 {
            // The existing 3.1 conversion always uses AES. Keep the 4.x draft intact.
            ui.label("AES-256-CBC");
            return;
        }
        let ciphers = [
            (CipherAlgorithm::ChaCha20, "ChaCha20 (256-bit)"),
            (CipherAlgorithm::Aes256Cbc, "AES-256-CBC"),
        ];
        if let Some(cipher) = segmented(ui, self.cipher, &ciphers, palette) {
            self.cipher = cipher;
        }
        ui.add_space(4.0);
        card_divider(ui, palette);
        if matches!(db.version, KdbxVersion::V4_0 { .. })
            && !matches!(
                db.kdf,
                KdfConfig::Argon2 {
                    variant: Argon2Variant::Argon2id,
                    ..
                }
            )
        {
            ui.label(RichText::new(t.dbs_tuning_notice).color(palette.warning));
        }
        tuning_row(
            ui,
            t.dbs_argon2_memory,
            &mut self.argon2_mib,
            16..=512,
            palette,
        );
        tuning_row(
            ui,
            t.dbs_argon2_iter,
            &mut self.argon2_iterations,
            1..=32,
            palette,
        );
        tuning_row(
            ui,
            t.dbs_argon2_lanes,
            &mut self.argon2_lanes,
            1..=16,
            palette,
        );
        if settings_secondary(ui, t.dbs_benchmark, palette)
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
    }

    fn apply_to(&self, db: &mut Database) {
        db.meta.database_name.clone_from(&self.db_name);
        db.meta
            .database_description
            .clone_from(&self.db_description);
        db.meta.default_username.clone_from(&self.default_username);
        db.meta.recycle_bin_enabled = self.recycle_bin_enabled;

        // Metadata changes must not convert the file or replace an existing KDF.
        let was_v4 = matches!(db.version, KdbxVersion::V4_0 { .. });
        if self.is_kdbx4 {
            if !was_v4 {
                db.version = KdbxVersion::V4_0 { minor: 0 };
            }
            db.cipher = self.cipher;
            if !was_v4 || self.tuning() != self.initial_tuning {
                db.kdf = KdfConfig::Argon2 {
                    variant: Argon2Variant::Argon2id,
                    memory_bytes: self.argon2_mib * 1024 * 1024,
                    iterations: self.argon2_iterations,
                    parallelism: self.argon2_lanes,
                    version: 0x13,
                    salt: [0u8; 32],
                };
            }
        } else if was_v4 {
            db.version = KdbxVersion::V3_1;
            db.cipher = CipherAlgorithm::Aes256Cbc;
            db.kdf = KdfConfig::AesKdf {
                rounds: 150_000,
                seed: [0u8; 32],
            };
        }
    }
}

fn tuning_row<N: egui::emath::Numeric>(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut N,
    range: std::ops::RangeInclusive<N>,
    palette: &VaultPalette,
) {
    ui.horizontal(|ui| {
        let width = (ui.available_width() * 0.43).clamp(130.0, 202.0);
        let caption = ui.add_sized(
            egui::vec2(width, 32.0),
            egui::Label::new(RichText::new(label).color(palette.text_primary)).wrap(),
        );
        ui.spacing_mut().slider_width = (ui.available_width() - 68.0).max(54.0);
        // Do not clamp an imported value merely by viewing the security page.
        ui.add(egui::Slider::new(value, range).clamping(egui::SliderClamping::Edits))
            .labelled_by(caption.id);
    });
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
        egui::ScrollArea::vertical()
            .max_height((ctx.content_rect().height() - 145.0).max(120.0))
            .show(ui, |ui| shortcuts_content(ui, lang));
    });
    if dismissed {
        *open = false;
    }
}

pub(super) fn shortcuts_content(ui: &mut egui::Ui, lang: Language) {
    let rows = texts(lang).shortcut_rows;
    egui::Grid::new("shortcuts_ref_grid")
        .num_columns(2)
        .max_col_width((ui.available_width() - 164.0).max(160.0))
        .spacing([20.0, 5.0])
        .striped(true)
        .show(ui, |ui| {
            for &(k, desc) in rows {
                let key = crate::i18n::shortcut_label(k);
                ui.label(RichText::new(key).monospace().strong());
                ui.add(egui::Label::new(desc).wrap());
                ui.end_row();
            }
        });
}

/// Severity of an audit finding, as shown in the interface (exports keep the English code).
fn severity_label(code: &'static str, lang: Language) -> &'static str {
    let t = crate::i18n::texts(lang);
    match code {
        "CRITICAL" => t.severity_critical,
        "HIGH" => t.severity_high,
        "MEDIUM" => t.severity_medium,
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
        about_content(ui, palette, t);
    });
    if dismissed {
        *open = false;
    }
}

pub(super) fn about_content(ui: &mut egui::Ui, palette: &VaultPalette, t: &Texts) {
    ui.label(
        RichText::new(format!("RustPass v{}", env!("CARGO_PKG_VERSION")))
            .size(20.0)
            .strong()
            .color(palette.accent),
    );
    ui.add_space(4.0);
    for &line in t.about_details {
        ui.label(line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::template::TEMPLATES;

    #[test]
    fn vault_metadata_preserves_the_format_and_kdf() {
        for version in [KdbxVersion::V4_0 { minor: 1 }, KdbxVersion::V3_1] {
            let mut db = Database::new("Before");
            db.version = version;
            db.cipher = CipherAlgorithm::Aes256Cbc;
            db.kdf = KdfConfig::AesKdf {
                rounds: 310_000,
                seed: [7; 32],
            };
            let original = db.kdf.clone();
            let mut draft = DbSettingsModal::default();
            draft.load_from(&db);
            draft.db_name = "After".to_owned();
            assert_eq!(db.meta.database_name, "Before");
            draft.apply_to(&mut db);
            assert_eq!(db.meta.database_name, "After");
            assert_eq!(db.version, version);
            assert_eq!(db.cipher, CipherAlgorithm::Aes256Cbc);
            assert_eq!(db.kdf, original);
        }
    }

    #[test]
    fn vault_rename_keeps_non_default_argon2_parameters() {
        let mut db = Database::new("Before");
        db.version = KdbxVersion::V4_0 { minor: 1 };
        db.kdf = KdfConfig::Argon2 {
            variant: Argon2Variant::Argon2d,
            memory_bytes: 64 * 1024 * 1024,
            iterations: 37,
            parallelism: 2,
            version: 0x13,
            salt: [9; 32],
        };
        let original = db.kdf.clone();
        let cipher = db.cipher;
        let mut draft = DbSettingsModal::default();
        draft.load_from(&db);
        draft.db_name = "Renamed".to_owned();
        draft.apply_to(&mut db);
        assert_eq!(db.version, KdbxVersion::V4_0 { minor: 1 });
        assert_eq!(db.cipher, cipher);
        assert_eq!(db.kdf, original);
    }

    #[test]
    fn vault_apply_tracks_edits_and_reverts_across_pages() {
        let mut db = Database::new("Demo");
        let mut draft = DbSettingsModal::default();
        draft.load_from(&db);
        assert!(!draft.has_changes(&db));
        draft.db_description.push('x');
        draft.page = VaultPage::Security;
        assert!(draft.has_changes(&db));
        draft.db_description.pop();
        assert!(!draft.has_changes(&db));
        draft.recycle_bin_enabled = !draft.recycle_bin_enabled;
        assert!(draft.has_changes(&db));
        draft.load_from(&db);
        draft.argon2_iterations += 1;
        assert!(draft.has_changes(&db));
        draft.argon2_iterations -= 1;
        assert!(!draft.has_changes(&db));
        draft.is_kdbx4 = false;
        assert!(draft.has_changes(&db));
        draft.apply_to(&mut db);
        draft.load_from(&db);
        assert!(!draft.has_changes(&db));
        draft.is_kdbx4 = true;
        assert!(draft.has_changes(&db));
    }

    #[test]
    fn connection_label_only_hides_the_matching_short_id() {
        let id = "12345678abcdef";
        let old = "Firefox Browser · 12345678";
        assert_eq!(connection_label(old, id), "Firefox Browser");
        assert_eq!(connection_label(old, "87654321abcdef"), old);
        assert_eq!(connection_label("Work · Laptop", id), "Work · Laptop");
        assert_eq!(connection_label("RustPass Firefox", id), "RustPass Firefox");
    }

    #[test]
    fn vault_settings_pages_leave_the_draft_untouched_on_open() {
        let ctx = egui::Context::default();
        crate::ui::fonts::configure_fonts(&ctx);
        let mut db = Database::new("Demo");
        db.version = KdbxVersion::V4_0 { minor: 1 };
        crate::proxy::save_association(
            &mut db,
            "desktop",
            "Desktop Firefox",
            &[1; 32],
            Some(crate::proxy::FIREFOX),
        );
        let mut remembered = Entry::new("Remembered Orbit");
        remembered.uuid = Uuid::parse_str("0a1b2c3d4e5f60718293a4b5c6d7e8f9").unwrap();
        let remembered_id = remembered.uuid.simple().to_string();
        db.root.entries.push(remembered);
        assert!(crate::proxy::set_firefox_grant(
            &mut db,
            "desktop",
            &[1; 32],
            "https://orbit.example",
            &remembered_id,
            true,
        ));
        let original = db.kdf.clone();
        let mut draft = DbSettingsModal::default();
        draft.load_from(&db);
        draft.argon2_iterations = 369;
        for choice in [
            crate::settings::ThemeChoice::RelayDark,
            crate::settings::ThemeChoice::WorkspaceLight,
        ] {
            let palette = crate::ui::themes::apply_theme(&ctx, choice);
            for lang in [Language::English, Language::French] {
                for page in [
                    VaultPage::General,
                    VaultPage::Security,
                    VaultPage::Connections,
                ] {
                    draft.page = page;
                    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                        assert!(!draft.ui(ui.ctx(), &mut db, &palette, texts(lang)));
                    });
                    output.textures_delta.clear();
                    assert!(draft.open);
                    assert_eq!(draft.argon2_iterations, 369);
                    assert_eq!(db.kdf, original);
                }
            }
        }
        draft.load_from(&db);
        assert!(draft.page == VaultPage::General);
    }

    fn server() -> Entry {
        let mut entry = Entry::new("Rack 4");
        entry.set_custom_attribute("SSH host", "10.0.0.9", false);
        entry.set_custom_attribute("RAID password", stringify!(synthetic_test_field), true);
        TEMPLATES[1].layout().store(&mut entry);
        entry
    }

    fn open(entry: &Entry, version: KdbxVersion) -> EntryEditorModal {
        let mut editor = EntryEditorModal::default();
        editor.open_edit(entry, version);
        editor
    }

    fn save(editor: &mut EntryEditorModal) -> Entry {
        let saved = editor.commit(texts(Language::English));
        saved.expect("valid entry").entry
    }

    #[test]
    fn saving_without_a_change_rewrites_nothing() {
        for version in [KdbxVersion::default(), KdbxVersion::V3_1] {
            let mut entry = server();
            assert_eq!(save(&mut open(&entry, version)), entry);
            for damaged in ["{", r#"{"version":9,"sections":[]}"#] {
                let stored = entry.custom_data.get_mut("RustPass.Layout");
                *stored.expect("layout") = damaged.to_string();
                assert_eq!(save(&mut open(&entry, version)), entry);
            }
        }
        // A plain entry gets no layout, and a field that was already empty stays.
        let mut plain = Entry::new("Mail");
        plain.set_custom_attribute("Flag", "", false);
        assert_eq!(save(&mut open(&plain, KdbxVersion::default())), plain);
    }

    #[test]
    fn the_one_time_code_secret_and_its_qr_code_stay_hidden_until_asked() {
        let sample = data_encoding::BASE32_NOPAD.encode(&[0_u8; 10]);
        let mut entry = Entry::new("Mail");
        entry.otp = Some(ProtectedString::new(format!(
            "otpauth://totp/Mail?secret={sample}"
        )));
        let mut editor = open(&entry, KdbxVersion::default());
        editor.active_tab = EditorTab::Totp;
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::apply_theme(&ctx, crate::settings::ThemeChoice::RelayDark);
        let (palette, options) = (palette, PasswordGeneratorOptions::default());
        let shown = |editor: &mut EntryEditorModal| {
            let mut texts = Vec::new();
            for _ in 0..3 {
                let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                    editor.ui(ui.ctx(), &palette, texts_en(), &options);
                });
                output.textures_delta.clear();
                texts = output
                    .shapes
                    .iter()
                    .map(|s| format!("{:?}", s.shape))
                    .collect();
            }
            (
                texts.concat().contains(sample.as_str()),
                editor.qr_cache.is_some(),
            )
        };
        assert_eq!(shown(&mut editor), (false, false));
        editor.show_otp = true;
        assert_eq!(shown(&mut editor), (true, true));
        editor.show_otp = false;
        assert_eq!(shown(&mut editor), (false, false));
        editor.show_otp = true;
        editor.open_edit(&entry, KdbxVersion::default());
        assert!(!editor.show_otp, "hidden again for the next entry");
    }

    #[test]
    fn relay_tabs_preserve_a_draft_in_every_language() {
        let mut entry = server();
        entry.history.push(Entry::new("Earlier"));
        entry.notes = "## Maintenance\n- [x] Test **backup**".into();
        let ctx = egui::Context::default();
        let options = PasswordGeneratorOptions::default();
        for &lang in Language::ALL {
            let mut editor = open(&entry, KdbxVersion::default());
            let fields_before = editor.draft.custom_attributes.len();
            for theme in [
                crate::settings::ThemeChoice::RelayDark,
                crate::settings::ThemeChoice::WorkspaceLight,
            ] {
                let palette = crate::ui::themes::apply_theme(&ctx, theme);
                for page in [
                    EditorTab::General,
                    EditorTab::Totp,
                    EditorTab::Attributes,
                    EditorTab::Attachments,
                    EditorTab::AutoType,
                    EditorTab::History,
                ] {
                    editor.active_tab = page;
                    for width in [820., 1240.] {
                        let raw = egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(width, 760.),
                            )),
                            ..Default::default()
                        };
                        let mut output = ctx.run_ui(raw, |ui| {
                            editor.ui(ui.ctx(), &palette, texts(lang), &options);
                        });
                        output.textures_delta.clear();
                    }
                }
            }
            assert_eq!(editor.draft.notes, entry.notes);
            assert_eq!(
                editor.draft.auto_type.default_sequence,
                entry.auto_type.default_sequence
            );
            assert_eq!(editor.draft.custom_attributes.len(), fields_before);
        }
    }

    #[test]
    fn adding_fields_targets_only_the_chosen_section() {
        let t = texts_en();
        let mut editor = open(&Entry::new("Server"), KdbxVersion::default());
        for _ in 0..2 {
            editor.change_layout(Change::AddSection, t);
        }
        for index in [1, 1, 0] {
            editor.change_layout(Change::AddField(Some(index), LineKind::Secret), t);
        }
        assert_eq!(editor.layout.outside(&editor.draft).count(), 0);
        assert_eq!(editor.layout.sections[1].fields.len(), 2);
        assert_eq!(editor.layout.sections[0].fields.len(), 1);
        let key = editor.layout.sections[1].fields[0].key.clone();
        editor.change_layout(Change::MoveFieldTo(key.clone(), None), t);
        assert_eq!(
            editor.layout.outside(&editor.draft).next().unwrap().key,
            key
        );
        editor.draft.set_custom_attribute(&key, "sample", true);
        let saved = save(&mut editor);
        assert_eq!(saved.get_attribute(&key), Some("sample"));
        assert_eq!(Layout::of(&saved).unwrap().sections[1].fields.len(), 1);
    }

    #[test]
    fn naming_all_fields_leaves_one_card_and_removing_an_empty_section_keeps_it() {
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::apply_theme(&ctx, crate::settings::ThemeChoice::RelayDark);
        let mut entry = Entry::new("Server");
        entry.set_custom_attribute("Model", "R760", false);
        let mut editor = open(&entry, KdbxVersion::default());
        let cards = |editor: &mut EntryEditorModal| {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_width(700.);
                editor.ui_sections(ui, &palette, texts_en());
            });
            output.textures_delta.clear();
            output.shapes.iter().filter(|s| matches!(&s.shape, egui::Shape::Rect(r) if r.fill == palette.bg_surface && r.stroke.color == palette.border)).count()
        };
        assert_eq!(cards(&mut editor), 1);
        editor.pending_section = Some("Hardware".into());
        editor.finish_section_name();
        assert_eq!(cards(&mut editor), 1);
        editor.change_layout(Change::AddSection, texts_en());
        assert_eq!(cards(&mut editor), 2);
        editor.change_layout(Change::FinishRename, texts_en());
        editor.change_layout(Change::RemoveSection(1), texts_en());
        assert_eq!(cards(&mut editor), 1);
        assert_eq!(editor.draft.custom_attributes, entry.custom_attributes);
    }

    fn texts_en() -> &'static Texts {
        texts(Language::English)
    }

    #[test]
    fn naming_unassigned_fields_preserves_values_and_other_metadata() {
        let mut entry = Entry::new("ESXi-Node-01");
        entry.set_custom_attribute("Model", "R760", false);
        entry.set_custom_attribute("Recovery", "one\ntwo", true);
        entry.add_additional_url("https://example.org");
        entry
            .custom_data
            .insert("OtherApp.Test".into(), "opaque".into());
        let mut editor = open(&entry, KdbxVersion::default());
        editor.pending_section = Some("  Įranga  ".into());
        assert!(editor.has_unsaved_draft());
        let updated = save(&mut editor);
        let layout = Layout::of(&updated).unwrap();
        assert_eq!(layout.sections.len(), 1);
        assert_eq!(layout.sections[0].title, "Įranga");
        assert_eq!(layout.sections[0].fields.len(), 2);
        assert_eq!(layout.sections[0].fields[1].kind, LineKind::SecretMultiline);
        assert_eq!(updated.custom_attributes, entry.custom_attributes);
        assert_eq!(updated.custom_data["OtherApp.Test"], "opaque");
        assert!(!updated.custom_data["RustPass.Layout"].contains("R760"));
        let mut editor = open(&updated, KdbxVersion::default());
        editor.change_layout(Change::RemoveSection(0), texts_en());
        assert_eq!(save(&mut editor), entry);
    }

    #[test]
    fn naming_never_overwrites_unsupported_layouts() {
        let mut entry = Entry::new("Server");
        entry.set_custom_attribute("Rack", "12", false);
        for version in [KdbxVersion::V3_1, KdbxVersion::default()] {
            if version != KdbxVersion::V3_1 {
                entry
                    .custom_data
                    .insert("RustPass.Layout".into(), r#"{"version":99}"#.into());
            }
            let mut editor = open(&entry, version);
            editor.pending_section = Some("Test".into());
            assert_eq!(save(&mut editor), entry);
        }
    }

    #[test]
    fn removing_a_section_keeps_the_values_it_held() {
        let t = texts(Language::English);
        let mut editor = open(&server(), KdbxVersion::default());
        for _ in 0..editor.layout.sections.len() {
            editor.change_layout(Change::RemoveSection(0), t);
        }
        let entry = save(&mut editor);
        assert_eq!(entry.get_attribute("SSH host"), Some("10.0.0.9"));
        assert_eq!(
            entry.get_attribute("RAID password"),
            Some(stringify!(synthetic_test_field))
        );
        assert_eq!(entry.custom_attributes.len(), 2, "empty fields are gone");
        assert!(Layout::of(&entry).expect("readable").sections.is_empty());
    }

    #[test]
    fn a_field_put_back_in_a_section_keeps_its_secrecy_and_lines() {
        let t = texts(Language::English);
        let mut entry = Entry::new("Key");
        entry.set_custom_attribute("PEM", "line one\nline two", true);
        let mut editor = open(&entry, KdbxVersion::default());
        editor.change_layout(Change::AddSection, t);
        editor.change_layout(Change::FinishRename, t);
        editor.change_layout(Change::MoveFieldTo("PEM".into(), Some(0)), t);
        editor.change_layout(Change::AddField(Some(0), LineKind::Secret), t);
        let entry = save(&mut editor);
        let layout = Layout::of(&entry).expect("readable");
        let kinds: Vec<_> = layout.fields().map(|f| f.kind).collect();
        assert_eq!(kinds, [LineKind::SecretMultiline, LineKind::Secret]);
        assert_eq!(entry.custom_attributes.len(), 1, "the new field is empty");

        // The empty field is offered again, masked, the next time.
        let editor = open(&entry, KdbxVersion::default());
        let mut attributes = editor.draft.custom_attributes.iter();
        assert!(attributes.any(|a| a.key == "New field" && a.protected));
    }
}
