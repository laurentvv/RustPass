//! Main `RustPassApp` desktop application state and 3-pane `egui`/`eframe` layout.

mod autotype_picker;
mod browser;
mod entry_move;
mod header;
mod links;
#[cfg(all(target_os = "macos", feature = "macos-protected-capture"))]
mod macos_capture;
mod master_password;
mod os_lock;
mod privacy;
mod projects;
mod sync_conflict;
mod vault_view;
mod welcome;

use crate::autotype::{compile_autotype_sequence, execute_autotype};
use crate::biometric::{
    BiometricError, BiometricVerifier, QUICK_UNLOCK_TTL, QuickUnlockPolicy, SealedQuickUnlock,
    SystemBiometricVerifier,
};
use crate::cli::GuiCliArgs;
use crate::crypto::kdf::MasterCredentials;
use crate::health::analyze_database;
use crate::i18n::{Language, fill, shortcut_label, texts};
use crate::io::{ExportFormat, export_database};
use crate::kdbx::{DiskChange, DiskFingerprint};
use crate::model::{Attachment, Database, Entry, Group, MergeReport, ProtectedString};
use crate::search::SearchContext;
use crate::settings::{AppSettings, ThemeChoice};
use crate::template::{CustomTemplate, TEMPLATES, Template};
use crate::totp::TotpConfig;
use crate::ui::appearance::{Page as PreferencesPage, Preferences, show_preferences};
use crate::ui::fonts::configure_fonts;
use crate::ui::modals::{
    DbSettingsModal, EntryEditorModal, GeneratorModal, SavedEntryPayload, SecurityAuditModal,
    show_about_window, show_shortcuts_window,
};
use crate::ui::palette::{CommandPaletteState, PaletteAction};
use crate::ui::template_picker::{PickerAction, TemplatePicker};
use crate::ui::themes::{VaultPalette, apply_appearance};
use crate::ui::widgets::{dialog_buttons, modal_dialog, primary_button, secondary_button};
use eframe::egui::{self, Key, KeyboardShortcut, Modifiers, TextureHandle};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Keep egui's text copies out of the unguarded platform clipboard backend.
#[derive(Default)]
struct ClipboardOutput {
    pending: Vec<Zeroizing<String>>,
}

impl egui::Plugin for ClipboardOutput {
    fn debug_name(&self) -> &'static str {
        "RustPass clipboard"
    }

    fn output_hook(&mut self, ctx: &egui::Context, output: &mut egui::FullOutput) {
        // This hook also sees copies generated at the end of a pass (e.g. labels).
        output.platform_output.commands.retain_mut(|command| {
            match command {
                egui::OutputCommand::CopyText(text) => {
                    self.pending.push(Zeroizing::new(std::mem::take(text)));
                    false
                }
                egui::OutputCommand::TextSelectionSettled(text) => {
                    // Selecting a revealed secret must not publish it to PRIMARY.
                    text.zeroize();
                    false
                }
                _ => true,
            }
        });
        if !self.pending.is_empty() {
            ctx.request_repaint();
        }
    }
}

/// Sidebar selection mode inside an unlocked vault tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidebarFilter {
    AllEntries,
    Group(Uuid),
    /// Entries of every group carrying exactly this tag.
    Tag(String),
    NotesOnly,
    TotpOnly,
    WeakOrReused,
    ExpiredOnly,
}

/// Sort column in the center entry list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Title,
    Username,
    Url,
    Strength,
    Modified,
}

/// State of a single open (or locked) vault tab.
pub struct VaultSession {
    pub path: Option<PathBuf>,
    pub credentials: MasterCredentials,
    pub db: Option<Database>,
    pub dirty: bool,
    drag: Option<entry_move::Drag>,
    undo_move: Option<entry_move::Move>,
    select_after_drop: Option<Uuid>,
    pub unlock_pw_buf: String,
    pub unlock_error: Option<String>,
    pub sidebar_filter: SidebarFilter,
    /// UI-only set of collapsed group UUIDs (never mutates the KDBX model or marks dirty).
    pub collapsed_groups: HashSet<Uuid>,
    /// UI-only: whether the sidebar lists the individual tags.
    pub tags_expanded: bool,
    /// UI-only toggle to collapse the left group tree sidebar for wider entry/inspector view.
    pub sidebar_collapsed: bool,
    /// Tells the tabs apart, whatever their order and whether they are locked.
    id: Uuid,
    pub selected_entry: Option<Uuid>,
    /// Filter and search text the selection was last checked against.
    synced_view: Option<(SidebarFilter, String)>,
    /// The selection was dropped by a search without any match: the next match takes it.
    selection_lost: bool,
    pub search_query: String,
    pub sort_col: SortColumn,
    pub sort_asc: bool,
    pub reveal_inspector_pw: bool,
    /// Protected attributes whose visibility differs from the default masking preference.
    pub toggled_attrs: HashSet<String>,
    pub show_inspector_qr: bool,
    /// When `true`, renders entry `Notes` as safe read-only Markdown in the inspector.
    pub notes_markdown_preview: bool,
    pub inspector_qr_cache: Option<(String, TextureHandle)>,
    pub new_group_prompt: Option<String>,
    /// UI-only: links being followed or chosen.
    links: links::LinkState,
    /// `true` while the database is owned by a background save thread (db taken out).
    pub saving: bool,
    /// Lock as soon as the running background save succeeds.
    lock_after_save: bool,
    /// Last known on-disk fingerprint of `path` (mtime, size, SHA-256).
    pub(crate) disk_fingerprint: Option<DiskFingerprint>,
    /// `true` when `path` was modified externally on disk since it was opened or last saved.
    pub(crate) external_change_detected: bool,
    /// Session-scoped encrypted composite key for biometric quick unlock (RAM only).
    pub(crate) sealed_quick_unlock: Option<SealedQuickUnlock>,
    /// Cached reused-password search context, invalidated whenever `db` mutates or locks.
    search_ctx: Option<SearchContext>,
}

impl VaultSession {
    fn from_unlocked(path: Option<PathBuf>, credentials: MasterCredentials, db: Database) -> Self {
        Self::from_unlocked_with_fingerprint(path, credentials, db, None)
    }

    pub(crate) fn from_unlocked_with_fingerprint(
        path: Option<PathBuf>,
        credentials: MasterCredentials,
        db: Database,
        disk_fingerprint: Option<DiskFingerprint>,
    ) -> Self {
        let first_entry = db.all_entries(false).first().map(|(_, e)| e.uuid);
        let mut collapsed_groups = HashSet::new();
        collect_initial_collapsed(&db.root, &mut collapsed_groups);
        Self {
            path,
            credentials,
            db: Some(db),
            dirty: false,
            unlock_pw_buf: String::new(),
            unlock_error: None,
            sidebar_filter: SidebarFilter::AllEntries,
            drag: None,
            undo_move: None,
            select_after_drop: None,
            collapsed_groups,
            tags_expanded: false,
            sidebar_collapsed: false,
            id: Uuid::new_v4(),
            selected_entry: first_entry,
            synced_view: None,
            selection_lost: false,
            search_query: String::new(),
            sort_col: SortColumn::Title,
            sort_asc: true,
            reveal_inspector_pw: false,
            toggled_attrs: HashSet::new(),
            show_inspector_qr: false,
            notes_markdown_preview: true,
            inspector_qr_cache: None,
            new_group_prompt: None,
            links: links::LinkState::default(),
            saving: false,
            lock_after_save: false,
            disk_fingerprint,
            external_change_detected: false,
            sealed_quick_unlock: None,
            search_ctx: None,
        }
    }

    pub(crate) fn mark_dirty(&mut self) {
        self.drag = None;
        self.undo_move = None;
        self.select_after_drop = None;
        self.dirty = true;
        self.search_ctx = None;
    }

    pub(crate) fn invalidate_search_cache(&mut self) {
        self.search_ctx = None;
    }

    fn tab_title(&self) -> String {
        let base = if let Some(ref db) = self.db {
            if !db.meta.database_name.is_empty() {
                db.meta.database_name.clone()
            } else {
                db.root.name.clone()
            }
        } else if let Some(ref p) = self.path {
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Locked Vault")
                .to_string()
        } else {
            "Vault".to_string()
        };
        let lock_prefix = if self.db.is_none() { "[Locked] " } else { "" };
        let dirty_suffix = if self.dirty { " *" } else { "" };
        format!("{lock_prefix}{base}{dirty_suffix}")
    }

    fn lock(&mut self) {
        self.lock_with_quick_unlock(None);
    }

    fn lock_with_quick_unlock(&mut self, policy: Option<QuickUnlockPolicy>) {
        self.sealed_quick_unlock = if let Some(policy) = policy
            && let (Some(path), Some(db)) = (self.path.as_ref(), self.db.as_ref())
            && let Ok(key) = self.credentials.composite_key()
        {
            SealedQuickUnlock::seal_with_policy(
                path.clone(),
                db.root.uuid,
                &key,
                QUICK_UNLOCK_TTL,
                policy,
            )
            .ok()
        } else {
            None
        };
        self.drag = None;
        self.undo_move = None;
        self.select_after_drop = None;
        self.db = None;
        // Drop every secret credential component (password, keyfile bytes, session key)
        // while keeping only the keyfile path so manual unlock stays convenient.
        let remembered_keyfile = self.credentials.keyfile_path.clone();
        self.credentials = MasterCredentials::default().with_keyfile_path(remembered_keyfile);
        self.reveal_inspector_pw = false;
        self.toggled_attrs.clear();
        self.show_inspector_qr = false;
        self.inspector_qr_cache = None;
        self.external_change_detected = false;
        self.search_ctx = None;
        self.unlock_pw_buf.zeroize();
    }

    /// Selects an entry and re-masks everything that was revealed for the previous one.
    fn select_entry(&mut self, id: Option<Uuid>, reveal_by_default: bool) {
        if self.selected_entry == id {
            return;
        }
        self.selected_entry = id;
        self.reveal_inspector_pw = reveal_by_default;
        self.toggled_attrs.clear();
        self.show_inspector_qr = false;
        self.inspector_qr_cache = None;
    }
}

/// Welcome screen mode when opening or creating a `.kdbx` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum WelcomeMode {
    #[default]
    UnlockExisting,
    CreateNew,
}

/// Probe outside the UI thread so a missing service cannot delay a lock.
/// Recheck while locked: a built-in reader may return when the lid opens.
#[derive(Default)]
struct BiometricProbe {
    available: bool,
    last: Option<Instant>,
    worker: Option<std::thread::JoinHandle<bool>>,
}

impl BiometricProbe {
    fn refresh(
        &mut self,
        ctx: &egui::Context,
        verifier: &std::sync::Arc<dyn BiometricVerifier>,
        locked: bool,
    ) {
        if self.worker.as_ref().is_some_and(|w| w.is_finished())
            && let Some(worker) = self.worker.take()
        {
            self.available = worker.join().unwrap_or(false);
        }
        let interval = Duration::from_secs(if locked { 4 } else { 60 });
        if self.worker.is_none() && self.last.is_none_or(|at| at.elapsed() >= interval) {
            self.last = Some(Instant::now());
            let verifier = verifier.clone();
            self.worker = std::thread::Builder::new()
                .name("biometric-probe".into())
                .spawn(move || verifier.is_available())
                .ok();
        }
        ctx.request_repaint_after(if self.worker.is_some() {
            Duration::from_millis(150)
        } else {
            interval
        });
    }

    fn policy(
        &self,
        settings: &AppSettings,
        verifier: &dyn BiometricVerifier,
    ) -> Option<QuickUnlockPolicy> {
        if !settings.quick_unlock_enabled || !self.can_seal(verifier) {
            return None;
        }
        Some(
            if cfg!(target_os = "macos") && settings.allow_mac_password {
                QuickUnlockPolicy::MacUserPresence
            } else {
                QuickUnlockPolicy::Standard
            },
        )
    }

    fn can_seal(&self, verifier: &dyn BiometricVerifier) -> bool {
        if cfg!(all(any(windows, target_os = "linux"), not(test))) {
            self.available
        } else {
            verifier.can_seal()
        }
    }
}

type VaultOpenResult<E = String> = Result<(Database, MasterCredentials, DiskFingerprint), E>;
type VaultCreateResult = (
    Database,
    Result<(MasterCredentials, DiskFingerprint), String>,
);
type MergeSaveResult = (Database, Result<(MergeReport, DiskFingerprint), String>);

/// Wraps a create-new worker into the unified welcome handle shape, forwarding only the
/// credentials and fingerprint on success.
fn async_welcome_handle(
    handle: std::thread::JoinHandle<VaultCreateResult>,
) -> std::thread::JoinHandle<VaultOpenResult> {
    std::thread::spawn(move || match handle.join() {
        Ok((db, Ok((creds, fp)))) => Ok((db, creds, fp)),
        Ok((_, Err(e))) => Err(e),
        Err(_) => Err("Background create worker crashed".to_string()),
    })
}

/// Runs `save` so that even a panic gives the vault, and its unsaved edits, back to the caller.
fn run_save<T>(
    db: &mut Database,
    save: impl FnOnce(&mut Database) -> crate::error::Result<T>,
) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| save(db)))
        .map_err(|_| "internal error".to_string())?
        .map_err(|e| e.to_string())
}

/// Vault crypto operations running on a worker thread (Argon2 blocks for 0.5-2 s at
/// production parameters; running it on the UI thread froze every frame including the
/// TOTP countdown and the clipboard-clear timer). Results are polled each frame.
enum BackgroundVaultOp {
    /// Welcome-screen open or create; result completes as a new session.
    Welcome {
        path: PathBuf,
        handle: std::thread::JoinHandle<VaultOpenResult>,
    },
    /// Locked-tab unlock for the tab at `tab`.
    UnlockTab {
        tab: usize,
        handle: std::thread::JoinHandle<VaultOpenResult>,
    },
    /// Locked-tab biometric quick unlock for the tab at `tab`.
    QuickUnlockTab {
        tab: usize,
        token_id: uuid::Uuid,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: std::thread::JoinHandle<VaultOpenResult<BiometricError>>,
    },
    /// Owned database taken out of the session while the thread encrypts it.
    Save {
        password_change: bool,
        tab: usize,
        dest: PathBuf,
        handle: std::thread::JoinHandle<(Database, Result<DiskFingerprint, String>)>,
    },
    /// Open of the merge source; the merge itself runs on the UI thread (cheap model work).
    MergeFrom {
        src_path: PathBuf,
        handle: std::thread::JoinHandle<Result<Database, String>>,
    },
    /// Conflict resolution: open disk vault, merge into in-memory vault, and save atomically.
    MergeAndSave {
        tab: usize,
        dest: PathBuf,
        handle: std::thread::JoinHandle<MergeSaveResult>,
    },
    /// Conflict resolution / sync refresh: reload the `.kdbx` file from disk.
    ReloadFromDisk {
        tab: usize,
        path: PathBuf,
        handle: std::thread::JoinHandle<Result<(Database, DiskFingerprint), String>>,
    },
}

/// A vault mutation requested from a panel closure, applied once borrows release.
enum VaultDbAction {
    /// Restore one entry from the Recycle Bin to the vault root.
    RestoreEntry(uuid::Uuid),
    /// Move one entry to the Recycle Bin.
    TrashEntry(uuid::Uuid),
    /// Permanently destroy one entry.
    DeleteEntryPermanent(uuid::Uuid),
    /// Restore every Recycle Bin entry to the vault root.
    RestoreAllTrash,
    /// Permanently destroy the whole Recycle Bin content.
    EmptyTrash,
    /// Rename a group.
    RenameGroup(uuid::Uuid, String),
    /// Remove a group and its whole subtree.
    DeleteGroup(uuid::Uuid),
}

/// A close/new/quit request that may be awaiting the unsaved-changes confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingClose {
    /// Close the tab at this index.
    Tab(usize),
    /// New vault: closes every session (Ctrl+N / Database -> New).
    NewVault,
    /// Quit the application (Ctrl+Q / Database -> Quit).
    Quit,
}

/// Why an automatic lock of every open vault was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockReason {
    Idle,
    SessionLocked,
    SystemSuspend,
}

/// Timed clipboard wipe tracker.
struct PendingClipboardClear {
    copied_secret: ProtectedString,
    deadline: Instant,
}

/// Root `eframe::App` state for `RustPass`.
pub struct RustPassApp {
    settings: AppSettings,
    palette: VaultPalette,
    sessions: Vec<VaultSession>,
    active_tab: usize,
    welcome_mode: WelcomeMode,
    welcome_db_path: String,
    welcome_keyfile_path: String,
    welcome_vault_name: String,
    welcome_pw: String,
    welcome_pw_confirm: String,
    welcome_show_pw: bool,
    welcome_error: Option<String>,
    focus_search_next: bool,
    status_message: String,
    last_interaction: Instant,
    /// When Auto-Type last ended, to ignore the keys that started it.
    last_autotype: Option<Instant>,
    clipboard_guard: Option<PendingClipboardClear>,
    cmd_palette: CommandPaletteState,
    entry_editor: EntryEditorModal,
    /// Tab the open entry editor belongs to.
    editor_session: Option<Uuid>,
    template_picker: TemplatePicker,
    project_view: Option<projects::ProjectView>,
    /// Local approvals of project variables; `None` in tests, which must not read the real ones.
    profile_store: Option<PathBuf>,
    generator_modal: GeneratorModal,
    audit_modal: SecurityAuditModal,
    /// Tab the security report was made from.
    audit_session: Option<Uuid>,
    db_settings_modal: DbSettingsModal,
    /// Tab whose settings are being edited.
    settings_session: Option<Uuid>,
    show_shortcuts: bool,
    show_about: bool,
    show_appearance: bool,
    privacy: privacy::Privacy,
    preferences: Preferences,
    pending_close: Option<PendingClose>,
    pending_export: Option<(ExportFormat, &'static str)>,
    pending_conflict: Option<sync_conflict::PendingSyncConflict>,
    close_viewport_requested: bool,
    follow_system_last_poll: Instant,
    sync_last_poll: Instant,
    os_lock_watcher: Option<os_lock::OsLockWatcher>,
    biometric: std::sync::Arc<dyn BiometricVerifier>,
    biometric_probe: BiometricProbe,
    browser: browser::BrowserServerState,
    global_autotype: autotype_picker::GlobalAutoTypeState,
    group_rename_buf: String,
    pending_group_rename: Option<uuid::Uuid>,
    pending_group_delete: Option<uuid::Uuid>,
    pending_empty_trash: bool,
    /// Entry whose permanent deletion waits for a confirmation.
    pending_entry_delete: Option<Uuid>,
    /// Project variables that rely on what is about to be deleted.
    delete_usages: Vec<crate::reference::profile::Usage>,
    bg_op: Option<BackgroundVaultOp>,
}

impl RustPassApp {
    /// Initializes `RustPassApp`, loading fonts, theme, user settings, and optional CLI startup vault.
    pub fn new(cc: &eframe::CreationContext<'_>, cli_args: GuiCliArgs) -> Self {
        #[cfg(all(target_os = "macos", feature = "macos-protected-capture"))]
        macos_capture::install(cc);
        configure_fonts(&cc.egui_ctx);
        let mut settings = AppSettings::load_for(cli_args.config.clone());
        if settings.follow_system_language {
            settings.language = Language::system_default();
        }
        if let Some(ref raw_theme) = cli_args.theme
            && let Some(parsed) = ThemeChoice::from_cli_str(raw_theme)
        {
            settings.theme = parsed;
        }
        let palette = apply_appearance(
            &cc.egui_ctx,
            settings.theme,
            settings.density,
            settings.font_scale_pct,
        );

        let gen_modal = GeneratorModal::new(
            settings.password_generator.clone(),
            settings.diceware_generator.clone(),
        );

        let wake_ctx = cc.egui_ctx.clone();
        let os_lock_watcher = os_lock::OsLockWatcher::start(move || wake_ctx.request_repaint());

        let mut app = Self {
            settings,
            palette,
            sessions: Vec::new(),
            active_tab: 0,
            welcome_mode: WelcomeMode::UnlockExisting,
            welcome_db_path: String::new(),
            welcome_keyfile_path: String::new(),
            welcome_vault_name: "Personal Vault".to_string(),
            welcome_pw: String::new(),
            welcome_pw_confirm: String::new(),
            welcome_show_pw: false,
            welcome_error: None,
            focus_search_next: false,
            status_message: String::new(),
            last_interaction: Instant::now(),
            last_autotype: None,
            clipboard_guard: None,
            cmd_palette: CommandPaletteState::default(),
            entry_editor: EntryEditorModal::default(),
            editor_session: None,
            template_picker: TemplatePicker::default(),
            project_view: None,
            profile_store: crate::reference::profile::ProfileStore::default_path(),
            generator_modal: gen_modal,
            audit_modal: SecurityAuditModal::default(),
            audit_session: None,
            db_settings_modal: DbSettingsModal::default(),
            settings_session: None,
            show_shortcuts: false,
            show_about: false,
            show_appearance: false,
            privacy: privacy::Privacy::default(),
            preferences: Preferences::default(),
            pending_close: None,
            pending_export: None,
            pending_conflict: None,
            close_viewport_requested: false,
            follow_system_last_poll: Instant::now(),
            sync_last_poll: Instant::now(),
            os_lock_watcher,
            biometric: std::sync::Arc::new(SystemBiometricVerifier),
            biometric_probe: BiometricProbe::default(),
            browser: browser::BrowserServerState::default(),
            global_autotype: autotype_picker::GlobalAutoTypeState::default(),
            group_rename_buf: String::new(),
            pending_group_rename: None,
            pending_group_delete: None,
            pending_empty_trash: false,
            pending_entry_delete: None,
            delete_usages: Vec::new(),
            bg_op: None,
        };

        if let Some(kf) = cli_args.keyfile {
            app.welcome_keyfile_path = kf.display().to_string();
        }
        if let Some(db_path) = cli_args.database {
            app.welcome_db_path = db_path.display().to_string();
            if cli_args.pw_stdin {
                let mut line = String::new();
                if std::io::stdin().read_line(&mut line).is_ok() {
                    let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                    line.zeroize();
                    let kf_opt = if app.welcome_keyfile_path.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(app.welcome_keyfile_path.trim()))
                    };
                    if let Ok(creds) = MasterCredentials::new(Some(trimmed), kf_opt.as_deref())
                        && let Ok((db, fp)) = Database::open_with_fingerprint(&db_path, &creds)
                    {
                        app.settings.record_recent(db_path.clone());
                        app.sessions
                            .push(VaultSession::from_unlocked_with_fingerprint(
                                Some(db_path),
                                creds,
                                db,
                                Some(fp),
                            ));
                    }
                }
            }
        }

        if let Some(lang) = cli_args.lang.as_deref().and_then(Language::parse) {
            app.settings.language = lang;
        }

        if cli_args.showcase {
            app.open_showcase_demo_vault();
        }

        if let Some(ref m) = cli_args.open_modal {
            match m.to_lowercase().as_str() {
                "generator" => app.generator_modal.open = true,
                "audit" => app.trigger_action(PaletteAction::OpenSecurityAudit),
                "templates" => app.trigger_action(PaletteAction::AddEntry),
                "editor" => app.start_new_entry(Template::BuiltIn(&TEMPLATES[0]).duplicate("")),
                "shortcuts" => app.show_shortcuts = true,
                "settings" => app.trigger_action(PaletteAction::OpenDbSettings),
                "appearance" => {
                    app.preferences.page = PreferencesPage::Appearance;
                    app.trigger_action(PaletteAction::OpenAppearance);
                }
                "preferences" => app.trigger_action(PaletteAction::OpenAppearance),
                "palette" => app.cmd_palette.show(),
                _ => {}
            }
        }

        app
    }

    /// Initializes `RustPassApp` for testing without an `eframe::CreationContext`.
    #[cfg(test)]
    pub fn new_for_test(ctx: &egui::Context, cli_args: GuiCliArgs) -> Self {
        #[cfg(all(target_os = "macos", feature = "macos-protected-capture"))]
        macos_capture::install_test(ctx);
        configure_fonts(ctx);
        let mut settings = AppSettings {
            in_memory: true,
            ..AppSettings::default()
        };
        if let Some(ref raw_theme) = cli_args.theme
            && let Some(parsed) = ThemeChoice::from_cli_str(raw_theme)
        {
            settings.theme = parsed;
        }
        let palette = apply_appearance(
            ctx,
            settings.theme,
            settings.density,
            settings.font_scale_pct,
        );

        let gen_modal = GeneratorModal::new(
            settings.password_generator.clone(),
            settings.diceware_generator.clone(),
        );

        let mut app = Self {
            settings,
            palette,
            sessions: Vec::new(),
            active_tab: 0,
            welcome_mode: WelcomeMode::UnlockExisting,
            welcome_db_path: String::new(),
            welcome_keyfile_path: String::new(),
            welcome_vault_name: "Personal Vault".to_string(),
            welcome_pw: String::new(),
            welcome_pw_confirm: String::new(),
            welcome_show_pw: false,
            welcome_error: None,
            focus_search_next: false,
            status_message: String::new(),
            last_interaction: Instant::now(),
            last_autotype: None,
            clipboard_guard: None,
            cmd_palette: CommandPaletteState::default(),
            entry_editor: EntryEditorModal::default(),
            editor_session: None,
            template_picker: TemplatePicker::default(),
            project_view: None,
            profile_store: None,
            generator_modal: gen_modal,
            audit_modal: SecurityAuditModal::default(),
            audit_session: None,
            db_settings_modal: DbSettingsModal::default(),
            settings_session: None,
            show_shortcuts: false,
            show_about: false,
            show_appearance: false,
            privacy: privacy::Privacy::default(),
            preferences: Preferences::default(),
            pending_close: None,
            pending_export: None,
            pending_conflict: None,
            close_viewport_requested: false,
            follow_system_last_poll: Instant::now(),
            sync_last_poll: Instant::now(),
            os_lock_watcher: None,
            biometric: std::sync::Arc::new(SystemBiometricVerifier),
            biometric_probe: BiometricProbe::default(),
            browser: browser::BrowserServerState::default(),
            global_autotype: autotype_picker::GlobalAutoTypeState::default(),
            group_rename_buf: String::new(),
            pending_group_rename: None,
            pending_group_delete: None,
            pending_empty_trash: false,
            pending_entry_delete: None,
            delete_usages: Vec::new(),
            bg_op: None,
        };

        if let Some(kf) = cli_args.keyfile {
            app.welcome_keyfile_path = kf.display().to_string();
        }
        if let Some(db_path) = cli_args.database {
            app.welcome_db_path = db_path.display().to_string();
        }
        if let Some(lang) = cli_args.lang.as_deref().and_then(Language::parse) {
            app.settings.language = lang;
        }

        if cli_args.showcase {
            app.open_showcase_demo_vault();
        }
        if let Some(ref m) = cli_args.open_modal {
            match m.to_lowercase().as_str() {
                "generator" => app.generator_modal.open = true,
                "audit" => app.trigger_action(PaletteAction::OpenSecurityAudit),
                "templates" => app.trigger_action(PaletteAction::AddEntry),
                "editor" => app.start_new_entry(Template::BuiltIn(&TEMPLATES[0]).duplicate("")),
                "shortcuts" => app.show_shortcuts = true,
                "settings" => app.trigger_action(PaletteAction::OpenDbSettings),
                "appearance" => {
                    app.preferences.page = PreferencesPage::Appearance;
                    app.trigger_action(PaletteAction::OpenAppearance);
                }
                "preferences" => app.trigger_action(PaletteAction::OpenAppearance),
                "palette" => app.cmd_palette.show(),
                _ => {}
            }
        }
        app
    }

    fn active_session(&self) -> Option<&VaultSession> {
        self.sessions.get(self.active_tab)
    }

    #[cfg(test)]
    pub(crate) fn set_biometric_verifier_for_test(
        &mut self,
        verifier: std::sync::Arc<dyn BiometricVerifier>,
    ) {
        self.biometric = verifier;
    }

    #[cfg(test)]
    pub(crate) fn bg_op_active_for_test(&self) -> bool {
        self.bg_op.is_some()
    }

    #[cfg(test)]
    pub(crate) fn poll_background_op_for_test(&mut self, ctx: &egui::Context) {
        self.poll_background_op(ctx);
    }

    #[cfg(test)]
    pub(crate) fn trigger_action_for_test(&mut self, action: PaletteAction) {
        self.trigger_action(action);
    }

    #[cfg(test)]
    pub(crate) fn active_session_for_test(&self) -> Option<&VaultSession> {
        self.active_session()
    }

    #[cfg(test)]
    pub(crate) fn suspend_for_test(&mut self) {
        self.lock_all_vaults(LockReason::SystemSuspend);
    }

    #[cfg(test)]
    pub(crate) fn start_tab_quick_unlock_for_test(&mut self) {
        self.start_tab_quick_unlock();
    }

    #[cfg(test)]
    pub(crate) fn push_session_for_test(&mut self, sess: VaultSession) {
        self.sessions.push(sess);
    }

    #[cfg(test)]
    pub(crate) fn set_language_for_test(&mut self, lang: Language) {
        self.settings.language = lang;
    }

    #[cfg(test)]
    pub(crate) fn enable_quick_unlock_for_test(&mut self, enabled: bool) {
        self.settings.quick_unlock_enabled = enabled;
    }

    fn active_session_mut(&mut self) -> Option<&mut VaultSession> {
        self.sessions.get_mut(self.active_tab)
    }

    /// Writes a non-secret string (such as an `rp://` reference) to the clipboard without
    /// auto-clear and without routing through `ClipboardOutput`.
    fn copy_plain(&mut self, status_msg: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        if let Ok(mut cb) = arboard::Clipboard::new()
            && cb.set().text(value).is_ok()
        {
            // Clipboard no longer holds any previously copied secret.
            self.clipboard_guard = None;
            self.status_message = status_msg.to_string();
        }
    }

    fn copy_with_auto_clear(&mut self, label: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        // Secrets must not linger in Win+V history or cloud sync: the Windows
        // clipboard write is flagged as excluded from history and monitoring.
        let posted = if let Ok(mut cb) = arboard::Clipboard::new() {
            #[cfg(windows)]
            {
                use arboard::SetExtWindows as _;
                cb.set()
                    .exclude_from_history()
                    .exclude_from_monitoring()
                    .text(value)
                    .is_ok()
            }
            #[cfg(not(windows))]
            {
                cb.set().text(value).is_ok()
            }
        } else {
            false
        };
        if posted {
            let secs = self.settings.clipboard_clear_seconds;
            if secs > 0 {
                self.clipboard_guard = Some(PendingClipboardClear {
                    copied_secret: ProtectedString::new(value),
                    deadline: Instant::now() + Duration::from_secs(secs),
                });
                self.status_message = fill(
                    texts(self.settings.language).st_copied_timed,
                    &[&label, &secs],
                );
            } else {
                self.status_message = fill(texts(self.settings.language).st_copied, &[&label]);
            }
        }
    }

    /// Applies finished background vault operations; keeps a 60 ms repaint heartbeat
    /// while one is pending. Cheap when idle (single `is_finished` check).
    fn poll_background_op(&mut self, ctx: &egui::Context) {
        let Some(op) = self.bg_op.as_ref() else {
            return;
        };
        let finished = match op {
            BackgroundVaultOp::Welcome { handle, .. } => handle.is_finished(),
            BackgroundVaultOp::UnlockTab { handle, .. } => handle.is_finished(),
            BackgroundVaultOp::QuickUnlockTab { handle, .. } => handle.is_finished(),
            BackgroundVaultOp::Save { handle, .. } => handle.is_finished(),
            BackgroundVaultOp::MergeFrom { handle, .. } => handle.is_finished(),
            BackgroundVaultOp::MergeAndSave { handle, .. } => handle.is_finished(),
            BackgroundVaultOp::ReloadFromDisk { handle, .. } => handle.is_finished(),
        };
        if !finished {
            ctx.request_repaint_after(Duration::from_millis(60));
            return;
        }
        // A system prompt can outlive its tab, preference or session token.
        if let BackgroundVaultOp::QuickUnlockTab {
            tab,
            token_id,
            cancelled,
            ..
        } = op
        {
            let valid = !cancelled.load(std::sync::atomic::Ordering::Acquire)
                && self.settings.quick_unlock_enabled
                && self.sessions.get(*tab).is_some_and(|session| {
                    session.db.is_none()
                        && session
                            .path
                            .as_deref()
                            .zip(session.sealed_quick_unlock.as_ref())
                            .is_some_and(|(path, token)| {
                                token.token_id == *token_id
                                    && token.is_valid_for(path, std::time::Instant::now())
                            })
                });
            if !valid {
                self.bg_op = None;
                self.status_message.clear();
                return;
            }
        }
        match self.bg_op.take().expect("checked above") {
            BackgroundVaultOp::Welcome { path, handle } => match handle.join() {
                Ok(Ok((db, creds, fp))) => {
                    self.welcome_pw.zeroize();
                    self.welcome_pw_confirm.zeroize();
                    self.settings.record_recent(path.clone());
                    self.sessions
                        .push(VaultSession::from_unlocked_with_fingerprint(
                            Some(path),
                            creds,
                            db,
                            Some(fp),
                        ));
                    self.active_tab = self.sessions.len() - 1;
                    self.status_message = texts(self.settings.language).st_vault_opened.to_string();
                }
                Ok(Err(e)) => {
                    self.welcome_error = Some(self.unlock_error_text(e));
                }
                Err(_) => {
                    self.welcome_error =
                        Some(texts(self.settings.language).st_worker_crashed.to_string());
                }
            },
            BackgroundVaultOp::UnlockTab { tab, handle } => {
                self.finish_tab_unlock(tab, handle.join())
            }
            BackgroundVaultOp::QuickUnlockTab { tab, handle, .. } => match handle.join() {
                Ok(Err(BiometricError::Cancelled)) => {
                    // The user dismissed the prompt. Keep the locked tab ready for retry.
                    self.status_message.clear();
                    if let Some(sess) = self.sessions.get_mut(tab) {
                        sess.unlock_pw_buf.zeroize();
                        sess.unlock_error = None;
                    }
                }
                result => self.finish_tab_unlock(tab, result.map(|r| r.map_err(|e| e.to_string()))),
            },
            BackgroundVaultOp::Save {
                tab,
                dest,
                handle,
                password_change,
            } => {
                if let Some(sess) = self.sessions.get_mut(tab) {
                    // A lost vault leaves the session locked, never replaced by an empty one
                    // that the next save would write over the file.
                    let (db, res) = match handle.join() {
                        Ok((db, res)) => (Some(db), res),
                        Err(_) => (
                            None,
                            Err(texts(self.settings.language).st_worker_crashed.to_string()),
                        ),
                    };
                    sess.saving = false;
                    sess.db = db;
                    let lock_now = std::mem::take(&mut sess.lock_after_save)
                        && (res.is_ok() || password_change);
                    match res {
                        Ok(fp) => {
                            sess.path = Some(dest.clone());
                            sess.dirty = false;
                            sync_conflict::set_fingerprint(sess, Some(fp));
                            if password_change {
                                sess.lock();
                                self.status_message =
                                    texts(self.settings.language).dbs_changed.to_owned();
                                return;
                            }
                            let policy = self
                                .biometric_probe
                                .policy(&self.settings, self.biometric.as_ref());
                            if lock_now {
                                sess.lock_with_quick_unlock(policy);
                            }
                            self.settings.record_recent(dest.clone());
                            self.status_message =
                                fill(texts(self.settings.language).st_saved, &[&dest.display()]);
                        }
                        Err(e) => {
                            if lock_now {
                                sess.lock();
                            }
                            self.status_message =
                                fill(texts(self.settings.language).st_save_failed, &[&e]);
                        }
                    }
                }
            }
            BackgroundVaultOp::MergeFrom { src_path, handle } => match handle.join() {
                Ok(Ok(src_db)) => {
                    if let Some(sess) = self.active_session_mut()
                        && let Some(ref mut dst_db) = sess.db
                    {
                        let rep = dst_db.merge_from(&src_db, false);
                        if !rep.is_empty() {
                            sess.mark_dirty();
                        }
                        self.status_message = fill(
                            texts(self.settings.language).st_merged,
                            &[&rep.entries_added.len(), &rep.entries_updated.len()],
                        );
                    } else {
                        self.status_message =
                            texts(self.settings.language).st_merge_no_vault.to_string();
                    }
                }
                Ok(Err(e)) => {
                    self.status_message = fill(
                        texts(self.settings.language).st_merge_failed,
                        &[&src_path.display(), &e],
                    );
                }
                Err(_) => {
                    self.status_message =
                        texts(self.settings.language).st_worker_crashed.to_string();
                }
            },
            BackgroundVaultOp::MergeAndSave { tab, dest, handle } => {
                if let Some(sess) = self.sessions.get_mut(tab) {
                    let (db, res) = match handle.join() {
                        Ok((db, res)) => (Some(db), res),
                        Err(_) => (
                            None,
                            Err(texts(self.settings.language).st_worker_crashed.to_string()),
                        ),
                    };
                    sess.saving = false;
                    sess.db = db;
                    let lock_now = std::mem::take(&mut sess.lock_after_save);
                    match res {
                        Ok((rep, fp)) => {
                            sess.path = Some(dest.clone());
                            sess.dirty = false;
                            sync_conflict::set_fingerprint(sess, Some(fp));
                            sess.invalidate_search_cache();
                            let policy = self
                                .biometric_probe
                                .policy(&self.settings, self.biometric.as_ref());
                            if lock_now {
                                sess.lock_with_quick_unlock(policy);
                            }
                            self.settings.record_recent(dest.clone());
                            self.status_message = fill(
                                texts(self.settings.language).st_conflict_merged,
                                &[&rep.entries_added.len(), &rep.entries_updated.len()],
                            );
                        }
                        Err(e) => {
                            let err_msg = self.unlock_error_text(e);
                            self.pending_conflict = Some(sync_conflict::PendingSyncConflict {
                                tab,
                                path: dest,
                                lock_after: lock_now,
                                error: Some(err_msg),
                            });
                        }
                    }
                }
            }
            BackgroundVaultOp::ReloadFromDisk { tab, path, handle } => match handle.join() {
                Ok(Ok((db, fp))) => {
                    if let Some(sess) = self.sessions.get_mut(tab) {
                        if let Some(sel) = sess.selected_entry
                            && db.root.find_entry_by_uuid(sel).is_none()
                        {
                            sess.select_entry(None, false);
                        }
                        sess.db = Some(db);
                        sess.dirty = false;
                        sync_conflict::set_fingerprint(sess, Some(fp));
                        sess.invalidate_search_cache();
                        self.status_message = fill(
                            texts(self.settings.language).st_reloaded,
                            &[&path.display()],
                        );
                    }
                }
                Ok(Err(e)) => {
                    let err_msg = self.unlock_error_text(e);
                    self.pending_conflict = Some(sync_conflict::PendingSyncConflict {
                        tab,
                        path,
                        lock_after: false,
                        error: Some(err_msg),
                    });
                }
                Err(_) => {
                    self.status_message =
                        texts(self.settings.language).st_worker_crashed.to_string();
                }
            },
        }
    }

    fn finish_tab_unlock(&mut self, tab: usize, result: std::thread::Result<VaultOpenResult>) {
        match result {
            Ok(Ok((db, creds, fp))) => {
                if let Some(sess) = self.sessions.get_mut(tab) {
                    sess.unlock_pw_buf.zeroize();
                    sess.unlock_error = None;
                    sess.sealed_quick_unlock = None;
                    sess.credentials = creds;
                    if sess.selected_entry.is_none() {
                        collect_initial_collapsed(&db.root, &mut sess.collapsed_groups);
                    }
                    sess.db = Some(db);
                    sync_conflict::set_fingerprint(sess, Some(fp));
                    sess.invalidate_search_cache();
                    self.status_message =
                        texts(self.settings.language).st_vault_unlocked.to_string();
                }
            }
            Ok(Err(e)) => {
                let e = self.unlock_error_text(e);
                if let Some(sess) = self.sessions.get_mut(tab) {
                    sess.unlock_pw_buf.zeroize();
                    sess.unlock_error = Some(e);
                }
            }
            Err(_) => {
                if let Some(sess) = self.sessions.get_mut(tab) {
                    sess.unlock_error =
                        Some(texts(self.settings.language).st_worker_crashed.to_string());
                }
            }
        }
    }

    /// Puts the most common unlock failure in the interface language.
    fn unlock_error_text(&mut self, error: String) -> String {
        // The error is shown under the password: the status line must stop saying "opening".
        self.status_message.clear();
        if error == crate::error::RustPassError::InvalidCredentials.to_string() {
            texts(self.settings.language)
                .st_wrong_credentials
                .to_string()
        } else {
            error
        }
    }

    fn poll_clipboard_and_autolock(&mut self, ctx: &egui::Context) {
        let now = Instant::now();

        if ctx.input(|i| {
            i.pointer.any_click()
                || i.pointer.is_moving()
                || !i.events.is_empty()
                || i.smooth_scroll_delta != egui::Vec2::ZERO
        }) {
            self.last_interaction = now;
        }

        if let Some(ref guard) = self.clipboard_guard {
            if now >= guard.deadline {
                if let Ok(mut cb) = arboard::Clipboard::new()
                    && let Ok(curr) = cb.get_text()
                    && curr == guard.copied_secret.as_str()
                {
                    let _ = cb.clear();
                }
                self.clipboard_guard = None;
                self.status_message = texts(self.settings.language)
                    .st_clipboard_cleared
                    .to_string();
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }

        let idle_limit = self.settings.auto_lock_idle_seconds;
        if idle_limit > 0 {
            let idle_for = now.duration_since(self.last_interaction);
            // Keep the UI loop running toward the lock deadline: without an explicit
            // repaint request egui sleeps until the next input event and the lock
            // would never fire while the user is away.
            ctx.request_repaint_after(
                Duration::from_secs(idle_limit)
                    .saturating_sub(idle_for)
                    .max(Duration::from_millis(250)),
            );
            if idle_for >= Duration::from_secs(idle_limit) {
                self.lock_all_vaults(LockReason::Idle);
            }
        }
    }

    /// Processes OS session-lock and system-suspend events queued by [`os_lock::OsLockWatcher`].
    pub(super) fn poll_os_lock_events(&mut self) {
        let Some(ref watcher) = self.os_lock_watcher else {
            return;
        };
        let events = watcher.drain();
        for event in events {
            match event {
                os_lock::OsLockEvent::SessionLocked if self.settings.lock_on_session_lock => {
                    self.lock_all_vaults(LockReason::SessionLocked);
                }
                os_lock::OsLockEvent::SystemSuspend if self.settings.lock_on_suspend => {
                    self.lock_all_vaults(LockReason::SystemSuspend);
                }
                _ => {}
            }
        }
    }

    /// Locks every unlocked vault (saving dirty file-backed vaults safely first) and wipes any
    /// guarded secret still sitting on the clipboard.
    fn lock_all_vaults(&mut self, reason: LockReason) {
        if let Some(BackgroundVaultOp::QuickUnlockTab { cancelled, .. }) = &self.bg_op {
            cancelled.store(true, std::sync::atomic::Ordering::Release);
        }
        let policy = self
            .biometric_probe
            .policy(&self.settings, self.biometric.as_ref());
        let mut locked_any = false;
        // A password change temporarily moves the database to a worker.
        // Honour a lock request even if verification subsequently fails.
        if let Some(BackgroundVaultOp::Save {
            tab,
            password_change: true,
            ..
        }) = &self.bg_op
            && let Some(session) = self.sessions.get_mut(*tab)
        {
            session.lock_after_save = true;
            locked_any = true;
        }
        let mut kept_unsaved = 0usize;
        for sess in &mut self.sessions {
            if sess.db.is_none() {
                continue;
            }
            if sess.dirty {
                match sess.path.clone() {
                    // Preserve edits: save (or merge/backup on external conflict) before locking
                    // rather than silently discarding or leaving the vault unlocked.
                    Some(path) => {
                        if !sync_conflict::save_vault_for_auto_lock(sess, &path) {
                            kept_unsaved += 1;
                            continue; // keep unlocked so the user can retry saving
                        }
                    }
                    None => {
                        // Path-less vault (showcase / brand-new): locking would silently destroy
                        // every unsaved edit.
                        kept_unsaved += 1;
                        continue;
                    }
                }
            }
            sess.lock_with_quick_unlock(policy);
            locked_any = true;
        }
        if locked_any {
            if let Some(guard) = self.clipboard_guard.take()
                && let Ok(mut cb) = arboard::Clipboard::new()
                && let Ok(curr) = cb.get_text()
                && curr == guard.copied_secret.as_str()
            {
                let _ = cb.clear();
            }
            self.drop_stale_dialogs();
            let t = texts(self.settings.language);
            let draft = self.editor_hidden() && self.entry_editor.has_unsaved_draft();
            self.status_message = match (reason, draft) {
                (LockReason::Idle, true) => t.st_idle_locked_draft.to_string(),
                (LockReason::Idle, false) => t.st_idle_locked.to_string(),
                (LockReason::SessionLocked, _) => t.st_os_locked_session.to_string(),
                (LockReason::SystemSuspend, _) => t.st_os_locked_suspend.to_string(),
            };
        }
        if kept_unsaved > 0 {
            self.status_message =
                format!("{kept_unsaved} vault(s) with unsaved changes kept unlocked");
        }
    }

    /// Locks the active vault without ever dropping edits: unsaved changes are written first, and
    /// a vault that has no file yet stays open.
    fn lock_active_vault(&mut self) {
        let t = texts(self.settings.language);
        let Some(sess) = self.sessions.get_mut(self.active_tab) else {
            return;
        };
        if sess.db.is_none() {
            return;
        }
        if sess.path.is_none() {
            self.status_message = t.lock_needs_file.to_string();
        } else if sess.dirty {
            sess.lock_after_save = true;
            self.save_active_vault(false);
            if let Some(sess) = self.sessions.get_mut(self.active_tab)
                && !sess.saving
            {
                sess.lock_after_save = false;
            }
        } else {
            let policy = self
                .biometric_probe
                .policy(&self.settings, self.biometric.as_ref());
            if let Some(sess) = self.sessions.get_mut(self.active_tab) {
                sess.lock_with_quick_unlock(policy);
            }
            self.status_message = t.locked_title.to_string();
        }
    }

    fn save_active_vault(&mut self, save_as: bool) {
        if self.bg_op.is_some() {
            self.status_message = texts(self.settings.language).st_busy.to_string();
            return;
        }
        let tab = self.active_tab;
        let Some(sess) = self.sessions.get_mut(tab) else {
            return;
        };
        if sess.db.is_none() || sess.saving {
            return;
        }

        let target_path = if save_as || sess.path.is_none() {
            rfd::FileDialog::new()
                .add_filter("KeePass KDBX Vault", &["kdbx"])
                .set_file_name("vault.kdbx")
                .save_file()
        } else {
            sess.path.clone()
        };

        let Some(path) = target_path else {
            return;
        };

        if !save_as
            && let Some(ref fp) = sess.disk_fingerprint
            && fp.check(&path) == DiskChange::Modified
        {
            sess.external_change_detected = true;
            let lock_after = std::mem::take(&mut sess.lock_after_save);
            self.pending_conflict = Some(sync_conflict::PendingSyncConflict {
                tab,
                path,
                lock_after,
                error: None,
            });
            return;
        }

        self.start_save_tab(tab, path);
    }

    pub(super) fn start_save_tab(&mut self, tab: usize, path: PathBuf) {
        if self.bg_op.is_some() {
            self.status_message = texts(self.settings.language).st_busy.to_string();
            return;
        }
        let Some(sess) = self.sessions.get_mut(tab) else {
            return;
        };
        if sess.db.is_none() || sess.saving {
            return;
        }

        // The Argon2 derivation dominates the save: hand the owned Database to a
        // worker thread and poll the result (session shows a busy panel meanwhile).
        let mut db = std::mem::take(&mut sess.db).expect("checked is_some above");
        sess.saving = true;
        let creds = sess.credentials.clone();
        let status = texts(self.settings.language).busy_saving.to_string();
        let dest = path.clone();
        let handle = std::thread::spawn(move || {
            let res = run_save(&mut db, |db| db.save_atomic_with_fingerprint(&dest, &creds));
            (db, res)
        });
        self.bg_op = Some(BackgroundVaultOp::Save {
            password_change: false,
            tab,
            dest: path,
            handle,
        });
        self.status_message = status;
    }

    /// Whether the open entry editor must stay off the screen, because its vault is locked or
    /// another tab is in front. Its draft waits in memory until that vault is back.
    fn editor_hidden(&self) -> bool {
        self.entry_editor.open
            && self
                .editor_session
                .is_some_and(|id| !self.vault_in_front(id))
    }

    /// Whether this tab is the one on screen, with its vault unlocked.
    fn vault_in_front(&self, id: Uuid) -> bool {
        self.active_session()
            .is_some_and(|s| s.id == id && (s.db.is_some() || s.saving))
    }

    /// Closes the security report and the vault settings once their vault is locked, closed or
    /// behind another tab: the report names entries, and settings typed for one vault must never
    /// be applied to another.
    fn drop_stale_dialogs(&mut self) {
        let stale = |id: Option<Uuid>| id.is_some_and(|id| !self.vault_in_front(id));
        let (audit, settings) = (stale(self.audit_session), stale(self.settings_session));
        if audit {
            self.audit_modal = SecurityAuditModal::default();
            self.audit_session = None;
        }
        if settings {
            self.db_settings_modal = DbSettingsModal::default();
            self.settings_session = None;
        }
    }

    /// Whether the entry editor, or its question about a hidden draft, owns the keyboard.
    fn editor_in_front(&self) -> bool {
        self.entry_editor.open && (self.entry_editor.asks_to_discard() || !self.editor_hidden())
    }

    /// Requests a close action, routing through the unsaved-changes confirmation
    /// when any session is dirty.
    fn request_close(&mut self, close: PendingClose) {
        let ends_draft = match close {
            PendingClose::Tab(tab) => self
                .sessions
                .get(tab)
                .is_some_and(|s| self.editor_session == Some(s.id)),
            PendingClose::NewVault | PendingClose::Quit => true,
        };
        if ends_draft && self.entry_editor.keep_unsaved_draft() {
            return;
        }
        self.pending_close = Some(close);
        self.settle_pending_close();
    }

    /// Runs the pending close once nothing can be lost: a save in flight is waited for, and
    /// unsaved changes leave the decision to the confirmation dialog.
    fn settle_pending_close(&mut self) {
        if self.sessions.iter().any(|s| s.saving || s.dirty) {
            return;
        }
        if self.execute_pending_close() {
            self.close_viewport_requested = true;
        }
    }

    /// The window's own close button (or Alt+F4) follows the same path as the Quit command.
    /// Returns `true` when the window has to stay open for now.
    fn intercept_window_close(&mut self) -> bool {
        if !self.close_viewport_requested {
            self.request_close(PendingClose::Quit);
        }
        !self.close_viewport_requested
    }

    /// Saves every dirty session that has a file path; returns how many remain dirty.
    fn save_all_dirty(&mut self) -> usize {
        let mut failed = 0usize;
        let mut first_conflict: Option<(usize, PathBuf)> = None;
        for (idx, sess) in self.sessions.iter_mut().enumerate() {
            if !sess.dirty || sess.saving {
                continue; // in-flight background save already committed to disk
            }
            let Some(path) = sess.path.clone() else {
                failed += 1;
                continue;
            };
            if sess
                .disk_fingerprint
                .as_ref()
                .is_some_and(|fp| fp.check(&path) == DiskChange::Modified)
            {
                sess.external_change_detected = true;
                if first_conflict.is_none() {
                    first_conflict = Some((idx, path));
                }
                failed += 1;
                continue;
            }
            let saved = sess.db.as_mut().and_then(|db| {
                db.save_atomic_with_fingerprint(&path, &sess.credentials)
                    .ok()
            });
            if let Some(fp) = saved {
                sess.dirty = false;
                sync_conflict::set_fingerprint(sess, Some(fp));
            } else {
                failed += 1;
            }
        }
        if let Some((tab, path)) = first_conflict {
            self.pending_close = None;
            self.pending_conflict = Some(sync_conflict::PendingSyncConflict {
                tab,
                path,
                lock_after: false,
                error: None,
            });
        }
        failed
    }

    /// Executes the pending close; returns `true` when the app should now quit.
    fn execute_pending_close(&mut self) -> bool {
        match self.pending_close.take() {
            Some(PendingClose::Tab(idx)) => {
                if idx < self.sessions.len() {
                    self.sessions.remove(idx);
                }
                if self.active_tab >= self.sessions.len() && !self.sessions.is_empty() {
                    self.active_tab = self.sessions.len() - 1;
                }
                false
            }
            Some(PendingClose::NewVault) => {
                self.sessions.clear();
                self.active_tab = 0;
                self.welcome_mode = WelcomeMode::CreateNew;
                false
            }
            Some(PendingClose::Quit) => true,
            None => false,
        }
    }

    /// Confirmation modal shown whenever a close action meets dirty sessions.
    fn render_confirm_close_modal(&mut self, ctx: &egui::Context) {
        self.settle_pending_close();
        if self.pending_close.is_none() || self.sessions.iter().any(|s| s.saving) {
            return;
        }
        let t = texts(self.settings.language);
        let dirty_count = self
            .sessions
            .iter()
            .filter(|s| s.dirty && !s.saving)
            .count();
        let unsavable = self
            .sessions
            .iter()
            .filter(|s| s.dirty && !s.saving && s.path.is_none())
            .count();
        let palette = self.palette;
        let mut save = false;
        let mut discard = false;
        let mut cancel = false;
        let ((), dismissed) = modal_dialog(
            ctx,
            "confirm_close",
            t.unsaved_changes_title,
            500.0,
            &palette,
            |ui| {
                ui.label(format!("{dirty_count} {}", t.unsaved_changes_body));
                if unsavable > 0 {
                    ui.colored_label(
                        palette.warning,
                        format!("{unsavable} {}", t.unsaved_unsavable),
                    );
                }
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let confirm = primary_button(t.save_and_close, &palette);
                        save = ui.add_enabled(unsavable == 0, confirm).clicked();
                        let drop_edits = secondary_button(t.discard_changes, &palette)
                            .stroke(egui::Stroke::new(1.0, palette.danger));
                        discard = ui.add(drop_edits).clicked();
                        cancel = ui.add(secondary_button(t.cancel, &palette)).clicked();
                    });
                });
            },
        );
        if save {
            let remaining = self.save_all_dirty();
            if remaining > 0 {
                self.status_message = fill(t.st_save_remaining.select(remaining), &[&remaining]);
                return;
            }
        }
        if save || discard {
            if self.execute_pending_close() {
                self.close_viewport_requested = true;
            }
        } else if cancel || dismissed {
            self.pending_close = None;
        }
    }

    /// Confirmation modal for plaintext exports (CSV / XML / HTML).
    fn render_confirm_export_modal(&mut self, ctx: &egui::Context) {
        let Some((fmt, ext)) = self.pending_export else {
            return;
        };
        let t = texts(self.settings.language);
        let palette = self.palette;
        let ((export, cancel), dismissed) = modal_dialog(
            ctx,
            "confirm_export",
            t.export_warning_title,
            440.0,
            &palette,
            |ui| {
                ui.colored_label(palette.danger, t.export_warning_body);
                ui.add_space(14.0);
                let confirm = secondary_button(t.export_anyway, &palette)
                    .stroke(egui::Stroke::new(1.0, palette.danger));
                dialog_buttons(ui, confirm, true, &palette, t)
            },
        );
        if export {
            self.pending_export = None;
            self.export_dialog(fmt, ext);
        } else if cancel || dismissed {
            self.pending_export = None;
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(Key::Escape))
            && self
                .active_session_mut()
                .is_some_and(|s| s.drag.take().is_some())
        {
            ctx.stop_dragging();
            return;
        }
        let linking =
            self.project_view.is_some() || self.active_session().is_some_and(|s| s.links.picking());
        if self.cmd_palette.open || self.editor_in_front() || self.template_picker.open || linking {
            return;
        }

        let consume = |ctx: &egui::Context, mods: Modifiers, key: Key| -> bool {
            ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(mods, key)))
        };

        let ctrl_shift = Modifiers::COMMAND | Modifiers::SHIFT;
        let ctrl = Modifiers::COMMAND;

        if self.show_appearance {
            if consume(ctx, ctrl, Key::L) {
                self.show_appearance = false;
                self.lock_active_vault();
            }
            return;
        }
        if !self.generator_modal.open
            && !self.audit_modal.open
            && !self.db_settings_modal.open
            && !self.show_shortcuts
            && !self.show_about
            && !self.group_dialog_open()
            && self.pending_close.is_none()
            && self.pending_export.is_none()
            && self.pending_conflict.is_none()
            && !self.browser.has_prompt()
            && !self.global_autotype.has_picker()
            && consume(ctx, ctrl, Key::Comma)
        {
            self.trigger_action(PaletteAction::OpenAppearance);
            return;
        }

        if consume(ctx, ctrl_shift, Key::P) {
            self.cmd_palette.show();
            return;
        }
        if consume(ctx, Modifiers::NONE, Key::F1) {
            self.show_shortcuts = true;
            return;
        }
        if consume(ctx, ctrl, Key::N) {
            self.request_close(PendingClose::NewVault);
            return;
        }
        if consume(ctx, ctrl, Key::O) {
            self.prompt_open_file_dialog();
            return;
        }
        if consume(ctx, ctrl, Key::S) {
            self.save_active_vault(false);
            return;
        }
        if consume(ctx, ctrl, Key::G) {
            self.generator_modal.open = true;
            return;
        }
        if consume(ctx, ctrl, Key::F) {
            self.focus_search_next = true;
            return;
        }
        if !self.cmd_palette.open
            && !self.generator_modal.open
            && !self.audit_modal.open
            && !self.db_settings_modal.open
            && !self.show_shortcuts
            && !self.show_about
            && !self.show_appearance
            && !self.group_dialog_open()
            && ctx.input(|i| i.key_pressed(Key::Escape))
            && let Some(sess) = self.active_session_mut()
            && !sess.search_query.is_empty()
        {
            sess.search_query.clear();
            return;
        }
        if consume(ctx, ctrl, Key::L) {
            self.lock_active_vault();
            return;
        }
        if consume(ctx, ctrl, Key::W) {
            self.request_close(PendingClose::Tab(self.active_tab));
            return;
        }
        if consume(ctx, ctrl, Key::Q) {
            self.request_close(PendingClose::Quit);
            return;
        }

        // Entry-level shortcuts only when no text box or dialog owns the keyboard: Delete must
        // never reach the entry behind a confirmation.
        if ctx.egui_wants_keyboard_input()
            || self.group_dialog_open()
            || self.generator_modal.open
            || self.audit_modal.open
            || self.db_settings_modal.open
            || self.show_appearance
            || self.pending_close.is_some()
            || self.pending_export.is_some()
            || self.pending_conflict.is_some()
            || self.browser.has_prompt()
            || self.global_autotype.has_picker()
        {
            return;
        }

        if let Some(action) = self.clipboard_shortcut(ctx) {
            self.trigger_action(action);
        } else if consume(ctx, ctrl, Key::I) {
            self.trigger_action(PaletteAction::AddEntry);
        } else if consume(ctx, ctrl, Key::E) {
            self.trigger_action(PaletteAction::EditEntry);
        } else if consume(ctx, ctrl, Key::K) {
            self.trigger_action(PaletteAction::CloneEntry);
        } else if consume(ctx, Modifiers::NONE, Key::Delete) {
            self.trigger_action(PaletteAction::DeleteEntry);
        } else if consume(ctx, ctrl, Key::B) {
            self.trigger_action(PaletteAction::CopyUsername);
        } else if consume(ctx, ctrl, Key::T) {
            self.trigger_action(PaletteAction::CopyTotp);
        } else if consume(ctx, ctrl, Key::U) {
            self.trigger_action(PaletteAction::OpenUrl);
        } else if consume(ctx, Modifiers::ALT, Key::ArrowLeft) {
            self.trigger_action(PaletteAction::BackFromLink);
        }
    }

    /// Entry action asked with `Ctrl+C` or `Ctrl+V`.
    ///
    /// The windowing layer turns these keys into copy and paste events, so they never arrive as
    /// key presses. With an empty clipboard, `Ctrl+V` only shows when the key is released.
    fn clipboard_shortcut(&self, ctx: &egui::Context) -> Option<PaletteAction> {
        use egui::Event;
        // Text selected with the mouse is what the user wants to copy, not the password.
        let text_selected = ctx
            .plugin::<egui::text_selection::LabelSelectionState>()
            .lock()
            .has_selection();
        // Repeats and the release of the keys that started Auto-Type must not start it again.
        let just_typed = self
            .last_autotype
            .is_some_and(|at| at.elapsed() < Duration::from_secs(1));
        ctx.input_mut(|i| {
            let copy = !text_selected && i.events.contains(&Event::Copy);
            let paste = i.events.iter().any(|event| match event {
                Event::Paste(_) | Event::PasteImage(_) => !i.modifiers.shift,
                Event::Key {
                    key: Key::V,
                    pressed: false,
                    modifiers,
                    ..
                } => modifiers.command_only(),
                _ => false,
            });
            if copy {
                i.events.retain(|event| *event != Event::Copy);
                Some(PaletteAction::CopyPassword)
            } else if paste && !just_typed {
                Some(PaletteAction::PerformAutoType)
            } else {
                None
            }
        })
    }

    /// Opens the editor on a new entry of the selected group, prepared from `template`.
    fn start_new_entry(&mut self, template: CustomTemplate) {
        let Some(sess) = self.sessions.get(self.active_tab) else {
            return;
        };
        let Some(ref db) = sess.db else {
            return;
        };
        let group = match &sess.sidebar_filter {
            SidebarFilter::Group(id) => *id,
            _ => db.root.uuid,
        };
        self.editor_session = Some(sess.id);
        self.entry_editor.open_new(
            group,
            &db.meta.default_username,
            &self.settings.password_generator,
            db.version,
        );
        self.entry_editor.apply_template(template);
    }

    fn prompt_open_file_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("KeePass Vault", &["kdbx"])
            .pick_file()
        {
            self.welcome_db_path = path.display().to_string();
            self.welcome_mode = WelcomeMode::UnlockExisting;
            // Create a locked tab ready for password entry if other vaults are already open
            if !self.sessions.is_empty() {
                self.sessions.push(VaultSession {
                    path: Some(path),
                    credentials: MasterCredentials::default(),
                    db: None,
                    dirty: false,
                    saving: false,
                    lock_after_save: false,
                    disk_fingerprint: None,
                    external_change_detected: false,
                    sealed_quick_unlock: None,
                    unlock_pw_buf: String::new(),
                    unlock_error: None,
                    sidebar_filter: SidebarFilter::AllEntries,
                    drag: None,
                    undo_move: None,
                    select_after_drop: None,
                    collapsed_groups: HashSet::new(),
                    tags_expanded: false,
                    sidebar_collapsed: false,
                    id: Uuid::new_v4(),
                    selected_entry: None,
                    synced_view: None,
                    selection_lost: false,
                    search_query: String::new(),
                    sort_col: SortColumn::Title,
                    sort_asc: true,
                    reveal_inspector_pw: false,
                    toggled_attrs: HashSet::new(),
                    show_inspector_qr: false,
                    notes_markdown_preview: true,
                    inspector_qr_cache: None,
                    new_group_prompt: None,
                    links: links::LinkState::default(),
                    search_ctx: None,
                });
                self.active_tab = self.sessions.len() - 1;
            }
        }
    }

    fn trigger_action(&mut self, action: PaletteAction) {
        match action {
            PaletteAction::NewDatabase => {
                self.welcome_mode = WelcomeMode::CreateNew;
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("KeePass KDBX Vault", &["kdbx"])
                    .set_file_name("new-vault.kdbx")
                    .save_file()
                {
                    self.welcome_db_path = path.display().to_string();
                }
            }
            PaletteAction::OpenDatabase => self.prompt_open_file_dialog(),
            PaletteAction::SaveDatabase => self.save_active_vault(false),
            PaletteAction::LockVault => self.lock_active_vault(),
            PaletteAction::AddEntry => {
                if self.active_session().is_some_and(|s| s.db.is_some())
                    && !self.entry_editor.keep_unsaved_draft()
                {
                    self.template_picker.show();
                }
            }
            PaletteAction::EditEntry => {
                // The draft of a locked tab must not be overwritten.
                if self.entry_editor.keep_unsaved_draft() {
                    return;
                }
                if let Some(sess) = self.sessions.get(self.active_tab)
                    && let Some(ref db) = sess.db
                    && let Some(sel) = sess.selected_entry
                    && let Some(entry) = db.root.find_entry_by_uuid(sel)
                {
                    self.editor_session = Some(sess.id);
                    self.entry_editor.open_edit(entry, db.version);
                    let usages = self.usages_of(&[sel]);
                    self.entry_editor.warn_about(usages);
                }
            }
            PaletteAction::CloneEntry => {
                let t = texts(self.settings.language);
                if let Some(sess) = self.active_session_mut()
                    && let Some(ref mut db) = sess.db
                    && let Some(sel) = sess.selected_entry
                    && let Some(orig) = db.root.find_entry_by_uuid(sel).cloned()
                {
                    let mut cloned = orig;
                    cloned.uuid = Uuid::new_v4();
                    cloned.title = fill(t.st_copy_suffix, &[&cloned.title]);
                    cloned.history.clear();
                    let new_id = cloned.uuid;
                    // The copy stays next to its original, not at the vault root.
                    let parent = db
                        .root
                        .entry_group_path(sel)
                        .and_then(|path| path.last().map(|(id, _)| *id))
                        .unwrap_or(db.root.uuid);
                    if let Some(group) = db.root.find_group_by_uuid_mut(parent) {
                        group.entries.push(cloned);
                    }
                    sess.selected_entry = Some(new_id);
                    vault_view::show_in_list(sess, new_id);
                    sess.mark_dirty();
                    self.status_message = t.st_cloned.to_string();
                }
            }
            PaletteAction::LinkEntry => self.apply_link_action(links::LinkAction::Pick),
            PaletteAction::BackFromLink => self.apply_link_action(links::LinkAction::Back),
            PaletteAction::OpenProjects => self.open_project_view(),
            PaletteAction::DeleteEntry => {
                let selected = self.active_session().and_then(|s| s.selected_entry);
                self.delete_usages = self.usages_of(selected.as_slice());
                let used = !self.delete_usages.is_empty();
                if let Some(sess) = self.active_session_mut()
                    && let Some(ref mut db) = sess.db
                    && let Some(sel) = sess.selected_entry
                {
                    if used || !db.meta.recycle_bin_enabled || db.is_in_recycle_bin(sel) {
                        self.pending_entry_delete = Some(sel);
                    } else if db.delete_entry_by_uuid(sel, false).is_ok() {
                        sess.select_entry(None, false);
                        sess.mark_dirty();
                        self.status_message = texts(self.settings.language).st_trashed.to_string();
                    }
                }
            }
            PaletteAction::CopyUsername => {
                let val = self
                    .active_session()
                    .and_then(|s| s.db.as_ref().zip(s.selected_entry))
                    .and_then(|(db, id)| db.root.find_entry_by_uuid(id))
                    .map(|e| e.username.clone());
                if let Some(u) = val {
                    self.copy_with_auto_clear(texts(self.settings.language).lbl_username, &u);
                }
            }
            PaletteAction::CopyPassword => {
                let val = self
                    .active_session()
                    .and_then(|s| s.db.as_ref().zip(s.selected_entry))
                    .and_then(|(db, id)| db.root.find_entry_by_uuid(id))
                    .map(|e| ProtectedString::new(e.password.as_str()));
                if let Some(pw) = val {
                    self.copy_with_auto_clear(
                        texts(self.settings.language).lbl_password,
                        pw.as_str(),
                    );
                }
            }
            PaletteAction::CopyTotp => {
                let looked = self
                    .active_session()
                    .and_then(|s| s.db.as_ref().zip(s.selected_entry))
                    .map(|(db, id)| {
                        db.root
                            .find_entry_by_uuid(id)
                            .ok_or_else(|| {
                                crate::error::RustPassError::EntryNotFound(id.to_string())
                            })
                            .and_then(|e| TotpConfig::from_entry(e).map(|c| (id, c)))
                    });
                match looked {
                    Some(Ok((id, cfg))) => match cfg.current_code() {
                        Ok(code) => {
                            self.copy_with_auto_clear(
                                texts(self.settings.language).st_totp_code,
                                &code,
                            );
                            if cfg.is_hotp()
                                && let Some(sess) = self.active_session_mut()
                                && let Some(ref mut db) = sess.db
                                && let Some(entry) = db.root.find_entry_by_uuid_mut(id)
                                && let Ok(next_uri) = cfg.next_hotp_uri()
                            {
                                // Google Authenticator semantics: the counter advances
                                // after a code is used, otherwise the next code repeats.
                                entry.otp = Some(ProtectedString::new(next_uri));
                                entry.times.touch_modified();
                                sess.mark_dirty();
                                self.status_message =
                                    texts(self.settings.language).st_hotp.to_string();
                            }
                        }
                        Err(e) => self.status_message = e.to_string(),
                    },
                    Some(Err(e)) => self.status_message = e.to_string(),
                    None => {}
                }
            }
            PaletteAction::OpenUrl => {
                if let Some(url) = self
                    .active_session()
                    .and_then(|s| s.db.as_ref().zip(s.selected_entry))
                    .and_then(|(db, id)| db.root.find_entry_by_uuid(id))
                    .map(|e| e.url.clone())
                {
                    self.open_website(&url);
                }
            }
            PaletteAction::PerformAutoType => {
                let compiled = self
                    .active_session()
                    .and_then(|s| s.db.as_ref().zip(s.selected_entry))
                    .and_then(|(db, id)| db.root.find_entry_by_uuid(id))
                    .map(|e| compile_autotype_sequence(e, None));
                if let Some(Ok(actions)) = compiled {
                    let outcome = execute_autotype(&actions, true);
                    // Also after a failure: the interface was blocked meanwhile, so repeats and the
                    // release of the shortcut are still queued and would start it again at once.
                    self.last_autotype = Some(Instant::now());
                    match outcome {
                        Ok(()) => {
                            self.status_message =
                                texts(self.settings.language).st_autotype_done.to_string()
                        }
                        Err(e) => {
                            self.status_message =
                                fill(texts(self.settings.language).st_autotype_failed, &[&e])
                        }
                    }
                }
            }
            PaletteAction::OpenGenerator => {
                self.generator_modal.open = true;
            }
            PaletteAction::OpenSecurityAudit => {
                if let Some(sess) = self.active_session()
                    && let Some(ref db) = sess.db
                    && let Ok(rep) = analyze_database(db, None)
                {
                    self.audit_session = Some(sess.id);
                    self.audit_modal.report = Some(rep);
                    self.audit_modal.open = true;
                }
            }
            PaletteAction::OpenDbSettings => {
                if let Some(sess) = self.sessions.get(self.active_tab)
                    && let Some(ref db) = sess.db
                {
                    self.settings_session = Some(sess.id);
                    self.db_settings_modal.load_from(db);
                }
            }
            PaletteAction::ExportCsv => self.pending_export = Some((ExportFormat::Csv, "csv")),
            PaletteAction::ExportXml => self.pending_export = Some((ExportFormat::Xml, "xml")),
            PaletteAction::ExportHtml => {
                self.pending_export = Some((ExportFormat::Html, "html"));
            }
            PaletteAction::OpenAppearance => self.show_appearance = true,
            PaletteAction::ToggleLanguage => {
                self.settings.follow_system_language = false;
                let previous = self.settings.language;
                self.settings.language = previous.next_language();
                self.refresh_showcase_status(previous);
                self.settings.save();
            }
            PaletteAction::ShowShortcuts => {
                self.show_shortcuts = true;
            }
        }
    }

    /// Opens `url` in the browser; anything but a web address is ignored.
    fn open_website(&mut self, url: &str) {
        let url = url.trim();
        if url.starts_with("https://") || url.starts_with("http://") {
            let _ = open::that(url);
            self.status_message = fill(texts(self.settings.language).st_opened_url, &[&url]);
        }
    }

    fn export_dialog(&mut self, fmt: ExportFormat, ext: &str) {
        let content = self
            .active_session()
            .and_then(|sess| sess.db.as_ref().map(|db| export_database(db, fmt)));
        let Some(content) = content else {
            self.status_message = texts(self.settings.language).st_no_vault.to_string();
            return;
        };
        match content {
            Ok(content) => {
                if let Some(dest) = rfd::FileDialog::new()
                    .set_file_name(format!("vault-export.{ext}"))
                    .save_file()
                {
                    match std::fs::write(&dest, content) {
                        Ok(()) => {
                            self.status_message = fill(
                                texts(self.settings.language).st_exported,
                                &[&ext.to_uppercase(), &dest.display()],
                            );
                        }
                        Err(e) => {
                            self.status_message =
                                fill(texts(self.settings.language).st_export_failed, &[&e])
                        }
                    }
                }
            }
            Err(e) => {
                self.status_message = fill(texts(self.settings.language).st_export_failed, &[&e])
            }
        }
    }

    fn refresh_showcase_status(&mut self, previous: Language) {
        // Leave newer notifications (including errors) intact.
        if previous != self.settings.language
            && self.status_message == shortcut_label(texts(previous).st_showcase)
        {
            self.status_message = shortcut_label(texts(self.settings.language).st_showcase);
        }
    }

    fn open_showcase_demo_vault(&mut self) {
        let mut db = Database::new("RustPass Showcase Vault");
        db.meta.database_description =
            "Interactive clean-room KDBX 4.0 demonstration vault".to_string();
        db.meta.default_username = "demo@acme-sec.io".to_string();

        let mut e1 = Entry::new("GitHub Enterprise");
        e1.username = "octo-sec".to_string();
        e1.password = "K9#vM2$pL8@qR5!xZ4&nW7".into();
        e1.url = "https://github.com/login".to_string();
        e1.notes = "Primary engineering org account · Hardware SSH keys enrolled.".to_string();
        e1.tags = vec!["dev".to_string(), "critical".to_string(), "2fa".to_string()];
        e1.otp = Some(
            "otpauth://totp/GitHub:octo-sec?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&period=30&digits=6&algorithm=SHA1"
                .into(),
        );
        e1.set_custom_attribute("Recovery Token", "ghr-9942-ABCD-EF01", true);
        e1.attachments.push(Attachment {
            name: "ssh_ed25519.pub".to_string(),
            data:
                b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRustPassCleanRoomDemoKey demo@workstation\n"
                    .to_vec(),
            protected: false,
        });
        let _ = db.add_entry_at_path("Engineering/GitHub Enterprise", e1);

        let mut e2 = Entry::new("PostgreSQL Production Cluster");
        e2.username = "pg_superadmin".to_string();
        e2.password = "Aurora-Bastion-Cipher-Cobalt84-Citadel".into();
        e2.url = "https://db-console.internal.example".to_string();
        e2.notes = "Primary EU-West-3 RDS cluster · Rotated every 90 days.".to_string();
        e2.tags = vec!["database".to_string(), "prod".to_string()];
        e2.otp = Some(
            "otpauth://totp/AWS-RDS:pg_superadmin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AWS"
                .into(),
        );
        let _ = db.add_entry_at_path("Infrastructure/PostgreSQL Production Cluster", e2);

        let mut e3 = Entry::new("Cloudflare Zero Trust");
        e3.username = "secops@acme-sec.io".to_string();
        e3.password = "V7!zT3#bN9@mK6$wP2^yH8*cF5".into();
        e3.url = "https://dash.cloudflare.com".to_string();
        e3.tags = vec!["network".to_string(), "dns".to_string()];
        e3.otp = Some(
            "otpauth://totp/Cloudflare:secops?secret=MFRGGZDFMZTWQ2LK&issuer=Cloudflare".into(),
        );
        let _ = db.add_entry_at_path("Infrastructure/Cloudflare Zero Trust", e3);

        let mut e4 = Entry::new("Steam Guard Partner Account");
        e4.username = "studio_buildbot".to_string();
        e4.password = "Amber-Bonsai-Cascade-37-Falcon".into();
        e4.url = "https://store.steampowered.com".to_string();
        e4.otp = Some(
            "otpauth://totp/Steam:studio_buildbot?secret=JBSWY3DPEHPK3PXP&issuer=Steam&encoder=steam"
                .into(),
        );
        let _ = db.add_entry_at_path("Gaming & Media/Steam Guard Partner Account", e4);

        let mut e5 = Entry::new("Legacy Lab Switch (Audit Sample)");
        e5.username = "admin".to_string();
        e5.password = "admin123".into();
        e5.url = "http://192.168.10.254".to_string();
        e5.notes = "Intentionally weak HTTP entry to showcase Security Health Audit.".to_string();
        let _ = db.add_entry_at_path("Lab/Legacy Lab Switch (Audit Sample)", e5);

        for (name, model, node) in [
            ("ESXi-Node-01", "Dell PowerEdge R760", 1),
            ("ESXi-Node-02", "Dell PowerEdge R760", 2),
            ("PVE-Node-01", "HPE ProLiant DL380", 3),
        ] {
            let mut server = Entry::new(name);
            server.icon_id = 3;
            server.username = "root".to_string();
            server.password = format!("Demo-iDRAC-{node}!pV7#mQ2xT9").into();
            server.url = format!("https://idrac0{node}.example.org");
            server.tags = vec!["server".to_string(), "critical".to_string()];
            server.set_custom_attribute("Model", model, false);
            server.set_custom_attribute("Rack", format!("Rack 12 / U{}", 20 + node * 2), false);
            server.set_custom_attribute(
                "RAID passphrase",
                format!("demo-raid-{node}-Kestrel-Basalt"),
                true,
            );
            if node == 1 {
                server.notes = SHOWCASE_RUNBOOK.to_string();
            }
            let path = format!("Infrastructure/Datacenter/Physical Servers/{name}");
            let _ = db.add_entry_at_path(&path, server);
        }

        let creds = MasterCredentials::with_password("demo-master-password");
        let sess = VaultSession::from_unlocked(None, creds, db);
        self.sessions.push(sess);
        self.active_tab = self.sessions.len() - 1;
        self.status_message = shortcut_label(texts(self.settings.language).st_showcase);
    }
}

/// Markdown sample shown on the first showcase server.
const SHOWCASE_RUNBOOK: &str = "\
**Maintenance window** · Sunday 02:00–03:00 CET

- [x] Verify the latest backup
- [ ] Move active workloads before reboot

> Management traffic uses `VLAN 120`.

## Service checks

| Service | Owner | Status |
|---|---|---|
| Storage | Platform | Ready |
| Monitoring | Operations | Pending |

```
kubectl get nodes
kubectl get pods -A
```
";

impl RustPassApp {
    /// Renders the complete application layout (top bars, status bar, active view, and open modals).
    pub fn render_frame(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();

        let copies = std::mem::take(&mut ctx.plugin_or_default::<ClipboardOutput>().lock().pending);
        for text in copies {
            // Includes Ctrl+C/Ctrl+X from revealed passwords and other text fields.
            // On failure, never fall back to egui's unprotected clipboard writer.
            self.copy_with_auto_clear(texts(self.settings.language).st_text, &text);
        }

        self.render_top_bars(ui, &ctx);
        for (index, session) in self.sessions.iter_mut().enumerate() {
            if index != self.active_tab || session.saving || session.sidebar_collapsed {
                session.drag = None;
            }
        }
        self.render_status_bar(ui);

        if self.sessions.is_empty() {
            self.render_welcome_screen(ui);
        } else if self.sessions.get(self.active_tab).is_some_and(|s| s.saving) {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.centered_and_justified(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(40.0);
                        ui.spinner();
                        ui.add_space(10.0);
                        ui.weak(&self.status_message);
                    });
                });
            });
        } else if self
            .sessions
            .get(self.active_tab)
            .is_some_and(|s| s.db.is_none())
        {
            self.render_locked_tab_screen(ui);
        } else {
            self.render_unlocked_vault(ui, &ctx);
        }

        // Modals
        if let Some(act) = self
            .cmd_palette
            .ui(&ctx, &self.palette, self.settings.language)
        {
            self.trigger_action(act);
        }

        if let Some(action) = self.template_picker.ui(
            &ctx,
            &self.palette,
            self.settings.language,
            &mut self.settings.templates,
        ) {
            match action {
                PickerAction::Use(template) => self.start_new_entry(template),
                PickerAction::SettingsChanged => self.settings.save(),
            }
        }

        if self.editor_hidden() {
            let t = texts(self.settings.language);
            self.entry_editor.ui_hidden(&ctx, &self.palette, t);
        } else if let Some(saved) = self.entry_editor.ui(
            &ctx,
            &self.palette,
            texts(self.settings.language),
            &self.settings.password_generator,
        ) {
            let mut should_autosave = false;
            let created = saved.is_new.then_some(saved.entry.uuid);
            if let Some(sess) = self.sessions.get_mut(self.active_tab)
                && let Some(ref mut db) = sess.db
                && apply_saved_entry(db, saved, &mut sess.selected_entry)
            {
                sess.mark_dirty();
                sess.inspector_qr_cache = None;
                if let Some(id) = created {
                    vault_view::show_in_list(sess, id);
                }
                should_autosave = self.settings.auto_save_on_change && sess.path.is_some();
            }
            if should_autosave {
                self.save_active_vault(false);
            }
        }

        if let Some(code) = self.entry_editor.copy_code.take() {
            self.copy_with_auto_clear(texts(self.settings.language).ed_live_code, &code);
        }
        if let Some(secret) =
            self.generator_modal
                .ui(&ctx, &self.palette, texts(self.settings.language))
        {
            self.settings.password_generator = self.generator_modal.pw_opts.clone();
            self.settings.diceware_generator = self.generator_modal.dw_opts.clone();
            self.settings.save();
            self.copy_with_auto_clear(texts(self.settings.language).st_generated_password, &secret);
        }

        self.drop_stale_dialogs();
        if let Some(jump_id) = self
            .audit_modal
            .ui(&ctx, &self.palette, self.settings.language)
            && let Some(sess) = self.active_session_mut()
        {
            sess.sidebar_filter = SidebarFilter::AllEntries;
            sess.search_query.clear();
            sess.select_entry(Some(jump_id), false);
        }

        if self.db_settings_modal.open {
            self.db_settings_modal.password_ready = self.can_change_password();
            let palette = self.palette;
            if let Some(sess) = self.sessions.get_mut(self.active_tab)
                && let Some(ref mut db) = sess.db
                && self
                    .db_settings_modal
                    .ui(&ctx, db, &palette, texts(self.settings.language))
            {
                sess.mark_dirty();
                if self.db_settings_modal.revoked_legacy_browser() {
                    self.browser.invalidate_after_revocation();
                    ctx.request_repaint();
                } else {
                    self.sync_firefox_scope();
                }
                self.status_message = texts(self.settings.language)
                    .st_settings_updated
                    .to_string();
            }
        }

        if let Some((current, new)) = self.db_settings_modal.password_request.take() {
            self.change_password(current, new);
        }
        self.render_confirm_close_modal(&ctx);
        self.render_confirm_export_modal(&ctx);
        self.render_sync_conflict_modal(&ctx);
        self.render_browser_prompt_modal(&ctx);
        self.render_autotype_picker_modal(&ctx);

        show_shortcuts_window(
            &ctx,
            &mut self.show_shortcuts,
            &self.palette,
            self.settings.language,
        );
        show_about_window(
            &ctx,
            &mut self.show_about,
            &self.palette,
            self.settings.language,
        );
        let t = texts(self.settings.language);
        let previous_language = self.settings.language;
        let previous_mac_password = self.settings.allow_mac_password;
        let masked = self.settings.mask_passwords_by_default;
        let unlocked = self.active_session().is_some_and(|s| s.db.is_some());
        let (changed, open_vault_settings) = show_preferences(
            &ctx,
            &mut self.show_appearance,
            &mut self.preferences,
            unlocked,
            &mut self.settings,
            &self.palette,
            t,
        );
        self.refresh_showcase_status(previous_language);
        if open_vault_settings {
            self.trigger_action(PaletteAction::OpenDbSettings);
            ctx.request_repaint();
        }
        if changed {
            // A key's access constraints cannot change after creation.
            if !self.settings.quick_unlock_enabled
                || self.settings.allow_mac_password != previous_mac_password
            {
                self.biometric_probe = BiometricProbe::default();
                if let Some(BackgroundVaultOp::QuickUnlockTab { cancelled, .. }) = &self.bg_op {
                    cancelled.store(true, std::sync::atomic::Ordering::Release);
                }
                for session in &mut self.sessions {
                    session.sealed_quick_unlock = None;
                }
            }
            if !masked && self.settings.mask_passwords_by_default {
                for session in &mut self.sessions {
                    session.reveal_inspector_pw = false;
                    session.toggled_attrs.clear();
                }
            }
            self.apply_and_save_appearance(&ctx);
            ctx.request_repaint();
        }

        if self.close_viewport_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for RustPassApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // A queued suspend or lock must win over a simultaneous quick-unlock result.
        if matches!(self.bg_op, Some(BackgroundVaultOp::QuickUnlockTab { .. })) {
            self.poll_os_lock_events();
        }
        self.poll_background_op(ctx);
        if ctx.input(|i| i.viewport().close_requested()) && self.intercept_window_close() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        self.poll_clipboard_and_autolock(ctx);
        self.poll_os_lock_events();
        if self.settings.quick_unlock_enabled && self.bg_op.is_none() {
            let now = Instant::now();
            for session in &mut self.sessions {
                if let Some(token) = &session.sealed_quick_unlock
                    && !session
                        .path
                        .as_deref()
                        .is_some_and(|path| token.is_valid_for(path, now))
                {
                    session.sealed_quick_unlock = None;
                }
            }
            // Password-capable tokens remain usable when the built-in reader is covered.
            let locked = self.sessions.iter().any(|s| {
                s.sealed_quick_unlock
                    .as_ref()
                    .is_some_and(|token| token.policy == QuickUnlockPolicy::Standard)
            });
            if locked
                || (cfg!(any(windows, target_os = "linux"))
                    && self.sessions.iter().any(|s| s.db.is_some()))
            {
                self.biometric_probe.refresh(ctx, &self.biometric, locked);
            }
        }
        self.poll_browser_requests(ctx);
        self.poll_global_autotype(ctx);
        self.poll_external_changes(ctx);
        self.poll_privacy(ctx);
        #[cfg(all(target_os = "macos", feature = "macos-protected-capture"))]
        if macos_capture::failed() {
            return;
        }
        self.handle_shortcuts(ctx);

        if self.settings.theme == ThemeChoice::FollowSystem {
            // One registry read + restyle at most every 5 s, never per frame.
            let now = Instant::now();
            if now.duration_since(self.follow_system_last_poll) >= Duration::from_secs(5) {
                self.follow_system_last_poll = now;
                self.palette = apply_appearance(
                    ctx,
                    ThemeChoice::FollowSystem,
                    self.settings.density,
                    self.settings.font_scale_pct,
                );
            }
            ctx.request_repaint_after(Duration::from_secs(5));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        #[cfg(all(target_os = "macos", feature = "macos-protected-capture"))]
        if macos_capture::failed() {
            if macos_capture::recovery(ui, texts(self.settings.language)) {
                self.settings.screen_privacy = false;
                self.settings.save();
                self.poll_privacy(ui.ctx());
            }
            return;
        }
        self.render_frame(ui);
        #[cfg(all(target_os = "macos", feature = "macos-protected-capture"))]
        {
            // Apply a click before this frame reaches the Glow painter.
            self.poll_privacy(ui.ctx());
            macos_capture::caption(self.settings.language);
        }
    }
}

/// Writes the editor's entry into the vault; `false` when it holds no change, so that saving
/// an untouched entry adds neither a revision nor an unsaved mark.
fn apply_saved_entry(
    db: &mut Database,
    payload: SavedEntryPayload,
    selected_entry: &mut Option<Uuid>,
) -> bool {
    if payload.is_new {
        let new_id = payload.entry.uuid;
        if let Some(grp) = db.root.find_group_by_uuid_mut(payload.target_group_uuid) {
            grp.entries.push(payload.entry);
        } else {
            db.root.entries.push(payload.entry);
        }
        *selected_entry = Some(new_id);
    } else {
        let history_max = db.meta.history_max_items;
        let id = payload.entry.uuid;
        if let Some(existing) = db.root.find_entry_by_uuid_mut(id) {
            if *existing == payload.entry {
                return false;
            }
            existing.push_history_snapshot(history_max);
            let preserved_history = existing.history.clone();
            *existing = payload.entry;
            existing.history = preserved_history;
            existing.times.touch_modified();
        } else {
            // The file changed on disk while the vault was locked: keep what was typed.
            db.root.entries.push(payload.entry);
        }
        *selected_entry = Some(id);
    }
    true
}

impl RustPassApp {
    /// Async UI path: validates the welcome form and spawns the Argon2/open work on
    /// a worker thread; the result lands as a session once [`Self::poll_background_op`]
    /// sees the handle finish.
    fn start_welcome_op(&mut self) {
        if self.bg_op.is_some() {
            return;
        }
        self.welcome_error = None;
        let db_path_str = self.welcome_db_path.trim();
        if db_path_str.is_empty() {
            self.welcome_error = Some(texts(self.settings.language).st_path_required.to_string());
            return;
        }
        let db_path = PathBuf::from(db_path_str);
        let kf_opt = if self.welcome_keyfile_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.welcome_keyfile_path.trim()))
        };
        let pw_opt = if self.welcome_pw.is_empty() && kf_opt.is_some() {
            None
        } else {
            Some(self.welcome_pw.clone())
        };
        let t = texts(self.settings.language);

        match self.welcome_mode {
            WelcomeMode::UnlockExisting => {
                let thread_path = db_path.clone();
                let handle = std::thread::spawn(move || {
                    MasterCredentials::new(pw_opt, kf_opt.as_deref())
                        .and_then(|creds| {
                            Database::open_with_fingerprint(&thread_path, &creds)
                                .map(|(db, fp)| (db, creds, fp))
                        })
                        .map_err(|e| e.to_string())
                });
                self.bg_op = Some(BackgroundVaultOp::Welcome {
                    path: db_path,
                    handle,
                });
                self.welcome_pw.zeroize();
                self.status_message = t.busy_opening.to_string();
            }
            WelcomeMode::CreateNew => {
                if self.welcome_pw != self.welcome_pw_confirm {
                    self.welcome_error = Some(t.wl_pw_mismatch.to_string());
                    return;
                }
                let mut db = Database::new(self.welcome_vault_name.trim());
                for folder in ["General", "Internet", "Infrastructure", "Finance"] {
                    let _ = db.mkdir_p(folder);
                }
                let thread_path = db_path.clone();
                let handle = std::thread::spawn(move || {
                    let res = MasterCredentials::new(pw_opt, kf_opt.as_deref())
                        .and_then(|creds| {
                            db.save_atomic_with_fingerprint(&thread_path, &creds)
                                .map(|fp| (creds, fp))
                        })
                        .map_err(|e| e.to_string());
                    (db, res)
                });
                self.bg_op = Some(BackgroundVaultOp::Welcome {
                    path: db_path,
                    handle: async_welcome_handle(handle),
                });
                self.welcome_pw.zeroize();
                self.welcome_pw_confirm.zeroize();
                self.status_message = t.busy_creating.to_string();
            }
        }
    }

    /// Test helper: runs the real asynchronous path and waits for its result.
    #[cfg(test)]
    fn submit_welcome_form(&mut self) {
        let ctx = egui::Context::default();
        self.start_welcome_op();
        while self.bg_op.is_some() {
            self.poll_background_op(&ctx);
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

fn collect_initial_collapsed(group: &Group, out: &mut HashSet<Uuid>) {
    if !group.is_expanded {
        out.insert(group.uuid);
    }
    for child in &group.children {
        collect_initial_collapsed(child, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keyfile::write_new_keyfile;
    use crate::generator::estimate_password;
    use crate::model::KdbxVersion;
    use crate::model::{CipherAlgorithm, CustomAttribute};

    #[test]
    fn mac_password_never_enables_quick_unlock_by_itself() {
        struct Reader;
        impl BiometricVerifier for Reader {
            fn is_available(&self) -> bool {
                true
            }
            fn verify(&self, _: &str) -> Result<(), BiometricError> {
                panic!("no authentication at lock time")
            }
        }
        let probe = BiometricProbe::default();
        let mut settings = AppSettings {
            allow_mac_password: true,
            ..Default::default()
        };
        assert_eq!(probe.policy(&settings, &Reader), None);
        settings.quick_unlock_enabled = true;
        let expected = if cfg!(target_os = "macos") {
            QuickUnlockPolicy::MacUserPresence
        } else {
            QuickUnlockPolicy::Standard
        };
        assert_eq!(probe.policy(&settings, &Reader), Some(expected));
        settings.allow_mac_password = false;
        assert_eq!(
            probe.policy(&settings, &Reader),
            Some(QuickUnlockPolicy::Standard)
        );
    }

    #[test]
    fn biometric_probe_tracks_sensor_loss_and_return_while_locked() {
        struct Reader(bool);
        impl BiometricVerifier for Reader {
            fn is_available(&self) -> bool {
                self.0
            }
            fn verify(&self, _: &str) -> Result<(), BiometricError> {
                panic!("a probe must never prompt")
            }
        }
        let ctx = egui::Context::default();
        let mut probe = BiometricProbe::default();
        for available in [true, false, true] {
            let reader: std::sync::Arc<dyn BiometricVerifier> =
                std::sync::Arc::new(Reader(available));
            probe.last = None;
            probe.refresh(&ctx, &reader, true);
            let deadline = Instant::now() + Duration::from_secs(5);
            while probe.worker.is_some() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
                probe.refresh(&ctx, &reader, true);
            }
            assert_eq!(probe.available, available);
        }
    }

    #[test]
    fn drag_entry_and_undo_through_the_sidebar() {
        use egui::Event::{PointerButton, PointerMoved};
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.settings.language = Language::English;
        let mut db = Database::new("Example");
        let entry = Entry::new("Movable");
        let id = entry.uuid;
        db.root.entries.push(entry);
        let other = Entry::new("Other Movable");
        let previous = other.uuid;
        db.root.entries.push(other);
        let bin = db.ensure_recycle_bin();
        db.root.find_group_by_uuid_mut(bin).unwrap().name = "Bin".into();
        let mut dest = Group::new("Destination");
        dest.children.push(Group::new("Nested"));
        let folder = dest.uuid;
        db.root.children.push(dest);
        app.sessions.push(VaultSession::from_unlocked(
            None,
            MasterCredentials::default(),
            db,
        ));
        app.sessions[0].search_query = "Movable".into();
        app.sessions[0].collapsed_groups.insert(folder);
        for _ in 0..4 {
            frame_with_labels(&ctx, &mut app, vec![]);
        }
        let labels = frame_with_labels(&ctx, &mut app, vec![]);
        let point = |name: &str| {
            labels
                .iter()
                .find(|(l, _)| l.starts_with(name))
                .unwrap_or_else(|| panic!("missing {name}: {labels:?}"))
                .1
        };
        app.sessions[0].select_entry(Some(previous), false);
        let from = point("Movable,");
        let to = point("Destination");
        let button = |pos, pressed| PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        for (escape, release) in [(true, to), (false, point("Bin")), (false, to)] {
            let cancel = escape || release != to;
            for event in [
                PointerMoved(from),
                button(from, true),
                PointerMoved(from - egui::vec2(35., 0.)),
                PointerMoved(to),
            ] {
                frame_with_labels(&ctx, &mut app, vec![event]);
            }
            assert!(app.sessions[0].drag.is_some());
            if escape {
                press_key(&ctx, &mut app, Key::Escape);
            } else if cancel {
                frame_with_labels(&ctx, &mut app, vec![PointerMoved(release)]);
            } else {
                for _ in 0..40 {
                    frame_with_labels(&ctx, &mut app, vec![]);
                }
                assert!(!app.sessions[0].collapsed_groups.contains(&folder));
            }
            frame_with_labels(&ctx, &mut app, vec![button(release, false)]);
            frame_with_labels(&ctx, &mut app, vec![]);
            assert!(app.sessions[0].drag.is_none());
            assert_eq!(
                app.sessions[0].selected_entry,
                Some(if cancel { previous } else { id })
            );
            let session = &app.sessions[0];
            assert_eq!(session.search_query, "Movable");
            assert_eq!(session.dirty, !cancel);
            assert_eq!(
                session
                    .db
                    .as_ref()
                    .unwrap()
                    .root
                    .find_group_by_uuid(folder)
                    .unwrap()
                    .find_entry_by_uuid(id)
                    .is_some(),
                !cancel
            );
        }
        click_label(&ctx, &mut app, "Undo move");
        let session = &app.sessions[0];
        assert_eq!(session.db.as_ref().unwrap().root.entries[0].uuid, id);
        assert!(session.undo_move.is_none());
    }
    #[test]
    fn drag_group_into_folder_then_to_root_and_undo() {
        use egui::Event::{PointerButton, PointerMoved};
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.settings.language = Language::English;
        let mut db = Database::new("Example");
        let mut source = Group::new("Servers");
        let id = source.uuid;
        source.children.push(Group::new("Nested"));
        let to = Group::new("Work");
        let parent = to.uuid;
        db.root.children = vec![source, to];
        app.sessions.push(VaultSession::from_unlocked(
            None,
            MasterCredentials::default(),
            db,
        ));
        for root in [false, true] {
            for _ in 0..4 {
                frame_with_labels(&ctx, &mut app, vec![]);
            }
            let labels = frame_with_labels(&ctx, &mut app, vec![]);
            let point = |name: &str| {
                labels
                    .iter()
                    .find(|(l, _)| l == name)
                    .unwrap_or_else(|| panic!("missing {name}: {labels:?}"))
                    .1
            };
            let from = point("Servers");
            let button = |pos, pressed| PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            for event in [
                PointerMoved(from),
                button(from, true),
                PointerMoved(from + egui::vec2(35., 0.)),
            ] {
                frame_with_labels(&ctx, &mut app, vec![event]);
            }
            assert!(app.sessions[0].drag.is_some());
            let headers = frame_with_labels(&ctx, &mut app, vec![]);
            let target = if root {
                headers
                    .iter()
                    .find(|(l, _)| l == "Move to top level")
                    .unwrap()
                    .1
            } else {
                point("Work")
            };
            frame_with_labels(&ctx, &mut app, vec![PointerMoved(target)]);
            frame_with_labels(&ctx, &mut app, vec![button(target, false)]);
            let tree = &app.sessions[0].db.as_ref().unwrap().root;
            assert_eq!(tree.group_path(id).unwrap().len(), if root { 1 } else { 2 });
        }
        click_label(&ctx, &mut app, "Undo move");
        let tree = &app.sessions[0].db.as_ref().unwrap().root;
        assert_eq!(
            tree.find_group_by_uuid(parent).unwrap().children[0].uuid,
            id
        );
    }

    fn temp_test_file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "rustpass_gui_{}_{}_{name}",
            std::process::id(),
            Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn manual_language_toggle_overrides_system_language() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        assert!(app.settings.in_memory);
        app.settings.language = Language::English;
        app.settings.follow_system_language = true;
        app.trigger_action(PaletteAction::ToggleLanguage);
        assert_eq!(app.settings.language, Language::French);
        assert!(!app.settings.follow_system_language);
    }

    #[test]
    fn test_gui_welcome_screen_and_database_creation() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());

        assert!(app.sessions.is_empty());
        assert_eq!(app.welcome_mode, WelcomeMode::UnlockExisting);

        // Switch to create mode
        app.welcome_mode = WelcomeMode::CreateNew;
        app.welcome_vault_name = "My Personal Vault".to_string();

        let db_file = temp_test_file("create_test.kdbx");
        app.welcome_db_path = db_file.display().to_string();

        // 1. Password mismatch validation
        app.welcome_pw = "Secret#12345".to_string();
        app.welcome_pw_confirm = "Secret#Different".to_string();
        app.submit_welcome_form();

        assert_eq!(
            app.welcome_error.as_deref(),
            Some("Master passwords do not match.")
        );
        assert!(app.sessions.is_empty());

        // 2. Successful creation with keyfile
        let key_file = temp_test_file("vault.keyx");
        write_new_keyfile(&key_file, true).expect("write keyfile");
        app.welcome_keyfile_path = key_file.display().to_string();

        app.welcome_pw = "Secret#12345".to_string();
        app.welcome_pw_confirm = "Secret#12345".to_string();
        app.submit_welcome_form();

        assert!(app.welcome_error.is_none());
        assert_eq!(app.sessions.len(), 1);
        assert!(db_file.is_file());

        let sess = app.active_session().expect("active session");
        assert_eq!(sess.path, Some(db_file.clone()));
        assert!(!sess.dirty);

        let db = sess.db.as_ref().expect("opened database");
        assert_eq!(db.meta.database_name, "My Personal Vault");
        assert_eq!(db.root.name, "My Personal Vault");

        // Verify default folders were created
        let group_names: Vec<&str> = db.root.children.iter().map(|g| g.name.as_str()).collect();
        assert!(group_names.contains(&"General"));
        assert!(group_names.contains(&"Internet"));
        assert!(group_names.contains(&"Infrastructure"));
        assert!(group_names.contains(&"Finance"));

        let _ = std::fs::remove_file(&db_file);
        let _ = std::fs::remove_file(&key_file);
    }

    #[test]
    fn test_gui_group_creation_and_nested_hierarchy() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        assert_eq!(app.sessions.len(), 1);

        let sess = app.active_session_mut().expect("active session");
        let db = sess.db.as_mut().expect("db");

        // 1. Add group under root
        let root_id = db.root.uuid;
        sess.sidebar_filter = SidebarFilter::Group(root_id);
        sess.new_group_prompt = Some("SecOps".to_string());

        // Simulate Add button click
        let name = sess.new_group_prompt.take().unwrap();
        let parent = db.root.find_group_by_uuid_mut(root_id).expect("root");
        parent.children.push(Group::new(name));
        sess.dirty = true;

        let secops_grp = db
            .root
            .children
            .iter()
            .find(|g| g.name == "SecOps")
            .expect("SecOps");
        let secops_id = secops_grp.uuid;

        // 2. Add nested group under SecOps
        sess.sidebar_filter = SidebarFilter::Group(secops_id);
        sess.new_group_prompt = Some("Kubernetes".to_string());

        let nested_name = sess.new_group_prompt.take().unwrap();
        let parent = db.root.find_group_by_uuid_mut(secops_id).expect("secops");
        parent.children.push(Group::new(nested_name));

        let k8s_grp = db
            .root
            .find_group_by_uuid(secops_id)
            .unwrap()
            .children
            .iter()
            .find(|g| g.name == "Kubernetes")
            .expect("k8s");
        assert_eq!(k8s_grp.name, "Kubernetes");
        assert!(sess.dirty);
    }

    #[test]
    fn test_gui_entry_editor_modal_and_apply_saved_entry() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );

        let target_group = app
            .active_session()
            .unwrap()
            .db
            .as_ref()
            .unwrap()
            .root
            .children[0]
            .uuid;
        let gen_opts = app.settings.password_generator.clone();

        // 1. Open new entry editor
        app.entry_editor.open_new(
            target_group,
            "admin@corp",
            &gen_opts,
            KdbxVersion::default(),
        );
        assert!(app.entry_editor.open);
        assert!(app.entry_editor.is_new);
        assert_eq!(app.entry_editor.draft.username, "admin@corp");

        // 2. Populate entry details
        app.entry_editor.draft.title = "Production Ingress".to_string();
        app.entry_editor.password_plain = "ClusterSecret#2026!".to_string();
        app.entry_editor.draft.url = "https://ingress.corp.internal".to_string();
        app.entry_editor.draft.notes = "Primary Gateway".to_string();
        app.entry_editor.tags_csv = "k8s, prod, network".to_string();
        app.entry_editor.otp_raw = "JBSWY3DPEHPK3PXP".to_string();

        // 3. Add custom attribute
        app.entry_editor
            .draft
            .custom_attributes
            .push(CustomAttribute {
                key: "AccessTier".to_string(),
                value: ProtectedString::new("Level-4"),
                protected: true,
            });

        // 4. Add attachment
        app.entry_editor.draft.attachments.push(Attachment {
            name: "ingress_cert.pem".to_string(),
            data: b"CERT_DATA_BYTES".to_vec(),
            protected: false,
        });

        // 5. Submit modal
        app.entry_editor.draft.password = ProtectedString::new(&app.entry_editor.password_plain);
        app.entry_editor.draft.otp = Some(ProtectedString::new(&app.entry_editor.otp_raw));
        app.entry_editor.draft.tags = app
            .entry_editor
            .tags_csv
            .split(',')
            .map(|s| s.trim().to_string())
            .collect();

        let payload = SavedEntryPayload {
            is_new: true,
            target_group_uuid: target_group,
            entry: app.entry_editor.draft.clone(),
        };
        app.entry_editor.open = false;

        let entry_uuid = payload.entry.uuid;
        let sess = app.active_session_mut().unwrap();
        let db = sess.db.as_mut().unwrap();
        apply_saved_entry(db, payload, &mut sess.selected_entry);

        assert_eq!(sess.selected_entry, Some(entry_uuid));
        let created = db
            .root
            .find_entry_by_uuid(entry_uuid)
            .expect("created entry");
        assert_eq!(created.title, "Production Ingress");
        assert_eq!(created.username, "admin@corp");
        assert_eq!(created.password.as_str(), "ClusterSecret#2026!");
        assert_eq!(created.tags, vec!["k8s", "prod", "network"]);
        assert_eq!(created.attachments.len(), 1);
        assert_eq!(created.attachments[0].name, "ingress_cert.pem");

        // Verify live TOTP generation works for this created entry
        let totp = TotpConfig::from_entry(created).expect("valid totp config");
        let (code, remaining) = totp.generate_now().expect("totp token");
        assert_eq!(code.len(), 6);
        assert!(remaining <= 30);
    }

    #[test]
    fn test_gui_additional_websites_are_edited_and_empty_ones_dropped() {
        let ctx = egui::Context::default();
        let args = GuiCliArgs {
            showcase: true,
            ..Default::default()
        };
        let mut app = RustPassApp::new_for_test(&ctx, args);
        let sess = app.active_session().expect("session");
        let db = sess.db.as_ref().expect("unlocked");
        let mut entry = db.all_entries(false)[0].1.clone();
        entry.add_additional_url("https://backup.example");

        app.entry_editor.open_edit(&entry, KdbxVersion::default());
        app.entry_editor.draft.add_additional_url("");
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
        output.textures_delta.clear();
        let saved = app.entry_editor.commit(texts(Language::English));
        let saved = saved.expect("valid entry").entry;
        let urls: Vec<&str> = saved.additional_urls().collect();
        assert_eq!(urls, ["https://backup.example"]);
    }

    #[test]
    fn test_gui_entry_edit_version_history_and_cloning() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );

        let sess = app.active_session_mut().expect("active session");
        let db = sess.db.as_mut().expect("db");
        let orig_entry_id = sess.selected_entry.expect("selected entry");
        let orig_entry = db
            .root
            .find_entry_by_uuid(orig_entry_id)
            .expect("entry")
            .clone();

        assert_eq!(orig_entry.history.len(), 0);

        // 1. Edit entry (change password)
        let mut edited = orig_entry.clone();
        edited.password = ProtectedString::new("NewUpdatedPassword#2026!");

        let payload = SavedEntryPayload {
            is_new: false,
            target_group_uuid: db.root.uuid,
            entry: edited,
        };
        apply_saved_entry(db, payload, &mut sess.selected_entry);

        let updated = db
            .root
            .find_entry_by_uuid(orig_entry_id)
            .expect("updated entry");
        assert_eq!(updated.password.as_str(), "NewUpdatedPassword#2026!");
        assert_eq!(updated.history.len(), 1);
        assert_eq!(
            updated.history[0].password.as_str(),
            orig_entry.password.as_str()
        );

        // Saving an untouched entry adds no revision.
        let same = SavedEntryPayload {
            is_new: false,
            target_group_uuid: db.root.uuid,
            entry: updated.clone(),
        };
        assert!(!apply_saved_entry(db, same, &mut sess.selected_entry));
        let untouched = db.root.find_entry_by_uuid(orig_entry_id).unwrap();
        assert_eq!(untouched.history.len(), 1);

        // 2. Clone entry
        app.trigger_action(PaletteAction::CloneEntry);
        let cloned_id = app
            .active_session()
            .unwrap()
            .selected_entry
            .expect("cloned entry");
        assert_ne!(cloned_id, orig_entry_id);

        let db = app.active_session().unwrap().db.as_ref().unwrap();
        let cloned = db.root.find_entry_by_uuid(cloned_id).expect("cloned");
        assert!(cloned.title.ends_with("(Copy)"));
        assert_eq!(cloned.history.len(), 0);
        assert_eq!(
            db.root.entry_group_path(cloned_id),
            db.root.entry_group_path(orig_entry_id),
            "a copy belongs to the group of its original"
        );

        // 3. Delete original entry (moves to recycle bin)
        let sess = app.active_session_mut().unwrap();
        sess.selected_entry = Some(orig_entry_id);
        app.trigger_action(PaletteAction::DeleteEntry);

        let db = app.active_session().unwrap().db.as_ref().unwrap();
        // Entry is no longer in active engineering group
        let bin_uuid = db.meta.recycle_bin_uuid;
        assert!(!bin_uuid.is_nil());
        let bin = db.root.find_group_by_uuid(bin_uuid).expect("recycle bin");
        assert!(bin.find_entry_by_uuid(orig_entry_id).is_some());
    }

    #[test]
    fn test_gui_generator_audit_settings_modals() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );

        // 1. Password Generator modal
        app.generator_modal.open = true;
        app.generator_modal.pw_opts.length = 32;
        app.generator_modal.pw_opts.lowercase = true;
        app.generator_modal.pw_opts.uppercase = true;
        app.generator_modal.pw_opts.numbers = true;
        app.generator_modal.pw_opts.special = true;
        app.generator_modal.pw_opts.ensure_every_group = true;
        app.generator_modal.regenerate();

        assert_eq!(app.generator_modal.current_output.len(), 32);
        let est = estimate_password(&app.generator_modal.current_output);
        assert!(est.entropy_bits >= 160.0);

        // 2. Security Audit modal
        app.trigger_action(PaletteAction::OpenSecurityAudit);
        assert!(app.audit_modal.open);
        assert!(app.audit_modal.report.is_some());
        let rep = app.audit_modal.report.as_ref().unwrap();
        assert!(rep.total_entries >= 5);
        assert!(rep.weak_count >= 1);
        assert!(rep.http_count >= 1);

        // 3. Database Settings modal
        app.trigger_action(PaletteAction::OpenDbSettings);
        assert!(app.db_settings_modal.open);
        assert_eq!(app.db_settings_modal.cipher, CipherAlgorithm::ChaCha20);
        app.db_settings_modal.cipher = CipherAlgorithm::Aes256Cbc;
        app.db_settings_modal.argon2_mib = 128;
        app.db_settings_modal.argon2_iterations = 4;

        let new_cipher = app.db_settings_modal.cipher;
        let sess = app.active_session_mut().unwrap();
        let db = sess.db.as_mut().unwrap();
        db.cipher = new_cipher;
        assert_eq!(db.cipher, CipherAlgorithm::Aes256Cbc);
    }

    #[test]
    fn test_gui_lock_and_unlock_flow() {
        let ctx = egui::Context::default();
        let db_file = temp_test_file("lock_test.kdbx");

        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.welcome_mode = WelcomeMode::CreateNew;
        app.welcome_vault_name = "Lockable Vault".to_string();
        app.welcome_db_path = db_file.display().to_string();
        app.welcome_pw = "LockMaster#2026!".to_string();
        app.welcome_pw_confirm = "LockMaster#2026!".to_string();
        app.submit_welcome_form();

        assert_eq!(app.sessions.len(), 1);
        assert!(app.active_session().unwrap().db.is_some());

        // 1. Lock vault
        app.trigger_action(PaletteAction::LockVault);
        assert!(app.active_session().unwrap().db.is_none());

        // 2. Unlock with wrong password
        let sess = app.active_session_mut().unwrap();
        sess.unlock_pw_buf = "WrongPassword".to_string();
        let creds_fail = MasterCredentials::with_password(&sess.unlock_pw_buf);
        let open_res = Database::open(&db_file, &creds_fail);
        assert!(open_res.is_err());

        // The same failure through the interface, in its language.
        app.settings.language = Language::French;
        app.start_tab_unlock();
        while app.bg_op.is_some() {
            std::thread::sleep(Duration::from_millis(5));
            app.poll_background_op(&ctx);
        }
        assert_eq!(
            app.active_session().unwrap().unlock_error.as_deref(),
            Some(texts(Language::French).st_wrong_credentials)
        );
        assert!(app.status_message.is_empty(), "no longer opening");
        let sess = app.active_session_mut().unwrap();

        // 3. Unlock with correct password
        sess.unlock_pw_buf = "LockMaster#2026!".to_string();
        let creds_ok = MasterCredentials::with_password(&sess.unlock_pw_buf);
        let db = Database::open(&db_file, &creds_ok).expect("unlock ok");
        sess.db = Some(db);
        sess.credentials = creds_ok;
        sess.unlock_pw_buf.clear();

        assert!(app.active_session().unwrap().db.is_some());

        let _ = std::fs::remove_file(&db_file);
    }

    #[test]
    fn test_gui_render_frame_simulation_without_panics() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );

        let render_pass = |app: &mut RustPassApp| {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                app.render_frame(ui);
            });
            output.textures_delta.clear();
        };

        // Simulate frame render 1: Unlocked 3-pane layout
        render_pass(&mut app);

        // Simulate frame render 2: Generator Modal open
        app.generator_modal.open = true;
        render_pass(&mut app);
        app.generator_modal.open = false;

        // Simulate frame render 3: Entry Editor open
        app.entry_editor.open = true;
        render_pass(&mut app);
        app.entry_editor.open = false;

        // Simulate frame render 4: Security Audit open
        app.audit_modal.open = true;
        render_pass(&mut app);
        app.audit_modal.open = false;

        // Simulate frame render 5: DB Settings open
        app.db_settings_modal.open = true;
        render_pass(&mut app);
        app.db_settings_modal.open = false;

        // Simulate frame render 6: Welcome Screen
        app.sessions.clear();
        render_pass(&mut app);
    }

    #[test]
    fn test_gui_background_open_completes_via_polling() {
        let ctx = egui::Context::default();
        let db_file = temp_test_file("bg_open_test.kdbx");

        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.welcome_mode = WelcomeMode::CreateNew;
        app.welcome_vault_name = "BG Vault".to_string();
        app.welcome_db_path = db_file.display().to_string();
        app.welcome_pw = "BgMaster#2026!".to_string();
        app.welcome_pw_confirm = "BgMaster#2026!".to_string();

        // Async path used by the UI: spawn, then simulate frames until done.
        app.start_welcome_op();
        assert!(app.bg_op.is_some(), "op must be in flight");
        assert!(app.sessions.is_empty(), "no session before completion");

        let mut spins = 0;
        while app.bg_op.is_some() && spins < 600 {
            spins += 1;
            app.poll_background_op(&ctx);
            if app.bg_op.is_some() {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        assert!(app.bg_op.is_none(), "op must settle");
        assert_eq!(app.sessions.len(), 1, "session lands after the op");
        assert!(app.active_session().unwrap().db.is_some());
        // The poll loop requested repaints while pending (no assertion needed; the
        // headless context absorbs them).

        // Async save path: take the db out, spawn, poll until restored.
        app.active_session_mut().unwrap().dirty = true;
        app.save_active_vault(false);
        assert!(app.active_session().unwrap().saving, "saving flag set");
        assert!(app.active_session().unwrap().db.is_none(), "db in flight");
        spins = 0;
        while app.bg_op.is_some() && spins < 600 {
            spins += 1;
            app.poll_background_op(&ctx);
            if app.bg_op.is_some() {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let sess = app.active_session().unwrap();
        assert!(sess.db.is_some(), "db restored after save");
        assert!(!sess.saving);
        assert!(!sess.dirty, "save marks clean");

        let _ = std::fs::remove_file(&db_file);
    }

    #[test]
    fn test_gui_trash_and_group_management_render_and_act() {
        let ctx = egui::Context::default();
        let db_file = temp_test_file("trash_test.kdbx");

        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.welcome_mode = WelcomeMode::CreateNew;
        app.welcome_vault_name = "Trash Vault".to_string();
        app.welcome_db_path = db_file.display().to_string();
        app.welcome_pw = "TrashMaster#2026!".to_string();
        app.welcome_pw_confirm = "TrashMaster#2026!".to_string();
        app.submit_welcome_form();

        // Trash one entry, then select the Recycle Bin group in the sidebar.
        let entry_uuid = {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            let id = db
                .add_entry_at_path("T/DeleteMe", Entry::new("DeleteMe"))
                .expect("add");
            db.delete_entry_by_uuid(id, false).expect("to bin");
            sess.sidebar_filter = SidebarFilter::Group(db.meta.recycle_bin_uuid);
            sess.selected_entry = Some(id);
            id
        };

        // Rendering with the bin selected (management row) and a trashed entry
        // selected (inspector banner) must not panic.
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            app.render_frame(ui);
        });
        output.textures_delta.clear();

        // Inspector restore action path.
        {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            db.restore_entry_from_recycle_bin(entry_uuid)
                .expect("restore");
            assert!(db.root.entries.iter().any(|e| e.uuid == entry_uuid));
        }

        // Group rename + delete path.
        let group_uuid = {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            let _ = db.mkdir_p("ToManage");
            let id = db.resolve_group("ToManage").expect("group").uuid;
            db.rename_group_by_uuid(id, "Managed").expect("rename");
            db.remove_group_by_uuid(id).expect("delete group");
            id
        };
        {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_ref().unwrap();
            assert!(db.root.find_group_by_uuid(group_uuid).is_none());
        }

        let _ = std::fs::remove_file(&db_file);
    }

    #[test]
    fn test_gui_renders_fully_in_french_without_panics() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        app.settings.language = crate::i18n::Language::French;

        // Full FR render of the unlocked layout + every modal.
        let render_pass = |app: &mut RustPassApp| {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                app.render_frame(ui);
            });
            output.textures_delta.clear();
        };
        render_pass(&mut app);
        app.entry_editor.open = true;
        render_pass(&mut app);
        app.entry_editor.open = false;
        app.generator_modal.open = true;
        render_pass(&mut app);
        app.generator_modal.open = false;
        app.audit_modal.open = true;
        render_pass(&mut app);
        app.audit_modal.open = false;
        app.db_settings_modal.open = true;
        render_pass(&mut app);
        app.db_settings_modal.open = false;

        // The localized bundle must be complete enough for the toolbar keys.
        let t = crate::i18n::texts(crate::i18n::Language::French);
        assert!(t.tb_add_entry.to_lowercase().contains("entrée"));
        assert!(t.ins_password.to_lowercase().contains("passe"));
    }

    #[test]
    fn test_gui_close_confirm_modal_protects_dirty_sessions() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        assert_eq!(app.sessions.len(), 1);
        app.active_session_mut().unwrap().dirty = true;

        // Ctrl+W / tab-x path on a dirty session must NOT discard it directly.
        app.request_close(PendingClose::Tab(0));
        assert!(app.pending_close.is_some(), "confirm modal must be pending");
        assert_eq!(
            app.sessions.len(),
            1,
            "session must survive until confirmed"
        );

        // Rendering with the confirm modal open must not panic.
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            app.render_frame(ui);
        });
        output.textures_delta.clear();

        // A path-less dirty vault cannot be saved: save_all_dirty reports it.
        assert_eq!(app.save_all_dirty(), 1);
        assert_eq!(app.sessions.len(), 1);

        // Explicit discard executes the close.
        let quit = app.execute_pending_close();
        assert!(!quit);
        assert!(app.sessions.is_empty());
        assert!(app.pending_close.is_none());
    }

    #[test]
    fn test_gui_another_entry_opens_at_its_title() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        // Draws one frame and returns how far down the entry's title is.
        let title_y = |app: &mut RustPassApp, title: &str, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1240.0, 560.0),
                )),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.render_frame(ui));
            output.textures_delta.clear();
            let tree = output.platform_output.accesskit_update.expect("enabled");
            tree.nodes
                .iter()
                .filter(|(_, n)| n.value() == Some(title) || n.label() == Some(title))
                .filter_map(|(_, n)| n.bounds())
                .filter(|b| b.x0 > 580.0)
                .map(|b| b.y0)
                .next()
        };
        let uuid_of = |app: &RustPassApp, title: &str| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            let all = db.all_entries(false);
            all.iter().find(|(_, e)| e.title == title).unwrap().1.uuid
        };
        let (first, second) = ("ESXi-Node-01", "GitHub Enterprise");
        let ids = (uuid_of(&app, first), uuid_of(&app, second));

        app.active_session_mut().unwrap().selected_entry = Some(ids.0);
        for _ in 0..3 {
            title_y(&mut app, first, vec![]);
        }
        let top = title_y(&mut app, first, vec![]).expect("title drawn");
        let wheel = egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -300.0),
            phase: egui::TouchPhase::Move,
            source: egui::MouseWheelSource::Unknown,
            modifiers: Modifiers::NONE,
        };
        let over = egui::Event::PointerMoved(egui::pos2(900.0, 300.0));
        title_y(&mut app, first, vec![over]);
        title_y(&mut app, first, vec![wheel]);
        for _ in 0..20 {
            title_y(&mut app, first, vec![]);
        }
        assert!(
            title_y(&mut app, first, vec![]).is_none_or(|y| y < top - 50.0),
            "the page scrolled"
        );

        app.active_session_mut().unwrap().selected_entry = Some(ids.1);
        for _ in 0..3 {
            title_y(&mut app, second, vec![]);
        }
        let y = title_y(&mut app, second, vec![]).expect("title drawn");
        assert!((y - top).abs() < 1.0, "title at {y}, expected {top}");
    }

    #[test]
    fn test_gui_window_close_button_protects_edits() {
        let ctx = egui::Context::default();
        let cli = || GuiCliArgs {
            showcase: true,
            ..Default::default()
        };

        // Nothing to lose: the window closes at once.
        let mut app = RustPassApp::new_for_test(&ctx, cli());
        assert!(!app.intercept_window_close());

        // Unsaved changes: the window stays, with the confirmation pending.
        let mut app = RustPassApp::new_for_test(&ctx, cli());
        app.active_session_mut().unwrap().dirty = true;
        assert!(app.intercept_window_close());
        assert_eq!(app.pending_close, Some(PendingClose::Quit));

        // A save in flight: the window waits for it, then closes without a question.
        let mut app = RustPassApp::new_for_test(&ctx, cli());
        let sess = app.active_session_mut().unwrap();
        (sess.dirty, sess.saving) = (true, true);
        assert!(app.intercept_window_close());
        app.settle_pending_close();
        assert!(!app.close_viewport_requested, "the save is still running");
        let sess = app.active_session_mut().unwrap();
        (sess.dirty, sess.saving) = (false, false);
        app.settle_pending_close();
        assert!(app.close_viewport_requested);
        assert!(!app.intercept_window_close(), "the second request goes on");
    }

    #[test]
    fn test_gui_clean_close_executes_without_modal() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        app.request_close(PendingClose::Tab(0));
        assert!(app.sessions.is_empty(), "clean session closes immediately");
        assert!(app.pending_close.is_none());
    }

    #[test]
    fn test_gui_idle_autolock_fires_after_deadline_and_saves_dirty() {
        let ctx = egui::Context::default();
        let db_file = temp_test_file("idle_lock_test.kdbx");

        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.welcome_mode = WelcomeMode::CreateNew;
        app.welcome_vault_name = "Idle Vault".to_string();
        app.welcome_db_path = db_file.display().to_string();
        app.welcome_pw = "IdleMaster#2026!".to_string();
        app.welcome_pw_confirm = "IdleMaster#2026!".to_string();
        app.submit_welcome_form();
        assert!(app.active_session().unwrap().db.is_some());

        // Simulate an edit after the save (dirty) …
        {
            let sess = app.active_session_mut().unwrap();
            sess.dirty = true;
            let db = sess.db.as_mut().unwrap();
            let mut e = Entry::new("IdleCreated");
            e.username = "idle-user".to_string();
            let _ = db.add_entry_at_path("IdleGroup/IdleCreated", e);
        }
        // … then idle far past auto_lock_idle_seconds.
        app.last_interaction =
            Instant::now() - Duration::from_secs(app.settings.auto_lock_idle_seconds + 5);
        app.poll_clipboard_and_autolock(&ctx);

        let sess = app.active_session().unwrap();
        assert!(sess.db.is_none(), "vault must have locked while idle");
        assert!(!sess.dirty, "edits must have been saved before locking");

        // The pre-lock save preserved the edit on disk.
        let creds = MasterCredentials::with_password("IdleMaster#2026!");
        let reopened = Database::open(&db_file, &creds).expect("reopen after idle lock");
        assert!(reopened.resolve_entry("IdleGroup/IdleCreated").is_ok());

        let _ = std::fs::remove_file(&db_file);
    }

    #[test]
    fn test_gui_clipboard_intercepts_even_end_of_pass_copies() {
        struct LateCopy;
        impl egui::Plugin for LateCopy {
            fn debug_name(&self) -> &'static str {
                "late copy test"
            }

            fn on_end_pass(&mut self, ui: &mut egui::Ui) {
                ui.ctx().copy_text("dummy revealed secret".to_string());
                ui.ctx().send_cmd(egui::OutputCommand::TextSelectionSettled(
                    "dummy selected secret".to_string(),
                ));
                ui.ctx()
                    .open_url(egui::OpenUrl::new_tab("https://example.com"));
            }
        }

        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        ctx.add_plugin(LateCopy);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
        output.textures_delta.clear();
        assert!(
            output
                .platform_output
                .commands
                .iter()
                .all(|command| { matches!(command, egui::OutputCommand::OpenUrl(_)) })
        );
        assert!(!output.platform_output.commands.is_empty());
        let handler = ctx.plugin::<ClipboardOutput>();
        let pending = std::mem::take(&mut handler.lock().pending);
        assert!(!pending.is_empty());
        assert!(
            pending
                .iter()
                .all(|text| text.as_str() == "dummy revealed secret")
        );

        // The application's next frame consumes pending copies via its guarded writer.
        handler.lock().pending = pending;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            app.render_frame(ui);
            assert!(handler.lock().pending.is_empty());
        });
        output.textures_delta.clear();
        assert!(
            output
                .platform_output
                .commands
                .iter()
                .all(|command| { !matches!(command, egui::OutputCommand::CopyText(_)) })
        );
    }

    #[test]
    fn test_gui_clipboard_copy_cut_and_paste_from_revealed_text() {
        let ctx = egui::Context::default();
        ctx.plugin_or_default::<ClipboardOutput>();
        let mut text = "dummy secret".to_string();
        let id = egui::Id::unique("clipboard text test");
        let mut render = |events: Vec<egui::Event>, masked: bool| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::TextEdit::singleline(&mut text)
                        .id(id)
                        .password(masked)
                        .show(ui)
                        .response
                        .request_focus();
                },
            );
            output.textures_delta.clear();
            assert!(output.platform_output.commands.is_empty());
        };
        let select_all = || egui::Event::Key {
            key: Key::A,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::COMMAND,
        };
        render(vec![], false);
        render(vec![select_all(), egui::Event::Copy], false);
        let handler = ctx.plugin::<ClipboardOutput>();
        let copies = std::mem::take(&mut handler.lock().pending);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].as_str(), "dummy secret");

        // Masked password fields retain egui's existing no-copy behavior.
        render(vec![egui::Event::Copy], true);
        assert!(handler.lock().pending.is_empty());

        render(vec![egui::Event::Cut], false);
        let copies = std::mem::take(&mut handler.lock().pending);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].as_str(), "dummy secret");
        render(
            vec![egui::Event::Paste("pasted-ą-secret".to_string())],
            false,
        );
        assert!(handler.lock().pending.is_empty());
        assert_eq!(text, "pasted-ą-secret");
    }

    #[test]
    fn test_gui_relay_layout_browsing_not_dirty_and_tabs_isolated() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());

        // Build two distinct databases in two tabs.
        let mut db_a = Database::new("Infra");
        let mut esxi = Entry::new("ESXi-Node-01");
        esxi.username = "root".to_string();
        esxi.password = ProtectedString::new("StrongInfra#2026!");
        esxi.url = "https://idrac-01.example".to_string();
        esxi.notes = "Maintenance checklist".to_string();
        esxi.set_custom_attribute("Rack", "R12-U4", false);
        let esxi_uuid = db_a
            .add_entry_at_path("Work/Datacenter/Physical Servers/ESXi-Node-01", esxi)
            .expect("add esxi");
        let work_uuid = db_a.resolve_group("Work").expect("work").uuid;
        let phys_uuid = db_a
            .resolve_group("Work/Datacenter/Physical Servers")
            .expect("phys")
            .uuid;

        // Verify full group path helper.
        let path = db_a.root.entry_group_path(esxi_uuid).expect("entry path");
        let names: Vec<&str> = path.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(names, vec!["Work", "Datacenter", "Physical Servers"]);
        let gpath = db_a.root.group_path(phys_uuid).expect("group path");
        assert_eq!(
            gpath.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>(),
            vec!["Work", "Datacenter", "Physical Servers"]
        );

        let mut db_b = Database::new("Personal");
        let mut mail = Entry::new("Mail");
        mail.username = "me@example.com".to_string();
        let mail_uuid = db_b
            .add_entry_at_path("Email/Mail", mail)
            .expect("add mail");
        let email_group_uuid = db_b.resolve_group("Email").expect("email group").uuid;

        let creds_a = MasterCredentials::new(Some("PassA#2026".to_string()), None).unwrap();
        let creds_b = MasterCredentials::new(Some("PassB#2026".to_string()), None).unwrap();
        app.sessions
            .push(VaultSession::from_unlocked(None, creds_a, db_a));
        app.sessions
            .push(VaultSession::from_unlocked(None, creds_b, db_b));
        app.active_tab = 0;

        let render_pass = |app: &mut RustPassApp| {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                app.render_frame(ui);
            });
            output.textures_delta.clear();
        };

        // Tab 0: collapse a branch, scope to Physical Servers, search, collapse sidebar, render.
        {
            let s0 = &mut app.sessions[0];
            s0.collapsed_groups.insert(work_uuid);
            s0.sidebar_filter = SidebarFilter::Group(phys_uuid);
            s0.selected_entry = Some(esxi_uuid);
            s0.search_query = "ESXi".to_string();
            s0.sidebar_collapsed = false;
        }
        render_pass(&mut app);
        app.sessions[0].sidebar_collapsed = true;
        render_pass(&mut app);

        // Switch to Tab 1: verify independent selection, filter, collapse state, and search.
        app.active_tab = 1;
        {
            let s1 = &mut app.sessions[1];
            s1.sidebar_filter = SidebarFilter::Group(email_group_uuid);
            s1.selected_entry = Some(mail_uuid);
            s1.search_query = "Mail".to_string();
        }
        render_pass(&mut app);

        // Neither tab was marked dirty by browsing, collapsing, scoping, or switching tabs.
        assert!(!app.sessions[0].dirty, "browsing tab 0 must not mark dirty");
        assert!(!app.sessions[1].dirty, "browsing tab 1 must not mark dirty");

        // Tab states remained completely isolated.
        assert_eq!(app.sessions[0].selected_entry, Some(esxi_uuid));
        assert_eq!(
            app.sessions[0].sidebar_filter,
            SidebarFilter::Group(phys_uuid)
        );
        assert!(app.sessions[0].collapsed_groups.contains(&work_uuid));
        assert!(app.sessions[0].sidebar_collapsed);
        assert_eq!(app.sessions[0].search_query, "ESXi");

        assert_eq!(app.sessions[1].selected_entry, Some(mail_uuid));
        assert_eq!(
            app.sessions[1].sidebar_filter,
            SidebarFilter::Group(email_group_uuid)
        );
        assert!(app.sessions[1].collapsed_groups.is_empty());
        assert!(!app.sessions[1].sidebar_collapsed);
        assert_eq!(app.sessions[1].search_query, "Mail");
    }

    #[test]
    fn test_gui_markdown_notes_view_and_live_editor() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        let original_notes =
            "## Runbook\n- [x] Backup\n- [ ] Reboot\n> Safe note\n<script>x</script>";
        {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            let mut e = Entry::new("Maintenance");
            e.notes = original_notes.to_string();
            let id = db.add_entry_at_path("Ops/Maintenance", e).expect("add");
            sess.sidebar_filter = SidebarFilter::NotesOnly;
            sess.selected_entry = Some(id);
            sess.dirty = false;
        }

        let render_pass = |app: &mut RustPassApp| {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                app.render_frame(ui);
            });
            output.textures_delta.clear();
        };

        // Preview mode & Source mode in inspector
        render_pass(&mut app);
        app.active_session_mut().unwrap().notes_markdown_preview = false;
        render_pass(&mut app);
        assert!(!app.active_session().unwrap().dirty);

        // Rendering inline and expanded notes must preserve the original Markdown.
        app.trigger_action(PaletteAction::EditEntry);
        for expanded in [false, true, false] {
            app.entry_editor.notes_large = expanded;
            render_pass(&mut app);
        }
        assert_eq!(app.entry_editor.draft.notes, original_notes);
    }

    #[test]
    fn test_gui_crashed_save_keeps_the_vault() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        let sess = app.active_session_mut().unwrap();
        sess.dirty = true;
        sess.saving = true;
        let mut db = sess.db.take().unwrap();
        let entries = db.all_entries(false).len();
        let handle = std::thread::spawn(move || {
            let res: Result<DiskFingerprint, String> =
                run_save(&mut db, |_| panic!("simulated crash"));
            (db, res)
        });
        while !handle.is_finished() {
            std::thread::sleep(Duration::from_millis(5));
        }
        app.bg_op = Some(BackgroundVaultOp::Save {
            password_change: false,
            tab: 0,
            dest: temp_test_file("never_written.kdbx"),
            handle,
        });
        app.poll_background_op(&ctx);
        let sess = app.active_session().unwrap();
        let db = sess.db.as_ref().expect("the vault stays open");
        assert_eq!(db.all_entries(false).len(), entries);
        assert!(sess.dirty && !sess.saving);

        // Should the worker itself be lost, the tab is locked rather than emptied.
        let handle = std::thread::spawn(|| panic!("simulated crash"));
        while !handle.is_finished() {
            std::thread::sleep(Duration::from_millis(5));
        }
        app.bg_op = Some(BackgroundVaultOp::Save {
            password_change: false,
            tab: 0,
            dest: temp_test_file("never_written.kdbx"),
            handle,
        });
        app.poll_background_op(&ctx);
        assert!(app.active_session().unwrap().db.is_none());
    }

    #[test]
    fn test_gui_lock_never_drops_unsaved_edits() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        // A vault without a file has nothing to unlock from: locking is refused.
        app.trigger_action(PaletteAction::LockVault);
        assert!(app.active_session().unwrap().db.is_some());

        // A dirty vault with a file is saved in the background, then locked.
        let db_file = temp_test_file("lock_saves.kdbx");
        app.active_session_mut().unwrap().path = Some(db_file.clone());
        app.active_session_mut().unwrap().dirty = true;
        app.trigger_action(PaletteAction::LockVault);
        let deadline = Instant::now() + Duration::from_secs(60);
        while app.bg_op.is_some() {
            assert!(Instant::now() < deadline, "background save timed out");
            app.poll_background_op(&ctx);
            std::thread::sleep(Duration::from_millis(5));
        }
        let sess = app.active_session().unwrap();
        assert!(sess.db.is_none() && !sess.dirty, "saved then locked");
        let creds = MasterCredentials::with_password("demo-master-password");
        let reopened = Database::open(&db_file, &creds).expect("saved vault reopens");
        assert!(!reopened.all_entries(false).is_empty());
        let _ = std::fs::remove_file(&db_file);
    }

    #[test]
    fn test_gui_changing_entry_remasks_every_secret() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        let sess = app.active_session_mut().unwrap();
        let ids: Vec<Uuid> = sess
            .db
            .as_ref()
            .unwrap()
            .all_entries(false)
            .iter()
            .map(|(_, e)| e.uuid)
            .collect();
        sess.select_entry(Some(ids[0]), false);
        sess.reveal_inspector_pw = true;
        sess.show_inspector_qr = true;
        sess.toggled_attrs.insert("Recovery Token".to_string());

        sess.select_entry(Some(ids[1]), false);
        assert!(!sess.reveal_inspector_pw && !sess.show_inspector_qr);
        assert!(sess.toggled_attrs.is_empty());
    }

    #[test]
    fn test_gui_copy_and_paste_events_act_on_the_entry() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        // Only asks which action would run: running Auto-Type would type on the test machine.
        let asked = |app: &RustPassApp, event: egui::Event, modifiers: Modifiers| {
            let input = egui::RawInput {
                events: vec![egui::Event::ModifiersChanged(modifiers), event],
                ..Default::default()
            };
            let mut action = None;
            let mut output = ctx.run_ui(input, |ui| action = app.clipboard_shortcut(ui.ctx()));
            output.textures_delta.clear();
            action
        };
        let release_v = |modifiers| egui::Event::Key {
            key: Key::V,
            physical_key: None,
            pressed: false,
            repeat: false,
            modifiers,
        };
        let ctrl = Modifiers::COMMAND;
        let paste = || egui::Event::Paste("anything".to_string());

        let copied = asked(&app, egui::Event::Copy, ctrl);
        assert!(matches!(copied, Some(PaletteAction::CopyPassword)));
        let typed = asked(&app, paste(), ctrl);
        assert!(matches!(typed, Some(PaletteAction::PerformAutoType)));
        // Empty clipboard: the press is lost, only the release arrives.
        let typed = asked(&app, release_v(ctrl), ctrl);
        assert!(matches!(typed, Some(PaletteAction::PerformAutoType)));

        assert!(asked(&app, release_v(Modifiers::NONE), Modifiers::NONE).is_none());
        assert!(asked(&app, paste(), Modifiers::SHIFT).is_none());
        // Events queued while Auto-Type ran, whether it succeeded or not, do not start it again.
        app.last_autotype = Some(Instant::now());
        assert!(asked(&app, release_v(ctrl), ctrl).is_none());
        assert!(asked(&app, paste(), ctrl).is_none());
        // A new press a moment later does.
        app.last_autotype = Instant::now().checked_sub(Duration::from_secs(2));
        let typed = asked(&app, paste(), ctrl);
        assert!(matches!(typed, Some(PaletteAction::PerformAutoType)));
    }

    #[test]
    fn test_gui_delete_key_is_ignored_behind_a_group_dialog() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        let press_delete = |app: &mut RustPassApp| {
            let input = egui::RawInput {
                events: vec![egui::Event::Key {
                    key: Key::Delete,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                app.handle_shortcuts(ui.ctx());
                app.render_frame(ui);
            });
            output.textures_delta.clear();
        };
        let selected = app.active_session().unwrap().selected_entry;
        assert!(selected.is_some());

        app.pending_empty_trash = true;
        press_delete(&mut app);
        assert_eq!(app.active_session().unwrap().selected_entry, selected);

        // One frame without the dialog, which gives the keyboard back.
        app.pending_empty_trash = false;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
        output.textures_delta.clear();
        press_delete(&mut app);
        assert_eq!(app.active_session().unwrap().selected_entry, None);
    }

    #[test]
    fn test_gui_start_screens_render_every_state() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.settings.recent_databases = vec![PathBuf::from("Vaults").join("Homelab.kdbx")];
        let render = |app: &mut RustPassApp| {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
            output.textures_delta.clear();
        };
        for mode in [WelcomeMode::UnlockExisting, WelcomeMode::CreateNew] {
            app.welcome_mode = mode;
            app.welcome_db_path = "Homelab.kdbx".to_string();
            app.welcome_keyfile_path = "Homelab.keyx".to_string();
            app.welcome_error = Some("Wrong password".to_string());
            render(&mut app);
        }
        // A mismatch is reported without starting any work or dropping what was typed.
        app.welcome_pw = "one".to_string();
        app.welcome_pw_confirm = "two".to_string();
        app.start_welcome_op();
        assert!(app.bg_op.is_none() && app.welcome_error.is_some());
        assert_eq!(app.welcome_pw, "one");
    }

    /// Renders one frame like the real window and returns the center of every named button and
    /// check box.
    fn frame_with_labels(
        ctx: &egui::Context,
        app: &mut RustPassApp,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 800.0),
            )),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            app.handle_shortcuts(ui.ctx());
            app.render_frame(ui);
        });
        output.textures_delta.clear();
        use egui::accesskit::Role;
        let nodes = output.platform_output.accesskit_update.unwrap().nodes;
        let buttons = nodes.into_iter().filter(|(_, node)| {
            matches!(node.role(), Role::Button | Role::CheckBox | Role::ListItem)
        });
        let named = buttons.filter_map(|(_, node)| {
            let (bounds, label) = (node.bounds()?, node.label()?.to_string());
            let (x, y) = (bounds.x0 + bounds.x1, bounds.y0 + bounds.y1);
            Some((label, egui::pos2(x as f32 / 2.0, y as f32 / 2.0)))
        });
        named.collect()
    }

    /// All the text on screen, once it has settled.
    fn painted_text(ctx: &egui::Context, app: &mut RustPassApp) -> String {
        fn texts_of(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(text) => out.push_str(text.galley.text()),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| texts_of(s, out)),
                _ => {}
            }
        }
        let mut text = String::new();
        for _ in 0..4 {
            text.clear();
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
            output.textures_delta.clear();
            let shapes = output.shapes.iter();
            shapes.for_each(|s| texts_of(&s.shape, &mut text));
        }
        text
    }

    fn press_key(ctx: &egui::Context, app: &mut RustPassApp, key: Key) {
        let event = |pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        // A dialog that just opened needs a few frames to settle and take the keyboard.
        for _ in 0..4 {
            frame_with_labels(ctx, app, Vec::new());
        }
        frame_with_labels(ctx, app, vec![event(true)]);
        frame_with_labels(ctx, app, vec![event(false)]);
    }

    /// Types `text` wherever the keyboard is, once the screen has settled.
    fn type_text(ctx: &egui::Context, app: &mut RustPassApp, text: &str) {
        for _ in 0..4 {
            frame_with_labels(ctx, app, Vec::new());
        }
        frame_with_labels(ctx, app, vec![egui::Event::Text(text.to_string())]);
    }

    /// Clicks the button named `label`; dialogs are centered, so theirs wins over one behind.
    fn click_label(ctx: &egui::Context, app: &mut RustPassApp, label: &str) {
        // A tall dialog needs more frames than a small one to stop moving.
        for _ in 0..12 {
            frame_with_labels(ctx, app, Vec::new());
        }
        let labels = frame_with_labels(ctx, app, Vec::new());
        let center = egui::pos2(640.0, 400.0);
        let found = labels
            .iter()
            // The wide editor footer can be farther from center than the toolbar Save.
            .filter(|(name, pos)| {
                name == label && (!app.entry_editor.open || label != "Save" || pos.y > center.y)
            })
            .min_by(|(_, a), (_, b)| a.distance(center).total_cmp(&b.distance(center)));
        let pos = found
            .unwrap_or_else(|| panic!("no control named {label} in {labels:?}"))
            .1;
        frame_with_labels(ctx, app, vec![egui::Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            let click = egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            frame_with_labels(ctx, app, vec![click]);
        }
    }

    #[test]
    fn showcase_status_tracks_language_and_platform_until_replaced() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.settings.language = Language::English;
        app.open_showcase_demo_vault();
        let shortcut = if cfg!(target_os = "macos") {
            "Cmd+S"
        } else {
            "Ctrl+S"
        };
        assert!(app.status_message.contains(shortcut));
        for language in [Language::French, Language::English] {
            let previous = app.settings.language;
            app.settings.language = language;
            app.refresh_showcase_status(previous);
            assert_eq!(
                app.status_message,
                shortcut_label(texts(language).st_showcase)
            );
            assert!(app.status_message.contains(shortcut));
        }
        app.status_message = "Save failed".into();
        app.settings.language = Language::French;
        app.refresh_showcase_status(Language::English);
        assert_eq!(app.status_message, "Save failed");
    }

    fn accessible_showcase(ctx: &egui::Context) -> RustPassApp {
        ctx.enable_accesskit();
        let args = GuiCliArgs {
            showcase: true,
            ..Default::default()
        };
        let mut app = RustPassApp::new_for_test(ctx, args);
        app.settings.language = Language::English;
        app
    }

    #[test]
    fn test_gui_unlock_screens_take_the_keyboard() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.settings.recent_databases = vec![PathBuf::from("Homelab.kdbx")];
        app.welcome_mode = WelcomeMode::UnlockExisting;
        type_text(&ctx, &mut app, "lost");
        assert_eq!(app.welcome_pw, "", "no vault is chosen yet");
        click_label(&ctx, &mut app, "Homelab.kdbx");
        type_text(&ctx, &mut app, "first");
        assert_eq!(app.welcome_pw, "first");

        // Each time a vault gets locked, and only then.
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        for _ in 0..2 {
            frame_with_labels(&ctx, &mut app, Vec::new());
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.clone();
            sess.path = Some(PathBuf::from("Homelab.kdbx"));
            sess.lock();
            type_text(&ctx, &mut app, "again");
            let sess = app.active_session_mut().unwrap();
            assert_eq!(sess.unlock_pw_buf, "again");
            sess.unlock_pw_buf.clear();
            sess.db = db;
        }
    }

    #[test]
    fn test_gui_filter_menu_updates_the_selection_in_the_same_frame() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let sess = app.active_session_mut().unwrap();
        let entries = sess.db.as_ref().unwrap().all_entries(false);
        let host = entries.iter().find(|(_, e)| e.title == "ESXi-Node-01");
        sess.selected_entry = Some(host.unwrap().1.uuid);
        let t = texts(Language::English);
        click_label(&ctx, &mut app, t.list_sort_filter);
        // Ends with the very frame that handles the click: a shortcut may come right after it.
        click_label(&ctx, &mut app, t.totp_entries);
        let sess = app.active_session().unwrap();
        assert_eq!(sess.sidebar_filter, SidebarFilter::TotpOnly);
        let db = sess.db.as_ref().unwrap();
        let selected = db.root.find_entry_by_uuid(sess.selected_entry.unwrap());
        assert!(selected.unwrap().otp.is_some(), "the hidden host is gone");
    }

    #[test]
    fn test_gui_untouched_editor_closes_without_a_question() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let options = AppSettings::default().password_generator;
        app.entry_editor
            .open_new(Uuid::nil(), "", &options, KdbxVersion::default());
        press_key(&ctx, &mut app, Key::Escape);
        assert!(app.entry_editor.open, "only the buttons leave the editor");
        click_label(&ctx, &mut app, "Close");
        assert!(!app.entry_editor.open);

        // Looking at every tab of every entry is not a change either.
        let db = app.active_session().unwrap().db.as_ref().unwrap();
        let entries: Vec<_> = db
            .all_entries(true)
            .iter()
            .map(|(_, e)| (*e).clone())
            .collect();
        for entry in entries {
            app.entry_editor.open_edit(&entry, KdbxVersion::default());
            for tab in ["One-time code", "Auto-Type", "General"] {
                click_label(&ctx, &mut app, tab);
            }
            assert!(!app.entry_editor.keep_unsaved_draft(), "{}", entry.title);
            click_label(&ctx, &mut app, "Cancel");
            assert!(!app.entry_editor.open, "{}", entry.title);
        }
    }

    #[test]
    fn test_gui_only_a_typed_website_counts_as_a_change() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor.draft.add_additional_url("");
        assert!(!app.entry_editor.has_unsaved_draft(), "nothing was typed");
        app.entry_editor
            .draft
            .add_additional_url("https://backup.example");
        click_label(&ctx, &mut app, "Cancel");
        assert!(app.entry_editor.open && app.entry_editor.asks_to_discard());
    }

    #[test]
    fn test_gui_changed_draft_is_discarded_only_after_a_question() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor.draft.notes = "Typed for ten minutes".to_string();

        for button in ["Cancel", "Close"] {
            click_label(&ctx, &mut app, button);
            assert!(app.entry_editor.open, "{button} must ask first");
            // Escape, Enter and the first button all go back to the draft.
            press_key(&ctx, &mut app, Key::Escape);
            click_label(&ctx, &mut app, button);
            press_key(&ctx, &mut app, Key::Enter);
            click_label(&ctx, &mut app, button);
            click_label(&ctx, &mut app, "Keep editing");
            assert_eq!(app.entry_editor.draft.notes, "Typed for ten minutes");
        }
        // The question is gone, so the button of the editor is reachable again.
        assert!(app.intercept_window_close(), "the window stays too");
        assert!(!app.close_viewport_requested);
        click_label(&ctx, &mut app, "Discard draft");
        assert!(!app.entry_editor.open);
        assert!(!app.active_session().unwrap().dirty);
        assert!(!app.intercept_window_close());

        // A new field in the draft counts too, and does not come back later.
        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor
            .draft
            .set_custom_attribute("Draft key", "not saved yet", true);
        click_label(&ctx, &mut app, "Cancel");
        click_label(&ctx, &mut app, "Discard draft");
        assert!(!app.entry_editor.open && app.entry_editor.draft.custom_attributes.is_empty());
    }

    /// Lets the vault in front lock by inactivity; returns its content to unlock it again.
    fn lock_by_inactivity(ctx: &egui::Context, app: &mut RustPassApp) -> Database {
        let sess = app.active_session_mut().unwrap();
        // Only a vault with a file locks. It has no change, so nothing is written there.
        sess.path = Some(temp_test_file("never_written.kdbx"));
        let db = sess.db.clone().unwrap();
        let idle = Duration::from_secs(app.settings.auto_lock_idle_seconds + 5);
        app.last_interaction = Instant::now() - idle;
        app.poll_clipboard_and_autolock(ctx);
        assert!(app.active_session().unwrap().db.is_none(), "locked");
        db
    }

    #[test]
    fn test_gui_draft_is_hidden_by_the_idle_lock_and_comes_back() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let id = app.active_session().unwrap().selected_entry.unwrap();
        let on_screen = |app: &mut RustPassApp, label: &str| {
            for _ in 0..4 {
                frame_with_labels(&ctx, app, Vec::new());
            }
            let labels = frame_with_labels(&ctx, app, Vec::new());
            labels.iter().any(|(name, _)| name == label)
        };

        // Nothing typed: the editor closes and forgets the entry.
        app.trigger_action(PaletteAction::EditEntry);
        let db = lock_by_inactivity(&ctx, &mut app);
        assert!(!on_screen(&mut app, "Save"));
        assert!(!app.entry_editor.open && app.entry_editor.password_plain.is_empty());
        app.active_session_mut().unwrap().db = Some(db);

        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor.draft.notes = "Typed before lunch".to_string();
        app.entry_editor.show_password = true;
        assert!(on_screen(&mut app, "Save"));
        let db = lock_by_inactivity(&ctx, &mut app);
        assert_eq!(
            app.status_message,
            texts(Language::English).st_idle_locked_draft
        );
        assert!(!on_screen(&mut app, "Save"), "hidden while locked");
        assert!(app.entry_editor.open && !app.entry_editor.show_password);

        // Closing the tab or the program would lose it: both ask, without naming the entry.
        app.request_close(PendingClose::Tab(0));
        assert!(on_screen(&mut app, "Discard draft"));
        press_key(&ctx, &mut app, Key::Escape);
        assert_eq!(app.sessions.len(), 1);
        assert!(app.intercept_window_close());
        click_label(&ctx, &mut app, "Keep editing");

        // Another vault neither shows it nor takes its place.
        let other = accessible_showcase(&egui::Context::default());
        app.sessions.extend(other.sessions);
        app.active_tab = 1;
        assert!(!on_screen(&mut app, "Discard draft"));
        assert!(!app.editor_in_front(), "shortcuts work in the other vault");
        for action in [PaletteAction::EditEntry, PaletteAction::AddEntry] {
            app.trigger_action(action);
            assert!(on_screen(&mut app, "Discard draft") && !app.template_picker.open);
            click_label(&ctx, &mut app, "Keep editing");
        }
        // That vault can be closed without a question about the draft.
        app.request_close(PendingClose::Tab(1));
        assert_eq!(app.sessions.len(), 1);

        // Unlocked again: the draft is back and can be saved.
        app.active_session_mut().unwrap().db = Some(db);
        assert!(on_screen(&mut app, "Save"));
        click_label(&ctx, &mut app, "Save");
        assert!(!app.entry_editor.open);
        let db = app.active_session().unwrap().db.as_ref().unwrap();
        let saved = db.root.find_entry_by_uuid(id).expect("entry");
        assert_eq!(saved.notes, "Typed before lunch");
    }

    #[test]
    fn test_gui_audit_report_leaves_the_screen_with_its_vault() {
        const WEAK: &str = "Legacy Lab Switch";
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let audit = |app: &mut RustPassApp| {
            app.trigger_action(PaletteAction::OpenSecurityAudit);
            assert!(painted_text(&ctx, app).contains("Security audit"));
            assert!(app.audit_modal.open, "shown while its vault is open");
        };
        let assert_gone = |app: &mut RustPassApp, case: &str| {
            let text = painted_text(&ctx, app);
            assert!(!text.contains(WEAK), "{case}: {text}");
            assert!(!app.audit_modal.open, "{case}: shortcuts work again");
            assert!(app.audit_modal.report.is_none(), "{case}: forgotten");
        };

        audit(&mut app);
        let db = lock_by_inactivity(&ctx, &mut app);
        assert_gone(&mut app, "idle lock");

        // Unlocking does not bring an old report back.
        app.active_session_mut().unwrap().db = Some(db.clone());
        painted_text(&ctx, &mut app);
        assert!(!app.audit_modal.open);

        audit(&mut app);
        app.lock_active_vault();
        assert_gone(&mut app, "lock command");

        // Closed by hand, the report does not outlive the vault in memory either.
        app.active_session_mut().unwrap().db = Some(db.clone());
        audit(&mut app);
        app.audit_modal.open = false;
        app.lock_active_vault();
        assert_gone(&mut app, "closed before the lock");

        // A finding must never be looked up in another vault.
        app.active_session_mut().unwrap().db = Some(db);
        audit(&mut app);
        let other = accessible_showcase(&egui::Context::default());
        app.sessions.extend(other.sessions);
        app.active_tab = 1;
        painted_text(&ctx, &mut app);
        assert!(!app.audit_modal.open && app.audit_modal.report.is_none());
    }

    #[test]
    fn test_gui_vault_settings_never_reach_another_vault() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let other = accessible_showcase(&egui::Context::default());
        app.sessions.extend(other.sessions);
        let name = |app: &RustPassApp| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            db.meta.database_name.clone()
        };
        let before = name(&app);
        let open = |app: &mut RustPassApp| {
            app.trigger_action(PaletteAction::OpenDbSettings);
            app.db_settings_modal.db_name = "Typed for the first vault".to_string();
            assert!(painted_text(&ctx, app).contains("Default username"));
            assert!(app.db_settings_modal.open, "shown while its vault is open");
        };
        let assert_closed = |app: &mut RustPassApp, case: &str| {
            let text = painted_text(&ctx, app);
            assert!(!text.contains("Default username"), "{case}: {text}");
            assert!(!app.db_settings_modal.open, "{case}");
        };

        // Another tab comes in front.
        open(&mut app);
        app.active_tab = 1;
        assert_closed(&mut app, "other tab");
        assert_eq!(name(&app), before);

        // The vault locks, then opens again: its settings are read afresh.
        app.active_tab = 0;
        open(&mut app);
        let db = lock_by_inactivity(&ctx, &mut app);
        assert_closed(&mut app, "idle lock");
        app.active_session_mut().unwrap().db = Some(db);
        assert_closed(&mut app, "unlocked again");
        app.trigger_action(PaletteAction::OpenDbSettings);
        assert_eq!(app.db_settings_modal.db_name, before);

        // In its own vault the dialog still applies what was typed.
        open(&mut app);
        click_label(&ctx, &mut app, "Apply");
        assert_eq!(name(&app), "Typed for the first vault");
        assert!(!app.db_settings_modal.open);
    }

    #[test]
    fn test_saving_a_draft_whose_entry_is_gone_adds_it_back() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let id = app.active_session().unwrap().selected_entry.unwrap();
        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor.draft.notes = "Still here".to_string();
        let sess = app.active_session_mut().unwrap();
        let db = sess.db.as_mut().unwrap();
        db.delete_entry_by_uuid(id, true).unwrap();
        click_label(&ctx, &mut app, "Save");
        let db = app.active_session().unwrap().db.as_ref().unwrap();
        assert_eq!(db.root.find_entry_by_uuid(id).unwrap().notes, "Still here");
    }

    #[test]
    fn test_gui_add_field_twice_keeps_both_rows() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor.open_edit(
            &crate::model::Entry::new("Server"),
            crate::model::KdbxVersion::default(),
        );
        app.entry_editor.active_tab = crate::ui::modals::EditorTab::Attributes;
        click_label(&ctx, &mut app, "Add a field");
        assert_eq!(app.entry_editor.draft.custom_attributes.len(), 1);
        assert!(app.entry_editor.draft.custom_attributes[0].protected);
        let key = app.entry_editor.draft.custom_attributes[0].key.clone();
        app.entry_editor
            .draft
            .set_custom_attribute(&key, "sample", true);
        click_label(&ctx, &mut app, "Add a field");
        let fields = &app.entry_editor.draft.custom_attributes;
        assert_eq!(fields.len(), 2);
        assert_ne!(fields[0].key, fields[1].key);
        assert_eq!(fields[0].value.as_str(), "sample");
    }

    #[test]
    fn test_gui_new_protected_field_is_masked_while_typed() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor.active_tab = crate::ui::modals::EditorTab::Attributes;
        let mut painted = |protected| {
            app.entry_editor
                .draft
                .set_custom_attribute("Draft key", "dummy-new-secret", protected);
            painted_text(&ctx, &mut app)
        };
        assert!(!painted(true).contains("dummy-new-secret"));
        assert!(painted(false).contains("dummy-new-secret"));
    }

    #[test]
    fn test_gui_permanent_deletion_always_asks() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let first = app.active_session().unwrap().selected_entry.unwrap();
        let exists = |app: &RustPassApp, id| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            db.root.find_entry_by_uuid(id).is_some()
        };

        // Outside the trash, Delete still moves the entry there at once.
        press_key(&ctx, &mut app, Key::Delete);
        let sess = app.active_session_mut().unwrap();
        assert!(sess.db.as_ref().unwrap().is_in_recycle_bin(first));
        assert_eq!(sess.selected_entry, None);
        let bin = sess.db.as_ref().unwrap().meta.recycle_bin_uuid;
        sess.sidebar_filter = SidebarFilter::Group(bin);
        frame_with_labels(&ctx, &mut app, Vec::new());
        app.active_session_mut().unwrap().selected_entry = Some(first);

        // In the trash, neither the key nor the button destroys it, whatever is pressed next.
        press_key(&ctx, &mut app, Key::Delete);
        assert_eq!(app.pending_entry_delete, Some(first));
        for key in [Key::Delete, Key::Enter] {
            press_key(&ctx, &mut app, key);
            assert!(exists(&app, first));
        }
        assert_eq!(app.pending_entry_delete, None, "Enter answers Cancel");
        click_label(&ctx, &mut app, "Delete Permanently");
        assert_eq!(app.pending_entry_delete, Some(first));
        press_key(&ctx, &mut app, Key::Escape);
        assert!(exists(&app, first) && app.pending_entry_delete.is_none());
        assert!(!ctx.egui_wants_keyboard_input());

        press_key(&ctx, &mut app, Key::Delete);
        click_label(&ctx, &mut app, "Delete Permanently");
        assert!(!exists(&app, first));
        assert_eq!(app.active_session().unwrap().selected_entry, None);
        assert_eq!(app.status_message, "Entry permanently deleted");

        // Without a recycle bin every deletion is permanent.
        let sess = app.active_session_mut().unwrap();
        sess.db.as_mut().unwrap().meta.recycle_bin_enabled = false;
        sess.sidebar_filter = SidebarFilter::AllEntries;
        let next = sess.db.as_ref().unwrap().all_entries(false)[0].1.uuid;
        sess.selected_entry = Some(next);
        press_key(&ctx, &mut app, Key::Delete);
        assert_eq!(app.pending_entry_delete, Some(next));
        assert!(exists(&app, next));
    }

    #[test]
    fn test_gui_template_picker_creates_a_plain_entry() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        let press = |app: &mut RustPassApp, keys: &[Key]| {
            let events = keys.iter().map(|&key| egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            });
            let input = egui::RawInput {
                events: events.collect(),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                app.handle_shortcuts(ui.ctx());
                app.render_frame(ui);
            });
            output.textures_delta.clear();
        };

        // Escape leaves the picker without creating anything.
        app.trigger_action(PaletteAction::AddEntry);
        press(&mut app, &[]);
        press(&mut app, &[Key::Escape]);
        assert!(!app.template_picker.open && !app.entry_editor.open);

        // Down then Enter picks the second template, the physical server.
        app.trigger_action(PaletteAction::AddEntry);
        press(&mut app, &[Key::ArrowDown, Key::Enter]);
        assert!(!app.template_picker.open && app.entry_editor.open);
        let editor = &mut app.entry_editor;
        assert_eq!(editor.draft.icon_id, 3);
        assert!(editor.draft.username.is_empty() && editor.password_plain.is_empty());
        let raid = editor
            .draft
            .custom_attributes
            .iter_mut()
            .find(|a| a.key == "RAID password")
            .expect("template field");
        assert!(raid.protected);
        raid.value = ProtectedString::new("raid-secret");
        press(&mut app, &[]);

        // Escape must not throw away a draft.
        press(&mut app, &[Key::Escape]);
        assert!(app.entry_editor.open);

        // Only filled fields reach the vault.
        app.entry_editor.draft.title = "Rack 4".to_string();
        let saved = app.entry_editor.commit(texts(Language::English)).unwrap();
        let keys: Vec<_> = saved
            .entry
            .custom_attributes
            .iter()
            .map(|a| a.key.as_str())
            .collect();
        assert_eq!(keys, ["RAID password"]);

        // The stored name does not depend on the interface language, only its label does.
        app.entry_editor
            .apply_template(Template::BuiltIn(&TEMPLATES[1]).duplicate(""));
        let attrs = &app.entry_editor.draft.custom_attributes;
        assert!(attrs.iter().any(|a| a.key == "RAID password"));
    }

    #[test]
    fn test_gui_links_are_added_followed_and_removed() {
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let (source, target) = {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            for n in 0..60 {
                let entry = Entry::new(format!("Zz filler {n:02}"));
                db.root.children[0].entries.push(entry);
            }
            let mut target = Entry::new("Backup server");
            target.username = "operator".to_string();
            let ids = (db.root.children[0].entries[0].uuid, target.uuid);
            db.root.children[1].entries.push(target);
            sess.sidebar_filter = SidebarFilter::Group(db.root.children[0].uuid);
            sess.select_entry(Some(ids.0), false);
            ids
        };
        let title = |app: &RustPassApp, id| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            db.root.find_entry_by_uuid(id).unwrap().title.clone()
        };
        let source_title = title(&app, source);
        let sess = |app: &RustPassApp| {
            let sess = app.active_session().unwrap();
            let state = (sess.sidebar_filter.clone(), sess.search_query.clone());
            (sess.selected_entry, state, sess.links.scroll)
        };

        // Every word is looked up in the title, the account or the folder.
        app.trigger_action(PaletteAction::LinkEntry);
        frame_with_labels(&ctx, &mut app, Vec::new());
        let typed = egui::Event::Text("OPERATOR backup".to_string());
        frame_with_labels(&ctx, &mut app, vec![typed]);
        press_key(&ctx, &mut app, Key::Enter);
        let links = |app: &RustPassApp| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            crate::links::of(db.root.find_entry_by_uuid(source).unwrap()).unwrap()
        };
        assert_eq!(links(&app), [target]);
        assert!(app.active_session().unwrap().dirty);

        // Following a link and coming back changes nothing in the vault.
        app.active_session_mut().unwrap().dirty = false;
        app.active_session_mut().unwrap().links.scroll_to = Some(links::ListScroll::Offset(400.0));
        for _ in 0..3 {
            frame_with_labels(&ctx, &mut app, Vec::new());
        }
        let before = sess(&app);
        assert!((before.2 - 400.0).abs() < 1.0, "{}", before.2);
        app.apply_link_action(links::LinkAction::Open(target));
        for _ in 0..3 {
            frame_with_labels(&ctx, &mut app, Vec::new());
        }
        assert_eq!(app.active_session().unwrap().selected_entry, Some(target));
        click_label(&ctx, &mut app, &format!("Back to {source_title}"));
        for _ in 0..3 {
            frame_with_labels(&ctx, &mut app, Vec::new());
        }
        assert_eq!(sess(&app), before);
        assert!(!app.active_session().unwrap().dirty, "browsing only");

        // A link follows its target to another folder and into the trash, and outlives it.
        for permanent in [false, true] {
            let db = app.active_session_mut().unwrap().db.as_mut().unwrap();
            db.delete_entry_by_uuid(target, permanent).unwrap();
            frame_with_labels(&ctx, &mut app, Vec::new());
            assert_eq!(links(&app), [target]);
            app.apply_link_action(links::LinkAction::Open(target));
            frame_with_labels(&ctx, &mut app, Vec::new());
            let expected = if permanent { source } else { target };
            assert_eq!(app.active_session().unwrap().selected_entry, Some(expected));
            app.apply_link_action(links::LinkAction::Back);
        }
        app.apply_link_action(links::LinkAction::Remove(target));
        assert!(links(&app).is_empty());
    }

    #[test]
    fn test_gui_projects_are_listed_protected_and_repaired() {
        use crate::reference::profile::{Profile, ProfileStore, approve};
        let ctx = egui::Context::default();
        let mut app = accessible_showcase(&ctx);
        let dir = std::env::temp_dir().join(format!("rustpass_projects_{}", Uuid::new_v4()));
        let project = dir.join("shop");
        std::fs::create_dir_all(&project).unwrap();
        let (store_path, env_file) = (dir.join("profiles.json"), project.join(".env.rp"));

        let id = {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            let mut entry = Entry::new("Grafana");
            entry.set_custom_attribute("API_TOKEN", "dummy-token", true);
            entry.set_custom_attribute("READ_TOKEN", "dummy-read", true);
            let id = entry.uuid;
            db.add_entry_at_path("Monitoring/Grafana", entry).unwrap();
            let raw = "rp://Monitoring/Grafana/API_TOKEN";
            std::fs::write(&env_file, format!("# mine\nTOKEN={raw}\n")).unwrap();
            let profile = |name: &str, database_id| Profile {
                project: project.clone(),
                name: name.to_string(),
                database: "vault.kdbx".into(),
                database_id,
                bindings: [("TOKEN".to_string(), approve(db, raw).unwrap())].into(),
            };
            let mut store = ProfileStore::default();
            store.insert(profile("dev", db.root.uuid));
            store.insert(profile("other vault", Uuid::new_v4()));
            store.save(&store_path).unwrap();
            sess.select_entry(Some(id), false);
            id
        };
        app.profile_store = Some(store_path.clone());
        let entry = |app: &RustPassApp| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            db.root.find_entry_by_uuid(id).unwrap().clone()
        };
        let trashed = |app: &RustPassApp| {
            let db = app.active_session().unwrap().db.as_ref().unwrap();
            db.is_in_recycle_bin(id)
        };

        // Deleting or renaming what a project uses asks first; other changes do not.
        app.trigger_action(PaletteAction::DeleteEntry);
        press_key(&ctx, &mut app, Key::Enter);
        assert!(!trashed(&app) && app.pending_entry_delete.is_none());
        app.trigger_action(PaletteAction::EditEntry);
        app.entry_editor.draft.notes = "Rotated monthly".to_string();
        click_label(&ctx, &mut app, "Save");
        assert!(!app.entry_editor.open && entry(&app).notes == "Rotated monthly");
        let rename = |app: &mut RustPassApp| {
            app.trigger_action(PaletteAction::EditEntry);
            app.entry_editor.draft.custom_attributes[0].key = "WRITE_TOKEN".to_string();
            click_label(&ctx, app, "Save");
        };
        rename(&mut app);
        press_key(&ctx, &mut app, Key::Enter);
        assert!(app.entry_editor.open, "the safe answer goes on editing");
        assert_eq!(entry(&app).custom_attributes[0].key, "API_TOKEN");
        app.entry_editor = EntryEditorModal::default();
        rename(&mut app);
        click_label(&ctx, &mut app, "Save anyway");
        assert!(!app.entry_editor.open);
        assert_eq!(entry(&app).custom_attributes[0].key, "WRITE_TOKEN");

        // The view shows the broken variable of this vault only, and repairs it.
        app.trigger_action(PaletteAction::OpenProjects);
        click_label(&ctx, &mut app, "Choose the field for TOKEN");
        // The keyboard is in the search, which leaves a single field.
        type_text(&ctx, &mut app, "read_token");
        click_label(&ctx, &mut app, "rp://Monitoring/Grafana/READ_TOKEN");
        click_label(&ctx, &mut app, "Use this field");
        let env = std::fs::read_to_string(&env_file).unwrap();
        assert_eq!(env, "# mine\nTOKEN=rp://Monitoring/Grafana/READ_TOKEN\n");
        let store = ProfileStore::load(&store_path).unwrap();
        let root = app.active_session().unwrap().db.as_ref().unwrap().root.uuid;
        let profile = store.of_database(root).next().unwrap();
        assert_eq!(profile.bindings["TOKEN"].entry, id);
        assert!(profile.bindings["TOKEN"].reference.ends_with("READ_TOKEN"));
        assert!(
            !env.contains("dummy")
                && !std::fs::read_to_string(&store_path)
                    .unwrap()
                    .contains("dummy")
        );
        click_label(&ctx, &mut app, "Open the entry of TOKEN");
        assert!(app.project_view.is_none());
        assert_eq!(app.active_session().unwrap().selected_entry, Some(id));

        // An entry written in the env file but not approved is the one that opens, and is guarded.
        let other = {
            let db = app.active_session_mut().unwrap().db.as_mut().unwrap();
            let mut entry = Entry::new("Loki");
            entry.password = ProtectedString::new("dummy-loki");
            let other = entry.uuid;
            db.add_entry_at_path("Monitoring/Loki", entry).unwrap();
            other
        };
        let edited = "TOKEN=rp://Monitoring/Loki/password\nLITERAL=dummy-literal\n";
        std::fs::write(&env_file, edited).unwrap();
        assert_eq!(app.usages_of(&[other]).len(), 1);
        assert_eq!(app.usages_of(&[id]).len(), 1);
        app.trigger_action(PaletteAction::OpenProjects);
        let shown = painted_text(&ctx, &mut app);
        assert!(shown.contains("rp://Monitoring/Loki/password"));
        assert!(shown.contains("value hidden") && !shown.contains("dummy-literal"));
        click_label(&ctx, &mut app, "Open the entry of TOKEN");
        assert_eq!(app.active_session().unwrap().selected_entry, Some(other));

        // The warning about an entry does not follow into a new one.
        app.trigger_action(PaletteAction::EditEntry);
        let options = AppSettings::default().password_generator;
        app.entry_editor
            .open_new(Uuid::nil(), "", &options, KdbxVersion::default());
        app.entry_editor.draft.title = "Fresh".to_string();
        app.entry_editor.password_plain.clear();
        click_label(&ctx, &mut app, "Save");
        assert!(!app.entry_editor.open, "a new entry breaks no project");

        app.active_session_mut()
            .unwrap()
            .select_entry(Some(id), false);
        app.trigger_action(PaletteAction::DeleteEntry);
        click_label(&ctx, &mut app, "Move to trash");
        assert!(trashed(&app));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gui_custom_template_is_made_edited_and_deleted() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let args = GuiCliArgs {
            showcase: true,
            ..Default::default()
        };
        let mut app = RustPassApp::new_for_test(&ctx, args);
        app.trigger_action(PaletteAction::AddEntry);
        press_key(&ctx, &mut app, Key::ArrowDown);
        let click = |app: &mut RustPassApp, label: &str| click_label(&ctx, app, label);

        // The suggested name is there to be replaced.
        click(&mut app, "New template");
        type_text(&ctx, &mut app, "Camera");
        click(&mut app, "Save");
        assert_eq!(app.settings.templates.custom[0].name, "Camera");
        app.settings.templates.custom.clear();
        app.template_picker.open = false;
        app.trigger_action(PaletteAction::AddEntry);
        press_key(&ctx, &mut app, Key::ArrowDown);

        // A copy joins the list only once saved.
        click(&mut app, "Template options: Physical server");
        click(&mut app, "Duplicate");
        assert!(app.settings.templates.custom.is_empty());
        click(&mut app, "Section options: Server information");
        click(&mut app, "Delete section");
        click(&mut app, "Save");
        let copy = app.settings.templates.custom[0].clone();
        assert_eq!(copy.name, "Physical server (copy)");
        assert_eq!(copy.layout.sections.len(), 2);
        assert_eq!(TEMPLATES[1].layout().sections.len(), 3);

        // Leaving a changed template asks first; an untouched one closes at once.
        let options = "Template options: Physical server (copy)";
        click(&mut app, options);
        click(&mut app, "Edit");
        click(&mut app, "Section options: RAID controller");
        click(&mut app, "Delete section");
        click(&mut app, "Cancel");
        click(&mut app, "Discard draft");
        assert_eq!(app.settings.templates.custom, [copy]);
        click(&mut app, options);
        click(&mut app, "Edit");
        click(&mut app, "Cancel");

        // The entry gets its own copy of the sections: deleting the template changes nothing.
        press_key(&ctx, &mut app, Key::Enter);
        assert!(app.entry_editor.open && !app.template_picker.open);
        app.entry_editor.draft.title = "Rack 9".to_string();
        let saved = app.entry_editor.commit(texts(Language::English)).unwrap();
        let sections = |e: &Entry| crate::layout::Layout::of(e).unwrap().sections.len();
        assert_eq!(sections(&saved.entry), 2);
        app.entry_editor = EntryEditorModal::default();

        app.trigger_action(PaletteAction::AddEntry);
        for _ in 0..TEMPLATES.len() {
            press_key(&ctx, &mut app, Key::ArrowDown);
        }
        click(&mut app, options);
        click(&mut app, "Hide");
        assert_eq!(app.settings.templates.hidden.len(), 1);
        click(&mut app, "Show hidden templates (1)");
        for _ in 0..TEMPLATES.len() {
            press_key(&ctx, &mut app, Key::ArrowDown);
        }
        click(&mut app, options);
        click(&mut app, "Delete template");
        press_key(&ctx, &mut app, Key::Enter);
        assert_eq!(app.settings.templates.custom.len(), 1, "Enter keeps it");
        click(&mut app, options);
        click(&mut app, "Delete template");
        click(&mut app, "Delete template");
        assert_eq!(
            app.settings.templates,
            crate::template::TemplateSettings::default()
        );
        assert!(app.template_picker.open);
    }

    #[test]
    fn test_multiline_private_key_survives_a_vault_round_trip() {
        let key = "-----BEGIN KEY-----\nline one\nline two\n-----END KEY-----\n";
        let mut db = Database::new("Keys");
        let mut entry = Entry::new("Deploy key");
        entry.custom_attributes.push(crate::model::CustomAttribute {
            key: "Private key".to_string(),
            value: ProtectedString::new(key),
            protected: true,
        });
        db.root.entries.push(entry);
        let file = temp_test_file("multiline_key.kdbx");
        let creds = MasterCredentials::with_password("demo-master-password");
        db.save_atomic(&file, &creds).unwrap();
        let reopened = Database::open(&file, &creds).unwrap();
        let entries = reopened.all_entries(false);
        assert_eq!(
            entries[0]
                .1
                .get_attribute("Private key")
                .map(|v| v.to_string()),
            Some(key.to_string())
        );
        let _ = std::fs::remove_file(&file);
    }
}
