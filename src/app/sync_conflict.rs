//! External file-change detection and conflict resolution for synced `.kdbx` vaults
//! (Syncthing, Nextcloud, OneDrive, mobile clients).

use super::{BackgroundVaultOp, RustPassApp, VaultSession, run_save};
use crate::i18n::{fill, texts};
use crate::kdbx::{DiskChange, DiskFingerprint};
use crate::model::Database;
use crate::ui::themes::mix;
use crate::ui::vectors::{Icon, draw_icon};
use crate::ui::widgets::{modal_dialog, primary_button, secondary_button};
use eframe::egui::{self, Align, Layout, RichText};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How often open vaults are stat-checked for external changes on disk.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// A save interrupted because the `.kdbx` file on disk changed since it was opened or last saved.
pub(super) struct PendingSyncConflict {
    pub(super) tab: usize,
    pub(super) path: PathBuf,
    /// `true` when the interrupted save was triggered by locking the vault.
    pub(super) lock_after: bool,
    /// Inline error from a failed merge/reload attempt (e.g. master password changed externally).
    pub(super) error: Option<String>,
}

/// Builds a sibling backup path `<stem>.conflict-<unix_ts>.kdbx` when an automatic merge during
/// idle/OS lock cannot decrypt the externally modified file.
pub(super) fn conflict_backup_path(path: &Path) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("vault");
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty())
        .unwrap_or("kdbx");
    path.with_file_name(format!("{stem}.conflict-{ts}.{ext}"))
}

/// Saves a dirty vault during automatic locking without ever silently overwriting external edits.
///
/// Mirrors KeePassXC's sync-safe lock behavior:
/// - If the file on disk is unchanged, performs an atomic save and updates the fingerprint.
/// - If the file on disk was modified externally, attempts to open it with the session's
///   credentials, merge it into memory, and save atomically.
/// - If the external file cannot be decrypted/merged (e.g. its master password changed on another
///   device), writes an encrypted sibling `*.conflict-<ts>.kdbx` backup so the vault can still
///   lock safely without losing local edits.
pub(super) fn save_vault_for_auto_lock(sess: &mut VaultSession, path: &Path) -> bool {
    let external_modified = sess
        .disk_fingerprint
        .as_ref()
        .is_some_and(|fp| fp.check(path) == DiskChange::Modified);

    let Some(ref mut db) = sess.db else {
        return true;
    };

    if external_modified {
        if let Ok((disk_db, _)) = Database::open_with_fingerprint(path, &sess.credentials) {
            let _ = db.merge_from(&disk_db, false);
            if let Ok(new_fp) = db.save_atomic_with_fingerprint(path, &sess.credentials) {
                sess.disk_fingerprint = Some(new_fp);
                sess.dirty = false;
                sess.external_change_detected = false;
                return true;
            }
        }
        // Fallback: preserve local edits in an encrypted sibling file so locking never drops work.
        let backup = conflict_backup_path(path);
        if db.save_atomic(&backup, &sess.credentials).is_ok() {
            sess.dirty = false;
            return true;
        }
        return false;
    }

    match db.save_atomic_with_fingerprint(path, &sess.credentials) {
        Ok(new_fp) => {
            sess.disk_fingerprint = Some(new_fp);
            sess.dirty = false;
            sess.external_change_detected = false;
            true
        }
        Err(_) => false,
    }
}

impl RustPassApp {
    /// Periodically checks open vaults for external modifications on disk.
    pub(super) fn poll_external_changes(&mut self, ctx: &egui::Context) {
        let has_watched = self.sessions.iter().any(|s| {
            s.db.is_some() && !s.saving && s.path.is_some() && s.disk_fingerprint.is_some()
        });
        if !has_watched {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.sync_last_poll) >= POLL_INTERVAL {
            self.sync_last_poll = now;
            self.check_external_changes();
        }
        ctx.request_repaint_after(POLL_INTERVAL);
    }

    /// Runs an immediate fingerprint check across every unlocked, file-backed session.
    pub(super) fn check_external_changes(&mut self) {
        for sess in &mut self.sessions {
            if sess.db.is_none() || sess.saving {
                continue;
            }
            if let (Some(path), Some(fp)) = (sess.path.as_ref(), sess.disk_fingerprint.as_ref()) {
                match fp.check(path) {
                    DiskChange::Modified => sess.external_change_detected = true,
                    DiskChange::Unchanged => sess.external_change_detected = false,
                    DiskChange::Missing => {}
                }
            }
        }
    }

    /// Starts an off-thread merge with the externally modified `.kdbx` on disk followed by an
    /// atomic save.
    pub(super) fn start_merge_and_save(&mut self, tab: usize, path: PathBuf, lock_after: bool) {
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
        let mut db = std::mem::take(&mut sess.db).expect("checked is_some above");
        sess.saving = true;
        sess.lock_after_save = lock_after;
        let creds = sess.credentials.clone();
        let dest = path.clone();
        let handle = std::thread::spawn(move || {
            let res = run_save(&mut db, |db| {
                let (disk_db, _) = Database::open_with_fingerprint(&dest, &creds)?;
                let report = db.merge_from(&disk_db, false);
                let new_fp = db.save_atomic_with_fingerprint(&dest, &creds)?;
                Ok((report, new_fp))
            });
            (db, res)
        });
        self.bg_op = Some(BackgroundVaultOp::MergeAndSave {
            tab,
            dest: path,
            handle,
        });
        self.status_message = texts(self.settings.language).busy_merging.to_string();
    }

    /// Starts an off-thread reload of `tab` from `path` on disk, replacing the in-memory copy.
    pub(super) fn start_reload_from_disk(&mut self, tab: usize, path: PathBuf) {
        if self.bg_op.is_some() {
            self.status_message = texts(self.settings.language).st_busy.to_string();
            return;
        }
        let Some(sess) = self.sessions.get_mut(tab) else {
            return;
        };
        if sess.saving {
            return;
        }
        let creds = sess.credentials.clone();
        let src = path.clone();
        let handle = std::thread::spawn(move || {
            Database::open_with_fingerprint(&src, &creds).map_err(|e| e.to_string())
        });
        self.bg_op = Some(BackgroundVaultOp::ReloadFromDisk { tab, path, handle });
        self.status_message = texts(self.settings.language).busy_opening.to_string();
    }

    /// Renders a warning banner at the top of the unlocked vault when the `.kdbx` file changed on
    /// disk externally.
    pub(super) fn render_external_change_banner(&mut self, root_ui: &mut egui::Ui) {
        let Some(sess) = self.sessions.get(self.active_tab) else {
            return;
        };
        if !sess.external_change_detected || sess.saving || sess.db.is_none() {
            return;
        }
        let Some(path) = sess.path.clone() else {
            return;
        };
        let dirty = sess.dirty;
        let tab = self.active_tab;
        let palette = self.palette;
        let t = texts(self.settings.language);
        let bg = mix(palette.bg_surface, palette.warning, 0.14);

        let mut do_reload = false;
        let mut do_merge = false;
        let mut open_modal = false;

        egui::Panel::top("rustpass_sync_banner")
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(bg)
                    .stroke(egui::Stroke::new(
                        1.0,
                        mix(palette.border, palette.warning, 0.45),
                    ))
                    .inner_margin(egui::Margin::symmetric(16, 8)),
            )
            .show(root_ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    draw_icon(ui, Icon::Warning, 16.0, palette.warning);
                    ui.label(
                        RichText::new(t.sync_banner_changed)
                            .size(13.5)
                            .color(palette.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if dirty {
                            if ui.add(primary_button(t.conflict_merge, &palette)).clicked() {
                                do_merge = true;
                            }
                            if ui
                                .add(secondary_button(t.conflict_reload, &palette))
                                .clicked()
                            {
                                open_modal = true;
                            }
                        } else {
                            if ui
                                .add(primary_button(t.conflict_reload, &palette))
                                .clicked()
                            {
                                do_reload = true;
                            }
                        }
                    });
                });
            });

        if do_merge {
            self.start_merge_and_save(tab, path, false);
        } else if do_reload {
            self.start_reload_from_disk(tab, path);
        } else if open_modal {
            self.pending_conflict = Some(PendingSyncConflict {
                tab,
                path,
                lock_after: false,
                error: None,
            });
        }
    }

    /// Modal dialog shown when saving meets an externally modified `.kdbx` file on disk.
    pub(super) fn render_sync_conflict_modal(&mut self, ctx: &egui::Context) {
        let Some(ref conflict) = self.pending_conflict else {
            return;
        };
        let tab = conflict.tab;
        let path = conflict.path.clone();
        let lock_after = conflict.lock_after;
        let error = conflict.error.clone();
        let dirty = self.sessions.get(tab).is_some_and(|s| s.dirty);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault.kdbx")
            .to_string();

        let t = texts(self.settings.language);
        let palette = self.palette;
        let mut merge = false;
        let mut reload = false;
        let mut overwrite = false;
        let mut cancel = false;

        let ((), dismissed) = modal_dialog(
            ctx,
            "sync_conflict",
            t.conflict_title,
            540.0,
            &palette,
            |ui| {
                ui.horizontal(|ui| {
                    draw_icon(ui, Icon::Warning, 18.0, palette.warning);
                    ui.add(
                        egui::Label::new(
                            RichText::new(fill(t.conflict_body, &[&file_name]))
                                .color(palette.text_primary),
                        )
                        .wrap(),
                    );
                });
                if dirty {
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(t.conflict_reload_warning)
                                .size(12.5)
                                .color(palette.text_muted),
                        )
                        .wrap(),
                    );
                }
                if let Some(ref err) = error {
                    ui.add_space(8.0);
                    ui.add(egui::Label::new(RichText::new(err).color(palette.danger)).wrap());
                }
                ui.add_space(16.0);
                ui.horizontal_wrapped(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let merge_btn = ui.add(primary_button(t.conflict_merge, &palette));
                        if error.is_none() && ctx.memory(|m| m.focused().is_none()) {
                            merge_btn.request_focus();
                        }
                        merge = merge_btn.clicked();
                        reload = ui
                            .add(secondary_button(t.conflict_reload, &palette))
                            .clicked();
                        let overwrite_btn = secondary_button(t.conflict_overwrite, &palette)
                            .stroke(egui::Stroke::new(1.0, palette.danger));
                        overwrite = ui.add(overwrite_btn).clicked();
                        cancel = ui.add(secondary_button(t.cancel, &palette)).clicked();
                    });
                });
            },
        );

        if merge {
            self.pending_conflict = None;
            self.start_merge_and_save(tab, path, lock_after);
        } else if reload {
            self.pending_conflict = None;
            self.start_reload_from_disk(tab, path);
        } else if overwrite {
            self.pending_conflict = None;
            if let Some(sess) = self.sessions.get_mut(tab) {
                sess.lock_after_save = lock_after;
            }
            self.start_save_tab(tab, path);
        } else if cancel || dismissed {
            self.pending_conflict = None;
        }
    }
}

/// Ensures `fp` is stored on `session` after opening from disk.
pub(super) fn set_fingerprint(session: &mut VaultSession, fp: Option<DiskFingerprint>) {
    session.disk_fingerprint = fp;
    session.external_change_detected = false;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::GuiCliArgs;
    use crate::crypto::kdf::MasterCredentials;
    use crate::i18n::Language;
    use crate::model::{Argon2Variant, Entry, KdfConfig};
    use crate::settings::ThemeChoice;
    use crate::ui::themes::apply_appearance;
    use std::time::Duration;

    fn light_kdf() -> KdfConfig {
        KdfConfig::Argon2 {
            variant: Argon2Variant::Argon2id,
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
            version: 0x13,
            salt: [9u8; 32],
        }
    }

    fn temp_kdbx(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "rustpass_sync_{name}_{}_{}.kdbx",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ))
    }

    fn open_synced_app(ctx: &egui::Context, path: &Path, creds: &MasterCredentials) -> RustPassApp {
        let mut app = RustPassApp::new_for_test(ctx, GuiCliArgs::default());
        let (db, fp) = Database::open_with_fingerprint(path, creds).expect("open vault");
        app.sessions
            .push(VaultSession::from_unlocked_with_fingerprint(
                Some(path.to_path_buf()),
                creds.clone(),
                db,
                Some(fp),
            ));
        app.active_tab = 0;
        app
    }

    fn drain_bg(app: &mut RustPassApp, ctx: &egui::Context) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while app.bg_op.is_some() {
            assert!(Instant::now() < deadline, "background op timed out");
            app.poll_background_op(ctx);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn external_change_blocks_save_and_renders_banner_and_modal_in_all_languages() {
        let ctx = egui::Context::default();
        let path = temp_kdbx("blocks_save");
        let creds = MasterCredentials::with_password("SyncMaster#2026!");

        let mut initial = Database::new("Synced");
        initial.kdf = light_kdf();
        initial.root.entries.push(Entry::new("Base"));
        initial.save_atomic(&path, &creds).expect("save initial");

        let mut app = open_synced_app(&ctx, &path, &creds);

        // External device adds an entry and saves to disk.
        let mut external = Database::open(&path, &creds).expect("open external");
        external.root.entries.push(Entry::new("FromPhone"));
        external.save_atomic(&path, &creds).expect("save external");

        // Local user edits in memory and tries to save.
        {
            let sess = app.active_session_mut().unwrap();
            sess.db
                .as_mut()
                .unwrap()
                .root
                .entries
                .push(Entry::new("FromDesktop"));
            sess.mark_dirty();
        }
        app.save_active_vault(false);

        // Save must be intercepted, disk must still hold FromPhone, and conflict modal must open.
        assert!(app.bg_op.is_none(), "save must not overwrite on conflict");
        assert!(app.pending_conflict.is_some());
        assert!(app.active_session().unwrap().external_change_detected);

        let disk_still = Database::open(&path, &creds).expect("reopen disk");
        assert!(disk_still.resolve_entry("FromPhone").is_ok());
        assert!(disk_still.resolve_entry("FromDesktop").is_err());

        // Render banner + conflict modal across every shipped language in dark and light themes.
        for &lang in Language::ALL {
            for theme in [ThemeChoice::RelayDark, ThemeChoice::WorkspaceLight] {
                app.settings.language = lang;
                app.palette = apply_appearance(&ctx, theme, app.settings.density, 100);
                let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                    app.render_frame(ui);
                });
                out.textures_delta.clear();
            }
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn conflict_merge_and_save_keeps_both_local_and_external_edits() {
        let ctx = egui::Context::default();
        let path = temp_kdbx("merge_save");
        let creds = MasterCredentials::with_password("MergeMaster#2026!");

        let mut initial = Database::new("Synced");
        initial.kdf = light_kdf();
        initial.root.entries.push(Entry::new("Shared"));
        initial.save_atomic(&path, &creds).expect("save initial");

        let mut app = open_synced_app(&ctx, &path, &creds);

        // External write on disk.
        let mut external = Database::open(&path, &creds).expect("open external");
        external.root.entries.push(Entry::new("FromLaptop"));
        external.save_atomic(&path, &creds).expect("save external");

        // Local edit in memory.
        {
            let sess = app.active_session_mut().unwrap();
            sess.db
                .as_mut()
                .unwrap()
                .root
                .entries
                .push(Entry::new("FromWorkstation"));
            sess.mark_dirty();
        }

        app.start_merge_and_save(0, path.clone(), false);
        drain_bg(&mut app, &ctx);

        let sess = app.active_session().unwrap();
        assert!(!sess.dirty);
        assert!(!sess.external_change_detected);
        let db = sess.db.as_ref().unwrap();
        assert!(db.resolve_entry("Shared").is_ok());
        assert!(db.resolve_entry("FromLaptop").is_ok());
        assert!(db.resolve_entry("FromWorkstation").is_ok());

        let disk = Database::open(&path, &creds).expect("reopen merged");
        assert!(disk.resolve_entry("FromLaptop").is_ok());
        assert!(disk.resolve_entry("FromWorkstation").is_ok());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn conflict_reload_replaces_in_memory_vault_with_disk_version() {
        let ctx = egui::Context::default();
        let path = temp_kdbx("reload");
        let creds = MasterCredentials::with_password("ReloadMaster#2026!");

        let mut initial = Database::new("Synced");
        initial.kdf = light_kdf();
        initial.root.entries.push(Entry::new("Initial"));
        initial.save_atomic(&path, &creds).expect("save initial");

        let mut app = open_synced_app(&ctx, &path, &creds);

        let mut external = Database::open(&path, &creds).expect("open external");
        external.root.entries.push(Entry::new("ExternalNew"));
        external.save_atomic(&path, &creds).expect("save external");

        app.check_external_changes();
        assert!(app.active_session().unwrap().external_change_detected);

        app.start_reload_from_disk(0, path.clone());
        drain_bg(&mut app, &ctx);

        let sess = app.active_session().unwrap();
        assert!(!sess.dirty);
        assert!(!sess.external_change_detected);
        assert!(
            sess.db
                .as_ref()
                .unwrap()
                .resolve_entry("ExternalNew")
                .is_ok()
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn auto_lock_merges_external_change_and_falls_back_to_conflict_backup() {
        let ctx = egui::Context::default();
        let path = temp_kdbx("autolock_merge");
        let creds = MasterCredentials::with_password("LockMaster#2026!");

        let mut initial = Database::new("Synced");
        initial.kdf = light_kdf();
        initial.save_atomic(&path, &creds).expect("save initial");

        let mut app = open_synced_app(&ctx, &path, &creds);

        // Case 1: external change with same credentials -> auto-merges before lock.
        let mut external = Database::open(&path, &creds).expect("open external");
        external.root.entries.push(Entry::new("RemoteEntry"));
        external.save_atomic(&path, &creds).expect("save external");

        {
            let sess = app.active_session_mut().unwrap();
            sess.db
                .as_mut()
                .unwrap()
                .root
                .entries
                .push(Entry::new("LocalEntry"));
            sess.mark_dirty();
            assert!(save_vault_for_auto_lock(sess, &path));
        }

        let merged = Database::open(&path, &creds).expect("reopen merged");
        assert!(merged.resolve_entry("RemoteEntry").is_ok());
        assert!(merged.resolve_entry("LocalEntry").is_ok());

        // Case 2: external file re-encrypted with a different password -> writes sibling backup.
        let other_creds = MasterCredentials::with_password("DifferentMaster#2026!");
        let mut rekeyed = Database::open(&path, &creds).expect("open for rekey");
        rekeyed
            .save_atomic(&path, &other_creds)
            .expect("save rekeyed");

        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        {
            let sess = app.active_session_mut().unwrap();
            sess.db
                .as_mut()
                .unwrap()
                .root
                .entries
                .push(Entry::new("PreservedInBackup"));
            sess.mark_dirty();
            assert!(save_vault_for_auto_lock(sess, &path));
        }

        let parent = path.parent().unwrap();
        let backups: Vec<PathBuf> = std::fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&format!("{stem}.conflict-")))
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected one encrypted conflict backup");
        let backup_db = Database::open(&backups[0], &creds).expect("open backup with local creds");
        assert!(backup_db.resolve_entry("PreservedInBackup").is_ok());

        let _ = std::fs::remove_file(&path);
        for b in backups {
            let _ = std::fs::remove_file(b);
        }
    }
}
