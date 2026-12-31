//! Password changes operate on a clean, saved vault. Never reuse a cached composite
//! key here: the current password and original key file must open the disk copy.
use super::*;
use crate::error::{Result as VaultResult, RustPassError};
use crate::i18n::Texts;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

impl RustPassApp {
    fn password_target(&self) -> Option<(PathBuf, DiskFingerprint)> {
        let session = self.active_session()?;
        if self.bg_op.is_some()
            || session.dirty
            || session.saving
            || session.db.is_none()
            || session.external_change_detected
            || self.settings_session != Some(session.id)
        {
            return None;
        }
        Some((session.path.clone()?, session.disk_fingerprint.clone()?))
    }

    pub(super) fn can_change_password(&self) -> bool {
        self.password_target().is_some()
    }

    pub(super) fn change_password(&mut self, current: Zeroizing<String>, new: Zeroizing<String>) {
        let t = texts(self.settings.language);
        let Some((path, expected)) = self.password_target() else {
            self.status_message = t.dbs_save_first.to_owned();
            return;
        };
        let tab = self.active_tab;
        let session = &mut self.sessions[tab];
        let keyfile = session.credentials.keyfile_path.clone();
        let mut db = session.db.take().expect("checked above");
        session.saving = true;
        let dest = path.clone();
        let handle = std::thread::spawn(move || {
            let result = run_save(&mut db, |_| {
                replace_password(&dest, &expected, keyfile.as_deref(), current, new, t)
            });
            (db, result)
        });
        self.bg_op = Some(BackgroundVaultOp::Save {
            tab,
            dest: path,
            handle,
            password_change: true,
        });
        self.status_message = t.busy_saving.to_owned();
    }
}

fn replace_password(
    path: &Path,
    expected: &DiskFingerprint,
    keyfile: Option<&Path>,
    mut current: Zeroizing<String>,
    mut new: Zeroizing<String>,
    t: &Texts,
) -> VaultResult<DiskFingerprint> {
    let conflict = || RustPassError::InvalidArgument(t.dbs_save_first.to_owned());
    if new.is_empty() || new == current {
        return Err(RustPassError::InvalidArgument(t.dbs_different.to_owned()));
    }
    if std::fs::symlink_metadata(path)?.is_symlink()
        || DiskFingerprint::from_path(path)?.sha256 != expected.sha256
    {
        return Err(conflict());
    }
    let mut old = MasterCredentials::new(None, keyfile)?;
    if !current.is_empty() || keyfile.is_none() {
        old.password = Some(std::mem::take(&mut *current).into());
    }
    let (mut vault, actual) = Database::open_with_fingerprint(path, &old)
        .map_err(|_| RustPassError::InvalidArgument(t.st_wrong_credentials.to_owned()))?;
    if actual.sha256 != expected.sha256 {
        return Err(conflict());
    }
    let mut next = old;
    next.password = Some(std::mem::take(&mut *new).into());
    vault.meta.master_key_changed = crate::timestamp::Timestamp::now();
    let bytes = vault.to_kdbx_bytes(&next)?;
    let root = vault.root.uuid;
    drop(vault);
    let tmp = path.with_file_name(format!(".{}.kdbx.tmp", Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = (move || -> VaultResult<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        Ok(())
    })()
    .and_then(|()| {
        let (verified, fp) = Database::open_with_fingerprint(&tmp, &next)?;
        if verified.root.uuid != root || DiskFingerprint::from_path(path)?.sha256 != expected.sha256
        {
            return Err(conflict());
        }
        std::fs::rename(&tmp, path)?;
        Ok(fp)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Entry, KdbxVersion, KdfConfig};

    fn secret(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }
    fn fixture() -> (PathBuf, Database) {
        let path = std::env::temp_dir().join(format!("{}.kdbx", Uuid::new_v4()));
        let mut db = Database::new("test");
        db.meta.master_key_changed = crate::timestamp::Timestamp::UNIX_EPOCH;
        db.kdf = KdfConfig::AesKdf {
            rounds: 100,
            seed: [1; 32],
        };
        db.add_entry_at_path("group", Entry::new("preserved"))
            .unwrap();
        (path, db)
    }

    #[test]
    fn password_change_preserves_keyfile_and_refuses_stale_or_wrong_inputs() {
        let (path, mut db) = fixture();
        let key = path.with_extension("key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        let creds = MasterCredentials::new(Some("old".into()), Some(&key)).unwrap();
        let fp = db.save_atomic_with_fingerprint(&path, &creds).unwrap();
        let change = |old: &str, new: &str| {
            replace_password(
                &path,
                &fp,
                Some(&key),
                secret(old),
                secret(new),
                texts(crate::i18n::Language::English),
            )
        };
        for (old, new) in [("wrong", "new"), ("old", "old"), ("old", "")] {
            assert!(change(old, new).is_err());
        }
        std::fs::write(&key, [8u8; 32]).unwrap();
        assert!(change("old", "new").is_err());
        assert_eq!(DiskFingerprint::from_path(&path).unwrap(), fp);
        std::fs::write(&key, [7u8; 32]).unwrap();
        let updated = change("old", "new").unwrap();
        assert!(change("old", "other").is_err());
        assert_eq!(
            DiskFingerprint::from_path(&path).unwrap().sha256,
            updated.sha256
        );
        assert!(Database::open(&path, &creds).is_err());
        assert!(Database::open(&path, &MasterCredentials::with_password("new")).is_err());
        let next = MasterCredentials::new(Some("new".into()), Some(&key)).unwrap();
        let opened = Database::open(&path, &next).unwrap();
        assert!(opened.meta.master_key_changed > crate::timestamp::Timestamp::UNIX_EPOCH);
        assert_eq!(opened.all_entries(false)[0].1.title, "preserved");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(key).unwrap();
    }

    #[test]
    fn password_change_locks_legacy_vault_and_discards_session_key() {
        let (path, mut db) = fixture();
        db.version = KdbxVersion::V3_1;
        let old = MasterCredentials::with_password("old");
        let fp = db.save_atomic_with_fingerprint(&path, &old).unwrap();
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        let session_key = MasterCredentials::from_composite_key(&old.composite_key().unwrap());
        let mut session = VaultSession::from_unlocked_with_fingerprint(
            Some(path.clone()),
            session_key,
            db,
            Some(fp),
        );
        session.dirty = true;
        app.sessions.push(session);
        app.trigger_action(PaletteAction::OpenDbSettings);
        assert!(!app.can_change_password());
        app.sessions[0].dirty = false;
        assert!(app.can_change_password());
        app.change_password(secret("old"), secret("new"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.bg_op.is_some() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
            app.poll_background_op(&ctx);
        }
        let sess = &app.sessions[0];
        assert!(sess.db.is_none() && sess.sealed_quick_unlock.is_none() && !sess.saving);
        assert!(Database::open(&path, &old).is_err());
        let reopened = Database::open(&path, &MasterCredentials::with_password("new")).unwrap();
        assert_eq!(reopened.version, KdbxVersion::V3_1);
        std::fs::remove_file(path).unwrap();
    }
}
