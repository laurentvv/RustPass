//! Unlock sessions of the command line (`rustpass-cli unlock` and `lock`).
//!
//! A session keeps the composite key of one database usable for a limited time. It has two halves
//! and neither opens anything alone: a token, which only the calling shell keeps, and a file in a
//! private directory of the user, which holds the composite key encrypted under that token. See
//! `docs/security-run-inject.md` for the reasons behind each rule.

use crate::crypto::{random_array, random_bytes};
use crate::error::{Result, RustPassError};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Environment variable in which the shell keeps the token.
pub const TOKEN_VARIABLE: &str = "RUSTPASS_SESSION";

/// Environment variable that moves the session files.
pub const DIRECTORY_VARIABLE: &str = "RUSTPASS_SESSION_DIR";

/// Lifetime when none is given, in minutes.
pub const DEFAULT_MINUTES: u32 = 30;

/// Longest lifetime, in minutes.
pub const MAX_MINUTES: u32 = 12 * 60;

const VERSION: u32 = 1;
const EXTENSION: &str = "session";

/// What the session is for. Stored in clear, but authenticated with the encrypted key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    version: u32,
    id: Uuid,
    database: PathBuf,
    database_id: Uuid,
    created: i64,
    expires: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionFile {
    /// [`Terms`] as the exact text that was authenticated.
    terms: String,
    nonce: String,
    key: String,
}

/// An open session, checked against its token.
pub struct Session {
    terms: Terms,
    composite_key: Zeroizing<[u8; 32]>,
}

/// Why a session cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The token is not one that `unlock` printed.
    BadToken,
    /// There is no file for it: `lock` was used, or it expired.
    Ended,
    /// Its time is over, or the clock went back.
    Expired,
    /// The file is damaged or was changed.
    Altered,
    /// It opens another database.
    OtherDatabase,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadToken => "the session token is not valid",
            Self::Ended => "the session has ended",
            Self::Expired => "the session has expired",
            Self::Altered => "the session file was changed",
            Self::OtherDatabase => "the session is for another database",
        })
    }
}

/// Directory of the session files, private to the user.
#[must_use]
pub fn default_directory() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(DIRECTORY_VARIABLE).filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    // On Linux this directory is in memory and disappears when the user logs out.
    let base = dirs::runtime_dir().or_else(dirs::data_local_dir)?;
    Some(base.join("RustPass").join("sessions"))
}

/// Creates a session for the database `path`, already opened with `composite_key`, and returns
/// its token.
///
/// # Errors
/// Fails when the lifetime is out of range or the file cannot be written.
pub fn create(
    dir: &Path,
    path: &Path,
    database_id: Uuid,
    composite_key: &[u8; 32],
    minutes: u32,
    now: i64,
) -> Result<Zeroizing<String>> {
    if !(1..=MAX_MINUTES).contains(&minutes) {
        return Err(RustPassError::InvalidArgument(format!(
            "a session lasts between 1 and {MAX_MINUTES} minutes"
        )));
    }
    let terms = Terms {
        version: VERSION,
        id: Uuid::new_v4(),
        database: path.canonicalize()?,
        database_id,
        created: now,
        expires: now + i64::from(minutes) * 60,
    };
    let as_error = |e: serde_json::Error| RustPassError::InvalidArgument(e.to_string());
    let text = serde_json::to_string(&terms).map_err(as_error)?;
    let mut key = Zeroizing::new([0u8; 32]);
    random_bytes(key.as_mut_slice())?;
    let nonce: [u8; 24] = random_array()?;
    let payload = Payload {
        msg: composite_key,
        aad: text.as_bytes(),
    };
    let sealed = cipher(&key)
        .encrypt(&XNonce::from(nonce), payload)
        .map_err(|_| RustPassError::Crypto("the session key could not be encrypted".into()))?;
    let file = SessionFile {
        terms: text,
        nonce: hex::encode(nonce),
        key: hex::encode(sealed),
    };
    create_private_directory(dir)?;
    remove_expired(dir, now);
    let json = serde_json::to_string(&file).map_err(as_error)?;
    write_private(&file_of(dir, terms.id), json.as_bytes())?;
    let key = Zeroizing::new(hex::encode(key.as_slice()));
    Ok(Zeroizing::new(format!("{}.{}", terms.id.simple(), *key)))
}

/// Opens the session of `token`.
///
/// # Errors
/// Returns why it cannot be used; an expired session is deleted.
pub fn open(dir: &Path, token: &str, now: i64) -> std::result::Result<Session, Refusal> {
    let (id, key) = parse_token(token).ok_or(Refusal::BadToken)?;
    let path = file_of(dir, id);
    let text = std::fs::read_to_string(&path).map_err(|_| Refusal::Ended)?;
    let file: SessionFile = serde_json::from_str(&text).map_err(|_| Refusal::Altered)?;
    let nonce = hex::decode(&file.nonce).map_err(|_| Refusal::Altered)?;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| Refusal::Altered)?;
    let sealed = hex::decode(&file.key).map_err(|_| Refusal::Altered)?;
    let payload = Payload {
        msg: &sealed,
        aad: file.terms.as_bytes(),
    };
    let opened = cipher(&key)
        .decrypt(&XNonce::from(nonce), payload)
        .map(Zeroizing::new)
        .map_err(|_| Refusal::Altered)?;
    let terms: Terms = serde_json::from_str(&file.terms).map_err(|_| Refusal::Altered)?;
    if terms.version != VERSION || terms.id != id || opened.len() != 32 {
        return Err(Refusal::Altered);
    }
    if now < terms.created || now >= terms.expires {
        let _ = std::fs::remove_file(&path);
        return Err(Refusal::Expired);
    }
    let mut composite_key = Zeroizing::new([0u8; 32]);
    composite_key.copy_from_slice(&opened);
    Ok(Session {
        terms,
        composite_key,
    })
}

/// Ends every session in `dir` and returns how many there were.
///
/// # Errors
/// Fails when a session file cannot be deleted: that session may still be usable.
pub fn end_all(dir: &Path) -> Result<usize> {
    let mut ended = 0;
    for path in session_files(dir)? {
        std::fs::remove_file(&path)
            .map_err(|e| RustPassError::Io(e).with_context(format!("ending {}", path.display())))?;
        ended += 1;
    }
    Ok(ended)
}

impl Session {
    /// Whether this session was made for the database at `path`.
    #[must_use]
    pub fn is_for(&self, path: &Path) -> bool {
        path.canonicalize().is_ok_and(|p| p == self.terms.database)
    }

    /// Identifier the database must still have.
    #[must_use]
    pub const fn database_id(&self) -> Uuid {
        self.terms.database_id
    }

    /// Database this session opens.
    #[must_use]
    pub fn database(&self) -> &Path {
        &self.terms.database
    }

    /// End of the session, in Unix seconds.
    #[must_use]
    pub const fn expires(&self) -> i64 {
        self.terms.expires
    }

    /// Key that opens the database.
    #[must_use]
    pub const fn composite_key(&self) -> &Zeroizing<[u8; 32]> {
        &self.composite_key
    }
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

fn parse_token(token: &str) -> Option<(Uuid, Zeroizing<[u8; 32]>)> {
    let (id, key) = token.trim().split_once('.')?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(key, bytes.as_mut_slice()).ok()?;
    Some((Uuid::try_parse(id).ok()?, bytes))
}

fn file_of(dir: &Path, id: Uuid) -> PathBuf {
    dir.join(format!("{}.{EXTENSION}", id.simple()))
}

/// Files of `dir` named like a session. Anything else there is not ours.
fn session_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(RustPassError::Io(e)),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let id = path.file_stem().and_then(|s| s.to_str());
        if path.extension().is_some_and(|e| e == EXTENSION)
            && id.is_some_and(|id| Uuid::try_parse(id).is_ok())
        {
            files.push(path);
        }
    }
    Ok(files)
}

/// Deletes what is left of old sessions. Failing here must not prevent a new one.
fn remove_expired(dir: &Path, now: i64) {
    for path in session_files(dir).unwrap_or_default() {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let terms = serde_json::from_str::<SessionFile>(&text)
            .and_then(|file| serde_json::from_str::<Terms>(&file.terms));
        if terms.is_ok_and(|t| now < t.created || now >= t.expires) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn create_private_directory(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Creates `path`, readable by its owner only on Unix, and fails if it exists.
///
/// # Errors
/// Returns the underlying I/O error. A file that could not be written whole is removed.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(RustPassError::Io(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        dir: PathBuf,
        vault: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("rustpass_session_{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let vault = dir.join("vault.kdbx");
            std::fs::write(&vault, "not read here").unwrap();
            Self { dir, vault }
        }

        fn create(&self, minutes: u32) -> Result<Zeroizing<String>> {
            let id = Uuid::from_u128(7);
            create(&self.dir, &self.vault, id, &[9; 32], minutes, 1_000)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_session_opens_one_database_until_it_expires() {
        let f = Fixture::new();
        let token = f.create(30).unwrap();
        let session = open(&f.dir, &token, 1_000).unwrap();
        assert_eq!(**session.composite_key(), [9; 32]);
        assert_eq!(session.database_id(), Uuid::from_u128(7));
        assert!(session.is_for(&f.vault) && !session.is_for(&f.dir));
        assert!(open(&f.dir, &token, 1_000 + 30 * 60 - 1).is_ok());

        // Nothing on disk gives the token or the key away.
        let file = session_files(&f.dir).unwrap().remove(0);
        let text = std::fs::read_to_string(&file).unwrap();
        let (_, key) = token.split_once('.').unwrap();
        assert!(!text.contains(key) && !text.contains(&hex::encode([9u8; 32])));

        let refused = |now| open(&f.dir, &token, now).err();
        assert_eq!(refused(1_000 + 30 * 60), Some(Refusal::Expired));
        assert_eq!(refused(1_000), Some(Refusal::Ended), "the file is gone");

        let token = f.create(30).unwrap();
        let clock_back = open(&f.dir, &token, 999).err();
        assert_eq!(clock_back, Some(Refusal::Expired));
        assert!(f.create(0).is_err() && f.create(MAX_MINUTES + 1).is_err());
    }

    #[test]
    fn a_changed_file_or_a_foreign_token_opens_nothing() {
        let f = Fixture::new();
        let token = f.create(30).unwrap();
        let path = session_files(&f.dir).unwrap().remove(0);
        let good = std::fs::read_to_string(&path).unwrap();
        let refused = |token: &str| open(&f.dir, token, 1_001).err();

        // A later expiry, another database, a cut file.
        for (from, to) in [("2800", "9800"), ("vault.kdbx", "other.kdbx"), ("}", "")] {
            let changed = good.replace(from, to);
            assert_ne!(changed, good);
            std::fs::write(&path, changed).unwrap();
            assert_eq!(refused(&token), Some(Refusal::Altered), "{from}");
        }
        std::fs::write(&path, &good).unwrap();
        assert_eq!(refused(&token), None);

        let other = f.create(30).unwrap();
        let (id, key) = (
            token.split_once('.').unwrap().0,
            other.split_once('.').unwrap().1,
        );
        assert_eq!(refused(&format!("{id}.{key}")), Some(Refusal::Altered));
        for bad in [
            "",
            "x",
            ".",
            id,
            &format!("../../x.{key}"),
            &format!("{id}.00"),
        ] {
            assert_eq!(refused(bad), Some(Refusal::BadToken), "{bad}");
        }
    }

    #[test]
    fn lock_ends_every_session_and_touches_nothing_else() {
        let f = Fixture::new();
        let tokens = [f.create(30).unwrap(), f.create(60).unwrap()];
        std::fs::write(f.dir.join("notes.session"), "mine").unwrap();
        assert_eq!(end_all(&f.dir).unwrap(), 2);
        for token in &tokens {
            assert_eq!(open(&f.dir, token, 1_001).err(), Some(Refusal::Ended));
        }
        assert!(f.vault.exists() && f.dir.join("notes.session").exists());
        assert_eq!(end_all(&f.dir.join("missing")).unwrap(), 0);
    }

    #[test]
    fn old_sessions_are_cleaned_up_by_the_next_one() {
        let f = Fixture::new();
        f.create(1).unwrap();
        let later = 1_000 + 60;
        create(&f.dir, &f.vault, Uuid::nil(), &[1; 32], 1, later).unwrap();
        assert_eq!(session_files(&f.dir).unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_a_session() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        f.create(1).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&f.dir), 0o700);
        assert_eq!(mode(&session_files(&f.dir).unwrap()[0]), 0o600);
    }
}
