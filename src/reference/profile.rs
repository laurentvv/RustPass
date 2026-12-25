//! Locally approved bindings behind `rustpass-cli init` and `rustpass-cli check --profile`.
//!
//! A checkout can carry an `.env.rp` file, but it must not decide on its own which entries are
//! used. A profile, stored in the user's configuration directory and never in the project,
//! records what the user approved: the exact reference of each variable, the entry it pointed to
//! at that time and the identity of the database. Anything that differs needs a new approval.
//!
//! Profiles hold references and identifiers only, never a field value or a master password.

use crate::error::{Result, RustPassError};
use crate::model::{Database, Entry, Group};
use crate::reference::{
    CheckStatus, EntryLocator, EnvBinding, FieldSelector, Reference, StandardField,
    check_reference, custom_key_is_addressable, locate_entry, parse_env_file, parse_reference,
    valid_name,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Profile used when none is named.
pub const DEFAULT_PROFILE: &str = "dev";

/// Example file whose variable names seed `rustpass-cli init`.
pub const DEFAULT_EXAMPLE_FILE: &str = ".env.example";

const STORE_VERSION: u32 = 1;

/// One approved variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedBinding {
    /// Reference exactly as written in the env file.
    pub reference: String,
    /// Entry the reference pointed to when it was approved.
    pub entry: Uuid,
}

/// Approved bindings of one project under one name (`dev`, `staging`…).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Absolute project directory.
    pub project: PathBuf,
    /// Profile name.
    pub name: String,
    /// Database selected for this profile.
    pub database: PathBuf,
    /// Root group identifier, which tells two databases apart whatever their location.
    pub database_id: Uuid,
    /// Approved bindings by variable name.
    pub bindings: BTreeMap<String, ApprovedBinding>,
}

/// Every local profile of the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileStore {
    version: u32,
    profiles: Vec<Profile>,
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            version: STORE_VERSION,
            profiles: Vec::new(),
        }
    }
}

impl ProfileStore {
    /// Default location, beside the desktop settings and outside any project.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("RustPass").join("project-profiles.json"))
    }

    /// Loads the store; a missing file is an empty store.
    ///
    /// # Errors
    /// Fails on an unreadable, damaged or newer file rather than dropping approvals silently.
    pub fn load(path: &Path) -> Result<Self> {
        let invalid = |detail: String| {
            RustPassError::InvalidArgument(format!("{}: {detail}", path.display()))
        };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(
                    RustPassError::Io(e).with_context(format!("reading {}", path.display()))
                );
            }
        };
        let store: Self =
            serde_json::from_str(&text).map_err(|e| invalid(format!("damaged profiles ({e})")))?;
        if store.version != STORE_VERSION {
            return Err(invalid(format!(
                "unsupported profile version {}",
                store.version
            )));
        }
        Ok(store)
    }

    /// Saves the store atomically.
    ///
    /// # Errors
    /// Returns the underlying I/O error.
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| RustPassError::InvalidArgument(e.to_string()))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_atomic(path, &json)
    }

    /// Profile `name` of the project directory `project`.
    #[must_use]
    pub fn find(&self, project: &Path, name: &str) -> Option<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.project == project && p.name == name)
    }

    /// Profiles of the project directory `project`.
    pub fn of_project<'a>(&'a self, project: &'a Path) -> impl Iterator<Item = &'a Profile> {
        self.profiles.iter().filter(move |p| p.project == project)
    }

    /// Profiles that use the database `id`.
    pub fn of_database(&self, id: Uuid) -> impl Iterator<Item = &Profile> {
        self.profiles.iter().filter(move |p| p.database_id == id)
    }

    /// Adds `profile`, replacing the one with the same project and name.
    pub fn insert(&mut self, profile: Profile) {
        self.profiles
            .retain(|p| p.project != profile.project || p.name != profile.name);
        self.profiles.push(profile);
    }
}

/// What can be said about one profile without opening its database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileStatus {
    /// Profile name.
    pub name: String,
    /// Database selected for this profile.
    pub database: PathBuf,
    /// Whether that file is there.
    pub database_found: bool,
    /// Whether the session of this shell opens it.
    pub unlocked: bool,
    /// Number of assignments of the env file that are approved as written.
    pub approved: usize,
    /// Variables whose reference is new or differs from the approved one.
    pub unapproved: Vec<String>,
    /// Variables the project expects but the env file does not assign.
    pub unbound: Vec<String>,
}

/// Versioned report of `rustpass-cli status --json`. Holds names and paths, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectStatus {
    /// Report schema version.
    pub version: u32,
    /// Project directory.
    pub project: PathBuf,
    /// Number of assignments in the env file; `None` when there is no such file.
    pub variables: Option<usize>,
    /// End of the unlock session of this shell, if there is a valid one.
    pub session_expires: Option<String>,
    /// Profiles of the project.
    pub profiles: Vec<ProfileStatus>,
}

impl Profile {
    /// Entry behind the assignment `name=raw`: the approved one when this exact reference is
    /// approved, else the one the reference points to. `None` when there is none in `db`.
    #[must_use]
    pub fn entry_of(&self, db: &Database, name: &str, raw: &str) -> Option<Uuid> {
        let locator = match self.bindings.get(name).filter(|b| b.reference == raw) {
            Some(approved) => EntryLocator::Uuid(approved.entry),
            None => parse_reference(raw).ok()?.entry,
        };
        match locator {
            EntryLocator::Uuid(id) => db.root.find_entry_by_uuid(id).map(|e| e.uuid),
            path @ EntryLocator::Path { .. } => locate_entry(db, &path).ok().map(|e| e.uuid),
        }
    }

    /// Variables that rely on one of `entries`, by their approval or by what the env file, read
    /// into `env`, says today.
    #[must_use]
    pub fn usages(&self, db: &Database, env: &[EnvBinding], entries: &[Uuid]) -> Vec<Usage> {
        let approved = self.bindings.iter().map(|(name, b)| (name, &b.reference));
        let written = env.iter().map(|b| (&b.name, &b.value));
        let mut out: Vec<Usage> = Vec::new();
        for (name, raw) in approved.chain(written) {
            if let Some(entry) = self.entry_of(db, name, raw).filter(|e| entries.contains(e))
                && let Ok(reference) = parse_reference(raw)
            {
                let usage = Usage {
                    project: self.project.clone(),
                    profile: self.name.clone(),
                    variable: name.clone(),
                    entry,
                    field: reference.field,
                };
                if !out.contains(&usage) {
                    out.push(usage);
                }
            }
        }
        out
    }

    /// Compares the env file with the approvals; `expected` holds the names of the example file.
    #[must_use]
    pub fn status(&self, bindings: &[EnvBinding], expected: &[String]) -> ProfileStatus {
        let is_approved = |b: &&EnvBinding| {
            let approved = self.bindings.get(&b.name);
            approved.is_some_and(|a| a.reference == b.value)
        };
        let (approved, unapproved): (Vec<_>, Vec<_>) = bindings.iter().partition(is_approved);
        let mut unbound: Vec<String> = Vec::new();
        for name in expected.iter().chain(self.bindings.keys()) {
            if !unbound.contains(name) && !bindings.iter().any(|b| &b.name == name) {
                unbound.push(name.clone());
            }
        }
        ProfileStatus {
            name: self.name.clone(),
            database: self.database.clone(),
            database_found: self.database.is_file(),
            unlocked: false,
            approved: approved.len(),
            unapproved: unapproved.iter().map(|b| b.name.clone()).collect(),
            unbound,
        }
    }
}

/// Path without the `\\?\` prefix that Windows adds to absolute drive paths.
#[must_use]
pub fn plain_path(path: &Path) -> String {
    let text = path.display().to_string();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => rest.to_string(),
        _ => text,
    }
}

/// One variable that relies on an entry of the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    /// Project directory.
    pub project: PathBuf,
    /// Profile name.
    pub profile: String,
    /// Variable name.
    pub variable: String,
    /// Entry the variable takes its value from.
    pub entry: Uuid,
    field: FieldSelector,
}

impl Usage {
    /// Whether the variable would have no value if the entry were `entry`.
    #[must_use]
    pub fn broken_by(&self, entry: &Entry) -> bool {
        matches!(super::field_value(entry, &self.field), Ok("") | Err(_))
    }

    /// Project folder, profile and variable, such as `shop (dev): API_TOKEN`.
    #[must_use]
    pub fn label(&self) -> String {
        let folder = self.project.file_name().unwrap_or_default();
        let folder = folder.to_string_lossy();
        format!("{folder} ({}): {}", self.profile, self.variable)
    }

    /// Labels of `usages`, one per line, cut short when there are many.
    #[must_use]
    pub fn list<'a>(usages: impl IntoIterator<Item = &'a Self>) -> String {
        const SHOWN: usize = 8;
        let mut labels: Vec<String> = Vec::new();
        for label in usages.into_iter().map(Self::label) {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        if labels.len() > SHOWN {
            let more = labels.len() - SHOWN;
            labels.truncate(SHOWN);
            labels.push(format!("… (+{more})"));
        }
        labels.join("\n")
    }
}

/// Writes `text` to a sibling temporary file, then renames it over `path`.
///
/// # Errors
/// Returns the underlying I/O error.
pub fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    std::fs::write(&temporary, text)
        .and_then(|()| std::fs::rename(&temporary, path))
        .map_err(|e| RustPassError::Io(e).with_context(format!("writing {}", path.display())))
}

/// Whether `name` can name a profile (`[A-Za-z0-9_-]+`).
#[must_use]
pub fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Absolute directory of the project that owns `env_file`.
///
/// # Errors
/// Fails when the directory does not exist.
pub fn project_dir(env_file: &Path) -> Result<PathBuf> {
    let parent = match env_file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    parent
        .canonicalize()
        .map_err(|e| RustPassError::Io(e).with_context(format!("locating {}", parent.display())))
}

impl Profile {
    /// Entry of an approved binding.
    ///
    /// An entry that moved is followed by its identifier; another entry found at the approved
    /// path is never used.
    pub(super) fn locate<'a>(
        &self,
        db: &'a Database,
        name: &str,
        raw: &str,
        reference: &Reference,
    ) -> std::result::Result<&'a Entry, CheckStatus> {
        let approved = self
            .bindings
            .get(name)
            .filter(|b| b.reference == raw)
            .ok_or(CheckStatus::Unapproved)?;
        approved.locate(db, reference)
    }

    /// Entry of the reference `raw`, approved for whichever variable.
    pub(super) fn locate_for_any<'a>(
        &self,
        db: &'a Database,
        raw: &str,
        reference: &Reference,
    ) -> std::result::Result<&'a Entry, CheckStatus> {
        let mut found = Err(CheckStatus::Unapproved);
        for approved in self.bindings.values().filter(|b| b.reference == raw) {
            found = approved.locate(db, reference);
            if found.is_ok() {
                break;
            }
        }
        found
    }
}

impl ApprovedBinding {
    fn locate<'a>(
        &self,
        db: &'a Database,
        reference: &Reference,
    ) -> std::result::Result<&'a Entry, CheckStatus> {
        match locate_entry(db, &reference.entry) {
            Ok(entry) if entry.uuid == self.entry => Ok(entry),
            Ok(_) => Err(CheckStatus::EntryChanged),
            Err(CheckStatus::MissingEntry) => locate_entry(db, &EntryLocator::Uuid(self.entry)),
            Err(status) => Err(status),
        }
    }
}

/// Approval of `raw` as it resolves in `db` today.
///
/// # Errors
/// Returns why the reference cannot be approved. An empty field can: it may be filled in later.
pub fn approve(db: &Database, raw: &str) -> std::result::Result<ApprovedBinding, CheckStatus> {
    match check_reference(db, raw) {
        CheckStatus::Ok | CheckStatus::Empty => {}
        status => return Err(status),
    }
    let reference = parse_reference(raw).map_err(|_| CheckStatus::InvalidReference)?;
    Ok(ApprovedBinding {
        reference: raw.to_string(),
        entry: locate_entry(db, &reference.entry)?.uuid,
    })
}

/// Variable names assigned in a dotenv example. Values are never kept, and lines this tool does
/// not understand are skipped: example files belong to other tools too.
#[must_use]
pub fn example_names(text: &str) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line);
        if let Some((name, _)) = line.split_once('=') {
            let name = name.trim();
            if valid_name(name) && !names.iter().any(|n| n == name) {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// Rewrites `existing` with the new references: changed assignments are replaced in place, new
/// ones are appended, comments and other lines stay as they are.
#[must_use]
pub fn update_env_text(existing: &str, changes: &[(String, String)]) -> String {
    let bindings: Vec<EnvBinding> = parse_env_file(existing).unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    for (name, reference) in changes {
        let assignment = format!("{name}={reference}");
        match bindings.iter().find(|b| &b.name == name) {
            Some(b) => lines[b.line - 1] = assignment,
            None => lines.push(assignment),
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Field that could supply a variable.
struct Candidate {
    reference: Reference,
    /// Lowercase words of the entry title and custom key.
    names: Vec<String>,
    /// Lowercase words of the parent groups.
    groups: Vec<String>,
    field: FieldSelector,
}

fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn collect_candidates(db: &Database) -> Vec<Candidate> {
    fn visit(db: &Database, group: &Group, trail: &mut Vec<String>, out: &mut Vec<Candidate>) {
        for entry in &group.entries {
            push_entry(db, entry, trail, out);
        }
        for child in &group.children {
            trail.push(child.name.clone());
            visit(db, child, trail, out);
            trail.pop();
        }
    }
    fn push_entry(db: &Database, entry: &Entry, trail: &[String], out: &mut Vec<Candidate>) {
        if db.is_in_recycle_bin(entry.uuid) {
            return;
        }
        let standard = [
            StandardField::UserName,
            StandardField::Password,
            StandardField::Url,
        ];
        let custom = entry
            .custom_attributes
            .iter()
            .filter(|a| custom_key_is_addressable(&a.key))
            .map(|a| FieldSelector::Custom(a.key.clone()));
        for field in standard
            .into_iter()
            .map(FieldSelector::Standard)
            .chain(custom)
        {
            let path = Reference {
                entry: EntryLocator::Path {
                    groups: trail.to_vec(),
                    title: entry.title.clone(),
                },
                field: field.clone(),
            };
            // Only offer a path that leads back to this very entry; otherwise use its identifier.
            let reference = match check_reference(db, &path.to_string()) {
                CheckStatus::Ok => path,
                CheckStatus::AmbiguousEntry | CheckStatus::InvalidReference => {
                    let by_id = Reference::uuid_to(entry.uuid, field.clone());
                    if check_reference(db, &by_id.to_string()) != CheckStatus::Ok {
                        continue;
                    }
                    by_id
                }
                _ => continue,
            };
            let mut names = words(&entry.title);
            if let FieldSelector::Custom(ref key) = field {
                names.extend(words(key));
            }
            out.push(Candidate {
                reference,
                names,
                groups: trail.iter().flat_map(|g| words(g)).collect(),
                field,
            });
        }
    }
    let mut out = Vec::new();
    visit(db, &db.root, &mut Vec::new(), &mut out);
    out
}

/// Whether the word of a variable name usually designates `field`.
fn word_names_field(word: &str, field: &FieldSelector) -> bool {
    match field {
        FieldSelector::Standard(StandardField::Url) => {
            matches!(word, "url" | "uri" | "endpoint" | "host" | "website")
        }
        FieldSelector::Standard(StandardField::UserName) => {
            matches!(word, "user" | "username" | "login" | "email")
        }
        FieldSelector::Standard(StandardField::Password) => {
            matches!(
                word,
                "password" | "pass" | "pwd" | "secret" | "token" | "key"
            )
        }
        FieldSelector::Standard(StandardField::Title) | FieldSelector::Custom(_) => false,
    }
}

/// References of non-empty fields whose entry or field name resembles `variable`, best first.
///
/// These are suggestions to choose from: nothing may be approved without the user.
#[must_use]
pub fn suggest_references(db: &Database, variable: &str, limit: usize) -> Vec<String> {
    let wanted = words(variable);
    let mut scored: Vec<(usize, String)> = collect_candidates(db)
        .iter()
        .filter_map(|c| {
            let named = wanted.iter().filter(|w| c.names.contains(w)).count();
            let grouped = wanted.iter().filter(|w| c.groups.contains(w)).count();
            if named + grouped == 0 {
                return None;
            }
            let field = wanted.iter().any(|w| word_names_field(w, &c.field));
            let score = named * 4 + grouped + usize::from(field) * 3;
            Some((score, c.reference.to_string()))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(limit);
    scored.into_iter().map(|(_, r)| r).collect()
}

/// References of non-empty fields that contain every word of `query` in their path or key.
#[must_use]
pub fn search_references(db: &Database, query: &str, limit: usize) -> Vec<String> {
    let wanted = words(query);
    if wanted.is_empty() {
        return Vec::new();
    }
    collect_candidates(db)
        .iter()
        .filter(|c| {
            let field = match &c.field {
                FieldSelector::Standard(f) => f.alias().to_string(),
                FieldSelector::Custom(_) => String::new(),
            };
            wanted.iter().all(|w| {
                field.contains(w.as_str()) || c.names.iter().chain(&c.groups).any(|n| n.contains(w))
            })
        })
        .map(|c| c.reference.to_string())
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CustomAttribute, ProtectedString};
    use crate::reference::check_bindings;

    fn fixture() -> (Database, Uuid) {
        let mut db = Database::new("Root");
        let mut grafana = Entry::new("Grafana");
        grafana.url = "https://grafana.example".into();
        grafana.password = ProtectedString::new("dummy-password");
        grafana.custom_attributes.push(CustomAttribute {
            key: "API_TOKEN".into(),
            value: ProtectedString::new("dummy-token"),
            protected: true,
        });
        let id = grafana.uuid;
        db.add_entry_at_path("Monitoring/Grafana", grafana).unwrap();
        let mut pg = Entry::new("PostgreSQL");
        pg.password = ProtectedString::new("dummy-db");
        db.add_entry_at_path("Databases/PostgreSQL", pg).unwrap();
        (db, id)
    }

    fn profile(db: &Database, name: &str, reference: &str) -> Profile {
        Profile {
            project: PathBuf::from("project"),
            name: "dev".into(),
            database: PathBuf::from("vault.kdbx"),
            database_id: db.root.uuid,
            bindings: BTreeMap::from([(name.to_string(), approve(db, reference).unwrap())]),
        }
    }

    fn status(db: &Database, profile: &Profile, line: &str) -> CheckStatus {
        let bindings = parse_env_file(line).unwrap();
        check_bindings(db, &bindings, Some(profile)).results[0].status
    }

    #[test]
    fn approval_follows_the_entry_and_never_its_replacement() {
        let (mut db, _) = fixture();
        let raw = "rp://Monitoring/Grafana/API_TOKEN";
        let line = format!("TOKEN={raw}");
        let p = profile(&db, "TOKEN", raw);
        assert_eq!(status(&db, &p, &line), CheckStatus::Ok);

        // A new variable or an edited reference needs approval.
        assert_eq!(
            status(&db, &p, &format!("OTHER={raw}")),
            CheckStatus::Unapproved
        );
        assert_eq!(
            status(&db, &p, "TOKEN=rp://Databases/PostgreSQL/password"),
            CheckStatus::Unapproved
        );

        // Rotating the value or moving the entry needs nothing.
        db.move_entry("Monitoring/Grafana", "Databases").unwrap();
        assert_eq!(status(&db, &p, &line), CheckStatus::Ok);

        // Another entry at the approved path is not silently used.
        let mut decoy = Entry::new("Grafana");
        decoy.custom_attributes.push(CustomAttribute {
            key: "API_TOKEN".into(),
            value: ProtectedString::new("decoy"),
            protected: true,
        });
        db.add_entry_at_path("Monitoring/Grafana", decoy).unwrap();
        assert_eq!(status(&db, &p, &line), CheckStatus::EntryChanged);
    }

    #[test]
    fn deleted_entry_or_renamed_field_is_reported() {
        let (mut db, id) = fixture();
        let raw = "rp://Monitoring/Grafana/API_TOKEN";
        let line = format!("TOKEN={raw}");
        let p = profile(&db, "TOKEN", raw);
        let entry = db.root.find_entry_by_uuid_mut(id).unwrap();
        entry.custom_attributes[0].key = "READ_TOKEN".into();
        assert_eq!(status(&db, &p, &line), CheckStatus::MissingField);
        db.delete_entry_by_uuid(id, false).unwrap();
        assert_eq!(status(&db, &p, &line), CheckStatus::InRecycleBin);
    }

    #[test]
    fn suggestions_rank_the_matching_field_first() {
        let (db, _) = fixture();
        let first = |variable| suggest_references(&db, variable, 5).first().cloned();
        assert_eq!(
            first("GRAFANA_URL").as_deref(),
            Some("rp://Monitoring/Grafana/url")
        );
        assert_eq!(
            first("GRAFANA_TOKEN").as_deref(),
            Some("rp://Monitoring/Grafana/API_TOKEN")
        );
        assert_eq!(first("SMTP_HOST"), None);
        assert_eq!(
            search_references(&db, "postgres pass", 5),
            ["rp://Databases/PostgreSQL/password"]
        );
    }

    #[test]
    fn duplicate_paths_are_offered_by_identifier() {
        let (mut db, _) = fixture();
        let mut twin = Entry::new("PostgreSQL");
        twin.password = ProtectedString::new("dummy-twin");
        let group = db.root.children.iter_mut().find(|g| g.name == "Databases");
        group.unwrap().entries.push(twin);
        let found = search_references(&db, "postgresql", 5);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|r| r.starts_with("rp://uuid/")));
    }

    #[test]
    fn example_files_contribute_names_only() {
        let text = "# demo\nexport A=1\nB=\"x\" trailing\nnot an assignment\nA=2\n1X=3\n";
        assert_eq!(example_names(text), ["A", "B"]);
    }

    #[test]
    fn env_update_keeps_comments_and_order() {
        let before = "# mine\nA=rp://G/E/url\n\nB=rp://G/E/password\n";
        let changes = [
            ("B".to_string(), "rp://G/F/password".to_string()),
            ("C".to_string(), "rp://G/E/title".to_string()),
        ];
        assert_eq!(
            update_env_text(before, &changes),
            "# mine\nA=rp://G/E/url\n\nB=rp://G/F/password\nC=rp://G/E/title\n"
        );
        assert_eq!(update_env_text("", &changes[1..]), "C=rp://G/E/title\n");
    }

    #[test]
    fn damaged_store_is_an_error_not_a_reset() {
        let dir = std::env::temp_dir().join(format!("rustpass_profiles_{}", Uuid::new_v4()));
        let path = dir.join("profiles.json");
        assert_eq!(ProfileStore::load(&path).unwrap(), ProfileStore::default());

        let (db, _) = fixture();
        let mut store = ProfileStore::default();
        store.insert(profile(&db, "A", "rp://Monitoring/Grafana/url"));
        store.insert(profile(&db, "B", "rp://Monitoring/Grafana/url"));
        store.save(&path).unwrap();
        let loaded = ProfileStore::load(&path).unwrap();
        assert_eq!(loaded, store);
        let kept = loaded.find(Path::new("project"), "dev").unwrap();
        assert!(kept.bindings.contains_key("B") && !kept.bindings.contains_key("A"));

        std::fs::write(&path, "{\"version\":2,\"profiles\":[]}").unwrap();
        assert!(ProfileStore::load(&path).is_err());
        std::fs::write(&path, "{").unwrap();
        assert!(ProfileStore::load(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
