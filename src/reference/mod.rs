//! `rp://` field references and the read-only env-file check behind `rustpass-cli check`.
//!
//! A reference names one field of one entry without carrying its value:
//!
//! * `rp://Group/Sub Group/Entry/field` — readable path from the root group (root excluded).
//!   Every segment is percent-encoded (`%2F` for a literal `/`, `%20` for a space) and matched
//!   **case-sensitively**; a path that matches several groups or entries is ambiguous, never
//!   resolved to the first hit.
//! * `rp://uuid/<entry-uuid>/field` — stable across entry moves and renames.
//!
//! Field segment: `title`, `username`, `password`, `url` (or the KDBX names `Title`, `UserName`,
//! `Password`, `URL`) select a standard field; any other segment selects the custom field with
//! exactly that key. `notes` and `otp` are deliberately unsupported (multi-line notes and OTP
//! seeds are not environment values).
//!
//! Nothing in this module returns, prints or embeds a resolved value in an error: callers get a
//! [`CheckStatus`] code only.

pub mod inject;
pub mod manifest;
pub mod profile;

use crate::model::{Database, Entry, Group};
use crate::reference::profile::Profile;
use serde::Serialize;
use std::fmt;
use uuid::Uuid;

/// URI scheme prefix of a reference.
pub const SCHEME: &str = "rp://";

/// Default env file read by `rustpass-cli check`.
pub const DEFAULT_ENV_FILE: &str = ".env.rp";

/// A standard KDBX string field addressable by a reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardField {
    /// `Title`.
    Title,
    /// `UserName`.
    UserName,
    /// `Password`.
    Password,
    /// `URL`.
    Url,
}

impl StandardField {
    /// Lowercase alias used when formatting references.
    #[must_use]
    pub const fn alias(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::UserName => "username",
            Self::Password => "password",
            Self::Url => "url",
        }
    }

    /// Canonical KDBX key.
    #[must_use]
    pub const fn kdbx_key(self) -> &'static str {
        match self {
            Self::Title => "Title",
            Self::UserName => "UserName",
            Self::Password => "Password",
            Self::Url => "URL",
        }
    }

    fn from_segment(seg: &str) -> Option<Self> {
        [Self::Title, Self::UserName, Self::Password, Self::Url]
            .into_iter()
            .find(|f| seg == f.alias() || seg == f.kdbx_key())
    }

    fn value(self, entry: &Entry) -> &str {
        match self {
            Self::Title => &entry.title,
            Self::UserName => &entry.username,
            Self::Password => entry.password.as_str(),
            Self::Url => &entry.url,
        }
    }
}

/// Which field of the entry a reference selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldSelector {
    /// One of the standard fields.
    Standard(StandardField),
    /// A custom string field, matched by its exact key.
    Custom(String),
}

/// How a reference locates its entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryLocator {
    /// Group names from the root (root excluded) followed by the entry title.
    Path {
        /// Group names, outermost first.
        groups: Vec<String>,
        /// Entry title.
        title: String,
    },
    /// Entry UUID, anywhere in the database.
    Uuid(Uuid),
}

/// A parsed `rp://` reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Entry locator.
    pub entry: EntryLocator,
    /// Field selector.
    pub field: FieldSelector,
}

/// Why a string is not a usable reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// The value does not start with `rp://` (it may be a literal value: never echo it).
    NotAReference,
    /// Empty segment, bad percent-encoding, control character or missing field.
    Malformed,
    /// `notes` / `otp` are outside the supported field set.
    UnsupportedField,
}

impl Reference {
    /// Path-form reference to a field of the entry `entry_uuid` in `db`, or `None` if the entry
    /// is not in the database.
    #[must_use]
    pub fn path_to(db: &Database, entry_uuid: Uuid, field: FieldSelector) -> Option<Self> {
        let (groups, entry) = find_entry_path(&db.root, entry_uuid, &mut Vec::new())?;
        Some(Self {
            entry: EntryLocator::Path {
                groups,
                title: entry.title.clone(),
            },
            field,
        })
    }

    /// UUID-form reference to a field of `entry_uuid`.
    #[must_use]
    pub const fn uuid_to(entry_uuid: Uuid, field: FieldSelector) -> Self {
        Self {
            entry: EntryLocator::Uuid(entry_uuid),
            field,
        }
    }
}

fn find_entry_path<'a>(
    group: &'a Group,
    uuid: Uuid,
    trail: &mut Vec<String>,
) -> Option<(Vec<String>, &'a Entry)> {
    if let Some(e) = group.entries.iter().find(|e| e.uuid == uuid) {
        return Some((trail.clone(), e));
    }
    for child in &group.children {
        trail.push(child.name.clone());
        if let Some(found) = find_entry_path(child, uuid, trail) {
            return Some(found);
        }
        trail.pop();
    }
    None
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SCHEME)?;
        match &self.entry {
            EntryLocator::Uuid(u) => write!(f, "uuid/{}", u.hyphenated())?,
            EntryLocator::Path { groups, title } => {
                for g in groups {
                    write!(f, "{}/", urlencoding::encode(g))?;
                }
                write!(f, "{}", urlencoding::encode(title))?;
            }
        }
        match &self.field {
            FieldSelector::Standard(s) => write!(f, "/{}", s.alias()),
            FieldSelector::Custom(k) => write!(f, "/{}", urlencoding::encode(k)),
        }
    }
}

/// Parses an `rp://` reference.
///
/// # Errors
/// See [`ParseError`].
pub fn parse_reference(raw: &str) -> Result<Reference, ParseError> {
    let rest = raw
        .get(..SCHEME.len())
        .filter(|p| p.eq_ignore_ascii_case(SCHEME))
        .map(|_| &raw[SCHEME.len()..])
        .ok_or(ParseError::NotAReference)?;

    let mut segs = Vec::new();
    for part in rest.split('/') {
        if part.is_empty() {
            return Err(ParseError::Malformed);
        }
        let decoded = urlencoding::decode(part).map_err(|_| ParseError::Malformed)?;
        if decoded.is_empty() || decoded.chars().any(char::is_control) {
            return Err(ParseError::Malformed);
        }
        segs.push(decoded.into_owned());
    }
    let Some(field_seg) = segs.pop() else {
        return Err(ParseError::Malformed);
    };
    if segs.is_empty() {
        return Err(ParseError::Malformed);
    }

    let field = if let Some(std_field) = StandardField::from_segment(&field_seg) {
        FieldSelector::Standard(std_field)
    } else if field_seg.eq_ignore_ascii_case("notes") || field_seg.eq_ignore_ascii_case("otp") {
        return Err(ParseError::UnsupportedField);
    } else {
        FieldSelector::Custom(field_seg)
    };

    // `uuid/<uuid>` selects by identifier. Anything else after `uuid` is an ordinary path, so a
    // top-level group that happens to be named `uuid` stays addressable.
    let uuid = match segs.as_slice() {
        [prefix, id] if prefix == "uuid" => Uuid::parse_str(id.trim_matches(['{', '}'])).ok(),
        _ => None,
    };
    let entry = if let Some(uuid) = uuid {
        EntryLocator::Uuid(uuid)
    } else {
        let title = segs.pop().ok_or(ParseError::Malformed)?;
        EntryLocator::Path {
            groups: segs,
            title,
        }
    };
    Ok(Reference { entry, field })
}

/// Outcome of checking one reference. Serialized as `SCREAMING_SNAKE_CASE` codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    /// The field exists and is non-empty.
    Ok,
    /// The field exists but is empty.
    Empty,
    /// No entry matches the path or UUID.
    MissingEntry,
    /// The entry exists but has no such field.
    MissingField,
    /// Several groups or entries match the path.
    AmbiguousEntry,
    /// A standard field alias collides with a custom field of the same name.
    AmbiguousField,
    /// The entry is in the Recycle Bin.
    InRecycleBin,
    /// The value is not a well-formed `rp://` reference.
    InvalidReference,
    /// The reference selects `notes` or `otp`.
    UnsupportedField,
    /// The profile does not contain this exact reference for this variable.
    Unapproved,
    /// Another entry took the place of the approved one.
    EntryChanged,
    /// A required manifest variable has no binding in the env file.
    Unbound,
    /// An optional manifest variable is unbound or empty.
    OptionalUnset,
    /// The resolved value does not match the manifest's declared type (value is never echoed).
    InvalidValue,
}

impl CheckStatus {
    /// Stable code printed in text and JSON output.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Empty => "EMPTY",
            Self::MissingEntry => "MISSING_ENTRY",
            Self::MissingField => "MISSING_FIELD",
            Self::AmbiguousEntry => "AMBIGUOUS_ENTRY",
            Self::AmbiguousField => "AMBIGUOUS_FIELD",
            Self::InRecycleBin => "IN_RECYCLE_BIN",
            Self::InvalidReference => "INVALID_REFERENCE",
            Self::UnsupportedField => "UNSUPPORTED_FIELD",
            Self::Unapproved => "UNAPPROVED",
            Self::EntryChanged => "ENTRY_CHANGED",
            Self::Unbound => "UNBOUND",
            Self::OptionalUnset => "OPTIONAL_UNSET",
            Self::InvalidValue => "INVALID_VALUE",
        }
    }
}

impl From<ParseError> for CheckStatus {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::UnsupportedField => Self::UnsupportedField,
            ParseError::NotAReference | ParseError::Malformed => Self::InvalidReference,
        }
    }
}

fn is_recycle_bin(db: &Database, group: &Group) -> bool {
    db.meta.recycle_bin_enabled
        && !db.meta.recycle_bin_uuid.is_nil()
        && group.uuid == db.meta.recycle_bin_uuid
}

fn locate_entry<'a>(db: &'a Database, locator: &EntryLocator) -> Result<&'a Entry, CheckStatus> {
    match locator {
        EntryLocator::Uuid(u) => {
            let entry = db
                .root
                .find_entry_by_uuid(*u)
                .ok_or(CheckStatus::MissingEntry)?;
            if db.is_in_recycle_bin(*u) {
                return Err(CheckStatus::InRecycleBin);
            }
            Ok(entry)
        }
        EntryLocator::Path { groups, title } => {
            let mut group = &db.root;
            let mut in_bin = false;
            for name in groups {
                let mut matches = group.children.iter().filter(|g| &g.name == name);
                let next = matches.next().ok_or(CheckStatus::MissingEntry)?;
                if matches.next().is_some() {
                    return Err(CheckStatus::AmbiguousEntry);
                }
                in_bin |= is_recycle_bin(db, next);
                group = next;
            }
            let mut matches = group.entries.iter().filter(|e| &e.title == title);
            let entry = matches.next().ok_or(CheckStatus::MissingEntry)?;
            if matches.next().is_some() {
                return Err(CheckStatus::AmbiguousEntry);
            }
            if in_bin {
                return Err(CheckStatus::InRecycleBin);
            }
            Ok(entry)
        }
    }
}

/// Resolves `reference` to the field value. Callers must treat the value as a secret.
///
/// # Errors
/// Returns the failing [`CheckStatus`] (never [`CheckStatus::Ok`] or [`CheckStatus::Empty`]).
pub fn resolve<'a>(db: &'a Database, reference: &Reference) -> Result<&'a str, CheckStatus> {
    field_value(locate_entry(db, &reference.entry)?, &reference.field)
}

/// Value of one field. Callers must treat it as a secret.
fn field_value<'a>(entry: &'a Entry, field: &FieldSelector) -> Result<&'a str, CheckStatus> {
    match field {
        FieldSelector::Standard(f) => {
            if entry
                .custom_attributes
                .iter()
                .any(|a| a.key.eq_ignore_ascii_case(f.kdbx_key()))
            {
                return Err(CheckStatus::AmbiguousField);
            }
            Ok(f.value(entry))
        }
        FieldSelector::Custom(key) => entry
            .custom_attributes
            .iter()
            .find(|a| &a.key == key)
            .map(|a| a.value.as_str())
            .ok_or(CheckStatus::MissingField),
    }
}

/// Finds the field of the assignment `name=raw`, restricted to the approvals of `profile` when
/// given.
fn bound_field<'a>(
    db: &'a Database,
    name: &str,
    raw: &str,
    profile: Option<&Profile>,
) -> Result<(&'a Entry, FieldSelector), CheckStatus> {
    let reference = parse_reference(raw)?;
    let entry = match profile {
        Some(profile) => profile.locate(db, name, raw, &reference)?,
        None => locate_entry(db, &reference.entry)?,
    };
    Ok((entry, reference.field))
}

/// Resolves the assignment `name=raw`. Callers must treat the value as a secret.
fn resolve_binding<'a>(
    db: &'a Database,
    name: &str,
    raw: &str,
    profile: Option<&Profile>,
) -> Result<&'a str, CheckStatus> {
    let (entry, field) = bound_field(db, name, raw, profile)?;
    field_value(entry, &field)
}

/// Value of an approved binding, and whether the database marks its field as protected.
pub(crate) fn resolve_protected<'a>(
    db: &'a Database,
    name: &str,
    raw: &str,
    profile: &Profile,
) -> Result<(&'a str, bool), CheckStatus> {
    let (entry, field) = bound_field(db, name, raw, Some(profile))?;
    let value = field_value(entry, &field)?;
    let protected = match field {
        FieldSelector::Standard(StandardField::Password) => true,
        FieldSelector::Standard(StandardField::UserName) => db.meta.protect_username,
        FieldSelector::Standard(StandardField::Url) => db.meta.protect_url,
        FieldSelector::Standard(StandardField::Title) => db.meta.protect_title,
        FieldSelector::Custom(ref key) => {
            let mut fields = entry.custom_attributes.iter();
            fields.any(|a| &a.key == key && a.protected)
        }
    };
    Ok((value, protected))
}

fn presence(resolved: Result<&str, CheckStatus>) -> CheckStatus {
    match resolved {
        Ok("") => CheckStatus::Empty,
        Ok(_) => CheckStatus::Ok,
        Err(status) => status,
    }
}

/// Reads the value behind one raw reference. Callers must treat it as a secret.
///
/// # Errors
/// Returns why there is no value to read, [`CheckStatus::Empty`] included.
pub fn read_reference<'a>(db: &'a Database, raw: &str) -> Result<&'a str, CheckStatus> {
    match resolve_binding(db, "", raw, None)? {
        "" => Err(CheckStatus::Empty),
        value => Ok(value),
    }
}

/// Checks one raw reference string against `db`. Never returns the value.
#[must_use]
pub fn check_reference(db: &Database, raw: &str) -> CheckStatus {
    presence(resolve_binding(db, "", raw, None))
}

/// One `NAME=value` assignment read from an env file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvBinding {
    /// 1-based line number.
    pub line: usize,
    /// Variable name.
    pub name: String,
    /// Raw value (expected to be an `rp://` reference; may be a literal: never print it).
    pub value: String,
}

/// Env-file syntax error. Messages carry line numbers and names, never values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvFileError {
    /// Line without `=`.
    #[error("line {line}: expected NAME=rp://... assignment")]
    MissingEquals {
        /// 1-based line.
        line: usize,
    },
    /// Name not matching `[A-Za-z_][A-Za-z0-9_]*`.
    #[error("line {line}: invalid variable name")]
    InvalidName {
        /// 1-based line.
        line: usize,
    },
    /// Same name assigned twice.
    #[error("line {line}: duplicate variable {name} (first defined on line {first})")]
    Duplicate {
        /// 1-based line.
        line: usize,
        /// Variable name.
        name: String,
        /// Line of the first definition.
        first: usize,
    },
    /// Opening quote without a matching closing quote.
    #[error("line {line}: unterminated quoted value")]
    UnterminatedQuote {
        /// 1-based line.
        line: usize,
    },
    /// No assignment at all: checking nothing must not look like success.
    #[error("no variables defined")]
    Empty,
    /// Unexpected non-comment text after a closing quote.
    #[error("line {line}: unexpected text after closing quote")]
    TrailingCharacters {
        /// 1-based line.
        line: usize,
    },
}

pub(crate) fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Parses a dotenv-style file as plain data: `NAME=value`, optional `export ` prefix, `#`
/// comments, optional single or double quotes. No escapes, interpolation or command substitution.
///
/// # Errors
/// See [`EnvFileError`]. Duplicate names are rejected rather than letting the last one win.
pub fn parse_env_file(text: &str) -> Result<Vec<EnvBinding>, EnvFileError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out: Vec<EnvBinding> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map_or(trimmed, str::trim_start);
        let (name, value) = body
            .split_once('=')
            .ok_or(EnvFileError::MissingEquals { line })?;
        let name = name.trim();
        if !valid_name(name) {
            return Err(EnvFileError::InvalidName { line });
        }
        let value = value.trim();
        let value = match value.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let inner = &value[1..];
                let end = inner
                    .find(q)
                    .ok_or(EnvFileError::UnterminatedQuote { line })?;
                let rest = inner[end + 1..].trim_start();
                if !rest.is_empty() && !rest.starts_with('#') {
                    return Err(EnvFileError::TrailingCharacters { line });
                }
                inner[..end].to_string()
            }
            _ => {
                // Unquoted: an inline comment starts at whitespace followed by `#`.
                let cut = value
                    .char_indices()
                    .find(|&(i, c)| c == '#' && i > 0 && value[..i].ends_with(char::is_whitespace))
                    .map_or(value.len(), |(i, _)| i);
                value[..cut].trim_end().to_string()
            }
        };
        if let Some(first) = out.iter().find(|b| b.name == name) {
            return Err(EnvFileError::Duplicate {
                line,
                name: name.to_string(),
                first: first.line,
            });
        }
        out.push(EnvBinding {
            line,
            name: name.to_string(),
            value,
        });
    }
    if out.is_empty() {
        return Err(EnvFileError::Empty);
    }
    Ok(out)
}

/// One row of a check report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    /// Variable name.
    pub name: String,
    /// Status code.
    pub status: CheckStatus,
}

/// Versioned report emitted by `rustpass-cli check --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    /// Report schema version.
    pub version: u32,
    /// `true` only when every variable is [`CheckStatus::Ok`].
    pub ok: bool,
    /// Per-variable results, in file order.
    pub results: Vec<CheckResult>,
}

impl CheckReport {
    /// Number of variables passing validation (`OK` or `OPTIONAL_UNSET`).
    #[must_use]
    pub fn ready_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| matches!(r.status, CheckStatus::Ok | CheckStatus::OptionalUnset))
            .count()
    }
}

/// Checks every binding against `db` (read-only), and against the approvals of `profile` when
/// given.
#[must_use]
pub fn check_bindings(
    db: &Database,
    bindings: &[EnvBinding],
    profile: Option<&Profile>,
) -> CheckReport {
    let results: Vec<CheckResult> = bindings
        .iter()
        .map(|b| CheckResult {
            name: b.name.clone(),
            status: presence(resolve_binding(db, &b.name, &b.value, profile)),
        })
        .collect();
    CheckReport {
        version: 1,
        ok: results.iter().all(|r| r.status == CheckStatus::Ok),
        results,
    }
}

/// Suggested environment variable name for a field of an entry (`Grafana` + `password` →
/// `GRAFANA_PASSWORD`). Users are expected to rename it.
#[must_use]
pub fn suggest_env_name(entry_title: &str, field: &FieldSelector) -> String {
    let field_part = match field {
        FieldSelector::Standard(f) => f.alias().to_string(),
        FieldSelector::Custom(k) => k.clone(),
    };
    let mut name = String::new();
    for c in format!("{entry_title}_{field_part}").chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c.to_ascii_uppercase());
        } else if !name.ends_with('_') {
            name.push('_');
        }
    }
    let name = name.trim_matches('_').to_string();
    if name.starts_with(|c: char| c.is_ascii_digit()) || name.is_empty() {
        format!("RP_{name}")
    } else {
        name
    }
}

/// `true` when a reference ending in `key` selects the custom field of that exact name, as opposed
/// to a standard field (`password`, `Password`…) or the unsupported `notes` and `otp`.
#[must_use]
pub fn custom_key_is_addressable(key: &str) -> bool {
    StandardField::from_segment(key).is_none()
        && !key.eq_ignore_ascii_case("notes")
        && !key.eq_ignore_ascii_case("otp")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CustomAttribute, ProtectedString};

    const SECRET: &str = "s3cr3t-DUMMY-value-7f1c";

    fn custom(key: &str, value: &str) -> CustomAttribute {
        CustomAttribute {
            key: key.to_string(),
            value: ProtectedString::new(value),
            protected: true,
        }
    }

    fn fixture() -> (Database, Uuid) {
        let mut db = Database::new("Root");
        let mut grafana = Entry::new("Grafana");
        grafana.url = "https://grafana.example".into();
        grafana.password = ProtectedString::new(SECRET);
        grafana.custom_attributes.push(custom("API_TOKEN", SECRET));
        grafana.custom_attributes.push(custom("Empty", ""));
        let uuid = grafana.uuid;
        db.add_entry_at_path("Monitoring/Grafana", grafana).unwrap();

        let mut pg = Entry::new("PostgreSQL");
        pg.password = ProtectedString::new(SECRET);
        pg.custom_attributes.push(custom("PASSWORD", "shadow"));
        db.add_entry_at_path("Databases/PostgreSQL", pg).unwrap();

        let mut spaced = Entry::new("Web/UI");
        spaced.username = "admin".into();
        db.mkdir_p("Physical Servers").entries.push(spaced);

        // Two sibling groups with the same name.
        db.root.children.push(Group::new("Dup"));
        db.root.children.push(Group::new("Dup"));
        for g in db.root.children.iter_mut().filter(|g| g.name == "Dup") {
            g.entries.push(Entry::new("X"));
        }
        (db, uuid)
    }

    #[test]
    fn parses_path_and_uuid_forms() {
        let r = parse_reference("rp://Monitoring/Grafana/API_TOKEN").unwrap();
        assert_eq!(
            r.entry,
            EntryLocator::Path {
                groups: vec!["Monitoring".into()],
                title: "Grafana".into()
            }
        );
        assert_eq!(r.field, FieldSelector::Custom("API_TOKEN".into()));

        let u = Uuid::new_v4();
        let r = parse_reference(&format!("rp://uuid/{u}/password")).unwrap();
        assert_eq!(r.entry, EntryLocator::Uuid(u));
        assert_eq!(r.field, FieldSelector::Standard(StandardField::Password));
        assert_eq!(
            parse_reference("rp://A/Password").unwrap().field,
            FieldSelector::Standard(StandardField::Password)
        );
    }

    #[test]
    fn rejects_malformed_and_unsupported() {
        assert_eq!(parse_reference("hunter2"), Err(ParseError::NotAReference));
        assert_eq!(parse_reference("rp://"), Err(ParseError::Malformed));
        assert_eq!(parse_reference("rp://password"), Err(ParseError::Malformed));
        assert_eq!(
            parse_reference("rp://A//password"),
            Err(ParseError::Malformed)
        );
        assert_eq!(
            parse_reference("rp://A/%0A/password"),
            Err(ParseError::Malformed)
        );
        assert_eq!(
            parse_reference("rp://uuid/nope/password").unwrap().entry,
            EntryLocator::Path {
                groups: vec!["uuid".into()],
                title: "nope".into()
            }
        );
        assert_eq!(
            parse_reference("rp://A/notes"),
            Err(ParseError::UnsupportedField)
        );
        assert_eq!(
            parse_reference("rp://A/OTP"),
            Err(ParseError::UnsupportedField)
        );
    }

    #[test]
    fn display_round_trips_with_encoding() {
        let (db, _) = fixture();
        // The title contains a '/', which only the encoded reference form can address.
        let entry_uuid = db
            .root
            .children
            .iter()
            .find(|g| g.name == "Physical Servers")
            .unwrap()
            .entries[0]
            .uuid;
        let r = Reference::path_to(
            &db,
            entry_uuid,
            FieldSelector::Standard(StandardField::UserName),
        )
        .unwrap();
        let text = r.to_string();
        assert_eq!(text, "rp://Physical%20Servers/Web%2FUI/username");
        assert_eq!(parse_reference(&text).unwrap(), r);
        assert_eq!(check_reference(&db, &text), CheckStatus::Ok);

        let ur = Reference::uuid_to(entry_uuid, FieldSelector::Custom("API KEY".into()));
        assert_eq!(parse_reference(&ur.to_string()).unwrap(), ur);
    }

    #[test]
    fn check_statuses() {
        let (mut db, uuid) = fixture();
        let c = |db: &Database, s: &str| check_reference(db, s);
        assert_eq!(c(&db, "rp://Monitoring/Grafana/API_TOKEN"), CheckStatus::Ok);
        assert_eq!(c(&db, "rp://Monitoring/Grafana/url"), CheckStatus::Ok);
        assert_eq!(
            c(&db, &format!("rp://uuid/{uuid}/password")),
            CheckStatus::Ok
        );
        assert_eq!(c(&db, "rp://Monitoring/Grafana/Empty"), CheckStatus::Empty);
        assert_eq!(
            c(&db, "rp://Monitoring/Grafana/username"),
            CheckStatus::Empty
        );
        assert_eq!(
            c(&db, "rp://Monitoring/Grafana/api_token"),
            CheckStatus::MissingField
        );
        assert_eq!(
            c(&db, "rp://monitoring/Grafana/url"),
            CheckStatus::MissingEntry
        );
        assert_eq!(
            c(&db, "rp://Monitoring/Nope/url"),
            CheckStatus::MissingEntry
        );
        assert_eq!(
            c(&db, &format!("rp://uuid/{}/url", Uuid::new_v4())),
            CheckStatus::MissingEntry
        );
        assert_eq!(c(&db, "rp://Dup/X/title"), CheckStatus::AmbiguousEntry);
        assert_eq!(
            c(&db, "rp://Databases/PostgreSQL/password"),
            CheckStatus::AmbiguousField
        );
        assert_eq!(
            c(&db, "rp://Databases/PostgreSQL/PASSWORD"),
            CheckStatus::Ok
        );
        assert_eq!(c(&db, "plain-secret"), CheckStatus::InvalidReference);
        assert_eq!(
            c(&db, "rp://Monitoring/Grafana/notes"),
            CheckStatus::UnsupportedField
        );

        // Moving the entry keeps the UUID binding valid and breaks the path binding.
        db.move_entry("Monitoring/Grafana", "Databases").unwrap();
        assert_eq!(
            c(&db, &format!("rp://uuid/{uuid}/API_TOKEN")),
            CheckStatus::Ok
        );
        assert_eq!(
            c(&db, "rp://Monitoring/Grafana/API_TOKEN"),
            CheckStatus::MissingEntry
        );

        // Trashed entries are reported, not silently used.
        db.delete_entry_by_uuid(uuid, false).unwrap();
        assert_eq!(
            c(&db, &format!("rp://uuid/{uuid}/API_TOKEN")),
            CheckStatus::InRecycleBin
        );
    }

    #[test]
    fn env_file_parsing() {
        let text = "\u{feff}# comment\n\nexport A=rp://G/E/password\nB = \"rp://G/E/url\" # c\nC='x#y'\nD=rp://G/E/url # trailing\n";
        let b = parse_env_file(text).unwrap();
        let pairs: Vec<(&str, &str)> = b
            .iter()
            .map(|b| (b.name.as_str(), b.value.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("A", "rp://G/E/password"),
                ("B", "rp://G/E/url"),
                ("C", "x#y"),
                ("D", "rp://G/E/url")
            ]
        );
        assert_eq!(b[0].line, 3);

        assert_eq!(
            parse_env_file("A=1\nA=2"),
            Err(EnvFileError::Duplicate {
                line: 2,
                name: "A".into(),
                first: 1
            })
        );
        assert_eq!(
            parse_env_file("1A=x"),
            Err(EnvFileError::InvalidName { line: 1 })
        );
        assert_eq!(
            parse_env_file("NOPE"),
            Err(EnvFileError::MissingEquals { line: 1 })
        );
        assert_eq!(
            parse_env_file("A=\"open"),
            Err(EnvFileError::UnterminatedQuote { line: 1 })
        );
        assert_eq!(
            parse_env_file("A=\"rp://G/E/url\" extra"),
            Err(EnvFileError::TrailingCharacters { line: 1 })
        );
        assert_eq!(parse_env_file(""), Err(EnvFileError::Empty));
        assert_eq!(parse_env_file("# only\n\n"), Err(EnvFileError::Empty));
    }

    #[test]
    fn disabled_recycle_bin_does_not_flag_its_former_group() {
        let (mut db, _) = fixture();
        let group = db.root.children.iter().find(|g| g.name == "Monitoring");
        db.meta.recycle_bin_uuid = group.unwrap().uuid;
        let path = "rp://Monitoring/Grafana/url";
        db.meta.recycle_bin_enabled = true;
        assert_eq!(check_reference(&db, path), CheckStatus::InRecycleBin);
        db.meta.recycle_bin_enabled = false;
        assert_eq!(check_reference(&db, path), CheckStatus::Ok);
    }

    #[test]
    fn errors_and_report_never_contain_values() {
        let err = parse_env_file(&format!("A={SECRET}\nA={SECRET}")).unwrap_err();
        assert!(!err.to_string().contains(SECRET));

        let (db, _) = fixture();
        let bindings = parse_env_file(&format!(
            "TOKEN=rp://Monitoring/Grafana/API_TOKEN\nLITERAL={SECRET}\n"
        ))
        .unwrap();
        let report = check_bindings(&db, &bindings, None);
        assert!(!report.ok);
        assert_eq!(report.ready_count(), 1);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(SECRET));
        assert!(json.contains("\"status\":\"INVALID_REFERENCE\""));
        assert!(json.contains("\"version\":1"));
    }

    #[test]
    fn env_name_suggestion() {
        assert_eq!(
            suggest_env_name("Grafana", &FieldSelector::Custom("API_TOKEN".into())),
            "GRAFANA_API_TOKEN"
        );
        assert_eq!(
            suggest_env_name(
                "ESXi Node-01",
                &FieldSelector::Standard(StandardField::Password)
            ),
            "ESXI_NODE_01_PASSWORD"
        );
        assert_eq!(
            suggest_env_name("1Password", &FieldSelector::Standard(StandardField::Url)),
            "RP_1PASSWORD_URL"
        );
        assert!(custom_key_is_addressable("API_TOKEN"));
        // Same rule as `check`, which resolves this exact key to the custom field.
        assert!(custom_key_is_addressable("PASSWORD"));
        assert!(!custom_key_is_addressable("password"));
        assert!(!custom_key_is_addressable("Password"));
        assert!(!custom_key_is_addressable("Notes"));
    }
}
