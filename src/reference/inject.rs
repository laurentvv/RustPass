//! Replaces `{{ rp://... }}` in a template (`rustpass-cli inject`).
//!
//! The template belongs to the project, so it can only ask: a reference is replaced when a profile
//! approves it. The rules and their reasons are in `docs/security-run-inject.md`.

use crate::model::Database;
use crate::reference::profile::Profile;
use crate::reference::{CheckStatus, SCHEME, field_value, parse_reference};
use zeroize::Zeroizing;

/// A reference that cannot be replaced. It holds no text of the template, where a secret may have
/// been pasted by mistake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Problem {
    /// 1-based line of the reference.
    pub line: usize,
    /// Why it cannot be replaced.
    pub status: CheckStatus,
}

/// Part of a template.
enum Part<'a> {
    Text(&'a str),
    /// What the braces hold, or `None` when they are not closed on the same line.
    Reference(Option<&'a str>, usize),
}

/// Cuts `template` at each `{{ rp://... }}`. Other braces are ordinary text.
fn parts(template: &str) -> Vec<Part<'_>> {
    let mut parts = Vec::new();
    let (mut text_start, mut at) = (0, 0);
    while let Some(found) = template[at..].find("{{") {
        let open = at + found;
        let inside = &template[open + 2..];
        let inside = inside.trim_start_matches([' ', '\t']);
        if !inside.starts_with(SCHEME) {
            // One brace only: `{{{ rp://` still opens a reference at the second one.
            at = open + 1;
            continue;
        }
        let line = template[..open].matches('\n').count() + 1;
        let start = template.len() - inside.len();
        let rest = inside.split('\n').next().unwrap_or_default();
        parts.push(Part::Text(&template[text_start..open]));
        if let Some(length) = rest.find("}}") {
            parts.push(Part::Reference(Some(rest[..length].trim_end()), line));
            at = start + length + 2;
        } else {
            parts.push(Part::Reference(None, line));
            at = start + rest.len();
        }
        text_start = at;
    }
    parts.push(Part::Text(&template[text_start..]));
    parts
}

/// Copy of `template` with the approved values. They are inserted as they are and never searched
/// for other references.
///
/// # Errors
/// Returns every reference that cannot be replaced; then there is no partial result.
pub fn render(
    db: &Database,
    profile: &Profile,
    template: &str,
) -> Result<Zeroizing<String>, Vec<Problem>> {
    let mut pieces: Vec<&str> = Vec::new();
    let mut problems = Vec::new();
    for part in parts(template) {
        match part {
            Part::Text(text) => pieces.push(text),
            Part::Reference(raw, line) => match value_of(db, profile, raw) {
                Ok(value) => pieces.push(value),
                Err(status) => problems.push(Problem { line, status }),
            },
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    // Sized first: a string that grows leaves copies of the values behind in memory.
    let mut out = Zeroizing::new(String::with_capacity(pieces.iter().map(|p| p.len()).sum()));
    for piece in pieces {
        out.push_str(piece);
    }
    Ok(out)
}

fn value_of<'a>(
    db: &'a Database,
    profile: &Profile,
    raw: Option<&str>,
) -> Result<&'a str, CheckStatus> {
    let raw = raw.ok_or(CheckStatus::InvalidReference)?;
    let reference = parse_reference(raw).map_err(CheckStatus::from)?;
    let entry = profile.locate_for_any(db, raw, &reference)?;
    match field_value(entry, &reference.field)? {
        "" => Err(CheckStatus::Empty),
        value => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Entry, ProtectedString};
    use crate::reference::profile::approve;
    use std::collections::BTreeMap;

    const PASSWORD: &str = "rp://Lab/API/password";

    fn fixture() -> (Database, Profile) {
        let mut db = Database::new("Root");
        let mut entry = Entry::new("API");
        // A value that looks like a reference must stay a value.
        entry.password = ProtectedString::new("{{ rp://Lab/API/url }}");
        entry.url = "https://api.example".into();
        entry.username = "robot".into();
        db.add_entry_at_path("Lab/API", entry).unwrap();
        let approved = |raw: &str| approve(&db, raw).unwrap();
        let bindings = BTreeMap::from([
            ("TOKEN".to_string(), approved(PASSWORD)),
            ("API_URL".to_string(), approved("rp://Lab/API/url")),
        ]);
        let profile = Profile {
            project: "project".into(),
            name: "dev".into(),
            database: "vault.kdbx".into(),
            database_id: db.root.uuid,
            bindings,
        };
        (db, profile)
    }

    #[test]
    fn approved_references_are_replaced_and_other_braces_kept() {
        let (db, profile) = fixture();
        let render = |text: &str| render(&db, &profile, text).unwrap().to_string();
        let value = "{{ rp://Lab/API/url }}";
        assert_eq!(
            render("a: {{ rp://Lab/API/password }}\n"),
            format!("a: {value}\n")
        );
        assert_eq!(
            render("{{rp://Lab/API/url}}{{\trp://Lab/API/url  }}é"),
            "https://api.examplehttps://api.exampleé"
        );
        assert_eq!(render("{{{ rp://Lab/API/url }}}"), "{https://api.example}");
        for untouched in [
            "",
            "no reference",
            "{{ .Values.name }} {% if x %} ${VAR} {{",
            "{{ user }} rp://Lab/API/url",
            "{{\nrp://Lab/API/url }}",
            "é{{ è }}",
        ] {
            assert_eq!(render(untouched), untouched);
        }
    }

    #[test]
    fn every_problem_is_reported_with_its_line_only() {
        let (mut db, profile) = fixture();
        let text = "{{ rp://Lab/API/url }}\r\n{{ rp://Lab/API/username }}\n\
                    {{ rp://Lab/API/url\n}} {{ rp://Lab }} {{ rp://Lab/API/notes }}\n";
        let problem = |line, status| Problem { line, status };
        assert_eq!(
            render(&db, &profile, text).unwrap_err(),
            [
                problem(2, CheckStatus::Unapproved),
                problem(3, CheckStatus::InvalidReference),
                problem(4, CheckStatus::InvalidReference),
                problem(4, CheckStatus::UnsupportedField),
            ]
        );

        // The approval follows the entry, not its place.
        db.move_entry("Lab/API", "/").unwrap();
        assert!(render(&db, &profile, "{{ rp://Lab/API/password }}").is_ok());
        let mut decoy = Entry::new("API");
        decoy.password = ProtectedString::new("decoy");
        db.add_entry_at_path("Lab/API", decoy).unwrap();
        assert_eq!(
            render(&db, &profile, "{{ rp://Lab/API/password }}").unwrap_err(),
            [problem(1, CheckStatus::EntryChanged)]
        );
    }
}
