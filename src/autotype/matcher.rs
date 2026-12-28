//! Window-title matching engine for Global Auto-Type (compatible with KeePassXC rules).

use crate::autotype::DEFAULT_AUTOTYPE_SEQUENCE;
use crate::model::{Database, Entry, Group};
use regex::RegexBuilder;
use uuid::Uuid;

/// A candidate entry matched against the currently focused window title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoTypeMatch {
    /// Tab index owning this entry.
    pub tab: usize,
    /// Entry UUID.
    pub entry_uuid: Uuid,
    /// Entry display title.
    pub title: String,
    /// Entry username.
    pub username: String,
    /// Group path inside the vault.
    pub group: String,
    /// Resolved keystroke sequence (association override → entry default → group default → global default).
    pub sequence: String,
}

/// Finds all Auto-Type-enabled entries in `db` whose window associations, title, or URL host
/// match `window_title`.
#[must_use]
pub fn match_window_title(db: &Database, tab: usize, window_title: &str) -> Vec<AutoTypeMatch> {
    let trimmed = window_title.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let recycle_bin = if db.meta.recycle_bin_enabled && !db.meta.recycle_bin_uuid.is_nil() {
        Some(db.meta.recycle_bin_uuid)
    } else {
        None
    };

    let mut out = Vec::new();
    collect_matches(&db.root, "", true, "", recycle_bin, tab, trimmed, &mut out);
    out.sort_by(|a, b| {
        a.title
            .to_ascii_lowercase()
            .cmp(&b.title.to_ascii_lowercase())
            .then_with(|| a.username.cmp(&b.username))
    });
    out
}

#[allow(clippy::too_many_arguments)]
fn collect_matches(
    group: &Group,
    prefix: &str,
    inherited_enabled: bool,
    inherited_seq: &str,
    recycle_bin: Option<Uuid>,
    tab: usize,
    window_title: &str,
    out: &mut Vec<AutoTypeMatch>,
) {
    if recycle_bin == Some(group.uuid) {
        return;
    }
    let group_enabled = group.enable_autotype.unwrap_or(inherited_enabled);
    if !group_enabled {
        return;
    }
    let group_seq = if group.default_autotype_sequence.trim().is_empty() {
        inherited_seq
    } else {
        group.default_autotype_sequence.trim()
    };

    for entry in &group.entries {
        if !entry.auto_type.enabled {
            continue;
        }
        if let Some(seq) = match_entry(entry, group_seq, window_title) {
            out.push(AutoTypeMatch {
                tab,
                entry_uuid: entry.uuid,
                title: entry.title.clone(),
                username: entry.username.clone(),
                group: prefix.to_string(),
                sequence: seq,
            });
        }
    }

    for child in &group.children {
        let child_prefix = if prefix.is_empty() {
            child.name.clone()
        } else {
            format!("{prefix}/{}", child.name)
        };
        collect_matches(
            child,
            &child_prefix,
            group_enabled,
            group_seq,
            recycle_bin,
            tab,
            window_title,
            out,
        );
    }
}

fn match_entry(entry: &Entry, group_seq: &str, window_title: &str) -> Option<String> {
    let default_seq = if !entry.auto_type.default_sequence.trim().is_empty() {
        entry.auto_type.default_sequence.trim()
    } else if !group_seq.is_empty() {
        group_seq
    } else {
        DEFAULT_AUTOTYPE_SEQUENCE
    };

    // 1. Explicit window associations (wildcard `*`/`?` or `//regex//`).
    for assoc in &entry.auto_type.associations {
        if window_pattern_matches(&assoc.window, window_title) {
            let seq = if assoc.keystroke_sequence.trim().is_empty() {
                default_seq
            } else {
                assoc.keystroke_sequence.trim()
            };
            return Some(seq.to_string());
        }
    }

    // 2. Fallback: entry title or URL host appears inside the window title (case-insensitive).
    let lower_win = window_title.to_lowercase();
    let title = entry.title.trim();
    if title.len() >= 2 && lower_win.contains(&title.to_lowercase()) {
        return Some(default_seq.to_string());
    }
    if let Some(host) = extract_url_host(&entry.url)
        && host.len() >= 3
        && lower_win.contains(&host)
    {
        return Some(default_seq.to_string());
    }

    None
}

/// Evaluates a KeePassXC window pattern (`*`/`?` wildcards or `//regex//`) against `window_title`.
#[must_use]
pub fn window_pattern_matches(pattern: &str, window_title: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if let Some(inner) = pat.strip_prefix("//").and_then(|s| s.strip_suffix("//")) {
        return RegexBuilder::new(inner)
            .size_limit(64 * 1024)
            .dfa_size_limit(64 * 1024)
            .build()
            .is_ok_and(|re| re.is_match(window_title));
    }
    // Convert wildcard pattern to case-insensitive anchored regex.
    let mut rx = String::with_capacity(pat.len() * 2 + 8);
    rx.push_str("(?i)^");
    for ch in pat.chars() {
        match ch {
            '*' => rx.push_str(".*"),
            '?' => rx.push('.'),
            other => rx.push_str(&regex::escape(&other.to_string())),
        }
    }
    rx.push('$');
    RegexBuilder::new(&rx)
        .size_limit(64 * 1024)
        .dfa_size_limit(64 * 1024)
        .build()
        .is_ok_and(|re| re.is_match(window_title))
}

fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AutoTypeAssociation;

    #[test]
    fn matches_wildcards_regex_title_url_and_respects_group_inheritance() {
        let mut db = Database::new("Test");

        let mut gh = Entry::new("GitHub Enterprise");
        gh.username = "octo".into();
        gh.url = "https://github.com/login".into();
        gh.auto_type.associations.push(AutoTypeAssociation {
            window: "*GitHub* - Google Chrome".into(),
            keystroke_sequence: "{USERNAME}{ENTER}{DELAY=300}{PASSWORD}{ENTER}".into(),
        });
        db.add_entry_at_path("Work/GitHub Enterprise", gh).unwrap();

        let mut regex_entry = Entry::new("Portal");
        regex_entry.username = "admin".into();
        regex_entry
            .auto_type
            .associations
            .push(AutoTypeAssociation {
                window: "//^Sign in — Acme (Prod|Staging)$//".into(),
                keystroke_sequence: String::new(),
            });
        db.add_entry_at_path("Work/Portal", regex_entry).unwrap();

        // Set a group default sequence on Work
        db.resolve_group_mut("Work")
            .unwrap()
            .default_autotype_sequence = "{USERNAME}{TAB}{PASSWORD}".into();

        // Disabled group must be ignored
        let mut disabled_entry = Entry::new("GitHub Backup");
        disabled_entry.username = "bak".into();
        db.add_entry_at_path("Archived/GitHub Backup", disabled_entry)
            .unwrap();
        db.resolve_group_mut("Archived").unwrap().enable_autotype = Some(false);

        // Recycle Bin entry must be ignored
        let mut trashed = Entry::new("GitHub Old");
        trashed.username = "old".into();
        let trashed_id = db.add_entry_at_path("Work/GitHub Old", trashed).unwrap();
        db.delete_entry_by_uuid(trashed_id, false).unwrap();

        let m1 = match_window_title(&db, 0, "Sign in to GitHub - Google Chrome");
        assert_eq!(m1.len(), 1);
        assert_eq!(m1[0].title, "GitHub Enterprise");
        assert_eq!(
            m1[0].sequence,
            "{USERNAME}{ENTER}{DELAY=300}{PASSWORD}{ENTER}"
        );

        let m2 = match_window_title(&db, 0, "Sign in — Acme Prod");
        assert_eq!(m2.len(), 1);
        assert_eq!(m2[0].title, "Portal");
        assert_eq!(m2[0].sequence, "{USERNAME}{TAB}{PASSWORD}");

        let m3 = match_window_title(&db, 0, "Sign in to github.com");
        assert_eq!(m3.len(), 1);
        assert_eq!(m3[0].title, "GitHub Enterprise");
    }
}
