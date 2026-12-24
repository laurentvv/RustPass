//! Links from one entry to others, by `UUID`, so that they survive a new name or another group.
//!
//! They are stored as versioned JSON in the `CustomData` of the entry that has them, like the
//! sections of [`crate::layout`]: other applications keep them, and data that cannot be
//! understood is never rewritten.

use crate::layout::Unreadable;
use crate::model::{Database, Entry};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

const LINKS_KEY: &str = "RustPass.Links";
const LINKS_VERSION: u64 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u64,
    entries: Vec<Uuid>,
}

/// Entries that `entry` links to, in the order they were added.
///
/// # Errors
/// [`Unreadable`] when there are links but they must be left alone.
pub fn of(entry: &Entry) -> Result<Vec<Uuid>, Unreadable> {
    let Some(text) = entry.custom_data.get(LINKS_KEY) else {
        return Ok(Vec::new());
    };
    let stored: Stored = serde_json::from_str(text).map_err(|_| Unreadable)?;
    if stored.version != LINKS_VERSION {
        return Err(Unreadable);
    }
    let mut seen = HashSet::new();
    let mut links = stored.entries;
    links.retain(|id| *id != entry.uuid && seen.insert(*id));
    Ok(links)
}

/// Replaces the links of `entry`.
pub fn store(entry: &mut Entry, links: &[Uuid]) {
    if links.is_empty() {
        entry.custom_data.remove(LINKS_KEY);
        return;
    }
    let stored = serde_json::json!({ "version": LINKS_VERSION, "entries": links });
    let text = stored.to_string();
    entry.custom_data.insert(LINKS_KEY.to_string(), text);
}

/// Entries outside of the trash that link to `id`.
#[must_use]
pub fn incoming(db: &Database, id: Uuid) -> Vec<&Entry> {
    let mut entries: Vec<&Entry> = db.all_entries(false).into_iter().map(|(_, e)| e).collect();
    entries.retain(|e| of(e).is_ok_and(|links| links.contains(&id)));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_survive_storage_and_unreadable_ones_are_reported() {
        let mut entry = Entry::new("Server");
        assert_eq!(of(&entry), Ok(Vec::new()));
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let itself = entry.uuid;
        store(&mut entry, &[b, a, b, itself]);
        assert_eq!(
            of(&entry),
            Ok(vec![b, a]),
            "no duplicate, no link to itself"
        );
        store(&mut entry, &[]);
        assert!(entry.custom_data.is_empty());
        for text in [
            "",
            "[]",
            r#"{"version":2,"entries":[]}"#,
            r#"{"version":1,"entries":["x"]}"#,
            r#"{"version":1,"entries":[],"labels":[]}"#,
        ] {
            entry.custom_data.insert(LINKS_KEY.into(), text.into());
            assert_eq!(of(&entry), Err(Unreadable), "{text}");
        }
    }
}
