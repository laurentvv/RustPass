//! Draft desktop permissions. Only the vault stores the pairing keys.
use super::{
    BROWSER_ASSOC_KEY, FIREFOX, FIREFOX_SEARCH, StoredAssociation, decode_association_key,
};
use crate::model::Database;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

type Records = BTreeMap<String, StoredAssociation>;

pub(crate) struct Connection {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub revoke: bool,
    initial: bool,
}

#[derive(Default)]
pub(crate) struct Draft {
    vault: Uuid,
    revision: [u8; 32],
    pub connections: Vec<Connection>,
    pub legacy: Vec<(String, String)>,
}

fn raw(db: &Database) -> &str {
    db.meta
        .custom_data
        .get(BROWSER_ASSOC_KEY)
        .map_or("", String::as_str)
}

pub(crate) fn revision(db: &Database) -> [u8; 32] {
    Sha256::digest(raw(db).as_bytes()).into()
}

impl Draft {
    pub fn load(db: &Database) -> Self {
        let records = serde_json::from_str::<Records>(raw(db)).unwrap_or_default();
        let mut connections = Vec::new();
        let mut legacy = Vec::new();
        for (id, record) in records {
            if id.is_empty() || decode_association_key(&record.key).is_err() {
                continue;
            }
            if record.endpoint.is_none() {
                legacy.push((id, record.name));
                continue;
            }
            if record.endpoint.as_deref() != Some(FIREFOX) {
                continue;
            }
            let enabled = record.settings.get(FIREFOX_SEARCH) == Some(&Value::Bool(true));
            connections.push(Connection {
                id,
                name: record.name,
                enabled,
                initial: enabled,
                revoke: false,
            });
        }
        Self {
            vault: db.root.uuid,
            revision: revision(db),
            connections,
            legacy,
        }
    }

    pub fn changed(&self) -> bool {
        self.connections
            .iter()
            .any(|c| c.revoke || c.enabled != c.initial)
    }

    pub fn stale(&self, db: &Database) -> bool {
        self.vault != db.root.uuid || self.revision != revision(db)
    }

    // Recheck the entire snapshot before applying any edits, including removals.
    pub fn apply(&self, db: &mut Database) -> bool {
        if !self.changed() {
            return true;
        }
        if self.stale(db) {
            return false;
        }
        let Ok(mut records) = serde_json::from_str::<Records>(raw(db)) else {
            return false;
        };
        for connection in &self.connections {
            let Some(record) = records.get_mut(&connection.id) else {
                return false;
            };
            if record.endpoint.as_deref() != Some(FIREFOX) {
                return false;
            }
            if connection.revoke {
                records.remove(&connection.id);
            } else if connection.enabled != connection.initial {
                record.set_search(connection.enabled);
            }
        }
        let Ok(updated) = serde_json::to_string(&records) else {
            return false;
        };
        db.meta
            .custom_data
            .insert(BROWSER_ASSOC_KEY.into(), updated);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{
        firefox_search_enabled, load_vault_associations, save_association, save_vault_association,
    };

    fn fixture() -> Database {
        let mut db = Database::new("Fixture");
        save_association(&mut db, "a", "Firefox", &[1; 32], Some(FIREFOX));
        save_association(&mut db, "b", "Firefox", &[2; 32], Some(FIREFOX));
        save_vault_association(&mut db, "legacy", "Browser", &[3; 32]);
        db
    }

    #[test]
    fn firefox_permissions_are_staged_until_apply() {
        let mut db = fixture();
        let mut draft = Draft::load(&db);
        assert_eq!(draft.connections.len(), 2);
        assert_eq!(draft.legacy.len(), 1);
        assert_eq!(draft.legacy[0].0, "legacy");
        assert!(!draft.changed());
        draft.connections[0].enabled = true;
        assert!(draft.changed());
        assert!(!firefox_search_enabled(&db, "a", &[1; 32]));
        assert!(draft.apply(&mut db));
        assert!(firefox_search_enabled(&db, "a", &[1; 32]));
        assert!(!firefox_search_enabled(&db, "b", &[2; 32]));
        let mut draft = Draft::load(&db);
        assert!(draft.connections[0].enabled);
        draft.connections[0].enabled = false;
        draft.connections[1].revoke = true;
        assert!(draft.apply(&mut db));
        assert!(!firefox_search_enabled(&db, "a", &[1; 32]));
        assert_eq!(Draft::load(&db).connections.len(), 1);
        assert!(load_vault_associations(&db).contains_key("legacy"));
    }

    #[test]
    fn firefox_permissions_reject_stale_drafts_without_partial_writes() {
        let mut db = fixture();
        let mut draft = Draft::load(&db);
        draft.connections[0].revoke = true;
        draft.connections[1].enabled = true;
        let mut other = fixture();
        assert!(!draft.apply(&mut other));
        save_association(&mut db, "b", "Replacement", &[4; 32], Some(FIREFOX));
        let before = raw(&db).to_owned();
        assert!(!draft.apply(&mut db));
        assert_eq!(raw(&db), before);
        assert!(!firefox_search_enabled(&db, "b", &[4; 32]));
    }
}
