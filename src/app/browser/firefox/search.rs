//! Metadata listing and selection share the same authentication and eligibility rules.
use super::Session;
use crate::model::{Database, Entry};
use crate::proxy::{
    CHANNEL_ASSOCIATED_KEY, ENTRY_BROWSER_SETTINGS_KEY, database_hash, decode_association_key,
    firefox_search_enabled,
};
use serde_json::{Value, json};
use url::Url;

const MAX_ROWS: usize = 5_000;
const MAX_BYTES: usize = 480 * 1024;

fn origin(raw: &str) -> Option<String> {
    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty()
        || authority.contains('@')
        || authority.ends_with(':')
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str()?.ends_with('.')
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

fn allowed(entry: &Entry, saved: &str, page: &str) -> bool {
    let Some(raw) = entry.custom_data.get(ENTRY_BROWSER_SETTINGS_KEY) else {
        return true;
    };
    let Ok(settings) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    let Some(settings) = settings.as_object() else {
        return false;
    };
    let Some(deny) = settings.get("Deny") else {
        return true;
    };
    let Some(deny) = deny.as_array() else {
        return false;
    };
    for item in deny {
        let Some(blocked) = item.as_str().and_then(origin) else {
            return false;
        };
        for site in [saved, page] {
            if site.is_empty() {
                continue;
            }
            // Legacy decisions omit the port. Never narrow an existing denial.
            let Ok(mut address) = Url::parse(site) else {
                return false;
            };
            if address.set_port(None).is_err()
                || blocked == site
                || blocked == address.origin().ascii_serialization()
            {
                return false;
            }
        }
    }
    true
}

fn metadata(db: &Database, entry: &Entry, page: &str) -> Option<Value> {
    if entry.is_title_protected(&db.meta)
        || entry.is_url_protected(&db.meta)
        || entry.times.is_expired()
        || entry.title.trim().is_empty()
        || entry.title.chars().take(257).count() > 256
    {
        return None;
    }
    let saved = if entry.url.is_empty() {
        String::new()
    } else {
        origin(&entry.url)?
    };
    allowed(entry, &saved, page)
        .then(|| json!({"uuid":entry.uuid.simple().to_string(),"title":entry.title,"url":saved}))
}

fn listing(db: &Database, page: &str, site_only: bool) -> Value {
    // Include the exact 32-character response nonce added by the encrypted channel.
    let hash = database_hash(db);
    let nonce = "0".repeat(32);
    let envelope = json!({"success":"true","hash":hash,"entries":[],"nonce":nonce});
    let mut bytes = envelope.to_string().len();
    let mut rows = Vec::new();
    let mut groups = vec![&db.root];
    while let Some(group) = groups.pop() {
        if !db.meta.recycle_bin_uuid.is_nil() && group.uuid == db.meta.recycle_bin_uuid {
            continue;
        }
        groups.extend(group.children.iter().rev());
        for entry in &group.entries {
            let Some(row) = metadata(db, entry, page) else {
                continue;
            };
            if site_only && row["url"] != page {
                continue;
            }
            bytes += row.to_string().len() + usize::from(!rows.is_empty());
            if rows.len() == MAX_ROWS || bytes > MAX_BYTES {
                return json!({"error":"Listing too large","errorCode":"15"});
            }
            rows.push(row);
        }
    }
    json!({"success":"true","hash":hash,"entries":rows})
}

fn authorized(session: &Session, db: &Database, request: &Value) -> Option<String> {
    let [pair] = request["keys"].as_array()?.as_slice() else {
        return None;
    };
    let id = pair["id"].as_str()?;
    let key = decode_association_key(pair["key"].as_str()?).ok()?;
    let guard = session.0.lock().ok()?;
    let verified = guard.as_ref()?;
    if request[CHANNEL_ASSOCIATED_KEY].as_bool() != Some(true)
        || request["hash"].as_str()? != database_hash(db)
        || verified.id != id
        || verified.vault != db.root.uuid
        || verified.revision != super::revision(db)
        || !firefox_search_enabled(db, id, &key)
    {
        return None;
    }
    let page = request["submitUrl"].as_str()?;
    (page.starts_with("https://") && origin(page)? == page).then(|| page.to_owned())
}

pub(super) fn list(session: &Session, db: &Database, request: &Value) -> Value {
    match authorized(session, db, request) {
        Some(page) if request["action"] == "get-database-entries" => listing(db, &page, false),
        Some(page) if request["action"] == "get-logins" && request["url"] == page => {
            listing(db, &page, true)
        }
        _ => json!({"error":"Search unavailable","errorCode":"15"}),
    }
}

#[derive(PartialEq, Eq)]
pub(in crate::app::browser) struct Selection {
    pub(in crate::app::browser) uuid: String,
    pub(in crate::app::browser) title: String,
    pub(in crate::app::browser) saved: String,
    pub(in crate::app::browser) page: String,
    login: crate::model::ProtectedString,
    password: crate::model::ProtectedString,
}

impl Selection {
    pub(in crate::app::browser) fn reply(self, db: &Database) -> Value {
        let row = json!({
            "uuid": self.uuid,
            "login": self.login.as_str(),
            "password": self.password.as_str(),
        });
        json!({"success":"true","hash":database_hash(db),"entries":[row]})
    }
}

pub(super) fn select(session: &Session, db: &Database, req: &Value) -> Option<Selection> {
    let page = authorized(session, db, req)?;
    let id = req["url"].as_str()?.strip_prefix("keepassxc://by-uuid/")?;
    let uuid = uuid::Uuid::parse_str(id).ok()?;
    if uuid.simple().to_string() != id {
        return None;
    }

    // Reject ambiguous identifiers among non-trashed entries.
    let mut groups = vec![&db.root];
    let mut found = None;
    while let Some(group) = groups.pop() {
        if !db.meta.recycle_bin_uuid.is_nil() && group.uuid == db.meta.recycle_bin_uuid {
            continue;
        }
        groups.extend(&group.children);
        for entry in &group.entries {
            if entry.uuid == uuid && found.replace(entry).is_some() {
                return None;
            }
        }
    }
    let entry = found?;
    let row = metadata(db, entry, &page)?;
    Some(Selection {
        uuid: id.to_owned(),
        title: entry.title.clone(),
        saved: row["url"].as_str()?.to_owned(),
        page,
        login: entry.username.clone().into(),
        password: entry.password.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Group;
    use crate::proxy::{
        FIREFOX, remember_entry_origin, save_association, set_firefox_search_enabled,
    };
    use base64::Engine as _;

    const PAGE: &str = "https://example.test:8443";

    #[test]
    fn firefox_listing_requires_current_session_and_explicit_consent() {
        let mut db = Database::new("Synthetic");
        let session = Session::default();
        let key = [7; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        save_association(&mut db, "one", "Firefox", &key, Some(FIREFOX));
        save_association(&mut db, "two", "Other", &key, Some(FIREFOX));
        let mut request = json!({
            "action":"get-database-entries", "hash":database_hash(&db), "submitUrl":PAGE,
            "keys":[{"id":"one","key":encoded}]
        });
        request[CHANNEL_ASSOCIATED_KEY] = json!(true);
        let denied = |db: &Database, req: &Value| {
            let reply = list(&session, db, req);
            assert_eq!(reply["errorCode"], "15");
            assert!(reply.get("entries").is_none());
        };
        denied(&db, &request);
        assert!(session.verify(&db, "one", &encoded));
        denied(&db, &request);
        assert!(set_firefox_search_enabled(&mut db, "one", &key, true));
        assert!(set_firefox_search_enabled(&mut db, "two", &key, true));
        denied(&db, &request);
        assert!(session.clear());
        assert!(session.verify(&db, "one", &encoded));
        assert_eq!(list(&session, &db, &request)["success"], "true");
        let mut site = request.clone();
        site["action"] = json!("get-logins");
        site["url"] = json!(PAGE);
        let mut entry = Entry::new("Current");
        entry.url = format!("{PAGE}/login?secret=hidden");
        entry.username = "private".into();
        entry.password = "synthetic".into();
        let uuid = entry.uuid.simple().to_string();
        db.root.entries.push(entry);
        for url in [
            "https://example.test",
            "http://example.test:8443",
            "https://other.test:8443",
            "",
        ] {
            let mut other = Entry::new("Other");
            other.url = url.into();
            db.root.entries.push(other);
        }
        assert_eq!(
            list(&session, &db, &site)["entries"],
            json!([{"title":"Current","url":PAGE,"uuid":uuid}])
        );
        let all = list(&session, &db, &request);
        assert_eq!(all["entries"].as_array().unwrap().len(), 5);
        site["url"] = json!("https://other.test:8443");
        denied(&db, &site);
        for page in [
            "http://example.test",
            "https://example.test.",
            "https://user@example.test",
            "https://example.test/",
            "https://example.test:443",
            "https://EXAMPLE.test",
        ] {
            let mut invalid = request.clone();
            invalid["submitUrl"] = json!(page);
            denied(&db, &invalid);
        }
        let mut invalid = request.clone();
        invalid["keys"][0]["id"] = json!("two");
        denied(&db, &invalid);
        invalid = request.clone();
        invalid["keys"][0]["key"] = json!("invalid");
        denied(&db, &invalid);
        assert!(set_firefox_search_enabled(&mut db, "one", &key, false));
        denied(&db, &request);
    }

    #[test]
    fn firefox_selection_requires_a_unique_eligible_entry_and_current_consent() {
        let mut db = Database::new("Synthetic");
        let session = Session::default();
        let key = [7; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        save_association(&mut db, "one", "Firefox", &key, Some(FIREFOX));
        assert!(set_firefox_search_enabled(&mut db, "one", &key, true));
        assert!(session.verify(&db, "one", &encoded));
        let mut entry = Entry::new("Example");
        entry.username = "user".into();
        entry.password = "synthetic".into();
        let id = entry.uuid.simple().to_string();
        db.root.entries.push(entry.clone());
        let mut req = json!({
            "hash":database_hash(&db), "submitUrl":PAGE,
            "keys":[{"id":"one","key":encoded}], "url":PAGE
        });
        req[CHANNEL_ASSOCIATED_KEY] = json!(true);
        assert!(select(&session, &db, &req).is_none());
        req["url"] = json!(format!("keepassxc://by-uuid/{id}"));
        let shown = select(&session, &db, &req).unwrap();
        assert!(shown.saved.is_empty());
        db.root.entries[0].password = "changed".into();
        assert!(select(&session, &db, &req).unwrap() != shown);
        db.root.entries.push(entry);
        assert!(select(&session, &db, &req).is_none());
        db.root.entries.remove(0);
        db.root.entries[0].url = PAGE.into();
        let matched = select(&session, &db, &req).unwrap();
        assert_eq!(matched.page, matched.saved);
        assert_eq!(
            matched.reply(&db)["entries"],
            json!([{"uuid":id,"login":"user","password":"synthetic"}])
        );
        assert!(set_firefox_search_enabled(&mut db, "one", &key, false));
        assert!(select(&session, &db, &req).is_none());
    }

    #[test]
    fn firefox_listing_only_returns_literal_metadata() {
        let mut db = Database::new("Synthetic");
        let mut entry = Entry::new("Literal {USERNAME}");
        entry.username = "private-user".into();
        entry.password = "private-password".into();
        entry.notes = "private-note".into();
        entry.url = "https://Bücher.example:9443/private?q=test#fragment".into();
        let uuid = entry.uuid.simple().to_string();
        db.root.entries.push(entry);
        let expected = json!({
            "uuid":uuid,"title":"Literal {USERNAME}","url":"https://xn--bcher-kva.example:9443"
        });
        assert_eq!(listing(&db, PAGE, false)["entries"], json!([expected]));
        let blank = Entry::new("No site");
        assert_eq!(metadata(&db, &blank, PAGE).unwrap()["url"], "");
        assert!(metadata(&db, &Entry::new("  "), PAGE).is_none());
        assert!(metadata(&db, &Entry::new("é".repeat(257)), PAGE).is_none());
        for raw in ["file:///tmp/a", "https://@a.test", "https://a.test.", "bad"] {
            assert!(origin(raw).is_none());
        }
    }

    #[test]
    fn firefox_listing_filters_protected_expired_denied_and_nested_trash() {
        let mut db = Database::new("Synthetic");
        let mut entry = Entry::new("Entry");
        entry.url = "https://saved.test/path".into();
        let mut trash = Group::new("Trash");
        db.meta.recycle_bin_uuid = trash.uuid;
        trash.entries.push(entry.clone());
        let mut parent = Group::new("Nested");
        parent.children.push(trash);
        db.root.children.push(parent);
        assert_eq!(listing(&db, PAGE, false)["entries"], json!([]));
        entry.title_protected = true;
        assert!(metadata(&db, &entry, PAGE).is_none());
        entry.title_protected = false;
        entry.url_protected = true;
        assert!(metadata(&db, &entry, PAGE).is_none());
        entry.url_protected = false;
        entry.times.expires = true;
        entry.times.expiry_time = crate::timestamp::Timestamp::UNIX_EPOCH;
        assert!(metadata(&db, &entry, PAGE).is_none());
        entry.times.expires = false;
        for site in [PAGE, "https://example.test", "https://saved.test"] {
            let mut blocked = entry.clone();
            remember_entry_origin(&mut blocked, site, false);
            assert!(metadata(&db, &blocked, PAGE).is_none());
        }
        db.meta.protect_url = true;
        assert!(metadata(&db, &entry, PAGE).is_none());
    }

    #[test]
    fn firefox_listing_refuses_both_limits_without_partial_results() {
        let mut db = Database::new("Synthetic");
        db.root.entries = (0..MAX_ROWS).map(|_| Entry::new("a")).collect();
        assert_eq!(listing(&db, PAGE, false)["success"], "true");
        db.root.entries.push(Entry::new("b"));
        let error = json!({"error":"Listing too large","errorCode":"15"});
        assert_eq!(listing(&db, PAGE, false), error);
        db.root.entries.truncate(1000);
        for entry in &mut db.root.entries {
            entry.title = "é".repeat(256);
        }
        assert_eq!(listing(&db, PAGE, false), error);
    }
}
