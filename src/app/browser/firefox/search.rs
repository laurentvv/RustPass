//! Metadata listing and selection share the same authentication and eligibility rules.
use super::Session;
use crate::model::{Database, Entry};
use crate::proxy::{
    CHANNEL_ASSOCIATED_KEY, ENTRY_BROWSER_SETTINGS_KEY, database_hash, decode_association_key,
    firefox_grants, firefox_search_enabled, set_firefox_grant,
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

fn listing(db: &Database, page: &str, site_only: bool, grants: &[(String, String)]) -> Value {
    // Include the exact 32-character response nonce added by the encrypted channel.
    let hash = database_hash(db);
    let nonce = "0".repeat(32);
    let mut envelope = json!({"success":"true","hash":hash,"entries":[],"nonce":nonce});
    if site_only {
        envelope["grants"] = json!([]);
    }
    let mut bytes = envelope.to_string().len();
    let mut rows = Vec::new();
    let mut granted_uuids: Vec<String> = Vec::new();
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
            let uuid_text = row["uuid"].as_str().unwrap_or_default();
            let has_grant = site_only
                && grants
                    .iter()
                    .any(|(origin, uuid)| origin == page && uuid == uuid_text);
            let row_cost = row.to_string().len() + usize::from(!rows.is_empty());
            let grant_cost = if has_grant {
                uuid_text.len() + 2 + usize::from(!granted_uuids.is_empty())
            } else {
                0
            };
            if rows.len() == MAX_ROWS || bytes + row_cost + grant_cost > MAX_BYTES {
                return json!({"error":"Listing too large","errorCode":"15"});
            }
            bytes += row_cost + grant_cost;
            if has_grant {
                granted_uuids.push(uuid_text.to_owned());
            }
            rows.push(row);
        }
    }
    if site_only {
        return json!({"success":"true","hash":hash,"entries":rows,"grants":granted_uuids});
    }
    json!({"success":"true","hash":hash,"entries":rows})
}

struct Authorized {
    page: String,
    id: String,
    key: [u8; 32],
}

fn authorized(session: &Session, db: &Database, request: &Value) -> Option<Authorized> {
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
    if page.starts_with("https://") && origin(page)? == page {
        Some(Authorized {
            page: page.to_owned(),
            id: id.to_owned(),
            key,
        })
    } else {
        None
    }
}

pub(super) fn list(session: &Session, db: &Database, request: &Value) -> Value {
    match authorized(session, db, request) {
        Some(auth) if request["action"] == "get-database-entries" => {
            listing(db, &auth.page, false, &[])
        }
        Some(auth) if request["action"] == "get-logins" && request["url"] == auth.page => {
            let grants = firefox_grants(db, &auth.id, &auth.key);
            listing(db, &auth.page, true, &grants)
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

fn unique_entry(db: &Database, uuid: uuid::Uuid) -> Option<&Entry> {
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
    found
}

fn make_selection(entry: &Entry, row: &Value, page: String, uuid: &str) -> Option<Selection> {
    Some(Selection {
        uuid: uuid.to_owned(),
        title: entry.title.clone(),
        saved: row["url"].as_str()?.to_owned(),
        page,
        login: entry.username.clone().into(),
        password: entry.password.clone(),
    })
}

pub(super) fn select(session: &Session, db: &Database, req: &Value) -> Option<Selection> {
    let auth = authorized(session, db, req)?;
    let id = req["url"].as_str()?.strip_prefix("keepassxc://by-uuid/")?;
    let uuid = uuid::Uuid::parse_str(id).ok()?;
    if uuid.simple().to_string() != id {
        return None;
    }
    let entry = unique_entry(db, uuid)?;
    let row = metadata(db, entry, &auth.page)?;
    make_selection(entry, &row, auth.page, id)
}

/// Site-scoped remembered release. Never used by a `by-uuid` selector and never queues a prompt.
pub(super) fn select_remembered(
    session: &Session,
    db: &Database,
    req: &Value,
) -> Option<Selection> {
    let auth = authorized(session, db, req)?;
    if req["action"] != "get-logins" || req["url"].as_str()? != auth.page {
        return None;
    }
    let raw_uuid = req["entry"].as_str()?;
    let uuid = uuid::Uuid::parse_str(raw_uuid).ok()?;
    if uuid.simple().to_string() != raw_uuid {
        return None;
    }
    // The Deny list and eligibility are checked on the live entry, never from a cached label.
    let entry = unique_entry(db, uuid)?;
    let row = metadata(db, entry, &auth.page)?;
    if row["url"].as_str()? != auth.page {
        return None;
    }
    let grants = firefox_grants(db, &auth.id, &auth.key);
    if !grants
        .iter()
        .any(|(origin, uuid)| origin == &auth.page && uuid == raw_uuid)
    {
        return None;
    }
    make_selection(entry, &row, auth.page, raw_uuid)
}

/// Persists one exact `(origin, uuid)` grant after a desktop approval on the same vault snapshot.
pub(super) fn store_grant(
    session: &Session,
    db: &mut Database,
    req: &Value,
    uuid: &str,
    page: &str,
) -> bool {
    let Some(auth) = authorized(session, db, req) else {
        return false;
    };
    if auth.page != page || !valid_grant_pair(page, uuid) {
        return false;
    }
    set_firefox_grant(db, &auth.id, &auth.key, page, uuid, true)
        || firefox_grants(db, &auth.id, &auth.key)
            .iter()
            .any(|(origin, stored)| origin == page && stored == uuid)
}

fn valid_grant_pair(origin: &str, uuid: &str) -> bool {
    origin.starts_with("https://")
        && uuid.len() == 32
        && uuid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
        assert_eq!(listing(&db, PAGE, false, &[])["entries"], json!([expected]));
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
        assert_eq!(listing(&db, PAGE, false, &[])["entries"], json!([]));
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
        assert_eq!(listing(&db, PAGE, false, &[])["success"], "true");
        db.root.entries.push(Entry::new("b"));
        let error = json!({"error":"Listing too large","errorCode":"15"});
        assert_eq!(listing(&db, PAGE, false, &[]), error);
        db.root.entries.truncate(1000);
        for entry in &mut db.root.entries {
            entry.title = "é".repeat(256);
        }
        assert_eq!(listing(&db, PAGE, false, &[]), error);
    }

    #[test]
    fn firefox_remembered_select_enforces_exact_origin_grant_and_live_entry_rules() {
        use crate::proxy::{firefox_grants, set_firefox_grant};
        let mut db = Database::new("Synthetic");
        let session = Session::default();
        let key = [7; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        save_association(&mut db, "one", "Firefox", &key, Some(FIREFOX));
        assert!(set_firefox_search_enabled(&mut db, "one", &key, true));
        assert!(session.verify(&db, "one", &encoded));

        let mut entry = Entry::new("Orbit");
        entry.uuid = uuid::Uuid::parse_str("0a1b2c3d4e5f60718293a4b5c6d7e8f9").unwrap();
        entry.url = format!("{PAGE}/login");
        entry.username = "private-user".into();
        entry.password = "private-password".into();
        let id = entry.uuid.simple().to_string();
        db.root.entries.push(entry);
        let mut req = json!({
            "action":"get-logins", "hash":database_hash(&db), "submitUrl":PAGE,
            "url":PAGE, "entry":id, "keys":[{"id":"one","key":encoded}]
        });
        req[CHANNEL_ASSOCIATED_KEY] = json!(true);

        // Without a grant: refused. Site listing reports empty grants; full listing has none.
        assert!(select_remembered(&session, &db, &req).is_none());
        assert_eq!(list(&session, &db, &req)["grants"], json!([]));
        let mut full_req = req.clone();
        full_req["action"] = json!("get-database-entries");
        full_req.as_object_mut().unwrap().remove("entry");
        let full = list(&session, &db, &full_req);
        assert_eq!(full["success"], "true");
        assert!(full.get("grants").is_none());

        // External grant write changes the association revision and drops the session.
        assert!(set_firefox_grant(&mut db, "one", &key, PAGE, &id, true));
        assert!(select_remembered(&session, &db, &req).is_none());
        assert!(
            !session.verify(&db, "one", &encoded),
            "stale session refused and cleared"
        );
        assert!(
            session.verify(&db, "one", &encoded),
            "fresh verification on current revision"
        );

        let granted = select_remembered(&session, &db, &req).expect("granted exact-origin release");
        assert_eq!(granted.page, PAGE);
        assert_eq!(granted.saved, PAGE);
        assert_eq!(
            granted.reply(&db)["entries"],
            json!([{"uuid":id,"login":"private-user","password":"private-password"}])
        );
        assert_eq!(list(&session, &db, &req)["grants"], json!([id]));

        // A grant whose stored origin no longer equals the entry's saved origin never releases.
        let moved_origin = "https://moved.example";
        assert!(set_firefox_grant(
            &mut db,
            "one",
            &key,
            moved_origin,
            &id,
            true
        ));
        assert!(!session.verify(&db, "one", &encoded));
        assert!(session.verify(&db, "one", &encoded));
        let mut moved_req = req.clone();
        moved_req["url"] = json!(moved_origin);
        moved_req["submitUrl"] = json!(moved_origin);
        assert!(
            select_remembered(&session, &db, &moved_req).is_none(),
            "grant origin differs from the entry's current saved origin"
        );
        assert!(set_firefox_grant(
            &mut db,
            "one",
            &key,
            moved_origin,
            &id,
            false
        ));
        assert!(!session.verify(&db, "one", &encoded));
        assert!(session.verify(&db, "one", &encoded));

        // Never used by a by-uuid selector, wrong URL, uppercase uuid, or another action.
        for (field, value) in [
            ("url", json!(format!("keepassxc://by-uuid/{id}"))),
            ("url", json!("https://other.test")),
            ("action", json!("get-database-entries")),
            ("entry", json!(id.to_uppercase())),
            ("entry", json!("invalid")),
        ] {
            let mut bad = req.clone();
            bad[field] = value;
            assert!(
                select_remembered(&session, &db, &bad).is_none(),
                "mutation: {bad}"
            );
        }

        // Per-entry Deny always wins over a stored grant, even port-less legacy Deny.
        for blocked in [PAGE, "https://example.test"] {
            let mut denied_entry = db.root.entries[0].clone();
            remember_entry_origin(&mut denied_entry, blocked, false);
            db.root.entries[0] = denied_entry;
            assert!(
                select_remembered(&session, &db, &req).is_none(),
                "Deny {blocked} wins"
            );
        }
        let mut clean = db.root.entries[0].clone();
        clean.custom_data.remove(ENTRY_BROWSER_SETTINGS_KEY);
        db.root.entries[0] = clean;

        // Protected title, protected URL, expiry all fail closed on a live read.
        let original = db.root.entries[0].clone();
        let mut protected = original.clone();
        protected.title_protected = true;
        db.root.entries[0] = protected;
        assert!(select_remembered(&session, &db, &req).is_none());
        let mut protected = original.clone();
        protected.url_protected = true;
        db.root.entries[0] = protected;
        assert!(select_remembered(&session, &db, &req).is_none());
        let mut expired = original.clone();
        expired.times.expires = true;
        expired.times.expiry_time = crate::timestamp::Timestamp::UNIX_EPOCH;
        db.root.entries[0] = expired;
        assert!(select_remembered(&session, &db, &req).is_none());
        db.root.entries[0] = original;

        // Revoking the grant stops the very next request (after revision rebind) without caching.
        assert!(set_firefox_grant(&mut db, "one", &key, PAGE, &id, false));
        assert!(select_remembered(&session, &db, &req).is_none());
        assert!(firefox_grants(&db, "one", &key).is_empty());
        let mut by_uuid = req.clone();
        by_uuid["url"] = json!(format!("keepassxc://by-uuid/{id}"));
        // store_grant writes only on the matching authorized origin and current revision.
        assert!(
            !store_grant(&session, &mut db, &by_uuid, &id, PAGE),
            "stale revision refuses"
        );
        assert!(
            !session.verify(&db, "one", &encoded),
            "stale session cleared"
        );
        assert!(
            session.verify(&db, "one", &encoded),
            "fresh session on new revision"
        );
        assert!(
            select(&session, &db, &by_uuid).is_some(),
            "by-uuid select returns a prompt candidate"
        );
        assert!(!store_grant(
            &session,
            &mut db,
            &by_uuid,
            &id,
            "https://other.test"
        ));
        assert!(firefox_grants(&db, "one", &key).is_empty());
        assert!(store_grant(&session, &mut db, &by_uuid, &id, PAGE));
        assert_eq!(
            firefox_grants(&db, "one", &key),
            vec![(PAGE.to_owned(), id.clone())]
        );
        session.rebind(&db);
        assert!(select_remembered(&session, &db, &req).is_some());
        assert!(
            store_grant(&session, &mut db, &by_uuid, &id, PAGE),
            "already-present grant is ok"
        );
        assert!(!store_grant(
            &session,
            &mut db,
            &by_uuid,
            &id,
            "https://other.test"
        ));
    }
}
