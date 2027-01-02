//! Chrome / Firefox / Edge Native Messaging framing (`u32 LE` length + UTF-8 JSON) and
//! KeePassXC-Browser compatible protocol responder (`rustpass-proxy`).

pub(crate) mod firefox_permissions;
pub mod ipc;
pub mod manifest;

use crate::error::{Result, RustPassError};
use crate::generator::PasswordGeneratorOptions;
use crate::model::{Database, Entry};
use crypto_box::{SalsaBox, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use zeroize::Zeroizing;

/// Maximum Native Messaging frame size accepted from a browser extension (1 MiB, per Chrome spec).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// Reads a single `u32 LE`-prefixed JSON frame from `reader`. Returns `Ok(None)` on clean EOF.
pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(RustPassError::Io(e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(RustPassError::CorruptedFormat(format!(
            "Invalid Native Messaging frame length: {len} bytes"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let parsed: Value = serde_json::from_slice(&payload).map_err(|e| {
        RustPassError::CorruptedFormat(format!("Invalid Native Messaging JSON: {e}"))
    })?;
    Ok(Some(parsed))
}

/// Writes a single `u32 LE`-prefixed JSON frame to `writer` and flushes.
pub fn write_native_message<W: Write>(writer: &mut W, message: &Value) -> Result<()> {
    let encoded = serde_json::to_vec(message)
        .map_err(|e| RustPassError::CorruptedFormat(format!("JSON serialize error: {e}")))?;
    let len_u32 = u32::try_from(encoded.len()).map_err(|_| {
        RustPassError::InvalidArgument("Native Messaging response exceeds u32".to_string())
    })?;
    writer.write_all(&len_u32.to_le_bytes())?;
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

/// Incoming browser request envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct BrowserRequest {
    /// Protocol action (`change-public-keys`, `get-databasehash`, `test-associate`, `get-logins`, `generate-password`).
    pub action: String,
    /// Optional client nonce echoed back in response.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Optional client ID.
    #[serde(rename = "clientID", default)]
    pub client_id: Option<String>,
    /// Optional target URL for `get-logins`.
    #[serde(default)]
    pub url: Option<String>,
}

/// Outgoing browser response metadata when handling requests against an optional unlocked `Database`.
#[derive(Debug, Clone, Serialize)]
pub struct BrowserLoginEntry {
    /// Entry UUID.
    pub uuid: String,
    /// Entry title.
    pub name: String,
    /// Username.
    pub login: String,
    /// Password.
    pub password: String,
    /// Optional group name.
    pub group: String,
}

/// Ephemeral server half of the encrypted channel (fresh per proxy process).
struct ServerKeys {
    secret: SecretKey,
    public: crypto_box::PublicKey,
}

/// Key the channel writes on every decrypted request with the association state of its
/// connection. It is written after decryption and overwrites any client-supplied value, so a
/// request can only claim an associated connection when the server established one.
pub const CHANNEL_ASSOCIATED_KEY: &str = "rustPassChannelAssociated";

/// Ephemeral X25519 encrypted channel for a single connected browser extension client.
///
/// Handles `change-public-keys` directly and boxes/unboxes every subsequent KeePassXC-Browser
/// action while delegating decrypted business logic to a caller-supplied dispatcher (used by the
/// live GUI IPC server).
#[derive(Default)]
pub struct BrowserChannel {
    server: Option<ServerKeys>,
    client_pk: Option<crypto_box::PublicKey>,
    /// Set once `associate` or `test-associate` succeeded on this connection. KeePassXC keeps the
    /// same flag (`m_associated`): the official extension sends `get-totp` and `set-login`
    /// without `keys`, after a `test-associate` on the same connection.
    associated: bool,
}

impl BrowserChannel {
    /// Creates a new uninitialized encrypted channel.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes one outer KeePassXC-Browser message on this channel.
    ///
    /// `dispatch` is only invoked for authenticated, decrypted inner payloads (never plaintext).
    pub fn handle_message(
        &mut self,
        req_val: &Value,
        dispatch: impl FnOnce(&Value) -> Value,
    ) -> Value {
        self.handle_on_endpoint(req_val, false, dispatch)
    }

    pub(crate) fn handle_on_endpoint(
        &mut self,
        req_val: &Value,
        firefox: bool,
        dispatch: impl FnOnce(&Value) -> Value,
    ) -> Value {
        let action = req_val
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let nonce = req_val.get("nonce").and_then(Value::as_str).unwrap_or("");

        if action == "change-public-keys" {
            // Never reuse a Firefox keypair or a previous session after a failed handshake.
            if firefox {
                *self = Self::default();
            }
            let mut tmp = BrowserSession {
                db: None,
                allow_plaintext_logins: false,
                server: self.server.take(),
                client_pk: self.client_pk.take(),
                associations: HashMap::new(),
            };
            let resp = handle_key_exchange(req_val, &mut tmp, nonce);
            if !firefox || resp["success"] == "true" {
                self.server = tmp.server;
                self.client_pk = tmp.client_pk;
            }
            // A key exchange starts a new session, as in KeePassXC (`m_associated = false`).
            self.associated = false;
            return resp;
        }

        let msg_b64 = req_val.get("message").and_then(Value::as_str);
        match (self.client_pk.as_ref(), self.server.as_ref(), msg_b64) {
            (Some(client_pk), Some(server), Some(msg_b64)) => {
                let box_ = SalsaBox::new(client_pk, &server.secret);
                match decrypt_request(&box_, msg_b64) {
                    Ok(mut inner) => {
                        let inner_action =
                            inner.get("action").and_then(Value::as_str).unwrap_or("");
                        let permitted = match inner_action {
                            "get-databasehash" | "associate" | "test-associate" => true,
                            "get-database-entries" | "get-logins" => self.associated,
                            _ => false,
                        };
                        if firefox && (inner_action != action || !permitted) {
                            return json!({"action":action,"error":"Unsupported action","errorCode":"15"});
                        }
                        // `get-totp` carries no association keys on the wire, so it is gated on the
                        // association established on this connection, like KeePassXC's `m_associated`.
                        // No nonce in the refusal: the official extension pairs an error reply with
                        // its request only when the error carries none, like KeePassXC's own errors.
                        if inner_action == "get-totp" && !self.associated {
                            return plaintext_error_reply(action, "client is not associated", "8");
                        }
                        // Record the association state of this connection for the dispatcher: the
                        // official extension sends `set-login` with `id` and no `keys`, and the
                        // value is the server's, never the client's.
                        let opens_gate = matches!(inner_action, "associate" | "test-associate");
                        let verifies = inner_action == "test-associate";
                        if firefox && opens_gate {
                            self.associated = false;
                        }
                        if let Some(obj) = inner.as_object_mut() {
                            obj.insert(CHANNEL_ASSOCIATED_KEY.into(), Value::Bool(self.associated));
                        }
                        let mut response_inner = dispatch(&inner);
                        if opens_gate
                            && (!firefox || verifies)
                            && response_inner.get("success").and_then(Value::as_str) == Some("true")
                        {
                            self.associated = true;
                        }
                        encrypt_response_boxed(action, &box_, nonce, &mut response_inner)
                    }
                    Err(e) => plaintext_error_reply(action, format!("decryption failed: {e}"), "1"),
                }
            }
            _ => plaintext_error_reply(
                action,
                "encrypted channel not established (send change-public-keys first); credentials are never returned in plaintext",
                "15",
            ),
        }
    }
}

/// Plaintext error reply, in the shape of KeePassXC's `getErrorReply`.
///
/// It carries no nonce on purpose. The official extension pairs an error with the request it
/// answers only when the error has none (`getMessage` in its `client.js`); one that echoes the
/// request's nonce matches neither that rule nor the incremented nonce of a regular reply, and is
/// never paired.
#[must_use]
pub fn plaintext_error_reply(action: &str, error: impl Into<String>, error_code: &str) -> Value {
    json!({
        "action": action,
        "error": error.into(),
        "errorCode": error_code,
    })
}

/// Vault metadata key storing persisted browser extension associations (`id -> { name, key }`).
pub const BROWSER_ASSOC_KEY: &str = "RustPass-Browser-Associations";

/// Per-entry KDBX `CustomData` key compatible with KeePassXC (`{"Allow": [...], "Deny": [...]}`).
pub const ENTRY_BROWSER_SETTINGS_KEY: &str = "KeePassXC-Browser Settings";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct StoredAssociation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    // Preserve unknown association settings when another browser pairs.
    #[serde(flatten)]
    settings: serde_json::Map<String, Value>,
    name: String,
    key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct EntryBrowserSettings {
    #[serde(rename = "Allow", default)]
    allow: Vec<String>,
    #[serde(rename = "Deny", default)]
    deny: Vec<String>,
    #[serde(rename = "Realm", default)]
    realm: String,
}

/// Computes the KeePassXC-Browser `get-databasehash` identifier for `db`.
#[must_use]
pub fn database_hash(db: &Database) -> String {
    let mut hasher = Sha256::new();
    hasher.update(db.root.uuid.as_bytes());
    hasher.update(db.meta.database_name.as_bytes());
    hex::encode(hasher.finalize())
}

/// Loads legacy browser associations (`id -> (label, 32-byte key)`) from `db`.
#[must_use]
pub fn load_vault_associations(db: &Database) -> HashMap<String, (String, [u8; 32])> {
    associations_for(db, None)
}

fn associations_for(db: &Database, endpoint: Option<&str>) -> HashMap<String, (String, [u8; 32])> {
    let Some(raw) = db.meta.custom_data.get(BROWSER_ASSOC_KEY) else {
        return HashMap::new();
    };
    let Ok(map) = serde_json::from_str::<HashMap<String, StoredAssociation>>(raw) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for (id, item) in map {
        if item.endpoint.as_deref() != endpoint {
            continue;
        }
        if let Ok(bytes) = b64_decode(&item.key)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            out.insert(id, (item.name, arr));
        }
    }
    out
}

/// Persists a browser extension association in `db.meta.custom_data`.
pub fn save_vault_association(db: &mut Database, id: &str, name: &str, key: &[u8; 32]) {
    save_association(db, id, name, key, None);
}

pub(crate) const FIREFOX: &str = "org.rustpass.browser";

pub(crate) fn save_association(
    db: &mut Database,
    id: &str,
    name: &str,
    key: &[u8; 32],
    endpoint: Option<&str>,
) {
    let mut map: HashMap<String, StoredAssociation> = db
        .meta
        .custom_data
        .get(BROWSER_ASSOC_KEY)
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let mut settings = serde_json::Map::new();
    let created = crate::timestamp::Timestamp::now().iso8601();
    settings.insert("created_at".into(), Value::String(created));
    map.insert(
        id.to_string(),
        StoredAssociation {
            endpoint: endpoint.map(str::to_owned),
            settings,
            name: name.to_string(),
            key: b64(key),
        },
    );
    if let Ok(json) = serde_json::to_string(&map) {
        db.meta
            .custom_data
            .insert(BROWSER_ASSOC_KEY.to_string(), json);
    }
}

const FIREFOX_SEARCH: &str = "search";
const FIREFOX_GRANTS: &str = "grants";
const MAX_FIREFOX_GRANTS: usize = 2_000;

fn valid_grant_uuid(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl StoredAssociation {
    fn firefox_grants(&self) -> Vec<(String, String)> {
        if self.endpoint.as_deref() != Some(FIREFOX) {
            return Vec::new();
        }
        let Some(items) = self.settings.get(FIREFOX_GRANTS).and_then(Value::as_array) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in items {
            let (Some(origin), Some(uuid)) = (
                item.get("origin").and_then(Value::as_str),
                item.get("uuid").and_then(Value::as_str),
            ) else {
                continue;
            };
            if origin.starts_with("https://")
                && valid_grant_uuid(uuid)
                && !out.iter().any(|(o, u)| o == origin && u == uuid)
            {
                out.push((origin.to_owned(), uuid.to_owned()));
            }
        }
        out.sort();
        out
    }

    fn set_firefox_grants(&mut self, items: &[(String, String)]) {
        let mut clean: Vec<(String, String)> = Vec::new();
        for (origin, uuid) in items {
            if origin.starts_with("https://")
                && valid_grant_uuid(uuid)
                && !clean.iter().any(|(o, u)| o == origin && u == uuid)
            {
                clean.push((origin.clone(), uuid.clone()));
            }
        }
        clean.sort();
        clean.truncate(MAX_FIREFOX_GRANTS);
        if clean.is_empty() {
            self.settings.remove(FIREFOX_GRANTS);
            return;
        }
        let values: Vec<Value> = clean
            .into_iter()
            .map(|(origin, uuid)| serde_json::json!({"origin":origin,"uuid":uuid}))
            .collect();
        self.settings
            .insert(FIREFOX_GRANTS.into(), Value::Array(values));
    }

    fn set_search(&mut self, enabled: bool) -> bool {
        let settings = &mut self.settings;
        if enabled {
            if settings.get(FIREFOX_SEARCH) == Some(&Value::Bool(true)) {
                return false;
            }
            settings.insert(FIREFOX_SEARCH.into(), Value::Bool(true));
            true
        } else {
            settings.remove(FIREFOX_SEARCH).is_some()
        }
    }
}

fn matches_firefox_key(record: &StoredAssociation, key: &[u8; 32]) -> bool {
    record.endpoint.as_deref() == Some(FIREFOX)
        && decode_association_key(&record.key).is_ok_and(|stored| constant_time_eq_32(&stored, key))
}

/// Checks only the stored permission. The caller must authenticate the live session separately.
#[must_use]
pub fn firefox_search_enabled(db: &Database, id: &str, key: &[u8; 32]) -> bool {
    let Some(raw) = db.meta.custom_data.get(BROWSER_ASSOC_KEY) else {
        return false;
    };
    let Ok(records) = serde_json::from_str::<HashMap<String, StoredAssociation>>(raw) else {
        return false;
    };
    records.get(id).is_some_and(|record| {
        !id.is_empty()
            && matches_firefox_key(record, key)
            && record.settings.get(FIREFOX_SEARCH) == Some(&Value::Bool(true))
    })
}

/// Updates desktop consent for the exact pairing shown to the user.
/// Returns true only when the caller needs to mark the vault dirty and invalidate peers.
#[must_use]
pub fn set_firefox_search_enabled(
    db: &mut Database,
    id: &str,
    key: &[u8; 32],
    enabled: bool,
) -> bool {
    let Some(raw) = db.meta.custom_data.get_mut(BROWSER_ASSOC_KEY) else {
        return false;
    };
    let Ok(mut records) = serde_json::from_str::<HashMap<String, StoredAssociation>>(raw) else {
        return false;
    };
    let Some(record) = records.get_mut(id) else {
        return false;
    };
    if id.is_empty() || !matches_firefox_key(record, key) {
        return false;
    }
    if !record.set_search(enabled) {
        return false;
    }
    let Ok(updated) = serde_json::to_string(&records) else {
        return false;
    };
    *raw = updated;
    true
}

/// Remembered exact-origin fills `(origin, uuid)` stored on one Firefox association.
#[must_use]
pub fn firefox_grants(db: &Database, id: &str, key: &[u8; 32]) -> Vec<(String, String)> {
    let Some(raw) = db.meta.custom_data.get(BROWSER_ASSOC_KEY) else {
        return Vec::new();
    };
    let Ok(records) = serde_json::from_str::<HashMap<String, StoredAssociation>>(raw) else {
        return Vec::new();
    };
    records
        .get(id)
        .filter(|record| !id.is_empty() && matches_firefox_key(record, key))
        .map(StoredAssociation::firefox_grants)
        .unwrap_or_default()
}

/// Adds or removes one exact `(origin, uuid)` grant on a verified Firefox association.
/// Returns true only when the stored record changed.
#[must_use]
pub fn set_firefox_grant(
    db: &mut Database,
    id: &str,
    key: &[u8; 32],
    origin: &str,
    uuid: &str,
    granted: bool,
) -> bool {
    let Some(raw) = db.meta.custom_data.get_mut(BROWSER_ASSOC_KEY) else {
        return false;
    };
    let Ok(mut records) = serde_json::from_str::<HashMap<String, StoredAssociation>>(raw) else {
        return false;
    };
    let Some(record) = records.get_mut(id) else {
        return false;
    };
    if id.is_empty() || !matches_firefox_key(record, key) {
        return false;
    }
    if !origin.starts_with("https://") || !valid_grant_uuid(uuid) {
        return false;
    }
    let mut grants = record.firefox_grants();
    let existing = grants.iter().position(|(o, u)| o == origin && u == uuid);
    if granted {
        if existing.is_some() || grants.len() >= MAX_FIREFOX_GRANTS {
            return false;
        }
        grants.push((origin.to_owned(), uuid.to_owned()));
    } else {
        if let Some(index) = existing {
            grants.remove(index);
        } else {
            return false;
        }
    }
    record.set_firefox_grants(&grants);
    let Ok(updated) = serde_json::to_string(&records) else {
        return false;
    };
    let changed = *raw != updated;
    *raw = updated;
    changed
}

/// Verifies a single `(id, key_b64)` pair against persisted associations in `db`.
#[must_use]
pub fn verify_vault_association(db: &Database, id: &str, key_b64: &str) -> bool {
    verify_association_for(db, id, key_b64, None)
}

pub(crate) fn verify_association_for(
    db: &Database,
    id: &str,
    key_b64: &str,
    endpoint: Option<&str>,
) -> bool {
    let assocs = associations_for(db, endpoint);
    let Some((_, stored)) = assocs.get(id) else {
        return false;
    };
    let Ok(decoded) = b64_decode(key_b64) else {
        return false;
    };
    let Ok(key_arr) = <[u8; 32]>::try_from(decoded.as_slice()) else {
        return false;
    };
    constant_time_eq_32(stored, &key_arr)
}

/// Returns `true` if `inner["keys"]` contains at least one valid persisted association in `db`.
#[must_use]
pub fn request_has_valid_vault_association(inner: &Value, db: &Database) -> bool {
    inner
        .get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| {
            keys.iter().any(|item| {
                let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                let key = item.get("key").and_then(Value::as_str).unwrap_or("");
                verify_vault_association(db, id, key)
            })
        })
}

/// Returns `true` when the request comes from a connection the channel marked as associated and
/// its `id` names an association stored in `db`. The official extension sends `set-login` with
/// `id` only, and KeePassXC gates it on the session flag alone.
#[must_use]
pub fn request_from_associated_connection(inner: &Value, db: &Database) -> bool {
    inner.get(CHANNEL_ASSOCIATED_KEY).and_then(Value::as_bool) == Some(true)
        && inner
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| load_vault_associations(db).contains_key(id))
}

/// Decodes a 32-byte base64 `idKey` from an `associate` payload.
pub fn decode_association_key(key_b64: &str) -> std::result::Result<[u8; 32], String> {
    let bytes = b64_decode(key_b64)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| "idKey must be 32 bytes".to_string())
}

/// Extracts a normalized `scheme://host` origin from `url` for browser allow/deny decisions.
#[must_use]
pub fn normalize_origin(url: &str) -> Option<String> {
    let (scheme, host) = parse_url_scheme_and_host(url)?;
    let scheme = scheme.unwrap_or_else(|| "https".to_string());
    Some(format!("{scheme}://{host}"))
}

/// Returns `Some(true)` if `origin` is explicitly allowed on `entry`, `Some(false)` if explicitly
/// denied, or `None` if no decision has been recorded yet.
#[must_use]
pub fn entry_origin_decision(entry: &Entry, origin: &str) -> Option<bool> {
    let raw = entry.custom_data.get(ENTRY_BROWSER_SETTINGS_KEY)?;
    let cfg: EntryBrowserSettings = serde_json::from_str(raw).ok()?;
    if cfg.deny.iter().any(|d| d.eq_ignore_ascii_case(origin)) {
        return Some(false);
    }
    if cfg.allow.iter().any(|a| a.eq_ignore_ascii_case(origin)) {
        return Some(true);
    }
    None
}

/// Records an `Allow` or `Deny` decision for `origin` in `entry.custom_data`.
pub fn remember_entry_origin(entry: &mut Entry, origin: &str, allow: bool) {
    let mut cfg: EntryBrowserSettings = entry
        .custom_data
        .get(ENTRY_BROWSER_SETTINGS_KEY)
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    cfg.allow.retain(|a| !a.eq_ignore_ascii_case(origin));
    cfg.deny.retain(|d| !d.eq_ignore_ascii_case(origin));
    if allow {
        cfg.allow.push(origin.to_string());
    } else {
        cfg.deny.push(origin.to_string());
    }
    if let Ok(json) = serde_json::to_string(&cfg) {
        entry
            .custom_data
            .insert(ENTRY_BROWSER_SETTINGS_KEY.to_string(), json);
    }
}

/// Finds all active vault entries matching `target_url` (excluding the Recycle Bin and any entry
/// whose `KeePassXC-Browser Settings` explicitly denies `target_url`'s origin).
#[must_use]
pub fn find_matching_browser_entries<'a>(
    db: &'a Database,
    target_url: &str,
) -> Vec<(String, &'a Entry)> {
    let origin = normalize_origin(target_url);
    db.all_entries(false)
        .into_iter()
        .filter(|(_, entry)| {
            entry_matches_target_url(&entry.url, target_url)
                && origin
                    .as_deref()
                    .is_none_or(|o| entry_origin_decision(entry, o) != Some(false))
        })
        .collect()
}

/// Session context for processing browser requests.
pub struct BrowserSession<'a> {
    /// Optional unlocked `Database`.
    pub db: Option<&'a Database>,
    /// Explicit opt-in to the legacy **plaintext** protocol for local integration
    /// tests only; production clients must use the encrypted channel.
    pub allow_plaintext_logins: bool,
    /// Ephemeral X25519 keypair created lazily on `change-public-keys`.
    server: Option<ServerKeys>,
    /// Client ephemeral public key registered by `change-public-keys`.
    client_pk: Option<crypto_box::PublicKey>,
    /// Persisted-ish association store for this process: `id -> idKey public bytes`.
    /// (KeePassXC stores these in the vault metadata; a proxy process is scoped to
    /// one unlock session, which keeps the attack surface local.)
    associations: HashMap<String, [u8; 32]>,
}

impl<'a> BrowserSession<'a> {
    /// Session over an optional database with plaintext logins refused.
    #[must_use]
    pub fn new(db: Option<&'a Database>) -> Self {
        Self {
            db,
            allow_plaintext_logins: false,
            server: None,
            client_pk: None,
            associations: HashMap::new(),
        }
    }
}

/// Increments a libsodium-style nonce in place (little-endian byte 0 first).
fn nonce_increment(nonce: &mut [u8; 24]) {
    for b in nonce.iter_mut() {
        let (sum, overflow) = b.overflowing_add(1);
        *b = sum;
        if !overflow {
            return;
        }
    }
}

/// Processes a `KeePassXC-Browser` JSON request against a [`BrowserSession`].
///
/// Implements the KeePassXC-Browser v7 protocol: `change-public-keys` exchanges
/// X25519 public keys, and every later action travels inside a NaCl box
/// (`base64(nonce || box(json))`, response nonce = client nonce + 1).
#[must_use]
pub fn handle_browser_message(req_val: &Value, session: &mut BrowserSession<'_>) -> Value {
    let action = req_val
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let nonce = req_val.get("nonce").and_then(Value::as_str).unwrap_or("");
    let open_db = session.db;

    let no_encrypted_channel = || {
        plaintext_error_reply(
            action,
            "encrypted channel not established (send change-public-keys first); credentials are never returned in plaintext",
            "15",
        )
    };

    // 1. Key exchange is the only plaintext action.
    if action == "change-public-keys" {
        return handle_key_exchange(req_val, session, nonce);
    }

    // 2. Encrypted channel: decrypt the boxed request, dispatch, box the answer.
    //    Key material is cloned out first so the dispatch can take `&mut session`.
    let msg_b64 = req_val.get("message").and_then(Value::as_str);
    let channel = match (session.client_pk.as_ref(), session.server.as_ref()) {
        (Some(pk), Some(sv)) => Some((pk.clone(), sv.secret.clone())),
        _ => None,
    };
    if let (Some((client_pk, server_secret)), Some(msg_b64)) = (channel, msg_b64) {
        let box_ = SalsaBox::new(&client_pk, &server_secret);
        return match decrypt_request(&box_, msg_b64) {
            Ok(inner) => {
                let mut response_inner = dispatch_encrypted(&inner, session);
                encrypt_response_boxed(action, &box_, nonce, &mut response_inner)
            }
            Err(e) => plaintext_error_reply(action, format!("decryption failed: {e}"), "1"),
        };
    }

    // 3. Legacy plaintext protocol — local integration tests only.
    if !session.allow_plaintext_logins {
        return no_encrypted_channel();
    }

    match action {
        "ping" => json!({
            "action": "ping",
            "version": env!("CARGO_PKG_VERSION"),
            "success": "true",
            "nonce": nonce,
        }),
        "get-databasehash" => match open_db {
            Some(db) => {
                let mut hasher = Sha256::new();
                hasher.update(db.root.uuid.as_bytes());
                hasher.update(db.meta.database_name.as_bytes());
                let hash_hex = hex::encode(hasher.finalize());
                json!({
                    "action": "get-databasehash",
                    "version": env!("CARGO_PKG_VERSION"),
                    "hash": hash_hex,
                    "nonce": nonce,
                    "success": "true",
                })
            }
            None => plaintext_error_reply("get-databasehash", "Database not opened", "1"),
        },
        // Plaintext association would fake a protected channel: refuse (the real
        // association flow runs inside the encrypted dispatch).
        "test-associate" | "associate" => no_encrypted_channel(),
        "generate-password" => {
            let opts = PasswordGeneratorOptions::default();
            match opts.generate() {
                Ok(pw) => json!({
                    "action": "generate-password",
                    "password": pw.as_str(),
                    "nonce": nonce,
                    "success": "true",
                }),
                Err(e) => plaintext_error_reply("generate-password", e.to_string(), "15"),
            }
        }
        "get-logins" => {
            if !session.allow_plaintext_logins {
                return no_encrypted_channel();
            }
            let Some(db) = open_db else {
                return plaintext_error_reply("get-logins", "Database not opened", "1");
            };
            let target_url = req_val.get("url").and_then(Value::as_str).unwrap_or("");
            let mut matches = Vec::new();
            for (group_path, entry) in db.all_entries(false) {
                if entry_matches_target_url(&entry.url, target_url) {
                    matches.push(BrowserLoginEntry {
                        uuid: entry.uuid.to_string(),
                        name: entry.title.clone(),
                        login: entry.username.clone(),
                        password: entry.password.as_str().to_string(),
                        group: group_path,
                    });
                }
            }
            json!({
                "action": "get-logins",
                "count": matches.len(),
                "entries": matches,
                "nonce": nonce,
                "success": "true",
            })
        }
        other => plaintext_error_reply(other, format!("Unsupported action: {other}"), "15"),
    }
}

use base64::Engine as _;

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn b64_decode(raw: &str) -> std::result::Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(raw.trim().as_bytes())
        .map_err(|e| format!("invalid base64: {e}"))
}

/// `change-public-keys`: registers the client X25519 key, lazily creates the server
/// keypair, and answers with the server public key (plaintext per protocol).
fn handle_key_exchange(req_val: &Value, session: &mut BrowserSession<'_>, nonce: &str) -> Value {
    let Some(client_key_b64) = req_val.get("publicKey").and_then(Value::as_str) else {
        return plaintext_error_reply("change-public-keys", "missing publicKey", "1");
    };
    let client_bytes = match b64_decode(client_key_b64) {
        Ok(b) => b,
        Err(e) => return plaintext_error_reply("change-public-keys", e, "1"),
    };
    let client_arr: [u8; 32] = match client_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => {
            return plaintext_error_reply("change-public-keys", "publicKey must be 32 bytes", "1");
        }
    };

    if client_arr == [0u8; 32] {
        return plaintext_error_reply("change-public-keys", "publicKey must not be all zeros", "1");
    }

    if session.server.is_none() {
        let raw_secret = match crate::crypto::random_array::<32>() {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(e) => {
                return plaintext_error_reply(
                    "change-public-keys",
                    format!("failed to generate server keypair: {e}"),
                    "4",
                );
            }
        };
        let secret = SecretKey::from(*raw_secret);
        let public = secret.public_key();
        session.server = Some(ServerKeys { secret, public });
    }
    session.client_pk = Some(crypto_box::PublicKey::from(client_arr));

    let Some(server) = session.server.as_ref() else {
        return plaintext_error_reply("change-public-keys", "server keypair unavailable", "4");
    };
    let server_pk = b64(server.public.as_bytes());
    // The reply carries the client nonce + 1, like every boxed reply. KeePassXC answers the same
    // way (BrowserAction::handleChangePublicKeys), and the official extension pairs the reply
    // with its request, and verifies the server key, on that incremented nonce only.
    let reply_nonce = match response_nonce_bytes(nonce) {
        Ok(bytes) => b64(&bytes),
        Err(e) => {
            return json!({
                "action": "change-public-keys",
                "error": e,
                "errorCode": "4",
                "nonce": nonce,
            });
        }
    };
    json!({
        "action": "change-public-keys",
        "version": env!("CARGO_PKG_VERSION"),
        "publicKey": server_pk,
        "nonce": reply_nonce,
        "success": "true",
    })
}

/// Opens `base64(nonce24 || box(json))` and parses the inner JSON.
fn decrypt_request(box_: &SalsaBox, msg_b64: &str) -> std::result::Result<Value, String> {
    use crypto_box::aead::Aead;
    let raw = b64_decode(msg_b64)?;
    if raw.len() < 25 {
        return Err("message shorter than a nonce".to_string());
    }
    let (nonce_bytes, ciphertext) = raw.split_at(24);
    let nonce = *crypto_box::Nonce::from_slice(nonce_bytes);
    let plaintext =
        Zeroizing::new(box_.decrypt(&nonce, ciphertext).map_err(|_| {
            "box authentication failed (wrong keys or tampered message)".to_string()
        })?);
    serde_json::from_slice(&plaintext).map_err(|e| format!("inner JSON parse error: {e}"))
}

/// Boxes `inner` with the given box and the incremented client nonce.
///
/// Fails closed with a protocol error JSON if randomness, serialization, or AEAD encryption fails.
fn encrypt_response_boxed(
    action: &str,
    box_: &SalsaBox,
    client_nonce: &str,
    inner: &mut Value,
) -> Value {
    match try_encrypt_response_boxed(action, box_, client_nonce, inner) {
        Ok(boxed) => boxed,
        Err(err) => plaintext_error_reply(action, err, "4"),
    }
}

/// Nonce of a reply to `client_nonce`: the client nonce + 1 (libsodium increment), as KeePassXC
/// and the official extension pair their messages. A client nonce that is not 24 bytes of base64
/// gets a random one.
fn response_nonce_bytes(client_nonce: &str) -> std::result::Result<[u8; 24], String> {
    let mut nonce_bytes = [0u8; 24];
    match b64_decode(client_nonce) {
        Ok(n) if n.len() == 24 => {
            nonce_bytes.copy_from_slice(&n);
            nonce_increment(&mut nonce_bytes);
        }
        _ => crate::crypto::random_bytes(&mut nonce_bytes)
            .map_err(|e| format!("failed to generate response nonce: {e}"))?,
    }
    Ok(nonce_bytes)
}

fn try_encrypt_response_boxed(
    action: &str,
    box_: &SalsaBox,
    client_nonce: &str,
    inner: &mut Value,
) -> std::result::Result<Value, String> {
    use crypto_box::aead::Aead;
    // The response nonce is echoed in the payload.
    let nonce_bytes = response_nonce_bytes(client_nonce)?;
    let resp_nonce_b64 = b64(&nonce_bytes);

    if let Some(obj) = inner.as_object_mut() {
        obj.insert("nonce".to_string(), Value::String(resp_nonce_b64.clone()));
    }
    let plaintext = Zeroizing::new(
        serde_json::to_vec(inner).map_err(|e| format!("response serialization failed: {e}"))?,
    );
    let nonce = *crypto_box::Nonce::from_slice(&nonce_bytes);
    let boxed = box_
        .encrypt(&nonce, plaintext.as_slice())
        .map_err(|_| "response encryption failed".to_string())?;
    let mut message = Vec::with_capacity(nonce_bytes.len() + boxed.len());
    message.extend_from_slice(&nonce_bytes);
    message.extend_from_slice(&boxed);

    Ok(json!({
        "action": action,
        "message": b64(&message),
        "nonce": resp_nonce_b64,
    }))
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn verify_association(session: &BrowserSession<'_>, id: &str, key_b64: &str) -> bool {
    let Some(stored) = session.associations.get(id) else {
        return false;
    };
    let Ok(decoded) = b64_decode(key_b64) else {
        return false;
    };
    let Ok(key_arr): std::result::Result<[u8; 32], _> = decoded.as_slice().try_into() else {
        return false;
    };
    constant_time_eq_32(stored, &key_arr)
}

fn request_has_valid_association(inner: &Value, session: &BrowserSession<'_>) -> bool {
    inner
        .get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| {
            keys.iter().any(|item| {
                let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                let key = item.get("key").and_then(Value::as_str).unwrap_or("");
                verify_association(session, id, key)
            })
        })
}

/// Encrypted-channel dispatch: the only place credentials ever leave the proxy,
/// always inside a box.
fn dispatch_encrypted(inner: &Value, session: &mut BrowserSession<'_>) -> Value {
    let action = inner
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let client_nonce = inner
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    // NOTE: `finish` returns the PLAIN inner payload — the caller (the routing in
    // `handle_browser_message`) performs the single boxing pass.
    let finish = |session: &BrowserSession<'_>,
                  action: &str,
                  _client_nonce: &str,
                  payload: Value|
     -> Value {
        if session.client_pk.is_none() || session.server.is_none() {
            return json!({ "action": action, "error": "channel not established" });
        }
        payload
    };

    match action.as_str() {
        "associate" => {
            let Some(key_b64) = inner.get("key").and_then(Value::as_str) else {
                return finish(
                    session,
                    &action,
                    &client_nonce,
                    json!({
                        "error": "associate request is missing the idKey", "errorCode": "1",
                    }),
                );
            };
            let key_bytes = match b64_decode(key_b64) {
                Ok(b) if b.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&b);
                    arr
                }
                _ => {
                    return finish(
                        session,
                        &action,
                        &client_nonce,
                        json!({
                            "error": "idKey must be 32 bytes", "errorCode": "1",
                        }),
                    );
                }
            };
            let id = uuid::Uuid::new_v4().to_string().replace('-', "");
            session.associations.insert(id.clone(), key_bytes);
            finish(
                session,
                &action,
                &client_nonce,
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "id": id,
                    "success": "true",
                }),
            )
        }
        "test-associate" => {
            let id = inner.get("id").and_then(Value::as_str).unwrap_or("");
            let key_ok = inner
                .get("key")
                .and_then(Value::as_str)
                .is_some_and(|k| verify_association(session, id, k));
            finish(
                session,
                &action,
                &client_nonce,
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "id": id,
                    "success": if key_ok { "true" } else { "false" },
                }),
            )
        }
        "get-databasehash" => match session.db {
            Some(db) => {
                let mut hasher = Sha256::new();
                hasher.update(db.root.uuid.as_bytes());
                hasher.update(db.meta.database_name.as_bytes());
                finish(
                    session,
                    &action,
                    &client_nonce,
                    json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "hash": hex::encode(hasher.finalize()),
                        "success": "true",
                    }),
                )
            }
            None => finish(
                session,
                &action,
                &client_nonce,
                json!({
                    "error": "Database not opened", "errorCode": "1",
                }),
            ),
        },
        "generate-password" => {
            let opts = crate::generator::PasswordGeneratorOptions::default();
            match opts.generate() {
                Ok(pw) => finish(
                    session,
                    &action,
                    &client_nonce,
                    json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "password": pw.as_str(),
                        "success": "true",
                    }),
                ),
                Err(e) => finish(
                    session,
                    &action,
                    &client_nonce,
                    json!({
                        "error": e.to_string(), "errorCode": "15",
                    }),
                ),
            }
        }
        "get-logins" => {
            if !request_has_valid_association(inner, session) {
                return finish(
                    session,
                    &action,
                    &client_nonce,
                    json!({
                        "error": "client is not associated (valid keys entry required for get-logins)",
                        "errorCode": "8",
                    }),
                );
            }
            let Some(db) = session.db else {
                return finish(
                    session,
                    &action,
                    &client_nonce,
                    json!({
                        "error": "Database not opened", "errorCode": "1",
                    }),
                );
            };
            let target_url = inner.get("url").and_then(Value::as_str).unwrap_or("");
            let mut matches = Vec::new();
            for (group_path, entry) in db.all_entries(false) {
                if entry_matches_target_url(&entry.url, target_url) {
                    matches.push(json!({
                        "uuid": entry.uuid.to_string(),
                        "name": entry.title,
                        "login": entry.username,
                        "password": entry.password.as_str(),
                        "group": group_path,
                    }));
                }
            }
            finish(
                session,
                &action,
                &client_nonce,
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "count": matches.len(),
                    "entries": matches,
                    "success": "true",
                }),
            )
        }
        "lock-database" => finish(
            session,
            &action,
            &client_nonce,
            json!({
                "error": "lock-database is not supported by this proxy session (the vault owner controls locking)",
                "errorCode": "15",
            }),
        ),
        other => finish(
            session,
            &action,
            &client_nonce,
            json!({
                "error": format!("Unsupported action: {other}"),
                "errorCode": "15",
            }),
        ),
    }
}

/// Curated zero-dependency list of common two-label ccTLD second-level domains and shared
/// multi-tenant hosting suffixes that must never wildcard-match arbitrary subdomains.
const SHARED_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.uk",
    "amazonaws.com",
    "appspot.com",
    "azurewebsites.net",
    "bitbucket.io",
    "blogspot.com",
    "cloudfront.net",
    "co.il",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.hk",
    "com.mx",
    "com.pl",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "ddns.net",
    "duckdns.org",
    "eu.org",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "glitch.me",
    "gov.uk",
    "herokuapp.com",
    "myshopify.com",
    "ne.jp",
    "net.au",
    "netlify.app",
    "ngrok-free.app",
    "ngrok.io",
    "no-ip.org",
    "onrender.com",
    "or.jp",
    "org.au",
    "org.uk",
    "pages.dev",
    "readthedocs.io",
    "repl.co",
    "sourceforge.io",
    "supabase.co",
    "surge.sh",
    "tumblr.com",
    "vercel.app",
    "web.app",
    "webflow.io",
    "wixsite.com",
    "wordpress.com",
    "workers.dev",
];

fn parse_url_scheme_and_host(url: &str) -> Option<(Option<String>, String)> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, rest) = if let Some((raw_scheme, after)) = trimmed.split_once("://") {
        let lower = raw_scheme.to_ascii_lowercase();
        if lower != "http" && lower != "https" {
            return None;
        }
        (Some(lower), after)
    } else {
        let authority_part = trimmed.split(['/', '?', '#']).next().unwrap_or("");
        // Reject explicit non-HTTP schemes such as `javascript:...`, `data:...`, `mailto:...`.
        if !authority_part.starts_with('[')
            && let Some((_, after_colon)) = authority_part.split_once(':')
            && (after_colon.is_empty() || !after_colon.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        (None, trimmed)
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let raw_host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        &host_port[..=end]
    } else {
        host_port.split(':').next().unwrap_or("")
    };

    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    Some((scheme, host))
}

fn is_subdomain_match_allowed(entry_host: &str) -> bool {
    if entry_host.starts_with('[') || entry_host.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    let label_count = entry_host.split('.').filter(|s| !s.is_empty()).count();
    if label_count < 2 {
        return false;
    }
    !SHARED_PUBLIC_SUFFIXES.contains(&entry_host)
}

/// Returns whether `host` is a registrable parent domain (not an IP, bare TLD, or shared suffix).
#[must_use]
pub fn is_registrable_parent_domain(host: &str) -> bool {
    is_subdomain_match_allowed(host)
}

/// Returns whether a vault entry's URL may supply credentials to `target_url`.
///
/// Rules:
/// - Only `http://`, `https://`, or schemeless host URLs are accepted.
/// - An `https://` entry only matches an explicit `https://` target (never `http://` or schemeless).
/// - Exact host matches are always allowed.
/// - Subdomain targets (`gist.github.com`) may match a parent entry (`github.com`) when the entry
///   host is a multi-label domain that is not an IP address, bare TLD, or listed in
///   `SHARED_PUBLIC_SUFFIXES`.
/// - A parent target (`example.com` or `com`) never receives credentials scoped to a more specific
///   subdomain entry (`admin.example.com`).
fn entry_matches_target_url(entry_url: &str, target_url: &str) -> bool {
    let Some((entry_scheme, entry_host)) = parse_url_scheme_and_host(entry_url) else {
        return false;
    };
    let Some((target_scheme, target_host)) = parse_url_scheme_and_host(target_url) else {
        return false;
    };

    if entry_scheme.as_deref() == Some("https") && target_scheme.as_deref() != Some("https") {
        return false;
    }

    if target_host == entry_host {
        return true;
    }

    is_subdomain_match_allowed(&entry_host) && target_host.ends_with(&format!(".{entry_host}"))
}

/// Generates a Chrome/Edge Native Messaging host manifest JSON pointing at `proxy_exe_path`.
#[must_use]
pub fn generate_chromium_native_manifest(proxy_exe_path: &str) -> String {
    let manifest = json!({
        "name": "org.keepassxc.keepassxc_browser",
        "description": "RustPass Native Messaging Host (KeePassXC-Browser compatible)",
        "path": proxy_exe_path,
        "type": "stdio",
        "allowed_origins": [
            "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/",
            "chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/"
        ]
    });
    serde_json::to_string_pretty(&manifest).expect("static manifest JSON serializes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;
    use std::io::Cursor;

    fn test_db() -> Database {
        let mut db = Database::new("BrowserVault");
        let mut e = Entry::new("GitHub");
        e.username = "octocat".to_string();
        e.password = "ghp_secret".into();
        e.url = "https://github.com/login".to_string();
        db.add_entry_at_path("Web/GitHub", e).expect("add");
        db
    }

    #[test]
    fn firefox_search_consent_is_scoped_to_one_vault_and_pairing() {
        let mut db = test_db();
        let key = [7; 32];
        save_association(&mut db, "one", "Firefox", &key, Some(FIREFOX));
        save_association(&mut db, "two", "Firefox", &key, Some(FIREFOX));
        save_vault_association(&mut db, "legacy", "Other", &key);
        let other = db.clone();
        assert!(!firefox_search_enabled(&db, "one", &key));
        for id in ["legacy", "missing", ""] {
            assert!(!set_firefox_search_enabled(&mut db, id, &key, true));
        }
        assert!(set_firefox_search_enabled(&mut db, "one", &key, true));
        assert!(!set_firefox_search_enabled(&mut db, "one", &key, true));
        assert!(firefox_search_enabled(&db, "one", &key));
        assert!(!firefox_search_enabled(&db, "two", &key));
        assert!(!firefox_search_enabled(&other, "one", &key));
        assert!(!firefox_search_enabled(&db, "one", &[8; 32]));
        assert!(verify_vault_association(&db, "legacy", &b64(&key)));
        assert!(set_firefox_search_enabled(&mut db, "one", &key, false));
        assert!(!firefox_search_enabled(&db, "one", &key));
    }

    #[test]
    fn firefox_search_consent_resets_on_replacement_and_rejects_stale_changes() {
        let mut db = test_db();
        let key = [7; 32];
        let replacement = [8; 32];
        save_association(&mut db, "one", "Firefox", &key, Some(FIREFOX));
        assert!(set_firefox_search_enabled(&mut db, "one", &key, true));
        save_vault_association(&mut db, "legacy", "Other", &key);
        assert!(firefox_search_enabled(&db, "one", &key));
        save_association(&mut db, "one", "Firefox", &replacement, Some(FIREFOX));
        assert!(!firefox_search_enabled(&db, "one", &replacement));
        assert!(!set_firefox_search_enabled(&mut db, "one", &key, true));
        assert!(!firefox_search_enabled(&db, "one", &replacement));
    }

    #[test]
    fn firefox_search_consent_rejects_invalid_data_and_preserves_unknown_settings() {
        let mut db = test_db();
        let key = [7; 32];
        let raw = json!({
            "one": {"endpoint": FIREFOX, "name": "Firefox", "key": b64(&key),
                    "search": "true", "future": {"value": 42}},
            "other": {"name": "Legacy", "key": b64(&key), "future": true}
        });
        let records = &mut db.meta.custom_data;
        records.insert(BROWSER_ASSOC_KEY.into(), raw.to_string());
        assert!(!firefox_search_enabled(&db, "one", &key));
        assert!(set_firefox_search_enabled(&mut db, "one", &key, true));
        let saved: Value = serde_json::from_str(&db.meta.custom_data[BROWSER_ASSOC_KEY]).unwrap();
        assert_eq!(saved["one"]["future"], raw["one"]["future"]);
        assert_eq!(saved["other"], raw["other"]);
        let records = &mut db.meta.custom_data;
        records.insert(BROWSER_ASSOC_KEY.into(), "{".into());
        assert!(!firefox_search_enabled(&db, "one", &key));
        assert!(!set_firefox_search_enabled(&mut db, "one", &key, true));
        assert_eq!(db.meta.custom_data[BROWSER_ASSOC_KEY], "{");
    }

    #[test]
    fn firefox_associations_are_endpoint_specific() {
        let mut db = test_db();
        let key = [7; 32];
        save_association(&mut db, "dedicated", "Firefox", &key, Some(FIREFOX));
        save_vault_association(&mut db, "legacy", "Browser", &key);
        for (id, firefox) in [("dedicated", true), ("legacy", false)] {
            assert_eq!(
                verify_association_for(&db, id, &b64(&key), Some(FIREFOX)),
                firefox
            );
            assert_eq!(verify_vault_association(&db, id, &b64(&key)), !firefox);
        }
        assert!(!verify_association_for(
            &db,
            "dedicated",
            &b64(&[8; 32]),
            Some(FIREFOX)
        ));
    }

    #[test]
    fn firefox_session_rekey_discards_previous_keys_even_on_failure() {
        let client = SecretKey::from([0x31; 32]);
        let mut channel = BrowserChannel::new();
        let req = json!({
            "action": "change-public-keys",
            "publicKey": b64(client.public_key().as_bytes())
        });
        let first = channel.handle_on_endpoint(&req, true, |_| unreachable!());
        assert_eq!(first["success"], "true");
        channel.associated = true;
        let next = channel.handle_on_endpoint(&req, true, |_| unreachable!());
        assert_eq!(next["success"], "true");
        assert_ne!(first["publicKey"], next["publicKey"]);
        assert!(!channel.associated);

        channel.associated = true;
        let invalid = json!({"action": "change-public-keys"});
        let reply = channel.handle_on_endpoint(&invalid, true, |_| unreachable!());
        assert!(reply.get("error").is_some());
        assert!(channel.server.is_none());
        assert!(channel.client_pk.is_none());
        assert!(!channel.associated);
    }

    #[test]
    fn firefox_dispatch_checks_the_envelope_and_verification() {
        use crypto_box::aead::Aead;
        let client = SecretKey::from([0x31; 32]);
        let mut channel = BrowserChannel::new();
        let hello = channel.handle_on_endpoint(
            &json!({"action":"change-public-keys","publicKey":b64(client.public_key().as_bytes())}),
            true,
            |_| unreachable!(),
        );
        assert_eq!(hello["success"], "true");
        let server = &channel.server.as_ref().unwrap().public;
        let cipher = SalsaBox::new(server, &client);
        for (outer, inner) in [
            ("get-database-entries", "get-database-entries"),
            ("associate", "associate"),
            ("get-database-entries", "get-database-entries"),
            ("get-databasehash", "get-databasehash"),
            ("test-associate", "test-associate"),
            ("associate", "get-logins"),
            ("get-logins", "get-logins"),
            ("test-associate", "associate"),
            ("get-totp", "get-totp"),
            ("get-database-entries", "get-database-entries"),
            ("set-login", "set-login"),
            ("lock-database", "lock-database"),
        ] {
            let nonce = crate::crypto::random_array::<24>().unwrap();
            let payload = serde_json::to_vec(&json!({"action":inner})).unwrap();
            let mut frame = nonce.to_vec();
            frame.extend(
                cipher
                    .encrypt(crypto_box::Nonce::from_slice(&nonce), payload.as_slice())
                    .unwrap(),
            );
            let request = json!({"action":outer,"nonce":b64(&nonce),"message":b64(&frame)});
            let verified = channel.associated;
            let mut dispatched = false;
            let reply = channel.handle_on_endpoint(&request, true, |_| {
                dispatched = true;
                json!({"success":"true"})
            });
            let allowed = outer == inner
                && (matches!(inner, "associate" | "get-databasehash" | "test-associate")
                    || (verified && matches!(inner, "get-database-entries" | "get-logins")));
            assert_eq!(dispatched, allowed);
            if allowed {
                assert_eq!(
                    decrypt_request(&cipher, reply["message"].as_str().unwrap()).unwrap()["success"],
                    "true"
                );
            } else {
                assert_eq!(reply["errorCode"], "15");
                assert!(reply.get("message").is_none());
            }
        }
    }

    fn decode_frame(req: &Value) -> Value {
        let mut wire = Vec::new();
        write_native_message(&mut wire, req).expect("write frame");
        let mut cursor = Cursor::new(wire);
        read_native_message(&mut cursor)
            .expect("read frame")
            .expect("frame present")
    }

    #[test]
    fn get_logins_refuses_without_an_established_channel() {
        let db = test_db();
        let decoded = decode_frame(&json!({
            "action": "get-logins",
            "url": "https://gist.github.com/octocat",
            "nonce": "n-123"
        }));
        let mut session = BrowserSession::new(Some(&db));
        let resp = handle_browser_message(&decoded, &mut session);
        assert!(resp.get("error").is_some(), "must refuse: {resp}");
        assert_eq!(resp["errorCode"], "15");
        assert!(resp.get("entries").is_none(), "no credentials may leave");
        // Same for association handshake.
        let resp = handle_browser_message(
            &json!({"action": "test-associate", "nonce": "n"}),
            &mut session,
        );
        assert!(resp.get("error").is_some());
    }

    /// A plaintext error reply never echoes the request's nonce: the official extension pairs an
    /// error with its request only when the error carries none, and a reply with the request's
    /// own nonce matches neither that rule nor the incremented nonce of a regular reply. Every
    /// refusal below is reached the way a client reaches it.
    #[test]
    fn plaintext_error_replies_carry_no_nonce() {
        use base64::Engine as _;
        use crypto_box::SecretKey;

        let no_nonce = |label: &str, resp: &Value| {
            assert!(
                resp["error"].as_str().is_some_and(|e| !e.is_empty()),
                "{label}: {resp}"
            );
            assert!(resp["errorCode"].as_str().is_some(), "{label}: {resp}");
            assert!(
                resp.get("nonce").is_none(),
                "{label} echoes the nonce: {resp}"
            );
            assert!(resp.get("message").is_none(), "{label} is boxed: {resp}");
        };
        let nonce = "cGVzdC1ub25jZS0wMTIzNDU2Nzg5";
        let boxed = |action: &str| json!({ "action": action, "nonce": nonce, "message": "AAAA" });

        // Live GUI channel: before the key exchange, then a message that does not open.
        let mut channel = BrowserChannel::new();
        no_nonce(
            "channel before the key exchange",
            &channel.handle_message(&boxed("get-logins"), |_| {
                unreachable!("nothing is dispatched")
            }),
        );
        channel.handle_message(
            &json!({
                "action": "change-public-keys",
                "publicKey": base64::engine::general_purpose::STANDARD
                    .encode(SecretKey::from([0x47u8; 32]).public_key().as_bytes()),
                "nonce": nonce,
            }),
            |_| unreachable!("the key exchange is never dispatched"),
        );
        no_nonce(
            "message that does not open",
            &channel.handle_message(&boxed("get-logins"), |_| {
                unreachable!("nothing is dispatched")
            }),
        );

        // Standalone handler: plaintext protocol refused, then allowed without a vault.
        let mut session = BrowserSession::new(None);
        no_nonce(
            "no channel",
            &handle_browser_message(&boxed("get-logins"), &mut session),
        );
        no_nonce(
            "plaintext associate",
            &handle_browser_message(
                &json!({ "action": "associate", "nonce": nonce, "key": "k" }),
                &mut session,
            ),
        );
        session.allow_plaintext_logins = true;
        for action in ["get-databasehash", "get-logins", "make-coffee"] {
            no_nonce(
                action,
                &handle_browser_message(&json!({ "action": action, "nonce": nonce }), &mut session),
            );
        }

        // Key exchange refusals.
        for req in [
            json!({ "action": "change-public-keys", "nonce": nonce }),
            json!({ "action": "change-public-keys", "nonce": nonce, "publicKey": "not base64!" }),
            json!({ "action": "change-public-keys", "nonce": nonce, "publicKey": b64(&[1u8; 31]) }),
            json!({ "action": "change-public-keys", "nonce": nonce, "publicKey": b64(&[0u8; 32]) }),
        ] {
            no_nonce("key exchange", &handle_browser_message(&req, &mut session));
        }
    }

    #[test]
    fn additional_urls_do_not_allow_browser_filling() {
        let mut db = test_db();
        db.resolve_entry_mut("Web/GitHub")
            .expect("entry")
            .add_additional_url("https://other.example");
        let mut session = BrowserSession::new(Some(&db));
        session.allow_plaintext_logins = true;
        let request =
            |url: &str| decode_frame(&json!({"action": "get-logins", "url": url, "nonce": "n"}));
        let main = handle_browser_message(&request("https://github.com"), &mut session);
        assert_eq!(main["count"], 1);
        let other = handle_browser_message(&request("https://other.example"), &mut session);
        assert!(!other.to_string().contains("ghp_secret"), "{other}");
    }

    #[test]
    fn native_messaging_frame_roundtrip_and_login_lookup_in_explicit_test_mode() {
        let db = test_db();
        let decoded = decode_frame(&json!({
            "action": "get-logins",
            "url": "https://gist.github.com/octocat",
            "nonce": "n-123"
        }));
        let mut session = BrowserSession::new(Some(&db));
        session.allow_plaintext_logins = true;
        let resp = handle_browser_message(&decoded, &mut session);
        assert_eq!(resp["count"], 1);
        assert_eq!(resp["entries"][0]["login"], "octocat");
    }

    /// Simulated KeePassXC-Browser client: key exchange -> associate ->
    /// test-associate (incl. wrong key) -> encrypted get-logins with credentials.
    #[test]
    fn encrypted_channel_full_client_roundtrip() {
        use base64::Engine as _;
        use crypto_box::SecretKey;

        let db = test_db();
        let mut session = BrowserSession::new(Some(&db));

        const NONCE24: [u8; 24] = *b"abcdefghijklmnopqrstuvwx";
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(NONCE24);
        // Shadow with a &'static str compatible binding for the helper calls below.
        let nonce_b64: &'static str = Box::leak(nonce_b64.into_boxed_str());
        let nonce24_b64 = nonce_b64;
        let client_sk = SecretKey::from([0x42u8; 32]);
        let client_pk = client_sk.public_key();
        let req = json!({
            "action": "change-public-keys",
            "publicKey": base64::engine::general_purpose::STANDARD.encode(client_pk.as_bytes()),
            "nonce": nonce24_b64,
        });
        let resp = handle_browser_message(&req, &mut session);
        assert_eq!(resp["success"], "true");
        let server_pk_b64 = resp["publicKey"].as_str().expect("server pk");
        let server_pk_bytes = base64::engine::general_purpose::STANDARD
            .decode(server_pk_b64)
            .expect("b64");
        let server_arr: [u8; 32] = server_pk_bytes.as_slice().try_into().expect("32-byte pk");
        let server_pk = crypto_box::PublicKey::from(server_arr);
        let client_box = SalsaBox::new(&server_pk, &client_sk);

        let send_boxed = |session: &mut BrowserSession<'_>,
                          action: &str,
                          extra: Value,
                          nonce_b64: &str|
         -> Value {
            use crypto_box::aead::Aead;
            let mut inner = json!({ "action": action, "nonce": nonce_b64 });
            if let (Some(obj), Some(ext_obj)) = (inner.as_object_mut(), extra.as_object()) {
                for (k, v) in ext_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            let mut nonce24 = [0u8; 24];
            nonce24.copy_from_slice(
                &base64::engine::general_purpose::STANDARD
                    .decode(nonce_b64)
                    .unwrap(),
            );
            let pt = serde_json::to_vec(&inner).unwrap();
            let boxed = client_box
                .encrypt(crypto_box::Nonce::from_slice(&nonce24), pt.as_slice())
                .unwrap();
            let mut message = nonce24.to_vec();
            message.extend_from_slice(&boxed);
            let req = json!({
                "action": action,
                "message": base64::engine::general_purpose::STANDARD.encode(&message),
                "nonce": nonce_b64,
            });
            let outer = handle_browser_message(&req, session);
            assert_eq!(outer["action"], action);
            let raw = base64::engine::general_purpose::STANDARD
                .decode(outer["message"].as_str().expect("message"))
                .unwrap();
            let (rn, ct) = raw.split_at(24);
            let mut expected = nonce24;
            nonce_increment(&mut expected);
            assert_eq!(rn, &expected, "response nonce must be client nonce + 1");
            let pt = client_box
                .decrypt(crypto_box::Nonce::from_slice(rn), ct)
                .expect("server box opens");
            serde_json::from_slice(&pt).expect("inner json")
        };

        // 2. Associate: registers the idKey, returns an id.
        let id_key = [0x77u8; 32];
        let assoc = send_boxed(
            &mut session,
            "associate",
            json!({ "key": base64::engine::general_purpose::STANDARD.encode(id_key) }),
            nonce24_b64,
        );
        assert_eq!(assoc["success"], "true");
        let id = assoc["id"].as_str().expect("association id").to_string();

        // 3. Test-associate: matching id+key succeeds.
        let test = send_boxed(
            &mut session,
            "test-associate",
            json!({
                "id": id.clone(),
                "key": base64::engine::general_purpose::STANDARD.encode(id_key),
            }),
            nonce24_b64,
        );
        assert_eq!(test["success"], "true");

        // Wrong key must NOT verify.
        let bad = send_boxed(
            &mut session,
            "test-associate",
            json!({
                "id": id.clone(),
                "key": base64::engine::general_purpose::STANDARD.encode([1u8; 32]),
            }),
            nonce24_b64,
        );
        assert_eq!(bad["success"], "false");

        // 4. Encrypted get-logins without association keys must be refused.
        let unassoc = send_boxed(
            &mut session,
            "get-logins",
            json!({ "url": "https://gist.github.com/octocat" }),
            nonce24_b64,
        );
        assert_eq!(unassoc["errorCode"], "8");
        assert!(unassoc.get("entries").is_none());
        assert!(!unassoc.to_string().contains("ghp_secret"));

        // Wrong association key must also be refused.
        let bad_assoc = send_boxed(
            &mut session,
            "get-logins",
            json!({
                "url": "https://gist.github.com/octocat",
                "keys": [{
                    "id": id.clone(),
                    "key": base64::engine::general_purpose::STANDARD.encode([2u8; 32]),
                }],
            }),
            nonce24_b64,
        );
        assert_eq!(bad_assoc["errorCode"], "8");
        assert!(bad_assoc.get("entries").is_none());
        assert!(!bad_assoc.to_string().contains("ghp_secret"));

        // 5. Encrypted get-logins with a valid association key returns the vault credential.
        let logins = send_boxed(
            &mut session,
            "get-logins",
            json!({
                "url": "https://gist.github.com/octocat",
                "keys": [{
                    "id": id,
                    "key": base64::engine::general_purpose::STANDARD.encode(id_key),
                }],
            }),
            nonce24_b64,
        );
        assert_eq!(logins["count"], 1);
        assert_eq!(logins["entries"][0]["login"], "octocat");
        assert_eq!(logins["entries"][0]["password"], "ghp_secret");
    }

    /// `get-totp` carries no `keys` on the wire (the official extension sends `action` and `uuid`
    /// only), so it must be refused until an association succeeded on the same connection, as
    /// KeePassXC's `m_associated` does, and again after a new key exchange. Nothing is dispatched
    /// before that, whichever outer action carries the request.
    #[test]
    fn channel_refuses_get_totp_until_associated_on_this_connection() {
        use base64::Engine as _;
        use crypto_box::SecretKey;
        use crypto_box::aead::Aead;
        use std::cell::Cell;

        let client_sk = SecretKey::from([0x43u8; 32]);
        let nonce24 = [0x11u8; 24];
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce24);

        // Key exchange on a fresh channel; returns the box the client shares with the server.
        let exchange = |channel: &mut BrowserChannel| -> SalsaBox {
            let resp = channel.handle_message(
                &json!({
                    "action": "change-public-keys",
                    "publicKey": base64::engine::general_purpose::STANDARD
                        .encode(client_sk.public_key().as_bytes()),
                    "nonce": nonce_b64,
                }),
                |_| unreachable!("the key exchange is never dispatched"),
            );
            assert_eq!(resp["success"], "true");
            let server_pk: [u8; 32] = base64::engine::general_purpose::STANDARD
                .decode(resp["publicKey"].as_str().expect("server public key"))
                .expect("base64")
                .as_slice()
                .try_into()
                .expect("32-byte public key");
            SalsaBox::new(&crypto_box::PublicKey::from(server_pk), &client_sk)
        };

        // Sends one boxed request whose outer and inner actions may differ, and records whether
        // the dispatcher was reached. It answers `test-associate` as `test_ok` says, `associate`
        // with success, and `get-totp` with a code.
        let dispatched = Cell::new(false);
        let send = |channel: &mut BrowserChannel,
                    client_box: &SalsaBox,
                    outer_action: &str,
                    inner_action: &str,
                    test_ok: bool|
         -> Value {
            dispatched.set(false);
            let inner = json!({ "action": inner_action, "nonce": nonce_b64, "uuid": "entry" });
            let boxed = client_box
                .encrypt(
                    crypto_box::Nonce::from_slice(&nonce24),
                    serde_json::to_vec(&inner).expect("json").as_slice(),
                )
                .expect("box");
            let mut message = nonce24.to_vec();
            message.extend_from_slice(&boxed);
            channel.handle_message(
                &json!({
                    "action": outer_action,
                    "message": base64::engine::general_purpose::STANDARD.encode(&message),
                    "nonce": nonce_b64,
                }),
                |req| {
                    dispatched.set(true);
                    match req["action"].as_str().expect("action") {
                        "test-associate" => {
                            json!({ "success": if test_ok { "true" } else { "false" } })
                        }
                        "associate" => json!({ "id": "assoc", "success": "true" }),
                        "get-totp" => json!({ "totp": "123456", "success": "true" }),
                        other => unreachable!("unexpected action {other}"),
                    }
                },
            )
        };

        // Opens a boxed reply: the response nonce is the client nonce + 1.
        let open = |client_box: &SalsaBox, outer: &Value| -> Value {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(outer["message"].as_str().expect("boxed reply"))
                .expect("base64");
            let (rn, ct) = raw.split_at(24);
            let mut expected = nonce24;
            nonce_increment(&mut expected);
            assert_eq!(rn, &expected);
            serde_json::from_slice(
                &client_box
                    .decrypt(crypto_box::Nonce::from_slice(rn), ct)
                    .expect("server box opens"),
            )
            .expect("json")
        };

        // A refusal is a plaintext error without nonce, and nothing reached the dispatcher.
        let assert_refused = |outer: &Value| {
            assert_eq!(outer["errorCode"], "8");
            assert_eq!(outer["error"], "client is not associated");
            assert!(outer.get("message").is_none(), "a refusal is never boxed");
            assert!(
                outer.get("nonce").is_none(),
                "an error reply carries no nonce"
            );
            assert!(outer.get("totp").is_none());
            assert!(!dispatched.get(), "nothing reaches the dispatcher");
        };

        // 1. Before any association: refused.
        let mut channel = BrowserChannel::new();
        let client_box = exchange(&mut channel);
        assert_refused(&send(
            &mut channel,
            &client_box,
            "get-totp",
            "get-totp",
            true,
        ));

        // 2. A failed test-associate does not open the gate.
        let failed = send(
            &mut channel,
            &client_box,
            "test-associate",
            "test-associate",
            false,
        );
        assert!(dispatched.get());
        assert_eq!(open(&client_box, &failed)["success"], "false");
        assert_refused(&send(
            &mut channel,
            &client_box,
            "get-totp",
            "get-totp",
            true,
        ));

        // 3. The gate reads the decrypted action: another outer action does not bypass it.
        assert_refused(&send(
            &mut channel,
            &client_box,
            "get-logins",
            "get-totp",
            true,
        ));

        // 4. A successful test-associate on this connection opens it.
        let passed = send(
            &mut channel,
            &client_box,
            "test-associate",
            "test-associate",
            true,
        );
        assert_eq!(open(&client_box, &passed)["success"], "true");
        let served = send(&mut channel, &client_box, "get-totp", "get-totp", true);
        assert!(dispatched.get());
        assert_eq!(open(&client_box, &served)["totp"], "123456");

        // 5. A new key exchange on the same connection starts a new session: closed again.
        let client_box = exchange(&mut channel);
        assert_refused(&send(
            &mut channel,
            &client_box,
            "get-totp",
            "get-totp",
            true,
        ));

        // 6. A successful associate opens it as well.
        let assoc = send(&mut channel, &client_box, "associate", "associate", true);
        assert_eq!(open(&client_box, &assoc)["success"], "true");
        let served = send(&mut channel, &client_box, "get-totp", "get-totp", true);
        assert_eq!(open(&client_box, &served)["totp"], "123456");

        // 7. The gate is per connection: a new channel starts closed.
        let mut fresh = BrowserChannel::new();
        let fresh_box = exchange(&mut fresh);
        assert_refused(&send(&mut fresh, &fresh_box, "get-totp", "get-totp", true));
    }

    /// Boxes one inner payload as the extension does and returns the outer request.
    fn boxed_request(
        client_box: &SalsaBox,
        nonce24: [u8; 24],
        action: &str,
        extra: Value,
    ) -> Value {
        use base64::Engine as _;
        use crypto_box::aead::Aead;
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce24);
        let mut inner = json!({ "action": action, "nonce": nonce_b64 });
        for (k, v) in extra.as_object().expect("json object") {
            inner[k.as_str()] = v.clone();
        }
        let encrypted = client_box
            .encrypt(
                crypto_box::Nonce::from_slice(&nonce24),
                serde_json::to_vec(&inner).expect("json").as_slice(),
            )
            .expect("box");
        let mut message = nonce24.to_vec();
        message.extend_from_slice(&encrypted);
        json!({
            "action": action,
            "message": base64::engine::general_purpose::STANDARD.encode(&message),
            "nonce": nonce_b64,
        })
    }

    /// The channel stamps every decrypted request with the association state of its connection,
    /// over whatever the client put there. `associate` and `test-associate` are dispatched with
    /// the state that precedes their reply.
    #[test]
    fn channel_stamps_the_association_state_of_the_connection() {
        use base64::Engine as _;
        use crypto_box::SecretKey;
        use std::cell::Cell;

        let client_sk = SecretKey::from([0x45u8; 32]);
        let nonce24 = [0x21u8; 24];
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce24);

        // Key exchange on a channel; returns the box the client shares with the server.
        let exchange = |channel: &mut BrowserChannel| -> SalsaBox {
            let resp = channel.handle_message(
                &json!({
                    "action": "change-public-keys",
                    "publicKey": base64::engine::general_purpose::STANDARD
                        .encode(client_sk.public_key().as_bytes()),
                    "nonce": nonce_b64,
                }),
                |_| unreachable!("the key exchange is never dispatched"),
            );
            assert_eq!(resp["success"], "true");
            let server_pk: [u8; 32] = base64::engine::general_purpose::STANDARD
                .decode(resp["publicKey"].as_str().expect("server public key"))
                .expect("base64")
                .as_slice()
                .try_into()
                .expect("32-byte public key");
            SalsaBox::new(&crypto_box::PublicKey::from(server_pk), &client_sk)
        };

        // Sends a boxed `action` that claims `claimed` under the channel key, answers it with
        // `reply`, and returns what the dispatcher read under that key.
        let seen = Cell::new(None);
        let send = |channel: &mut BrowserChannel,
                    client_box: &SalsaBox,
                    action: &str,
                    claimed: Value,
                    reply: Value|
         -> Value {
            let mut extra = json!({});
            extra[CHANNEL_ASSOCIATED_KEY] = claimed;
            let req = boxed_request(client_box, nonce24, action, extra);
            channel.handle_message(&req, |inner| {
                seen.set(inner.get(CHANNEL_ASSOCIATED_KEY).cloned());
                reply
            });
            seen.take().expect("the request reached the dispatcher")
        };

        // 1. A fresh connection is not associated, whatever the client claims.
        let mut channel = BrowserChannel::new();
        let client_box = exchange(&mut channel);
        assert_eq!(
            send(
                &mut channel,
                &client_box,
                "get-logins",
                json!(true),
                json!({})
            ),
            Value::Bool(false)
        );

        // 2. The gate opens on the reply: the associate request itself still reads false, and
        //    the next request reads true.
        assert_eq!(
            send(
                &mut channel,
                &client_box,
                "associate",
                json!(false),
                json!({ "id": "assoc", "success": "true" })
            ),
            Value::Bool(false)
        );
        assert_eq!(
            send(
                &mut channel,
                &client_box,
                "set-login",
                json!(false),
                json!({})
            ),
            Value::Bool(true)
        );

        // 3. A new key exchange closes the gate again.
        let client_box = exchange(&mut channel);
        assert_eq!(
            send(
                &mut channel,
                &client_box,
                "set-login",
                json!(true),
                json!({})
            ),
            Value::Bool(false)
        );

        // 4. A refused test-associate leaves it closed, and so does a failed associate.
        let _ = send(
            &mut channel,
            &client_box,
            "test-associate",
            json!(true),
            json!({ "success": "false" }),
        );
        assert_eq!(
            send(
                &mut channel,
                &client_box,
                "set-login",
                json!(true),
                json!({})
            ),
            Value::Bool(false)
        );
        let _ = send(
            &mut channel,
            &client_box,
            "associate",
            json!(true),
            json!({ "error": "Database not opened", "errorCode": "1" }),
        );
        assert_eq!(
            send(
                &mut channel,
                &client_box,
                "set-login",
                json!(true),
                json!({})
            ),
            Value::Bool(false)
        );

        // 5. A successful test-associate opens it.
        let _ = send(
            &mut channel,
            &client_box,
            "test-associate",
            json!(false),
            json!({ "success": "true" }),
        );
        assert_eq!(
            send(
                &mut channel,
                &client_box,
                "set-login",
                json!(false),
                json!({})
            ),
            Value::Bool(true)
        );
    }

    /// A `set-login` without `keys`, as the official extension sends it, is accepted through the
    /// connection flag alone, and only for an `id` the vault stores.
    #[test]
    fn keyless_set_login_needs_the_connection_flag_and_a_known_association() {
        let mut db = test_db();
        save_vault_association(&mut db, "assoc-1", "Browser", &[0x57u8; 32]);

        let request = |id: Value, flag: Value| {
            let mut inner = json!({
                "action": "set-login",
                "id": id,
                "login": "user",
                "password": "secret",
                "url": "https://github.com/",
            });
            if !flag.is_null() {
                inner[CHANNEL_ASSOCIATED_KEY] = flag;
            }
            inner
        };

        // The key-based check that serves get-logins sees nothing in that request.
        assert!(!request_has_valid_vault_association(
            &request(json!("assoc-1"), json!(true)),
            &db
        ));

        // Associated connection and a known id.
        assert!(request_from_associated_connection(
            &request(json!("assoc-1"), json!(true)),
            &db
        ));

        // No flag, a false flag, an unknown, a missing or a non-string id.
        for inner in [
            request(json!("assoc-1"), Value::Null),
            request(json!("assoc-1"), json!(false)),
            request(json!("assoc-2"), json!(true)),
            request(Value::Null, json!(true)),
            request(json!(42), json!(true)),
        ] {
            assert!(!request_from_associated_connection(&inner, &db), "{inner}");
        }

        // The flag alone grants nothing on a vault that does not store that id.
        let other = test_db();
        assert!(!request_from_associated_connection(
            &request(json!("assoc-1"), json!(true)),
            &other
        ));
    }

    #[test]
    fn change_public_keys_rejects_all_zero_client_key() {
        let db = test_db();
        let mut session = BrowserSession::new(Some(&db));
        let req = json!({
            "action": "change-public-keys",
            "publicKey": b64(&[0u8; 32]),
            "nonce": "n-zero",
        });
        let resp = handle_browser_message(&req, &mut session);
        assert!(resp.get("error").is_some(), "must reject all-zero key");
        assert!(session.client_pk.is_none());
    }

    /// The key exchange reply carries the client nonce + 1. The official extension pairs that
    /// reply with its request, and verifies the server key, on the incremented nonce only
    /// (`getMessage` and `verifyKeyResponse` in its `client.js`), and KeePassXC answers with it
    /// (`BrowserAction::handleChangePublicKeys`).
    #[test]
    fn key_exchange_reply_carries_the_incremented_client_nonce() {
        // Client nonce and expected reply nonce, written out rather than computed; the increment
        // hits the first byte first (libsodium), as in the extension's `incrementedNonce`.
        let cases: [([u8; 24], [u8; 24]); 2] = [
            (*b"key-exchange-nonce-01234", *b"ley-exchange-nonce-01234"),
            (
                [
                    0xFF, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                [
                    0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
        ];
        for (client_nonce, reply_nonce) in cases {
            let request = json!({
                "action": "change-public-keys",
                "publicKey": b64(&[0x46u8; 32]),
                "nonce": b64(&client_nonce),
            });
            let expected = b64(&reply_nonce);

            // Standalone protocol handler, then live GUI channel.
            let db = test_db();
            let mut session = BrowserSession::new(Some(&db));
            let reply = handle_browser_message(&request, &mut session);
            assert_eq!(reply["success"], "true");
            assert_eq!(
                reply["nonce"], expected,
                "the reply nonce is the client nonce + 1"
            );

            let mut channel = BrowserChannel::new();
            let reply = channel.handle_message(&request, |_| {
                unreachable!("the key exchange is never dispatched")
            });
            assert_eq!(reply["success"], "true");
            assert_eq!(
                reply["nonce"], expected,
                "the reply nonce is the client nonce + 1"
            );
        }

        // A client nonce that cannot be read gets a random 24-byte reply nonce.
        for nonce in ["not base64!", &b64(&[0x12u8; 16]), ""] {
            let request = json!({
                "action": "change-public-keys",
                "publicKey": b64(&[0x46u8; 32]),
                "nonce": nonce,
            });
            let mut session = BrowserSession::new(None);
            let reply = handle_browser_message(&request, &mut session);
            assert_eq!(reply["success"], "true", "{reply}");
            let raw = b64_decode(reply["nonce"].as_str().expect("reply nonce")).expect("base64");
            assert_eq!(raw.len(), 24, "{reply}");
            assert_ne!(reply["nonce"], nonce);
        }
    }

    #[test]
    fn host_matching_blocks_parent_downgrade_tlds_and_public_suffixes() {
        // Legitimate exact and subdomain matches.
        assert!(entry_matches_target_url(
            "https://github.com/login",
            "https://github.com"
        ));
        assert!(entry_matches_target_url(
            "https://github.com/login",
            "https://gist.github.com/octocat"
        ));
        assert!(entry_matches_target_url(
            "https://myorg.github.io",
            "https://myorg.github.io/app"
        ));
        assert!(entry_matches_target_url(
            "http://192.168.1.1",
            "http://192.168.1.1/admin"
        ));
        assert!(entry_matches_target_url(
            "https://[::1]:8443/login",
            "https://[::1]:8443/"
        ));

        // Parent domain or bare TLD target must NEVER receive subdomain credentials.
        assert!(!entry_matches_target_url(
            "https://admin.example.com/login",
            "https://example.com"
        ));
        assert!(!entry_matches_target_url(
            "https://github.com/login",
            "https://com"
        ));

        // HTTPS entry must never downgrade onto an HTTP or schemeless target.
        assert!(!entry_matches_target_url(
            "https://github.com/login",
            "http://github.com/login"
        ));
        assert!(!entry_matches_target_url(
            "https://github.com/login",
            "github.com/login"
        ));

        // Non-HTTP(S) schemes must be rejected.
        assert!(!entry_matches_target_url(
            "https://github.com/login",
            "javascript://github.com/%0aalert(1)"
        ));

        // Shared public suffixes and IPs must not wildcard-match subdomains.
        for suffix in [
            "github.io",
            "gitlab.io",
            "blogspot.com",
            "web.app",
            "firebaseapp.com",
            "co.uk",
        ] {
            assert!(
                !entry_matches_target_url(
                    &format!("https://{suffix}"),
                    &format!("https://victim.{suffix}")
                ),
                "shared suffix {suffix} must not wildcard-match subdomains"
            );
        }
        assert!(!entry_matches_target_url(
            "http://192.168.1.1",
            "http://evil.192.168.1.1"
        ));
    }

    #[test]
    fn firefox_grants_are_sorted_key_bound_and_survive_kdbx_roundtrip() {
        let mut db = Database::new("Fixture");
        let key = [3; 32];
        save_association(&mut db, "ff", "Firefox", &key, Some(FIREFOX));
        save_vault_association(&mut db, "legacy", "Legacy", &key);
        let origin_a = "https://a.example:8443";
        let origin_b = "https://b.example";
        let ua = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let ub = "b".repeat(32);

        assert!(set_firefox_grant(&mut db, "ff", &key, origin_b, &ub, true));
        assert!(set_firefox_grant(&mut db, "ff", &key, origin_a, ua, true));
        assert!(!set_firefox_grant(&mut db, "ff", &key, origin_a, ua, true));
        assert_eq!(
            firefox_grants(&db, "ff", &key),
            vec![
                (origin_a.to_owned(), ua.to_owned()),
                (origin_b.to_owned(), ub.clone())
            ]
        );
        assert!(!set_firefox_grant(
            &mut db, "legacy", &key, origin_a, ua, true
        ));
        assert!(firefox_grants(&db, "legacy", &key).is_empty());
        assert!(firefox_grants(&db, "ff", &[9; 32]).is_empty());
        assert!(!set_firefox_grant(
            &mut db, "ff", &[9; 32], origin_a, ua, false
        ));
        assert!(!set_firefox_grant(
            &mut db,
            "ff",
            &key,
            "http://a.example",
            ua,
            true
        ));

        let credentials = crate::crypto::kdf::MasterCredentials::with_password("synthetic-master");
        let bytes = db.to_kdbx_bytes(&credentials).unwrap();
        let mut reopened = Database::from_kdbx_bytes(&bytes, &credentials).unwrap();
        assert_eq!(firefox_grants(&reopened, "ff", &key).len(), 2);
        assert!(!firefox_search_enabled(&reopened, "ff", &key));
        assert!(set_firefox_search_enabled(&mut reopened, "ff", &key, true));
        assert!(firefox_search_enabled(&reopened, "ff", &key));
        assert!(set_firefox_grant(
            &mut reopened,
            "ff",
            &key,
            origin_a,
            ua,
            false
        ));
        assert_eq!(firefox_grants(&reopened, "ff", &key).len(), 1);
        assert!(set_firefox_grant(
            &mut reopened,
            "ff",
            &key,
            origin_b,
            &ub,
            false
        ));
        assert!(firefox_grants(&reopened, "ff", &key).is_empty());
        let raw = reopened.meta.custom_data.get(BROWSER_ASSOC_KEY).unwrap();
        assert!(!raw.contains("\"grants\""));
        assert!(raw.contains("created_at"));
    }
}
