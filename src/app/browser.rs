//! Live KeePassXC-Browser IPC server hosted inside the `rustpass` desktop GUI, with explicit
//! user authorization popups for extension association, credential access, and login saving.

mod firefox;
use super::RustPassApp;
use crate::i18n::{fill, texts};
use crate::model::{Entry, ProtectedString};
use crate::passkey::webauthn::{
    MatchedPasskey, apply_passkey_to_entry, extract_credential_ids, find_matching_passkeys,
    get_passkey_assertion, register_passkey, validate_origin_and_rpid,
};
use crate::proxy::ipc::{IpcBindError, IpcEndpoint, IpcServer, read_ipc_json, write_ipc_json};
use crate::proxy::{
    BrowserChannel, database_hash, decode_association_key, entry_origin_decision,
    find_matching_browser_entries, normalize_origin, remember_entry_origin,
    request_from_associated_connection, request_has_valid_vault_association,
};
use crate::proxy::{FIREFOX, save_association, verify_association_for};
use crate::totp::TotpConfig;
use crate::ui::vectors::{Icon, draw_icon};
use crate::ui::widgets::{form_dialog, modal_dialog, primary_button, secondary_button};
use eframe::egui::{self, Align, Layout, RichText};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::mpsc;
use uuid::Uuid;

/// Runtime status of the local browser IPC server (shown in Preferences).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum BrowserServerStatus {
    #[default]
    Disabled,
    Listening(String),
    AlreadyInUse,
    Error(String),
}

struct IncomingBrowserRequest {
    firefox: Option<Arc<firefox::Peer>>,
    inner: Value,
    reply_tx: mpsc::SyncSender<Value>,
}

struct LoginCandidate {
    uuid: Uuid,
    title: String,
    username: String,
    group: String,
}

enum ActiveBrowserPrompt {
    FirefoxFill {
        peer: Arc<firefox::Peer>,
        request: Value,
        shown: Option<Box<firefox::Selection>>,
        window: firefox::ApprovalWindow,
        reply_tx: mpsc::SyncSender<Value>,
    },
    Associate {
        firefox: Option<Arc<firefox::Peer>>,
        window: firefox::ApprovalWindow,
        id_key: [u8; 32],
        name_buf: String,
        reply_tx: mpsc::SyncSender<Value>,
    },
    ApproveLogins {
        origin: String,
        candidates: Vec<LoginCandidate>,
        reply_tx: mpsc::SyncSender<Value>,
    },
    SaveLogin {
        url: String,
        login: String,
        password: ProtectedString,
        update_uuid: Option<Uuid>,
        reply_tx: mpsc::SyncSender<Value>,
    },
    PasskeyRegister {
        origin: String,
        rp_id: String,
        username: String,
        public_key: Value,
        reply_tx: mpsc::SyncSender<Value>,
    },
    PasskeyGet {
        origin: String,
        rp_id: String,
        public_key: Value,
        candidates: Vec<MatchedPasskey>,
        selected: usize,
        reply_tx: mpsc::SyncSender<Value>,
    },
}

/// Owns the background IPC listener and the queue of user-approval prompts.
#[derive(Default)]
pub(super) struct BrowserServerState {
    firefox: firefox::Listener,
    server: Option<IpcServer>,
    rx: Option<mpsc::Receiver<IncomingBrowserRequest>>,
    pub(super) status: BrowserServerStatus,
    attempted_start: bool,
    prompts: VecDeque<ActiveBrowserPrompt>,
    firefox_autosave_pending: bool,
}

impl BrowserServerState {
    /// Starts or stops the IPC server to match `enabled`. Never binds the global endpoint in
    /// `in_memory` test instances.
    pub(super) fn sync(&mut self, enabled: bool, in_memory: bool, ctx: &egui::Context) {
        if in_memory {
            return;
        }
        if !enabled {
            self.stop();
            self.attempted_start = false;
            return;
        }
        self.ensure_listeners(
            ctx,
            std::time::Instant::now(),
            IpcEndpoint::default_for_current_user,
            IpcEndpoint::firefox,
        );
    }

    fn ensure_listeners(
        &mut self,
        ctx: &egui::Context,
        now: std::time::Instant,
        legacy: impl FnOnce() -> IpcEndpoint,
        firefox: impl FnOnce() -> std::io::Result<IpcEndpoint>,
    ) {
        if self.server.is_none() && !self.attempted_start {
            self.attempted_start = true;
            self.start_on_endpoint(legacy(), ctx.clone());
        }
        // Never restart the legacy listener when retrying the independent Firefox endpoint.
        self.firefox.ensure_started(ctx, now, firefox);
    }

    /// Starts the IPC server on `endpoint` (public within `app` for isolated integration tests).
    pub(super) fn start_on_endpoint(&mut self, endpoint: IpcEndpoint, ctx: egui::Context) {
        self.stop();
        let (tx, rx) = mpsc::channel::<IncomingBrowserRequest>();
        let addr = endpoint.address.clone();
        match IpcServer::start(endpoint, move |mut stream| {
            let mut channel = BrowserChannel::new();
            while let Ok(Some(req)) = read_ipc_json(&mut stream) {
                let resp = channel.handle_message(&req, |inner| {
                    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                    if tx
                        .send(IncomingBrowserRequest {
                            inner: inner.clone(),
                            firefox: None,
                            reply_tx,
                        })
                        .is_err()
                    {
                        return json!({
                            "error": "RustPass browser server stopped",
                            "errorCode": "1",
                        });
                    }
                    ctx.request_repaint();
                    reply_rx.recv().unwrap_or_else(|_| {
                        json!({
                            "error": "RustPass cancelled the request",
                            "errorCode": "7",
                        })
                    })
                });
                if write_ipc_json(&mut stream, &resp).is_err() {
                    break;
                }
            }
        }) {
            Ok(server) => {
                self.server = Some(server);
                self.rx = Some(rx);
                self.status = BrowserServerStatus::Listening(addr);
            }
            Err(IpcBindError::AlreadyInUse) => {
                self.status = BrowserServerStatus::AlreadyInUse;
            }
            Err(IpcBindError::Os(msg)) => {
                self.status = BrowserServerStatus::Error(msg);
            }
        }
    }

    pub(super) fn stop(&mut self) {
        self.firefox = firefox::Listener::default();
        self.server = None;
        self.rx = None;
        self.status = BrowserServerStatus::Disabled;
        while let Some(prompt) = self.prompts.pop_front() {
            reply_rejected(prompt);
        }
    }

    pub(super) fn invalidate_after_revocation(&mut self) {
        // Legacy channels can authorize keyless requests. Drop their shared receiver
        // and pending prompts, then let sync start fresh listeners on the next frame.
        self.stop();
        self.attempted_start = false;
    }

    pub(super) fn has_prompt(&self) -> bool {
        !self.prompts.is_empty()
    }
}

fn reply_rejected(prompt: ActiveBrowserPrompt) {
    let reply_tx = match prompt {
        ActiveBrowserPrompt::FirefoxFill { reply_tx, .. }
        | ActiveBrowserPrompt::Associate { reply_tx, .. }
        | ActiveBrowserPrompt::ApproveLogins { reply_tx, .. }
        | ActiveBrowserPrompt::SaveLogin { reply_tx, .. }
        | ActiveBrowserPrompt::PasskeyRegister { reply_tx, .. }
        | ActiveBrowserPrompt::PasskeyGet { reply_tx, .. } => reply_tx,
    };
    let _ = reply_tx.send(json!({
        "error": "User rejected the request",
        "errorCode": "7",
    }));
}

impl RustPassApp {
    /// Syncs the browser IPC server lifecycle and processes incoming decrypted browser requests.
    pub(super) fn poll_browser_requests(&mut self, ctx: &egui::Context) {
        self.browser.sync(
            self.settings.browser_integration_enabled,
            self.settings.in_memory,
            ctx,
        );

        let mut incoming = Vec::new();
        if let Some(ref rx) = self.browser.rx {
            while let Ok(req) = rx.try_recv() {
                incoming.push(req);
            }
        }
        self.sync_firefox_scope();
        self.browser.firefox.drain(&mut incoming);
        for req in incoming {
            self.handle_decrypted_browser_request(req, ctx);
        }
        self.flush_firefox_autosave();
    }

    fn flush_firefox_autosave(&mut self) {
        if !self.browser.firefox_autosave_pending || self.bg_op.is_some() {
            return;
        }
        self.browser.firefox_autosave_pending = false;
        if !self.settings.auto_save_on_change {
            return;
        }
        // Never trigger a Save As dialog here: only save an already-pathed dirty vault.
        let ready = self
            .active_session()
            .is_some_and(|s| s.dirty && s.path.is_some() && !s.saving && s.db.is_some());
        if ready {
            self.save_active_vault(false);
        }
    }

    pub(super) fn sync_firefox_scope(&mut self) {
        self.browser
            .firefox
            .sync(self.sessions.get(self.active_tab));
        self.browser.prompts.retain(|p| match p {
            ActiveBrowserPrompt::Associate {
                firefox: Some(peer),
                ..
            }
            | ActiveBrowserPrompt::FirefoxFill { peer, .. } => peer.live(),
            _ => true,
        });
    }

    fn handle_decrypted_browser_request(
        &mut self,
        req: IncomingBrowserRequest,
        ctx: &egui::Context,
    ) {
        let action = req
            .inner
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("unknown");

        let endpoint = req.firefox.as_ref().map(|_| FIREFOX);
        match action {
            "get-database-entries" if req.firefox.is_some() => {
                let db = self.active_session().and_then(|s| s.db.as_ref());
                let response = match (&req.firefox, db) {
                    (Some(peer), Some(db)) => peer.list(db, &req.inner),
                    _ => json!({"error":"Database not opened","errorCode":"1"}),
                };
                let _ = req.reply_tx.send(response);
            }
            "get-databasehash" => {
                let resp = match self.active_session().and_then(|s| s.db.as_ref()) {
                    Some(db) => json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "hash": database_hash(db),
                        "success": "true",
                    }),
                    None => {
                        if req.inner.get("triggerUnlock").and_then(Value::as_bool) == Some(true) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                                egui::UserAttentionType::Informational,
                            ));
                        }
                        json!({
                            "error": "Database not opened",
                            "errorCode": "1",
                        })
                    }
                };
                let _ = req.reply_tx.send(resp);
            }
            "test-associate" => {
                let id = req.inner.get("id").and_then(Value::as_str).unwrap_or("");
                let key = req.inner.get("key").and_then(Value::as_str).unwrap_or("");
                let mut autosave_after = false;
                let resp = match self.active_session().and_then(|s| s.db.as_ref()) {
                    Some(db) => {
                        let ok = match &req.firefox {
                            Some(peer) => peer.verify(db, id, key),
                            None => verify_association_for(db, id, key, None),
                        };
                        if ok {
                            // The Firefox extension verifies the new association right after
                            // `associate`. Save only after that verification succeeded, so the
                            // save worker cannot take the database away between the two calls.
                            autosave_after = endpoint.is_some()
                                && self.settings.auto_save_on_change
                                && self
                                    .active_session()
                                    .is_some_and(|s| s.dirty && s.path.is_some() && !s.saving);
                        }
                        json!({
                            "version": env!("CARGO_PKG_VERSION"),
                            "id": id,
                            "hash": database_hash(db),
                            "success": if ok { "true" } else { "false" },
                        })
                    }
                    None => json!({
                        "error": "Database not opened",
                        "errorCode": "1",
                    }),
                };
                let _ = req.reply_tx.send(resp);
                if autosave_after {
                    self.save_active_vault(false);
                }
            }
            "generate-password" => {
                let resp = match self.settings.password_generator.generate() {
                    Ok(pw) => json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "password": pw.as_str(),
                        "success": "true",
                    }),
                    Err(e) => json!({
                        "error": e.to_string(),
                        "errorCode": "15",
                    }),
                };
                let _ = req.reply_tx.send(resp);
            }
            "associate" => {
                if self.active_session().and_then(|s| s.db.as_ref()).is_none() {
                    let _ = req.reply_tx.send(json!({
                        "error": "Database not opened",
                        "errorCode": "1",
                    }));
                    return;
                }
                let Some(key_b64) = req.inner.get("key").and_then(Value::as_str) else {
                    let _ = req.reply_tx.send(json!({
                        "error": "associate request is missing idKey",
                        "errorCode": "1",
                    }));
                    return;
                };
                match decode_association_key(key_b64) {
                    Ok(id_key) => {
                        self.browser
                            .prompts
                            .push_back(ActiveBrowserPrompt::Associate {
                                id_key,
                                name_buf: if endpoint.is_some() {
                                    "RustPass Firefox"
                                } else {
                                    "Browser"
                                }
                                .to_string(),
                                firefox: req.firefox,
                                window: Default::default(),
                                reply_tx: req.reply_tx,
                            });
                        ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                            egui::UserAttentionType::Informational,
                        ));
                    }
                    Err(e) => {
                        let _ = req.reply_tx.send(json!({
                            "error": e,
                            "errorCode": "1",
                        }));
                    }
                }
            }
            "get-logins" if req.firefox.is_some() => {
                let Some(peer) = req.firefox else {
                    return;
                };
                let db = self.active_session().and_then(|s| s.db.as_ref());
                // A request carrying `entry` is a site-scoped remembered fill. It
                // never prompts and never falls through to a metadata listing:
                // an absent, revoked or mismatched grant is refused with 7 and
                // the verified channel stays open.
                if req.inner.get("entry").is_some() {
                    let response = match db {
                        None => json!({"error":"Database not opened","errorCode":"1"}),
                        Some(db) => match peer.select_remembered(db, &req.inner) {
                            Some(selection) => selection.reply(db),
                            None => json!({"error":"Approval required","errorCode":"7"}),
                        },
                    };
                    let _ = req.reply_tx.send(response);
                    return;
                }
                // A site lookup returns metadata only. UUID selectors still require approval.
                if req.inner["url"].is_string() && req.inner["url"] == req.inner["submitUrl"] {
                    let response = match db {
                        Some(db) => peer.list(db, &req.inner),
                        None => json!({"error":"Database not opened","errorCode":"1"}),
                    };
                    let _ = req.reply_tx.send(response);
                    return;
                }
                if db.and_then(|db| peer.select(db, &req.inner)).is_none() {
                    let code = if db.is_none() { "1" } else { "15" };
                    let error = json!({"error":"Fill unavailable","errorCode":code});
                    let _ = req.reply_tx.send(error);
                    return;
                }
                self.browser
                    .prompts
                    .push_back(ActiveBrowserPrompt::FirefoxFill {
                        peer,
                        request: req.inner,
                        shown: None,
                        window: Default::default(),
                        reply_tx: req.reply_tx,
                    });
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
            "get-logins" => {
                let Some(db) = self.active_session().and_then(|s| s.db.as_ref()) else {
                    let _ = req.reply_tx.send(json!({
                        "error": "Database not opened",
                        "errorCode": "1",
                    }));
                    return;
                };
                if !request_has_valid_vault_association(&req.inner, db) {
                    let _ = req.reply_tx.send(json!({
                        "error": "client is not associated",
                        "errorCode": "8",
                    }));
                    return;
                }
                let target_url = req.inner.get("url").and_then(Value::as_str).unwrap_or("");
                let Some(origin) = normalize_origin(target_url) else {
                    let _ = req.reply_tx.send(json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "count": 0,
                        "entries": [],
                        "hash": database_hash(db),
                        "success": "true",
                    }));
                    return;
                };
                let matches = find_matching_browser_entries(db, target_url);
                if matches.is_empty() {
                    let _ = req.reply_tx.send(json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "count": 0,
                        "entries": [],
                        "hash": database_hash(db),
                        "success": "true",
                    }));
                    return;
                }
                let all_remembered = matches
                    .iter()
                    .all(|(_, e)| entry_origin_decision(e, &origin) == Some(true));
                if all_remembered {
                    let entries: Vec<Value> = matches
                        .iter()
                        .map(|(group, e)| {
                            json!({
                                "uuid": e.uuid.to_string(),
                                "name": e.title,
                                "login": e.username,
                                "password": e.password.as_str(),
                                "group": group,
                            })
                        })
                        .collect();
                    let _ = req.reply_tx.send(json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "count": entries.len(),
                        "entries": entries,
                        "hash": database_hash(db),
                        "success": "true",
                    }));
                    return;
                }
                let candidates = matches
                    .into_iter()
                    .map(|(group, e)| LoginCandidate {
                        uuid: e.uuid,
                        title: e.title.clone(),
                        username: e.username.clone(),
                        group,
                    })
                    .collect();
                self.browser
                    .prompts
                    .push_back(ActiveBrowserPrompt::ApproveLogins {
                        origin,
                        candidates,
                        reply_tx: req.reply_tx,
                    });
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
            "get-totp" => {
                let Some(db) = self.active_session().and_then(|s| s.db.as_ref()) else {
                    let _ = req.reply_tx.send(json!({
                        "error": "Database not opened",
                        "errorCode": "1",
                    }));
                    return;
                };
                let uuid_str = req.inner.get("uuid").and_then(Value::as_str).unwrap_or("");
                let resp = Uuid::parse_str(uuid_str)
                    .ok()
                    .and_then(|id| db.root.find_entry_by_uuid(id))
                    .map(|entry| {
                        match TotpConfig::from_entry(entry).and_then(|c| c.current_code()) {
                            Ok(code) => json!({
                                "version": env!("CARGO_PKG_VERSION"),
                                "totp": code,
                                "success": "true",
                            }),
                            Err(e) => json!({
                                "error": e.to_string(),
                                "errorCode": "15",
                            }),
                        }
                    })
                    .unwrap_or_else(|| {
                        json!({
                            "error": "Entry not found",
                            "errorCode": "15",
                        })
                    });
                let _ = req.reply_tx.send(resp);
            }
            "set-login" => {
                let Some(db) = self.active_session().and_then(|s| s.db.as_ref()) else {
                    let _ = req.reply_tx.send(json!({
                        "error": "Database not opened",
                        "errorCode": "1",
                    }));
                    return;
                };
                // The official extension sends `set-login` with `id` and no `keys`: accept it from an
                // associated connection whose `id` names an association of this vault.
                if !request_has_valid_vault_association(&req.inner, db)
                    && !request_from_associated_connection(&req.inner, db)
                {
                    let _ = req.reply_tx.send(json!({
                        "error": "client is not associated",
                        "errorCode": "8",
                    }));
                    return;
                }
                let url = req
                    .inner
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let login = req
                    .inner
                    .get("login")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let password = ProtectedString::new(
                    req.inner
                        .get("password")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let update_uuid = req
                    .inner
                    .get("uuid")
                    .and_then(Value::as_str)
                    .and_then(|s| Uuid::parse_str(s).ok());
                self.browser
                    .prompts
                    .push_back(ActiveBrowserPrompt::SaveLogin {
                        url,
                        login,
                        password,
                        update_uuid,
                        reply_tx: req.reply_tx,
                    });
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
            "lock-database" => {
                self.lock_active_vault();
                let _ = req.reply_tx.send(json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "success": "true",
                }));
            }
            "passkeys-register" => {
                let Some(db) = self.active_session().and_then(|s| s.db.as_ref()) else {
                    let _ = req.reply_tx.send(json!({
                        "error": "Database not opened",
                        "errorCode": "1",
                    }));
                    return;
                };
                if !request_has_valid_vault_association(&req.inner, db) {
                    let _ = req.reply_tx.send(json!({
                        "error": "client is not associated",
                        "errorCode": "8",
                    }));
                    return;
                }
                let origin = req
                    .inner
                    .get("origin")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let Some(public_key) = req.inner.get("publicKey").cloned() else {
                    let _ = req.reply_tx.send(json!({
                        "error": "passkeys-register missing publicKey",
                        "errorCode": "1",
                    }));
                    return;
                };
                let rp_opt = public_key
                    .get("rp")
                    .and_then(|rp| rp.get("id"))
                    .and_then(Value::as_str);
                let (norm_origin, rp_id) = match validate_origin_and_rpid(&origin, rp_opt) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = req.reply_tx.send(json!({
                            "error": e.to_string(),
                            "errorCode": "15",
                        }));
                        return;
                    }
                };
                let username = public_key
                    .get("user")
                    .and_then(|u| u.get("name").or_else(|| u.get("displayName")))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.browser
                    .prompts
                    .push_back(ActiveBrowserPrompt::PasskeyRegister {
                        origin: norm_origin,
                        rp_id,
                        username,
                        public_key,
                        reply_tx: req.reply_tx,
                    });
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
            "passkeys-get" => {
                let Some(db) = self.active_session().and_then(|s| s.db.as_ref()) else {
                    let _ = req.reply_tx.send(json!({
                        "error": "Database not opened",
                        "errorCode": "1",
                    }));
                    return;
                };
                if !request_has_valid_vault_association(&req.inner, db) {
                    let _ = req.reply_tx.send(json!({
                        "error": "client is not associated",
                        "errorCode": "8",
                    }));
                    return;
                }
                let origin = req
                    .inner
                    .get("origin")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let Some(public_key) = req.inner.get("publicKey").cloned() else {
                    let _ = req.reply_tx.send(json!({
                        "error": "passkeys-get missing publicKey",
                        "errorCode": "1",
                    }));
                    return;
                };
                let rp_opt = public_key.get("rpId").and_then(Value::as_str);
                let (norm_origin, rp_id) = match validate_origin_and_rpid(&origin, rp_opt) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = req.reply_tx.send(json!({
                            "error": e.to_string(),
                            "errorCode": "15",
                        }));
                        return;
                    }
                };
                let allow_ids = extract_credential_ids(public_key.get("allowCredentials"));
                let candidates = find_matching_passkeys(db, &rp_id, &allow_ids);
                if candidates.is_empty() {
                    let _ = req.reply_tx.send(json!({
                        "error": "No matching passkey found",
                        "errorCode": "15",
                    }));
                    return;
                }
                self.browser
                    .prompts
                    .push_back(ActiveBrowserPrompt::PasskeyGet {
                        origin: norm_origin,
                        rp_id,
                        public_key,
                        candidates,
                        selected: 0,
                        reply_tx: req.reply_tx,
                    });
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
            other => {
                let _ = req.reply_tx.send(json!({
                    "error": format!("Unsupported action: {other}"),
                    "errorCode": "15",
                }));
            }
        }
    }

    /// Renders the active browser authorization popup (if any).
    pub(super) fn render_browser_prompt_modal(&mut self, ctx: &egui::Context) {
        self.sync_firefox_scope();
        let Some(mut prompt) = self.browser.prompts.pop_front() else {
            return;
        };
        let t = texts(self.settings.language);
        let palette = self.palette;

        match &mut prompt {
            ActiveBrowserPrompt::FirefoxFill {
                peer,
                request,
                shown,
                window,
                reply_tx,
            } => {
                let Some(db) = self.active_session().and_then(|s| s.db.as_ref()) else {
                    reply_rejected(prompt);
                    return;
                };
                if shown.is_none() {
                    *shown = peer.select(db, request).map(Box::new);
                }
                let Some(entry) = shown.as_deref() else {
                    reply_rejected(prompt);
                    return;
                };
                let expired = || json!({"error":"Approval expired","errorCode":"7"});
                let seconds = window.countdown(ctx);
                if seconds == 0 {
                    let _ = reply_tx.send(expired());
                    return;
                }
                let mut allow = false;
                let mut remember = false;
                let mut cancel = false;
                // A remembered grant is offered only when the saved origin and the
                // page origin are the same non-empty canonical origin.
                let can_remember = !entry.saved.is_empty() && entry.saved == entry.page;
                // Activating RustPass from Firefox can click the backdrop. Only an
                // explicit dismissal should cancel the prompt while the peer is live.
                let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
                let ((), closed) = form_dialog(
                    ctx,
                    "firefox_fill_once",
                    (t.fx_fill_title, t.cancel),
                    500.0,
                    &palette,
                    |ui| {
                        ui.label(RichText::new(&entry.title).strong());
                        ui.monospace(format!("ID {}", &entry.uuid[..8]));
                        ui.separator();
                        ui.label(t.fx_fill_saved);
                        if entry.saved.is_empty() {
                            ui.label(t.fx_fill_none);
                        } else {
                            ui.monospace(&entry.saved);
                        }
                        ui.label(t.fx_fill_page);
                        ui.monospace(&entry.page);
                        if entry.saved != entry.page {
                            let warning = if entry.saved.is_empty() {
                                t.fx_fill_missing
                            } else {
                                t.fx_fill_mismatch
                            };
                            ui.label(RichText::new(warning).strong());
                        }
                        ui.add_space(14.0);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let once = ui.add(primary_button(t.fx_fill_once, &palette));
                            allow = once.clicked_by(egui::PointerButton::Primary);
                            if can_remember {
                                remember = ui
                                    .add(secondary_button(t.fx_fill_remember, &palette))
                                    .clicked_by(egui::PointerButton::Primary);
                            }
                            let stop = ui.add(secondary_button(t.cancel, &palette));
                            stop.request_focus();
                            cancel = stop.clicked();
                            let time = format!("{}:{:02}", seconds / 60, seconds % 60);
                            let label = fill(t.fx_fill_remaining, &[&time]);
                            ui.label(RichText::new(label).monospace().color(palette.text_muted));
                        });
                    },
                );
                if window.expired() {
                    let _ = reply_tx.send(expired());
                } else if closed || escape || cancel {
                    reply_rejected(prompt);
                } else if allow || remember {
                    // The prompt has been popped. Never requeue after an approval attempt.
                    self.complete_firefox_fill(
                        peer.clone(),
                        request,
                        entry,
                        window,
                        reply_tx.clone(),
                        remember,
                    );
                } else {
                    self.browser.prompts.push_front(prompt);
                }
            }
            ActiveBrowserPrompt::Associate {
                name_buf,
                firefox,
                window,
                ..
            } => {
                if firefox.is_some() && !window.show(ctx) {
                    reply_rejected(prompt);
                    return;
                }
                let mut allow = false;
                let mut deny = false;
                let ((), dismissed) = modal_dialog(
                    ctx,
                    "browser_associate",
                    t.browser_assoc_title,
                    460.0,
                    &palette,
                    |ui| {
                        ui.horizontal(|ui| {
                            draw_icon(ui, Icon::Shield, 18.0, palette.accent);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(t.browser_assoc_body).color(palette.text_primary),
                                )
                                .wrap(),
                            );
                        });
                        ui.add_space(10.0);
                        ui.label(RichText::new(t.browser_assoc_name).color(palette.text_muted));
                        ui.add(egui::TextEdit::singleline(name_buf).desired_width(f32::INFINITY));
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                allow = ui.add(primary_button(t.browser_allow, &palette)).clicked();
                                deny = ui.add(secondary_button(t.browser_deny, &palette)).clicked();
                            });
                        });
                    },
                );
                if window.expired() {
                    reply_rejected(prompt);
                } else if allow {
                    if let ActiveBrowserPrompt::Associate {
                        id_key,
                        name_buf,
                        firefox,
                        reply_tx,
                        ..
                    } = prompt
                    {
                        self.complete_browser_associate(id_key, name_buf, reply_tx, firefox);
                    }
                } else if deny || dismissed {
                    reply_rejected(prompt);
                } else {
                    self.browser.prompts.push_front(prompt);
                }
            }
            ActiveBrowserPrompt::ApproveLogins {
                origin, candidates, ..
            } => {
                let mut allow_once = false;
                let mut allow_remember = false;
                let mut deny = false;
                let origin_label = origin.clone();
                let ((), dismissed) = modal_dialog(
                    ctx,
                    "browser_approve_logins",
                    t.browser_access_title,
                    500.0,
                    &palette,
                    |ui| {
                        ui.horizontal(|ui| {
                            draw_icon(ui, Icon::Shield, 18.0, palette.accent);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(fill(t.browser_access_body, &[&origin_label]))
                                        .color(palette.text_primary),
                                )
                                .wrap(),
                            );
                        });
                        ui.add_space(10.0);
                        for cand in candidates.iter().take(6) {
                            let label = if cand.username.is_empty() {
                                cand.title.clone()
                            } else {
                                format!("{} ({})", cand.title, cand.username)
                            };
                            ui.label(
                                RichText::new(format!("• {label}")).color(palette.text_primary),
                            );
                        }
                        ui.add_space(14.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                allow_remember = ui
                                    .add(primary_button(t.browser_allow_remember, &palette))
                                    .clicked();
                                allow_once = ui
                                    .add(secondary_button(t.browser_allow_once, &palette))
                                    .clicked();
                                deny = ui.add(secondary_button(t.browser_deny, &palette)).clicked();
                            });
                        });
                    },
                );
                if allow_once || allow_remember {
                    if let ActiveBrowserPrompt::ApproveLogins {
                        origin,
                        candidates,
                        reply_tx,
                    } = prompt
                    {
                        self.complete_browser_logins(origin, candidates, allow_remember, reply_tx);
                    }
                } else if deny || dismissed {
                    reply_rejected(prompt);
                } else {
                    self.browser.prompts.push_front(prompt);
                }
            }
            ActiveBrowserPrompt::SaveLogin { url, login, .. } => {
                let mut save = false;
                let mut deny = false;
                let url_label = url.clone();
                let login_label = login.clone();
                let ((), dismissed) = modal_dialog(
                    ctx,
                    "browser_save_login",
                    t.browser_save_title,
                    480.0,
                    &palette,
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(fill(
                                    t.browser_save_body,
                                    &[&url_label, &login_label],
                                ))
                                .color(palette.text_primary),
                            )
                            .wrap(),
                        );
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                save = ui
                                    .add(primary_button(t.browser_save_confirm, &palette))
                                    .clicked();
                                deny = ui.add(secondary_button(t.browser_deny, &palette)).clicked();
                            });
                        });
                    },
                );
                if save {
                    if let ActiveBrowserPrompt::SaveLogin {
                        url,
                        login,
                        password,
                        update_uuid,
                        reply_tx,
                    } = prompt
                    {
                        self.complete_browser_save_login(
                            url,
                            login,
                            password,
                            update_uuid,
                            reply_tx,
                        );
                    }
                } else if deny || dismissed {
                    reply_rejected(prompt);
                } else {
                    self.browser.prompts.push_front(prompt);
                }
            }
            ActiveBrowserPrompt::PasskeyRegister {
                rp_id, username, ..
            } => {
                let mut allow = false;
                let mut deny = false;
                let rp_label = rp_id.clone();
                let user_label = username.clone();
                let ((), dismissed) = modal_dialog(
                    ctx,
                    "browser_passkey_register",
                    t.passkey_register_title,
                    480.0,
                    &palette,
                    |ui| {
                        ui.horizontal(|ui| {
                            draw_icon(ui, Icon::Key, 18.0, palette.accent);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(fill(
                                        t.passkey_register_body,
                                        &[&rp_label, &user_label],
                                    ))
                                    .color(palette.text_primary),
                                )
                                .wrap(),
                            );
                        });
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                allow = ui
                                    .add(primary_button(t.passkey_create_btn, &palette))
                                    .clicked();
                                deny = ui.add(secondary_button(t.browser_deny, &palette)).clicked();
                            });
                        });
                    },
                );
                if allow {
                    if let ActiveBrowserPrompt::PasskeyRegister {
                        origin,
                        rp_id,
                        public_key,
                        reply_tx,
                        ..
                    } = prompt
                    {
                        self.complete_passkey_register(origin, rp_id, public_key, reply_tx);
                    }
                } else if deny || dismissed {
                    reply_rejected(prompt);
                } else {
                    self.browser.prompts.push_front(prompt);
                }
            }
            ActiveBrowserPrompt::PasskeyGet {
                rp_id,
                candidates,
                selected,
                ..
            } => {
                let mut allow = false;
                let mut deny = false;
                let rp_label = rp_id.clone();
                let ((), dismissed) = modal_dialog(
                    ctx,
                    "browser_passkey_get",
                    t.passkey_get_title,
                    480.0,
                    &palette,
                    |ui| {
                        ui.horizontal(|ui| {
                            draw_icon(ui, Icon::Key, 18.0, palette.accent);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(fill(t.passkey_get_body, &[&rp_label]))
                                        .color(palette.text_primary),
                                )
                                .wrap(),
                            );
                        });
                        ui.add_space(10.0);
                        for (idx, cand) in candidates.iter().enumerate() {
                            let label = if cand.record.username.is_empty() {
                                cand.entry_title.clone()
                            } else {
                                format!("{} ({})", cand.entry_title, cand.record.username)
                            };
                            if ui.selectable_label(*selected == idx, label).clicked() {
                                *selected = idx;
                            }
                        }
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                allow = ui.add(primary_button(t.browser_allow, &palette)).clicked();
                                deny = ui.add(secondary_button(t.browser_deny, &palette)).clicked();
                            });
                        });
                    },
                );
                if allow {
                    if let ActiveBrowserPrompt::PasskeyGet {
                        origin,
                        public_key,
                        candidates,
                        selected,
                        reply_tx,
                        ..
                    } = prompt
                    {
                        if let Some(chosen) = candidates.get(selected) {
                            self.complete_passkey_get(
                                &chosen.record,
                                &origin,
                                &public_key,
                                reply_tx,
                            );
                        } else {
                            let _ = reply_tx.send(json!({
                                "error": "No passkey selected",
                                "errorCode": "7",
                            }));
                        }
                    }
                } else if deny || dismissed {
                    reply_rejected(prompt);
                } else {
                    self.browser.prompts.push_front(prompt);
                }
            }
        }
    }

    fn complete_browser_associate(
        &mut self,
        id_key: [u8; 32],
        name: String,
        reply_tx: mpsc::SyncSender<Value>,
        firefox: Option<Arc<firefox::Peer>>,
    ) {
        if firefox.as_ref().is_some_and(|p| !p.live()) {
            return;
        }
        let auto_save = self.settings.auto_save_on_change;
        let is_firefox = firefox.is_some();
        let mut should_autosave = false;
        let resp = if let Some(sess) = self.active_session_mut()
            && let Some(ref mut db) = sess.db
        {
            let id = Uuid::new_v4().to_string().replace('-', "");
            let clean_name = if name.trim().is_empty() {
                "Browser".to_string()
            } else {
                name.trim().to_string()
            };
            save_association(db, &id, &clean_name, &id_key, firefox.map(|_| FIREFOX));
            let hash = database_hash(db);
            sess.mark_dirty();
            // Firefox pairing is saved after the follow-up `test-associate` succeeds.
            should_autosave = auto_save && sess.path.is_some() && !is_firefox;
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "id": id,
                "hash": hash,
                "success": "true",
            })
        } else {
            json!({
                "error": "Database not opened",
                "errorCode": "1",
            })
        };
        let _ = reply_tx.send(resp);
        if should_autosave {
            self.save_active_vault(false);
        }
    }

    fn complete_firefox_fill(
        &mut self,
        peer: std::sync::Arc<firefox::Peer>,
        request: &Value,
        entry: &firefox::Selection,
        window: &firefox::ApprovalWindow,
        reply_tx: mpsc::SyncSender<Value>,
        remember: bool,
    ) {
        let prepared = self
            .active_session()
            .and_then(|s| s.db.as_ref())
            .and_then(|db| {
                peer.select(db, request)
                    .filter(|current| current == entry && !window.expired() && peer.live())
                    .map(|current| {
                        let uuid = current.uuid.clone();
                        let page = current.page.clone();
                        let reply = current.reply(db);
                        (uuid, page, reply)
                    })
            });
        if !remember {
            let response = prepared.map_or_else(
                || json!({"error":"Fill unavailable","errorCode":"15"}),
                |(_, _, reply)| reply,
            );
            let _ = reply_tx.send(response);
            return;
        }
        // Release only if the grant was stored in this same vault snapshot;
        // otherwise fail closed rather than surprise the user silently.
        // Note: while sess.saving is true, sess.db is None so `prepared` already failed closed.
        let stored = prepared.and_then(|(uuid, page, reply)| {
            let sess = self.active_session_mut()?;
            let vault = sess.db.as_mut()?;
            if !peer.remember_grant(vault, request, &uuid, &page) {
                return None;
            }
            sess.mark_dirty();
            Some((reply, sess.path.is_some()))
        });
        match stored {
            Some((reply, has_path)) => {
                if has_path && self.settings.auto_save_on_change {
                    // Coalesces grants and waits for any in-flight background op to finish;
                    // poll_browser_requests flushes it on a later frame.
                    self.browser.firefox_autosave_pending = true;
                }
                let _ = reply_tx.send(reply);
                self.flush_firefox_autosave();
            }
            None => {
                let _ = reply_tx.send(json!({"error":"Fill unavailable","errorCode":"15"}));
            }
        }
    }

    fn complete_browser_logins(
        &mut self,
        origin: String,
        candidates: Vec<LoginCandidate>,
        remember: bool,
        reply_tx: mpsc::SyncSender<Value>,
    ) {
        let auto_save = self.settings.auto_save_on_change;
        let mut should_autosave = false;
        let resp = if let Some(sess) = self.active_session_mut()
            && let Some(ref mut db) = sess.db
        {
            let mut entries = Vec::new();
            for cand in &candidates {
                if let Some(entry) = db.root.find_entry_by_uuid_mut(cand.uuid) {
                    if remember {
                        remember_entry_origin(entry, &origin, true);
                    }
                    entries.push(json!({
                        "uuid": entry.uuid.to_string(),
                        "name": entry.title,
                        "login": entry.username,
                        "password": entry.password.as_str(),
                        "group": cand.group,
                    }));
                }
            }
            let hash = database_hash(db);
            if remember && !entries.is_empty() {
                sess.mark_dirty();
                should_autosave = auto_save && sess.path.is_some();
            }
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "count": entries.len(),
                "entries": entries,
                "hash": hash,
                "success": "true",
            })
        } else {
            json!({
                "error": "Database not opened",
                "errorCode": "1",
            })
        };
        let _ = reply_tx.send(resp);
        if should_autosave {
            self.save_active_vault(false);
        }
    }

    fn complete_browser_save_login(
        &mut self,
        url: String,
        login: String,
        password: ProtectedString,
        update_uuid: Option<Uuid>,
        reply_tx: mpsc::SyncSender<Value>,
    ) {
        let auto_save = self.settings.auto_save_on_change;
        let mut should_autosave = false;
        let resp = if let Some(sess) = self.active_session_mut()
            && let Some(ref mut db) = sess.db
        {
            let history_max = db.meta.history_max_items;
            if let Some(id) = update_uuid
                && let Some(existing) = db.root.find_entry_by_uuid_mut(id)
            {
                existing.push_history_snapshot(history_max);
                existing.username = login;
                existing.password = password;
                if !url.is_empty() {
                    existing.url = url;
                }
                existing.times.touch_modified();
            } else {
                let title = normalize_origin(&url)
                    .map(|o| {
                        o.trim_start_matches("https://")
                            .trim_start_matches("http://")
                            .to_string()
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Browser Login".to_string());
                let mut entry = Entry::new(title);
                entry.username = login;
                entry.password = password;
                entry.url = url;
                db.root.entries.push(entry);
            }
            let hash = database_hash(db);
            sess.mark_dirty();
            should_autosave = auto_save && sess.path.is_some();
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "hash": hash,
                "success": "true",
            })
        } else {
            json!({
                "error": "Database not opened",
                "errorCode": "1",
            })
        };
        let _ = reply_tx.send(resp);
        if should_autosave {
            self.save_active_vault(false);
        }
    }

    fn complete_passkey_register(
        &mut self,
        origin: String,
        rp_id: String,
        public_key: Value,
        reply_tx: mpsc::SyncSender<Value>,
    ) {
        let auto_save = self.settings.auto_save_on_change;
        let mut should_autosave = false;
        let resp = if let Some(sess) = self.active_session_mut()
            && let Some(ref mut db) = sess.db
        {
            match register_passkey(db, &origin, &public_key) {
                Ok((record, webauthn_resp)) => {
                    let existing_uuid = find_matching_browser_entries(db, &origin)
                        .into_iter()
                        .find(|(_, e)| {
                            e.username.eq_ignore_ascii_case(&record.username)
                                || record.username.is_empty()
                        })
                        .map(|(_, e)| e.uuid);
                    if let Some(id) = existing_uuid
                        && let Some(entry) = db.root.find_entry_by_uuid_mut(id)
                    {
                        apply_passkey_to_entry(entry, &record, &origin);
                    } else {
                        let mut entry = Entry::new(&rp_id);
                        apply_passkey_to_entry(&mut entry, &record, &origin);
                        db.root.entries.push(entry);
                    }
                    let hash = database_hash(db);
                    sess.mark_dirty();
                    should_autosave = auto_save && sess.path.is_some();
                    json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "hash": hash,
                        "response": webauthn_resp,
                        "success": "true",
                    })
                }
                Err(e) => json!({
                    "error": e.to_string(),
                    "errorCode": "15",
                }),
            }
        } else {
            json!({
                "error": "Database not opened",
                "errorCode": "1",
            })
        };
        let _ = reply_tx.send(resp);
        if should_autosave {
            self.save_active_vault(false);
        }
    }

    fn complete_passkey_get(
        &mut self,
        record: &crate::passkey::PasskeyRecord,
        origin: &str,
        public_key: &Value,
        reply_tx: mpsc::SyncSender<Value>,
    ) {
        let resp = match get_passkey_assertion(record, origin, public_key) {
            Ok(webauthn_resp) => json!({
                "version": env!("CARGO_PKG_VERSION"),
                "response": webauthn_resp,
                "success": "true",
            }),
            Err(e) => json!({
                "error": e.to_string(),
                "errorCode": "15",
            }),
        };
        let _ = reply_tx.send(resp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::GuiCliArgs;
    use crate::i18n::Language;
    use crate::proxy::ipc::IpcStream;
    use base64::Engine as _;
    use crypto_box::aead::Aead;
    use crypto_box::{SalsaBox, SecretKey};
    use std::time::{Duration, Instant};

    #[test]
    fn browser_revoke_detaches_old_channels_and_cancels_prompts() {
        let (tx, rx) = mpsc::channel();
        let mut state = BrowserServerState {
            attempted_start: true,
            rx: Some(rx),
            ..Default::default()
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        state.prompts.push_back(ActiveBrowserPrompt::ApproveLogins {
            origin: "https://example.test".into(),
            candidates: Vec::new(),
            reply_tx: reply_tx.clone(),
        });
        state.invalidate_after_revocation();
        assert!(!state.attempted_start);
        assert!(!state.has_prompt());
        assert_eq!(reply_rx.try_recv().unwrap()["errorCode"], "7");
        let request = IncomingBrowserRequest {
            inner: json!({"action": "get-totp"}),
            firefox: None,
            reply_tx,
        };
        assert!(tx.send(request).is_err());
    }

    #[test]
    fn gui_ipc_nacl_associate_and_get_logins_with_remember_roundtrip() {
        run_browser_roundtrip(false);
    }

    #[test]
    fn firefox_retries_busy_socket_without_restarting_legacy_and_drops_on_lock() {
        run_browser_roundtrip(true);
    }

    #[test]
    fn firefox_starts_when_another_server_owns_the_legacy_socket() {
        let ctx = egui::Context::default();
        let legacy = IpcEndpoint::for_test();
        let _other = IpcServer::start(legacy.clone(), |_| {}).expect("occupy legacy endpoint");
        let mut state = BrowserServerState::default();
        let ep = IpcEndpoint::for_test();
        state.ensure_listeners(&ctx, Instant::now(), || legacy, || Ok(ep.clone()));
        assert!(!matches!(state.status, BrowserServerStatus::Listening(_)));
        IpcStream::connect(&ep).expect("Firefox endpoint remains available");
    }

    #[test]
    fn firefox_remembered_grant_autosave_flushes_after_busy_slot_and_never_prompts_dialog() {
        use crate::model::Database;
        use crate::proxy::{
            FIREFOX, firefox_grants, save_association, set_firefox_grant,
            set_firefox_search_enabled,
        };

        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        app.settings.auto_save_on_change = true;
        let key = [7u8; 32];
        let assoc = "b".repeat(32);
        let origin = "https://orbit.example";
        let uuid = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        {
            let sess = app.active_session_mut().unwrap();
            let db = sess.db.as_mut().unwrap();
            save_association(db, &assoc, "Firefox", &key, Some(FIREFOX));
            assert!(set_firefox_search_enabled(db, &assoc, &key, true));
            assert!(set_firefox_grant(db, &assoc, &key, origin, uuid, true));
            sess.mark_dirty();
        }

        // Without a file path: flag clears without starting a background save or FileDialog.
        app.browser.firefox_autosave_pending = true;
        assert!(app.active_session().unwrap().path.is_none());
        app.flush_firefox_autosave();
        assert!(!app.browser.firefox_autosave_pending);
        assert!(!app.bg_op_active_for_test());

        let path = std::env::temp_dir().join(format!(
            "rustpass_firefox_grant_autosave_{}_{}.kdbx",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        app.active_session_mut().unwrap().path = Some(path.clone());
        app.browser.firefox_autosave_pending = true;
        app.flush_firefox_autosave();
        assert!(!app.browser.firefox_autosave_pending);
        assert!(app.bg_op_active_for_test(), "save worker started");

        let deadline = Instant::now() + Duration::from_secs(20);
        while app.bg_op_active_for_test() {
            assert!(Instant::now() < deadline, "grant autosave timed out");
            app.poll_background_op_for_test(&ctx);
            std::thread::sleep(Duration::from_millis(10));
        }
        let sess = app.active_session().unwrap();
        assert!(!sess.dirty, "autosave persisted the dirty session");
        let creds = sess.credentials.clone();
        let bytes = std::fs::read(&path).unwrap();
        let reopened = Database::from_kdbx_bytes(&bytes, &creds).unwrap();
        assert_eq!(
            firefox_grants(&reopened, &assoc, &key),
            vec![(origin.to_owned(), uuid.to_owned())]
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn firefox_remembered_fill_wire_flow_and_prompt_boundaries() {
        use crate::model::Database;
        use crate::proxy::{
            FIREFOX, database_hash, remember_entry_origin, save_association,
            set_firefox_search_enabled,
        };

        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        app.settings.auto_save_on_change = false;
        let key = [0x42u8; 32];
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(key);
        let assoc_id = "b".repeat(32);
        let origin = "https://example.test";

        let mut db = Database::new("Firefox grants wire test");
        save_association(&mut db, &assoc_id, "Firefox", &key, Some(FIREFOX));
        assert!(set_firefox_search_enabled(&mut db, &assoc_id, &key, true));
        let mut entry = Entry::new("Orbit");
        entry.url = format!("{origin}/login");
        entry.username = "wire-user".into();
        entry.password = "wire-password".into();
        let entry_uuid = entry.uuid.simple().to_string();
        db.root.entries.push(entry);
        let db_hash = database_hash(&db);
        {
            let sess = app.active_session_mut().unwrap();
            sess.db = Some(db);
            sess.dirty = false;
        }

        let ep = IpcEndpoint::for_test();
        app.browser.attempted_start = true;
        app.browser.ensure_listeners(
            &ctx,
            Instant::now(),
            || panic!("legacy listener must not start"),
            || Ok(ep.clone()),
        );

        let (cmd_tx, cmd_rx) = mpsc::channel::<(&'static str, String)>();
        let (ack_tx, ack_rx) = mpsc::channel::<()>();

        let client_assoc = assoc_id.clone();
        let client_key = key_b64.clone();
        let client_uuid = entry_uuid.clone();
        let client_ep = ep.clone();
        let client = std::thread::spawn(move || {
            let mut stream = IpcStream::connect(&client_ep).expect("connect firefox endpoint");
            let new_nonce = || {
                let mut nonce = [0u8; 24];
                crate::crypto::random_bytes(&mut nonce).unwrap();
                (
                    nonce,
                    base64::engine::general_purpose::STANDARD.encode(nonce),
                )
            };
            let client_sk = SecretKey::from([0x34u8; 32]);
            let kx_nonce = base64::engine::general_purpose::STANDARD.encode([9u8; 24]);
            write_ipc_json(
                &mut stream,
                &json!({
                    "action": "change-public-keys",
                    "publicKey": base64::engine::general_purpose::STANDARD
                        .encode(client_sk.public_key().as_bytes()),
                    "nonce": kx_nonce,
                }),
            )
            .unwrap();
            let kx = read_ipc_json(&mut stream).unwrap().unwrap();
            assert_eq!(kx["success"], "true");
            let server_pk_bytes = base64::engine::general_purpose::STANDARD
                .decode(kx["publicKey"].as_str().unwrap())
                .unwrap();
            let server_arr: [u8; 32] = server_pk_bytes.as_slice().try_into().unwrap();
            let cbox = SalsaBox::new(&crypto_box::PublicKey::from(server_arr), &client_sk);

            let send_boxed = |stream: &mut IpcStream, action: &str, extra: Value| -> Value {
                let (nonce24, nonce_b64) = new_nonce();
                let mut inner = json!({ "action": action, "nonce": nonce_b64 });
                if let (Some(dst), Some(src)) = (inner.as_object_mut(), extra.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
                let pt = serde_json::to_vec(&inner).unwrap();
                let ct = cbox
                    .encrypt(crypto_box::Nonce::from_slice(&nonce24), pt.as_slice())
                    .unwrap();
                let mut msg = nonce24.to_vec();
                msg.extend_from_slice(&ct);
                write_ipc_json(
                    stream,
                    &json!({
                        "action": action,
                        "message": base64::engine::general_purpose::STANDARD.encode(&msg),
                        "nonce": nonce_b64,
                    }),
                )
                .unwrap();
                let outer = read_ipc_json(stream).unwrap().unwrap();
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(outer["message"].as_str().unwrap())
                    .unwrap();
                let (rn, ct) = raw.split_at(24);
                let pt = cbox.decrypt(crypto_box::Nonce::from_slice(rn), ct).unwrap();
                serde_json::from_slice(&pt).unwrap()
            };
            let keys = json!([{"id": client_assoc, "key": client_key}]);
            let assoc = keys[0]["id"].as_str().unwrap();
            let k = keys[0]["key"].as_str().unwrap();

            let verify = send_boxed(
                &mut stream,
                "test-associate",
                json!({"id": assoc, "key": k}),
            );
            assert_eq!(verify["success"], "true", "test-associate: {verify}");

            // 1. Site listing exposes one row and an empty grants list.
            let site = send_boxed(
                &mut stream,
                "get-logins",
                json!({"url": origin, "submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert_eq!(site["entries"].as_array().map(Vec::len), Some(1), "{site}");
            assert_eq!(site["grants"], json!([]), "{site}");

            // 2. A silent request without a grant is refused with 7 and never prompts.
            let denied_silent = send_boxed(
                &mut stream,
                "get-logins",
                json!({"url": origin, "entry": client_uuid, "submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert_eq!(denied_silent["errorCode"], "7");
            assert!(denied_silent.get("entries").is_none());
            let still_up = send_boxed(&mut stream, "get-databasehash", json!({}));
            assert_eq!(still_up["success"], "true");

            // 3. First site fill goes through by-uuid and a desktop prompt; user picks remember.
            let first = send_boxed(
                &mut stream,
                "get-logins",
                json!({"url": format!("keepassxc://by-uuid/{client_uuid}"), "submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert_eq!(first["entries"][0]["password"], "wire-password", "{first}");
            assert_eq!(first["entries"][0]["login"], "wire-user");

            // 4. Next silent site request with that grant releases credentials with no prompt.
            let silent = send_boxed(
                &mut stream,
                "get-logins",
                json!({"url": origin, "entry": client_uuid, "submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert_eq!(
                silent["entries"][0]["password"], "wire-password",
                "{silent}"
            );

            // 5. Site listing now advertises the granted UUID; full listing has no grants field.
            let site2 = send_boxed(
                &mut stream,
                "get-logins",
                json!({"url": origin, "submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert_eq!(site2["grants"], json!([client_uuid]), "{site2}");
            let all = send_boxed(
                &mut stream,
                "get-database-entries",
                json!({"submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert!(all.get("grants").is_none());
            assert_eq!(all["entries"].as_array().map(Vec::len), Some(1));

            // 6. Per-entry Deny overrides the grant on the very next request.
            cmd_tx.send(("deny", origin.to_owned())).unwrap();
            ack_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            let denied_after = send_boxed(
                &mut stream,
                "get-logins",
                json!({"url": origin, "entry": client_uuid, "submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert_eq!(denied_after["errorCode"], "7", "{denied_after}");
            assert!(denied_after.get("entries").is_none());

            // Legacy Allow on the entry is NOT a remembered grant either: remove grant via GUI?
            // Instead clear Deny to Allow and prove a by-uuid request still queues a desktop prompt.
            cmd_tx.send(("allow", origin.to_owned())).unwrap();
            ack_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            let by_uuid_again = send_boxed(
                &mut stream,
                "get-logins",
                json!({"url": format!("keepassxc://by-uuid/{client_uuid}"), "submitUrl": origin, "hash": db_hash, "keys": keys}),
            );
            assert_eq!(by_uuid_again["errorCode"], "7", "{by_uuid_again}");
            assert!(by_uuid_again.get("entries").is_none());

            // Channel is still healthy at the end.
            let final_hash = send_boxed(&mut stream, "get-databasehash", json!({}));
            assert_eq!(final_hash["success"], "true");
        });

        let deadline = Instant::now() + Duration::from_secs(25);
        let mut fill_prompts_seen = 0;
        while !client.is_finished() {
            assert!(
                Instant::now() < deadline,
                "Firefox remembered-fill e2e timed out"
            );
            app.poll_browser_requests(&ctx);
            while let Ok((cmd, origin_arg)) = cmd_rx.try_recv() {
                let uuid_val: Uuid = entry_uuid.parse().unwrap();
                if let Some(sess) = app.active_session_mut()
                    && let Some(vault) = sess.db.as_mut()
                    && let Some(entry) = vault.root.find_entry_by_uuid_mut(uuid_val)
                {
                    remember_entry_origin(entry, &origin_arg, cmd == "allow");
                }
                ack_tx.send(()).unwrap();
            }
            if let Some(mut prompt) = app.browser.prompts.pop_front() {
                if let ActiveBrowserPrompt::FirefoxFill {
                    shown,
                    peer,
                    request,
                    ..
                } = &mut prompt
                    && shown.is_none()
                    && let Some(db) = app.active_session().and_then(|s| s.db.as_ref())
                {
                    *shown = peer.select(db, request).map(Box::new);
                }
                app.browser.prompts.push_front(prompt);
                // With no click the modal re-queues itself after each render.
                for &lang in Language::ALL {
                    app.settings.language = lang;
                    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                        app.render_browser_prompt_modal(ui.ctx());
                    });
                    out.textures_delta.clear();
                }
                assert_eq!(
                    app.browser.prompts.len(),
                    1,
                    "undecided prompt stays queued"
                );
                let popped = app.browser.prompts.pop_front().unwrap();
                match popped {
                    ActiveBrowserPrompt::FirefoxFill {
                        peer,
                        request,
                        shown,
                        window,
                        reply_tx,
                    } => {
                        fill_prompts_seen += 1;
                        if fill_prompts_seen == 1 {
                            let entry = shown.expect("snapshot captured");
                            assert_eq!(entry.saved, origin);
                            assert_eq!(entry.page, origin);
                            app.complete_firefox_fill(
                                peer, &request, &entry, &window, reply_tx, true,
                            );
                            assert!(app.active_session().unwrap().dirty);
                        } else {
                            assert_eq!(fill_prompts_seen, 2);
                            reply_rejected(ActiveBrowserPrompt::FirefoxFill {
                                peer,
                                request,
                                shown,
                                window,
                                reply_tx,
                            });
                        }
                    }
                    other => {
                        app.browser.prompts.push_front(other);
                        panic!("unexpected prompt kind during Firefox fill test");
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            fill_prompts_seen, 2,
            "silent fills must never queue prompts"
        );
        client.join().expect("client thread succeeded");
        app.browser.stop();
    }

    fn run_browser_roundtrip(firefox: bool) {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        // Firefox pairing with auto-save must complete the follow-up test-associate before
        // the save worker takes the database away.
        let autosave_file = firefox.then(|| {
            let path = std::env::temp_dir().join(format!(
                "rustpass_firefox_autosave_{}_{}.kdbx",
                std::process::id(),
                Uuid::new_v4().simple()
            ));
            app.settings.auto_save_on_change = true;
            app.active_session_mut().unwrap().path = Some(path.clone());
            path
        });
        let ep = IpcEndpoint::for_test();
        app.browser.start_on_endpoint(ep.clone(), ctx.clone());
        assert!(
            matches!(app.browser.status, BrowserServerStatus::Listening(_)),
            "Legacy test listener failed ({} bytes): {:?}",
            ep.address.len(),
            app.browser.status
        );

        let ep = if firefox {
            let other = IpcEndpoint::for_test();
            let now = Instant::now();
            let busy = IpcServer::start(other.clone(), |_| {}).expect("occupy Firefox socket");
            let keep_legacy = || panic!("unexpected legacy restart");
            app.browser
                .ensure_listeners(&ctx, now, keep_legacy, || Ok(other.clone()));
            drop(busy);
            app.browser
                .ensure_listeners(&ctx, now + Duration::from_secs(1), keep_legacy, || {
                    Ok(other.clone())
                });
            assert_eq!(
                app.browser.status,
                BrowserServerStatus::Listening(ep.address.clone())
            );
            app.poll_browser_requests(&ctx);
            other
        } else {
            ep
        };
        let (ready, locked) = mpsc::channel();
        let (resume_save, save_requested) = mpsc::channel();
        let (saved, wait_for_save) = mpsc::channel();
        // Background client speaking KeePassXC-Browser encrypted protocol over local IPC.
        let client_handle = std::thread::spawn(move || {
            let mut stream = IpcStream::connect(&ep).expect("connect");
            let new_nonce = || {
                let mut nonce = [0u8; 24];
                crate::crypto::random_bytes(&mut nonce).unwrap();
                (
                    nonce,
                    base64::engine::general_purpose::STANDARD.encode(nonce),
                )
            };
            let (_, nonce_b64) = new_nonce();
            let client_sk = SecretKey::from([0x33u8; 32]);
            let client_pk = client_sk.public_key();

            // 1. Key exchange
            write_ipc_json(
                &mut stream,
                &json!({
                    "action": "change-public-keys",
                    "publicKey": base64::engine::general_purpose::STANDARD.encode(client_pk.as_bytes()),
                    "nonce": nonce_b64,
                }),
            )
            .unwrap();
            let kx = read_ipc_json(&mut stream).unwrap().unwrap();
            assert_eq!(kx["success"], "true");
            let server_pk_bytes = base64::engine::general_purpose::STANDARD
                .decode(kx["publicKey"].as_str().unwrap())
                .unwrap();
            let server_arr: [u8; 32] = server_pk_bytes.as_slice().try_into().unwrap();
            let cbox = SalsaBox::new(&crypto_box::PublicKey::from(server_arr), &client_sk);

            let send_boxed = |stream: &mut IpcStream, action: &str, extra: Value| -> Value {
                let (nonce24, nonce_b64) = new_nonce();
                let mut inner = json!({ "action": action, "nonce": nonce_b64 });
                if let (Some(dst), Some(src)) = (inner.as_object_mut(), extra.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
                let pt = serde_json::to_vec(&inner).unwrap();
                let ct = cbox
                    .encrypt(crypto_box::Nonce::from_slice(&nonce24), pt.as_slice())
                    .unwrap();
                let mut msg = nonce24.to_vec();
                msg.extend_from_slice(&ct);
                write_ipc_json(
                    stream,
                    &json!({
                        "action": action,
                        "message": base64::engine::general_purpose::STANDARD.encode(&msg),
                        "nonce": nonce_b64,
                    }),
                )
                .unwrap();
                let outer = read_ipc_json(stream).unwrap().unwrap();
                if firefox && outer.get("errorCode").is_some() {
                    return outer;
                }
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(outer["message"].as_str().unwrap())
                    .unwrap();
                let (rn, ct) = raw.split_at(24);
                let pt = cbox.decrypt(crypto_box::Nonce::from_slice(rn), ct).unwrap();
                serde_json::from_slice(&pt).unwrap()
            };

            // 2. Associate (triggers GUI Associate popup)
            let id_key_b64 = base64::engine::general_purpose::STANDARD.encode([0x55u8; 32]);
            let assoc = send_boxed(&mut stream, "associate", json!({ "key": id_key_b64 }));
            assert_eq!(assoc["success"], "true");
            let id = assoc["id"].as_str().unwrap().to_string();

            // 3. Test-associate succeeds directly against KDBX persisted association
            let test = send_boxed(
                &mut stream,
                "test-associate",
                json!({ "id": id, "key": id_key_b64 }),
            );
            assert_eq!(test["success"], "true");

            if firefox {
                // The GUI has not polled the pairing autosave yet. A verified channel
                // must not expose any entries while the worker owns the database.
                let request = json!({
                    "hash": test["hash"],
                    "submitUrl": "https://example.test",
                    "keys": [{"id": id, "key": id_key_b64}],
                });
                let action = "get-database-entries";
                let busy = send_boxed(&mut stream, action, request.clone());
                assert_eq!(busy["errorCode"], "1");
                assert!(busy.get("entries").is_none());

                // Once the vault is back, pairing alone still does not grant search.
                resume_save.send(()).unwrap();
                wait_for_save.recv_timeout(Duration::from_secs(15)).unwrap();
                let denied = send_boxed(&mut stream, action, request);
                assert_eq!(denied["errorCode"], "15");
                assert_eq!(denied["error"], "Search unavailable");
                assert!(denied.get("entries").is_none());

                for action in [
                    "get-logins",
                    "set-login",
                    "get-totp",
                    "lock-database",
                    "passkeys-register",
                    "unknown",
                ] {
                    let denied = send_boxed(
                        &mut stream,
                        action,
                        json!({"keys":[{"id":id,"key":id_key_b64}]}),
                    );
                    assert_eq!(denied["errorCode"], "15");
                    assert!(denied.get("message").is_none());
                }
                ready.send((id, id_key_b64)).unwrap();
                assert!(!matches!(read_ipc_json(&mut stream), Ok(Some(_))));
                return;
            }

            // 4. First get-logins triggers ApproveLogins popup -> Allow & Remember
            let logins1 = send_boxed(
                &mut stream,
                "get-logins",
                json!({
                    "url": "https://github.com/login",
                    "keys": [{ "id": id, "key": id_key_b64 }],
                }),
            );
            assert_eq!(logins1["count"], 1);
            assert_eq!(logins1["entries"][0]["login"], "octo-sec");

            // 5. Second get-logins for same origin succeeds immediately (remembered)
            let logins2 = send_boxed(
                &mut stream,
                "get-logins",
                json!({
                    "url": "https://github.com/settings",
                    "keys": [{ "id": id.clone(), "key": id_key_b64.clone() }],
                }),
            );
            assert_eq!(logins2["count"], 1);
            assert_eq!(logins2["entries"][0]["login"], "octo-sec");

            // 6. Passkey registration + assertion over encrypted IPC
            let pk_reg = send_boxed(
                &mut stream,
                "passkeys-register",
                json!({
                    "origin": "https://github.com",
                    "publicKey": {
                        "challenge": "cmVnLWNoYWxsZW5nZQ",
                        "rp": { "id": "github.com", "name": "GitHub" },
                        "user": { "id": "dXNlci0x", "name": "octo-sec" },
                        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
                    },
                    "keys": [{ "id": id.clone(), "key": id_key_b64.clone() }],
                }),
            );
            assert_eq!(pk_reg["success"], "true");
            assert_eq!(pk_reg["response"]["type"], "public-key");

            let pk_get = send_boxed(
                &mut stream,
                "passkeys-get",
                json!({
                    "origin": "https://github.com",
                    "publicKey": {
                        "challenge": "Z2V0LWNoYWxsZW5nZQ",
                        "rpId": "github.com",
                    },
                    "keys": [{ "id": id, "key": id_key_b64 }],
                }),
            );
            assert_eq!(pk_get["success"], "true");
            assert!(
                pk_get["response"]["response"]["signature"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
        });

        // Drive GUI event loop, approving the Associate prompt and then ApproveLogins (remember=true).
        let deadline = Instant::now() + Duration::from_secs(15);
        while !client_handle.is_finished() {
            assert!(Instant::now() < deadline, "IPC e2e test timed out");
            if save_requested.try_recv().is_ok() {
                while app.bg_op_active_for_test() {
                    assert!(Instant::now() < deadline, "pairing autosave timed out");
                    app.poll_background_op_for_test(&ctx);
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(app.active_session().unwrap().db.is_some());
                saved.send(()).unwrap();
            }
            if let Ok((id, key)) = locked.try_recv() {
                let session = app.active_session_mut().unwrap();
                let db = session.db.as_ref().unwrap();
                assert!(!crate::proxy::verify_vault_association(db, &id, &key));
                session.lock();
            }
            app.poll_browser_requests(&ctx);
            if let Some(prompt) = app.browser.prompts.pop_front() {
                // Render the modal in every shipped language to ensure no layout/i18n panic.
                app.browser.prompts.push_front(prompt);
                for &lang in Language::ALL {
                    app.settings.language = lang;
                    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                        app.render_browser_prompt_modal(ui.ctx());
                    });
                    out.textures_delta.clear();
                }
                match app.browser.prompts.pop_front().unwrap() {
                    ActiveBrowserPrompt::FirefoxFill { .. } => panic!("unexpected fill"),
                    ActiveBrowserPrompt::Associate {
                        id_key,
                        name_buf,
                        firefox,
                        reply_tx,
                        ..
                    } => app.complete_browser_associate(id_key, name_buf, reply_tx, firefox),
                    ActiveBrowserPrompt::ApproveLogins {
                        origin,
                        candidates,
                        reply_tx,
                    } => app.complete_browser_logins(origin, candidates, true, reply_tx),
                    ActiveBrowserPrompt::SaveLogin {
                        url,
                        login,
                        password,
                        update_uuid,
                        reply_tx,
                    } => {
                        app.complete_browser_save_login(url, login, password, update_uuid, reply_tx)
                    }
                    ActiveBrowserPrompt::PasskeyRegister {
                        origin,
                        rp_id,
                        public_key,
                        reply_tx,
                        ..
                    } => app.complete_passkey_register(origin, rp_id, public_key, reply_tx),
                    ActiveBrowserPrompt::PasskeyGet {
                        origin,
                        public_key,
                        candidates,
                        selected,
                        reply_tx,
                        ..
                    } => app.complete_passkey_get(
                        &candidates[selected].record,
                        &origin,
                        &public_key,
                        reply_tx,
                    ),
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        client_handle.join().expect("client thread succeeded");
        app.browser.stop();
        if let Some(path) = autosave_file {
            let deadline = Instant::now() + Duration::from_secs(15);
            while app.bg_op_active_for_test() {
                assert!(Instant::now() < deadline, "autosave did not finish");
                app.poll_background_op_for_test(&ctx);
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(
                path.exists(),
                "the pairing autosave must finish and write the vault"
            );
            let _ = std::fs::remove_file(path);
        }
    }

    /// Opens an IPC connection and runs the key exchange; returns the stream and the shared box.
    fn ipc_connect_and_exchange(ep: &IpcEndpoint, nonce24: [u8; 24]) -> (IpcStream, SalsaBox) {
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce24);
        let client_sk = SecretKey::from([0x34u8; 32]);
        let mut stream = IpcStream::connect(ep).expect("connect");
        write_ipc_json(
            &mut stream,
            &json!({
                "action": "change-public-keys",
                "publicKey": base64::engine::general_purpose::STANDARD
                    .encode(client_sk.public_key().as_bytes()),
                "nonce": nonce_b64,
            }),
        )
        .unwrap();
        let kx = read_ipc_json(&mut stream).unwrap().unwrap();
        assert_eq!(kx["success"], "true");
        let server_pk: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(kx["publicKey"].as_str().unwrap())
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let cbox = SalsaBox::new(&crypto_box::PublicKey::from(server_pk), &client_sk);
        (stream, cbox)
    }

    /// Sends one boxed request and opens the reply.
    fn ipc_send_boxed(
        stream: &mut IpcStream,
        cbox: &SalsaBox,
        nonce24: [u8; 24],
        action: &str,
        extra: Value,
    ) -> Value {
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce24);
        let mut inner = json!({ "action": action, "nonce": nonce_b64 });
        for (k, v) in extra.as_object().expect("json object") {
            inner[k.as_str()] = v.clone();
        }
        let ct = cbox
            .encrypt(
                crypto_box::Nonce::from_slice(&nonce24),
                serde_json::to_vec(&inner).unwrap().as_slice(),
            )
            .unwrap();
        let mut msg = nonce24.to_vec();
        msg.extend_from_slice(&ct);
        write_ipc_json(
            stream,
            &json!({
                "action": action,
                "message": base64::engine::general_purpose::STANDARD.encode(&msg),
                "nonce": nonce_b64,
            }),
        )
        .unwrap();
        let outer = read_ipc_json(stream).unwrap().unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(outer["message"].as_str().expect("boxed reply"))
            .unwrap();
        let (rn, ct) = raw.split_at(24);
        let pt = cbox.decrypt(crypto_box::Nonce::from_slice(rn), ct).unwrap();
        serde_json::from_slice(&pt).unwrap()
    }

    /// The official extension sends `set-login` with `id` and no `keys`: it is accepted from an
    /// associated connection whose `id` names an association of the vault, and refused otherwise.
    /// A valid `keys` save works on a fresh, unassociated connection and opens no keyless path,
    /// every message carries a fresh nonce, and a save without the GUI approval never happens.
    #[test]
    fn gui_ipc_set_login_from_associated_connection_without_keys() {
        let ctx = egui::Context::default();
        let mut app = RustPassApp::new_for_test(
            &ctx,
            GuiCliArgs {
                showcase: true,
                ..Default::default()
            },
        );
        let ep = IpcEndpoint::for_test();
        app.browser.start_on_endpoint(ep.clone(), ctx.clone());
        // Fresh nonce per message, as the extension does (`getNonces`): the counter lives in the
        // first four bytes of a fixed base, key exchange and boxed sends in separate ranges.
        let nonce_from = |seq: u32| -> [u8; 24] {
            let mut nonce = *b"setlogin-nonce-012345678";
            nonce[..4].copy_from_slice(&seq.to_be_bytes());
            nonce
        };

        let client_handle = std::thread::spawn(move || {
            let mut seq: u32 = 0x10;
            let mut send = move |stream: &mut IpcStream,
                                 cbox: &SalsaBox,
                                 action: &str,
                                 extra: Value|
                  -> Value {
                seq += 1;
                ipc_send_boxed(stream, cbox, nonce_from(seq), action, extra)
            };

            // 1. Pairing, approved by the GUI loop.
            let (mut stream, cbox) = ipc_connect_and_exchange(&ep, nonce_from(0));
            let id_key_b64 = base64::engine::general_purpose::STANDARD.encode([0x56u8; 32]);
            let assoc = send(
                &mut stream,
                &cbox,
                "associate",
                json!({ "key": id_key_b64.clone() }),
            );
            assert_eq!(assoc["success"], "true", "{assoc}");
            let id = assoc["id"].as_str().unwrap().to_string();

            // 2. set-login as the extension sends it: `id`, no `keys`.
            let saved = send(
                &mut stream,
                &cbox,
                "set-login",
                json!({
                    "id": id.clone(),
                    "login": "saved-from-browser",
                    "password": "from-browser-secret",
                    "url": "https://example.test/login",
                    "submitUrl": "https://example.test/login",
                }),
            );
            assert_eq!(saved["success"], "true", "{saved}");

            // 3. set-login with keys keeps working on the associated connection.
            let saved_keys = send(
                &mut stream,
                &cbox,
                "set-login",
                json!({
                    "keys": [{ "id": id.clone(), "key": id_key_b64.clone() }],
                    "login": "saved-with-keys",
                    "password": "with-keys-secret",
                    "url": "https://example.test/keys",
                }),
            );
            assert_eq!(saved_keys["success"], "true", "{saved_keys}");

            // 4. An `id` that names no association of the vault is refused.
            let unknown = send(
                &mut stream,
                &cbox,
                "set-login",
                json!({
                    "id": "not-an-association",
                    "login": "x",
                    "password": "y",
                    "url": "https://example.test/unknown",
                }),
            );
            assert_eq!(unknown["errorCode"], "8", "{unknown}");

            // 5. A new connection is not associated: an `id`-only save is refused.
            drop(stream);
            let (mut stream, cbox) = ipc_connect_and_exchange(&ep, nonce_from(0x8000_0000));
            let refused = send(
                &mut stream,
                &cbox,
                "set-login",
                json!({
                    "id": id.clone(),
                    "login": "x",
                    "password": "y",
                    "url": "https://example.test/reconnect",
                }),
            );
            assert_eq!(refused["errorCode"], "8", "{refused}");

            // 6. On that same unassociated connection, a valid `keys` save is still accepted,
            //    and it opens no keyless path: the next `id`-only save stays refused.
            let saved_keys = send(
                &mut stream,
                &cbox,
                "set-login",
                json!({
                    "keys": [{ "id": id.clone(), "key": id_key_b64.clone() }],
                    "login": "saved-with-keys-unassociated",
                    "password": "unassociated-keys-secret",
                    "url": "https://example.test/keys-unassociated",
                }),
            );
            assert_eq!(saved_keys["success"], "true", "{saved_keys}");
            let still_refused = send(
                &mut stream,
                &cbox,
                "set-login",
                json!({
                    "id": id.clone(),
                    "login": "x",
                    "password": "y",
                    "url": "https://example.test/still-unassociated",
                }),
            );
            assert_eq!(still_refused["errorCode"], "8", "{still_refused}");

            // 7. A successful test-associate opens the keyless path again.
            let test = send(
                &mut stream,
                &cbox,
                "test-associate",
                json!({ "id": id.clone(), "key": id_key_b64 }),
            );
            assert_eq!(test["success"], "true", "{test}");
            let accepted = send(
                &mut stream,
                &cbox,
                "set-login",
                json!({
                    "id": id,
                    "login": "saved-after-reconnect",
                    "password": "after-reconnect-secret",
                    "url": "https://example.test/after-reconnect",
                }),
            );
            assert_eq!(accepted["success"], "true", "{accepted}");
        });

        // Drive the GUI event loop, approving the pairing and every save.
        let deadline = Instant::now() + Duration::from_secs(15);
        while !client_handle.is_finished() {
            assert!(Instant::now() < deadline, "IPC set-login test timed out");
            app.poll_browser_requests(&ctx);
            if let Some(prompt) = app.browser.prompts.pop_front() {
                match prompt {
                    ActiveBrowserPrompt::Associate {
                        id_key,
                        name_buf,
                        firefox,
                        reply_tx,
                        ..
                    } => app.complete_browser_associate(id_key, name_buf, reply_tx, firefox),
                    ActiveBrowserPrompt::SaveLogin {
                        url,
                        login,
                        password,
                        update_uuid,
                        reply_tx,
                    } => {
                        app.complete_browser_save_login(url, login, password, update_uuid, reply_tx)
                    }
                    other => {
                        drop(other);
                        panic!("only the pairing and save prompts are expected here")
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        client_handle.join().expect("client thread succeeded");
        app.browser.stop();
        let db = app
            .active_session()
            .and_then(|s| s.db.as_ref())
            .expect("the showcase vault is open");
        let usernames: Vec<&str> = db
            .all_entries(false)
            .into_iter()
            .map(|(_, e)| e.username.as_str())
            .collect();
        for expected in [
            "saved-from-browser",
            "saved-with-keys",
            "saved-with-keys-unassociated",
            "saved-after-reconnect",
        ] {
            assert!(usernames.contains(&expected), "{expected} was not saved");
        }
    }
}
