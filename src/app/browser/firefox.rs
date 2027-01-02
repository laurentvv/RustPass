//! An independent listener. A client cannot select this policy in a JSON field.
mod search;
pub(super) use search::Selection;

use super::{
    BrowserChannel, IncomingBrowserRequest, IpcEndpoint, IpcServer, egui, mpsc, read_ipc_json,
    write_ipc_json,
};
use crate::model::Database;
use crate::proxy::firefox_permissions::revision;
use crate::proxy::ipc::IpcStream;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Each queued request owns an unstarted clock until its first visible frame.
#[derive(Default)]
pub(super) struct ApprovalWindow(Option<Instant>);

impl ApprovalWindow {
    fn remaining(&mut self, now: Instant) -> Duration {
        self.0
            .get_or_insert_with(|| now + Duration::from_secs(60))
            .saturating_duration_since(now)
    }

    pub(super) fn show(&mut self, ctx: &egui::Context) -> bool {
        let remaining = self.remaining(Instant::now());
        ctx.request_repaint_after(remaining);
        !remaining.is_zero()
    }

    pub(super) fn countdown(&mut self, ctx: &egui::Context) -> u64 {
        let left = self.remaining(Instant::now());
        if left.is_zero() {
            return 0;
        }
        let seconds = left.as_secs() + u64::from(left.subsec_nanos() != 0);
        ctx.request_repaint_after(left - Duration::from_secs(seconds - 1));
        seconds
    }

    pub(super) fn expired(&self) -> bool {
        self.0.is_some_and(|end| Instant::now() >= end)
    }
}

#[derive(PartialEq, Eq)]
struct Verified {
    vault: Uuid,
    revision: [u8; 32],
    id: String,
}

#[derive(Default)]
struct Session(Mutex<Option<Verified>>);

impl Session {
    fn clear(&self) -> bool {
        let Ok(mut verified) = self.0.lock() else {
            return false;
        };
        *verified = None;
        true
    }

    fn verify(&self, db: &Database, id: &str, key: &str) -> bool {
        use crate::proxy::{FIREFOX, verify_association_for};

        let Ok(mut verified) = self.0.lock() else {
            return false;
        };
        if id.is_empty() || !verify_association_for(db, id, key, Some(FIREFOX)) {
            *verified = None;
            return false;
        }
        let current = Verified {
            vault: db.root.uuid,
            revision: revision(db),
            id: id.to_owned(),
        };
        if verified.as_ref().is_some_and(|old| old != &current) {
            *verified = None;
            return false;
        }
        *verified = Some(current);
        true
    }

    // Only the connection that just added a grant rebinds its own revision, so the
    // approved reply and the next silent fill are not cut off by a session drop.
    // External removals (Vault settings) do not rebind and therefore close sessions.
    fn rebind(&self, db: &Database) {
        if let Ok(mut guard) = self.0.lock()
            && let Some(current) = guard.as_mut()
            && current.vault == db.root.uuid
        {
            current.revision = revision(db);
        }
    }

    fn stale(&self, db: &Database, cached: &mut Option<[u8; 32]>) -> bool {
        let Ok(verified) = self.0.lock() else {
            return true;
        };
        verified.as_ref().is_some_and(|old| {
            old.vault != db.root.uuid || old.revision != *cached.get_or_insert_with(|| revision(db))
        })
    }
}

pub(super) struct Peer {
    stream: IpcStream,
    closed: AtomicBool,
    session: Session,
}
impl Peer {
    pub(super) fn live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
    pub(super) fn verify(&self, db: &Database, id: &str, key: &str) -> bool {
        self.live() && self.session.verify(db, id, key)
    }
    pub(super) fn list(&self, db: &Database, request: &serde_json::Value) -> serde_json::Value {
        if !self.live() {
            return serde_json::json!({"error":"Disconnected","errorCode":"15"});
        }
        search::list(&self.session, db, request)
    }

    pub(super) fn select(&self, db: &Database, req: &serde_json::Value) -> Option<Selection> {
        if !self.live() {
            return None;
        }
        search::select(&self.session, db, req)
    }

    pub(super) fn select_remembered(
        &self,
        db: &Database,
        req: &serde_json::Value,
    ) -> Option<Selection> {
        if !self.live() {
            return None;
        }
        search::select_remembered(&self.session, db, req)
    }

    pub(super) fn remember_grant(
        &self,
        db: &mut Database,
        req: &serde_json::Value,
        uuid: &str,
        page: &str,
    ) -> bool {
        if !self.live() {
            return false;
        }
        if !search::store_grant(&self.session, db, req, uuid, page) {
            return false;
        }
        self.session.rebind(db);
        true
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.stream.disconnect_server();
    }
}

#[derive(Default)]
pub(super) struct Listener {
    server: Option<IpcServer>,
    retry: Option<(Instant, Duration)>,
    rx: Option<mpsc::Receiver<IncomingBrowserRequest>>,
    peers: Arc<Mutex<Vec<Weak<Peer>>>>,
    scope: Option<(Uuid, Uuid)>,
}

impl Listener {
    pub(super) fn ensure_started(
        &mut self,
        ctx: &egui::Context,
        now: Instant,
        endpoint: impl FnOnce() -> std::io::Result<IpcEndpoint>,
    ) {
        if self.server.is_some() {
            return;
        }
        if let Some((due, _)) = self.retry
            && now < due
        {
            ctx.request_repaint_after(due - now);
            return;
        }
        match endpoint()
            .map_err(|e| super::IpcBindError::Os(e.to_string()))
            .and_then(|ep| self.start(ep, ctx.clone()))
        {
            Ok(()) => self.retry = None,
            Err(error) => {
                let delay = self.retry.map_or(Duration::from_secs(1), |(_, d)| {
                    (d * 2).min(Duration::from_secs(60))
                });
                if self.retry.is_none() {
                    eprintln!("Firefox listener unavailable, retrying: {error}");
                }
                self.retry = Some((now + delay, delay));
                ctx.request_repaint_after(delay);
            }
        }
    }

    fn start(
        &mut self,
        endpoint: IpcEndpoint,
        ctx: egui::Context,
    ) -> Result<(), super::IpcBindError> {
        let (tx, rx) = mpsc::channel();
        let peers = self.peers.clone();
        let server = IpcServer::start(endpoint, move |mut stream| {
            let Ok(control) = stream.try_clone() else {
                return;
            };
            let peer = Arc::new(Peer {
                stream: control,
                closed: AtomicBool::new(false),
                session: Session::default(),
            });
            {
                let Ok(mut clients) = peers.lock() else {
                    return;
                };
                clients.retain(|c| c.strong_count() > 0);
                clients.push(Arc::downgrade(&peer));
            }
            // Keep observing EOF even while the GUI is waiting for a pairing decision.
            let Ok(mut reader) = stream.try_clone() else {
                return;
            };
            let (send, requests) = mpsc::sync_channel(1);
            let watch = peer.clone();
            let wake = ctx.clone();
            std::thread::spawn(move || {
                while let Ok(Some(request)) = read_ipc_json(&mut reader) {
                    if send.try_send(request).is_err() {
                        break;
                    }
                }
                watch.close();
                wake.request_repaint();
            });
            let mut channel = BrowserChannel::new();
            for req in requests {
                if !peer.live() {
                    break;
                }
                // Requests are serialized here, including failed key exchanges.
                if req["action"] == "change-public-keys" && !peer.session.clear() {
                    break;
                }
                let response = channel.handle_on_endpoint(&req, true, |inner| {
                    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                    let refused = || serde_json::json!({"error":"Disconnected","errorCode":"15"});
                    if inner["action"] == "associate" && !peer.session.clear() {
                        peer.close();
                        return refused();
                    }
                    if tx
                        .send(IncomingBrowserRequest {
                            inner: inner.clone(),
                            reply_tx,
                            firefox: Some(peer.clone()),
                        })
                        .is_err()
                    {
                        return refused();
                    }
                    ctx.request_repaint();
                    // The UI owns the approval deadline. A dropped prompt or a
                    // disconnected peer releases the sender, including while queued.
                    let fill = inner["action"] == "get-logins"
                        && inner["url"]
                            .as_str()
                            .is_some_and(|url| url.starts_with("keepassxc://by-uuid/"));
                    if inner["action"] == "associate" || fill {
                        reply_rx.recv().unwrap_or_else(|_| refused())
                    } else {
                        reply_rx
                            .recv_timeout(Duration::from_secs(60))
                            .unwrap_or_else(|_| {
                                peer.close();
                                ctx.request_repaint();
                                refused()
                            })
                    }
                });
                if !peer.live() || write_ipc_json(&mut stream, &response).is_err() {
                    break;
                }
            }
            peer.close();
        })?;
        self.server = Some(server);
        self.rx = Some(rx);
        Ok(())
    }

    pub(super) fn invalidate(&mut self) {
        if let Ok(mut peers) = self.peers.lock() {
            for peer in peers.drain(..).filter_map(|p| p.upgrade()) {
                peer.close();
            }
        }
    }

    pub(super) fn sync(&mut self, session: Option<&super::super::VaultSession>) {
        // The save worker temporarily owns the database. Never mistake that for a lock.
        if let Some(s) = session
            && s.saving
            && !s.lock_after_save
            && self.scope.is_some_and(|(id, _)| id == s.id)
        {
            return;
        }
        let scope = session.and_then(|s| s.db.as_ref().map(|db| (s.id, db.root.uuid)));

        if scope != self.scope {
            self.invalidate();
            self.scope = scope;
        } else if let Some(db) = session.and_then(|s| s.db.as_ref())
            && let Ok(peers) = self.peers.lock()
        {
            // Revalidate on any change to the association records, including revocation.
            let mut current = None;
            for peer in peers.iter().filter_map(Weak::upgrade) {
                if peer.session.stale(db, &mut current) {
                    peer.close();
                }
            }
        }
    }

    pub(super) fn drain(&self, incoming: &mut Vec<IncomingBrowserRequest>) {
        if let Some(rx) = &self.rx {
            incoming.extend(
                rx.try_iter()
                    .filter(|req| req.firefox.as_ref().is_some_and(|p| p.live())),
            );
        }
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.server.take();
        self.invalidate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paired_vault() -> (Database, String) {
        use crate::proxy::{FIREFOX, save_association, save_vault_association};
        use base64::Engine as _;

        let mut db = Database::new("Fixture");
        let key = [7; 32];
        save_association(&mut db, "one", "Firefox", &key, Some(FIREFOX));
        save_association(&mut db, "two", "Firefox", &key, Some(FIREFOX));
        save_vault_association(&mut db, "legacy", "Other", &key);
        (db, base64::engine::general_purpose::STANDARD.encode(key))
    }

    #[test]
    fn firefox_session_binds_the_verified_pairing_and_clears_on_failure() {
        let (db, key) = paired_vault();
        let session = Session::default();
        assert!(!session.verify(&db, "legacy", &key));
        assert!(!session.verify(&db, "", &key));
        assert!(session.verify(&db, "one", &key));
        assert!(session.verify(&db, "one", &key));
        assert!(!session.verify(&db, "two", &key));
        assert!(session.0.lock().unwrap().is_none());
        assert!(session.verify(&db, "one", &key));
        assert!(!session.verify(&db, "one", "invalid"));
        assert!(session.0.lock().unwrap().is_none());
        assert!(session.verify(&db, "one", &key));
        assert!(session.clear());
        assert!(session.0.lock().unwrap().is_none());
    }

    #[test]
    fn firefox_session_detects_opt_out_revocation_and_vault_switch() {
        use crate::proxy::set_firefox_search_enabled;

        let (mut db, key) = paired_vault();
        let session = Session::default();
        assert!(set_firefox_search_enabled(&mut db, "one", &[7; 32], true));
        assert!(session.verify(&db, "one", &key));
        assert!(!session.stale(&db, &mut None));
        let mut other = db.clone();
        other.root.uuid = Uuid::new_v4();
        assert!(session.stale(&other, &mut None));
        assert!(set_firefox_search_enabled(&mut db, "one", &[7; 32], false));
        assert!(session.stale(&db, &mut None));
        db.meta.custom_data.remove(crate::proxy::BROWSER_ASSOC_KEY);
        assert!(session.stale(&db, &mut None));
        assert!(!session.verify(&db, "one", &key));
    }

    #[test]
    fn firefox_grant_write_rebinds_only_when_rebinding_the_owning_session() {
        use crate::proxy::{set_firefox_grant, set_firefox_search_enabled};

        let (mut db, key) = paired_vault();
        assert!(set_firefox_search_enabled(&mut db, "one", &[7; 32], true));
        let session = Session::default();
        assert!(session.verify(&db, "one", &key));

        // An external grant change (e.g. another write or settings revoke) makes
        // this session stale until a fresh verification or explicit own-write rebind.
        assert!(set_firefox_grant(
            &mut db,
            "one",
            &[7; 32],
            "https://example.test",
            &"a".repeat(32),
            true,
        ));
        assert!(session.stale(&db, &mut None));
        assert!(!session.verify(&db, "one", &key));
        assert!(session.verify(&db, "one", &key));

        // Own grant write followed by rebind keeps the session live without closing it.
        assert!(set_firefox_grant(
            &mut db,
            "one",
            &[7; 32],
            "https://other.test",
            &"b".repeat(32),
            true,
        ));
        assert!(session.stale(&db, &mut None));
        session.rebind(&db);
        assert!(!session.stale(&db, &mut None));

        // Revoking a grant later is external to the session and closes it via stale().
        assert!(set_firefox_grant(
            &mut db,
            "one",
            &[7; 32],
            "https://example.test",
            &"a".repeat(32),
            false,
        ));
        assert!(session.stale(&db, &mut None));
    }

    #[test]
    fn firefox_queued_pairing_gets_a_full_minute_once_shown() {
        let mut first = ApprovalWindow::default();
        let mut queued = ApprovalWindow::default();
        let start = Instant::now();
        let minute = Duration::from_secs(60);
        assert_eq!(first.remaining(start), minute);
        let shown = start + 2 * minute;
        assert_eq!(first.remaining(shown), Duration::ZERO);
        assert_eq!(queued.remaining(shown), minute);
        assert_eq!(
            queued.remaining(shown + Duration::from_secs(59)),
            Duration::from_secs(1)
        );
        assert_eq!(queued.remaining(shown + minute), Duration::ZERO);
        assert_eq!(queued.remaining(shown + 2 * minute), Duration::ZERO);
    }

    #[test]
    fn firefox_listener_retries_only_when_due_and_caps_delay() {
        let mut listener = Listener::default();
        let ctx = egui::Context::default();
        let mut now = Instant::now();
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
            listener.ensure_started(&ctx, now, || Err(std::io::Error::other("not ready")));
            let delay = Duration::from_secs(seconds);
            now += delay;
            assert_eq!(listener.retry, Some((now, delay)));
            listener.ensure_started(&ctx, now - Duration::from_millis(1), || {
                panic!("early retry")
            });
        }
    }
}
