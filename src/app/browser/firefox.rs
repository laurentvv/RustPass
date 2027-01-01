//! An independent listener. A client cannot select this policy in a JSON field.
use super::{
    BrowserChannel, IncomingBrowserRequest, IpcEndpoint, IpcServer, egui, mpsc, read_ipc_json,
    write_ipc_json,
};
use crate::model::Database;
use crate::proxy::BROWSER_ASSOC_KEY;
use crate::proxy::ipc::IpcStream;
use sha2::{Digest, Sha256};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use uuid::Uuid;

fn revision(db: &Database) -> [u8; 32] {
    Sha256::digest(
        db.meta
            .custom_data
            .get(BROWSER_ASSOC_KEY)
            .map_or("", String::as_str)
            .as_bytes(),
    )
    .into()
}

pub(super) struct Peer {
    stream: IpcStream,
    closed: AtomicBool,
    verified: std::sync::OnceLock<[u8; 32]>,
}
impl Peer {
    pub(super) fn live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
    pub(super) fn verified(&self, db: &Database) {
        self.verified.get_or_init(|| revision(db));
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.stream.disconnect_server();
    }
}

#[derive(Default)]
pub(super) struct Listener {
    server: Option<IpcServer>,
    rx: Option<mpsc::Receiver<IncomingBrowserRequest>>,
    peers: Arc<Mutex<Vec<Weak<Peer>>>>,
    scope: Option<(Uuid, Uuid)>,
}

impl Listener {
    pub(super) fn start(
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
                verified: Default::default(),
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
                let response = channel.handle_on_endpoint(&req, true, |inner| {
                    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                    let refused = || serde_json::json!({"error":"Disconnected","errorCode":"15"});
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
                    match reply_rx.recv_timeout(std::time::Duration::from_secs(60)) {
                        Ok(value) => value,
                        Err(_) => {
                            peer.close();
                            ctx.request_repaint();
                            refused()
                        }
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
                if let Some(previous) = peer.verified.get()
                    && previous != current.get_or_insert_with(|| revision(db))
                {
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
