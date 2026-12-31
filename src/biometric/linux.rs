//! Linux quick unlock. fprintd authenticates the calling user on the system bus.
//! The application enforces that check. The kernel keyring itself does not verify fingerprints.
use super::{BiometricError, Duration, Instant, Uuid, Zeroizing};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use dbus::{Path, blocking::Connection, channel::Channel, message::MatchRule};
use linux_keyutils::{Key, KeyPermissions, KeyRing, KeyRingIdentifier, Permission};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const SERVICE: &str = "net.reactivated.Fprint";
const DEVICE: &str = "net.reactivated.Fprint.Device";
const TIMEOUT: Duration = Duration::from_secs(3);

fn unavailable<T>(_: T) -> BiometricError {
    BiometricError::Unavailable
}

struct Reader {
    bus: Connection,
    owner: String,
    path: Path<'static>,
}

impl Reader {
    fn find() -> Result<Self, BiometricError> {
        // Do not trust a session bus or an environment-provided bus address.
        let mut channel =
            Channel::open_private("unix:path=/run/dbus/system_bus_socket").map_err(unavailable)?;
        channel.register().map_err(unavailable)?;
        let bus = Connection::from(channel);
        let (paths,): (Vec<Path<'static>>,) = bus
            .with_proxy(SERVICE, "/net/reactivated/Fprint/Manager", TIMEOUT)
            .method_call("net.reactivated.Fprint.Manager", "GetDevices", ())
            .map_err(unavailable)?;
        let (owner,): (String,) = bus
            .with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", TIMEOUT)
            .method_call("org.freedesktop.DBus", "GetNameOwner", (SERVICE,))
            .map_err(unavailable)?;
        for path in paths {
            // An empty username selects the process owner, regardless of $USER.
            let enrolled: Result<(Vec<String>,), _> = bus
                .with_proxy(owner.as_str(), path.clone(), TIMEOUT)
                .method_call(DEVICE, "ListEnrolledFingers", ("",));
            if enrolled.is_ok_and(|(fingers,)| !fingers.is_empty()) {
                return Ok(Self { bus, owner, path });
            }
        }
        Err(BiometricError::Unavailable)
    }

    fn verify(&self, cancel: &AtomicBool) -> Result<(), BiometricError> {
        if cancel.load(Ordering::Acquire) {
            return Err(BiometricError::Cancelled);
        }
        let device = self
            .bus
            .with_proxy(self.owner.as_str(), self.path.clone(), TIMEOUT);
        let (): () = device
            .method_call(DEVICE, "Claim", ("",))
            .map_err(unavailable)?;
        // Only accept events from the exact daemon and device we claimed.
        let rule = verification_rule(self.owner.clone(), self.path.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        self.bus
            .add_match(rule, move |(status, done): (String, bool), _, _| {
                if let Some(result) = scan_result(&status, done) {
                    let _ = tx.send(result);
                }
                true
            })
            .map_err(unavailable)?;
        let (): () = device
            .method_call(DEVICE, "VerifyStart", ("any",))
            .map_err(unavailable)?;
        let deadline = Instant::now() + Duration::from_secs(25);
        let result = loop {
            if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                break Err(BiometricError::Cancelled);
            }
            if let Ok(result) = rx.try_recv() {
                break result;
            }
            self.bus
                .process(Duration::from_millis(100))
                .map_err(unavailable)?;
        };
        // The private connection also drops the claim on every early error.
        let _: Result<(), _> = device.method_call(DEVICE, "VerifyStop", ());
        let _: Result<(), _> = device.method_call(DEVICE, "Release", ());
        result
    }
}

fn verification_rule(owner: String, path: Path<'static>) -> MatchRule<'static> {
    MatchRule::new_signal(DEVICE, "VerifyStatus")
        .with_strict_sender(owner)
        .with_path(path)
}

fn scan_result(status: &str, done: bool) -> Option<Result<(), BiometricError>> {
    match (status, done) {
        ("verify-match", true) => Some(Ok(())),
        (
            "verify-retry-scan"
            | "verify-swipe-too-short"
            | "verify-finger-not-centered"
            | "verify-remove-and-retry"
            | "verify-too-fast",
            false,
        ) => None,
        ("verify-no-match", _) => Some(Err(BiometricError::Failed(
            "Fingerprint not recognized".into(),
        ))),
        _ => Some(Err(BiometricError::Unavailable)),
    }
}

pub(super) fn platform_is_available() -> bool {
    Reader::find().is_ok()
}

pub(super) fn platform_verify(_: &str) -> Result<(), BiometricError> {
    Reader::find()?.verify(&AtomicBool::new(false))
}

struct ProcessKey(Key);
impl Drop for ProcessKey {
    fn drop(&mut self) {
        let _ = self.0.revoke();
    }
}

pub(super) struct WrappedKey {
    wrapping_key: ProcessKey,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

impl WrappedKey {
    pub(super) fn seal(key: &[u8; 32], ttl: Duration) -> Result<Arc<Self>, BiometricError> {
        let ring =
            KeyRing::from_special_id(KeyRingIdentifier::Process, true).map_err(unavailable)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *secret).map_err(unavailable)?;
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(unavailable)?;
        let ciphertext = XChaCha20Poly1305::new((&*secret).into())
            .encrypt(&XNonce::from(nonce), key.as_slice())
            .map_err(unavailable)?;
        let wrapping_key = ProcessKey(
            ring.add_key(&format!("rustpass-{}", Uuid::new_v4()), &*secret)
                .map_err(unavailable)?,
        );
        wrapping_key
            .0
            .set_timeout(ttl.as_secs().clamp(1, u32::MAX.into()) as usize)
            .map_err(unavailable)?;
        let mut permissions = KeyPermissions::new();
        permissions.set_posessor_perms(Permission::READ | Permission::WRITE | Permission::SEARCH);
        wrapping_key.0.set_perms(permissions).map_err(unavailable)?;
        Ok(Arc::new(Self {
            wrapping_key,
            nonce,
            ciphertext,
        }))
    }

    pub(super) fn open(
        &self,
        cancelled: &AtomicBool,
    ) -> Result<Zeroizing<[u8; 32]>, BiometricError> {
        Reader::find()?.verify(cancelled)?;
        if cancelled.load(Ordering::Acquire) {
            return Err(BiometricError::Cancelled);
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        if self
            .wrapping_key
            .0
            .read(&mut *secret)
            .map_err(unavailable)?
            != secret.len()
        {
            return Err(BiometricError::Unavailable);
        }
        let bytes = Zeroizing::new(
            XChaCha20Poly1305::new((&*secret).into())
                .decrypt(&XNonce::from(self.nonce), self.ciphertext.as_slice())
                .map_err(unavailable)?,
        );
        if bytes.len() != 32 {
            return Err(BiometricError::Unavailable);
        }
        let mut out = Zeroizing::new([0; 32]);
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

#[test]
fn verification_requires_the_claimed_reader_and_daemon() {
    let rule = verification_rule(":1.12".into(), "/reader/1".into());
    for (sender, path, expected) in [
        (":1.12", "/reader/1", true),
        (":1.13", "/reader/1", false),
        (":1.12", "/reader/2", false),
    ] {
        let mut message = dbus::Message::new_signal(path, DEVICE, "VerifyStatus")
            .expect("construct a test VerifyStatus signal");
        message.set_sender(Some(sender.into()));
        assert_eq!(rule.matches(&message), expected);
    }
}

#[test]
fn accepts_only_a_completed_fingerprint_match() {
    assert_eq!(scan_result("verify-match", true), Some(Ok(())));
    assert_eq!(scan_result("verify-retry-scan", false), None);
    for (status, done) in [
        ("verify-match", false),
        ("verify-no-match", true),
        ("verify-disconnected", true),
        ("unknown", true),
    ] {
        assert!(matches!(scan_result(status, done), Some(Err(_))));
    }
}

#[test]
#[ignore = "requires fprintd, an enrolled reader and Linux process keyrings"]
fn fingerprint_round_trip() {
    let key = [0x52; 32];
    let wrapped = WrappedKey::seal(&key, Duration::from_secs(60))
        .expect("seal a temporary key in the Linux process keyring");
    eprintln!("Touch the fingerprint reader.");
    assert_eq!(
        *wrapped
            .open(&AtomicBool::new(false))
            .expect("verify the enrolled fingerprint and open the wrapped key"),
        key
    );
}
