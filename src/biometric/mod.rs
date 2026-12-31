//! Session-scoped biometric quick unlock. Windows uses Hello and DPAPI.
//! macOS uses a nonpersistent Secure Enclave key gated by Touch ID.
//! Linux uses fprintd and a process-keyring-backed wrapping key.
//! The token is never saved with the vault or preferences.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos::platform_is_available;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{platform_is_available, platform_verify};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Maximum lifetime of a session-scoped quick-unlock token before requiring the master password.
pub const QUICK_UNLOCK_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// Why a biometric quick-unlock attempt could not proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BiometricError {
    /// Biometric hardware or OS user-verification is not available/configured on this machine.
    Unavailable,
    /// The user dismissed or cancelled the OS verification prompt.
    Cancelled,
    /// The quick-unlock session token expired; full master password is required.
    Expired,
    /// The vault file path or root UUID no longer matches the sealed token.
    VaultMismatch,
    /// OS verification or memory protection returned an error.
    Failed(String),
}

impl fmt::Display for BiometricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("biometric verification is unavailable"),
            Self::Cancelled => f.write_str("biometric verification was cancelled"),
            Self::Expired => f.write_str("quick unlock expired"),
            Self::VaultMismatch => f.write_str("vault no longer matches quick-unlock session"),
            Self::Failed(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for BiometricError {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum QuickUnlockPolicy {
    Standard,
    MacUserPresence,
}

/// Session-only encrypted composite key held in RAM while a vault tab is locked.
#[derive(Clone)]
pub struct SealedQuickUnlock {
    pub(crate) token_id: Uuid,
    pub(crate) policy: QuickUnlockPolicy,
    vault_path: PathBuf,
    database_id: Uuid,
    #[cfg(all(target_os = "macos", not(test)))]
    wrapped: macos::WrappedKey,
    #[cfg(all(target_os = "linux", not(test)))]
    wrapped: std::sync::Arc<linux::WrappedKey>,
    #[cfg(any(not(any(target_os = "macos", target_os = "linux")), test))]
    /// 32-byte composite key (exact multiple of `CRYPTPROTECTMEMORY_BLOCK_SIZE = 16`), encrypted
    /// in-place on Windows via `CryptProtectMemory`.
    protected_key: Zeroizing<[u8; 32]>,
    #[cfg(any(not(any(target_os = "macos", target_os = "linux")), test))]
    os_protected: bool,
    expires_at: Instant,
}

impl SealedQuickUnlock {
    /// Seals `composite_key` in memory for `(vault_path, database_id)` until `Instant::now() + ttl`.
    pub fn seal(
        vault_path: PathBuf,
        database_id: Uuid,
        composite_key: &[u8; 32],
        ttl: Duration,
    ) -> Result<Self, BiometricError> {
        Self::seal_with_policy(
            vault_path,
            database_id,
            composite_key,
            ttl,
            QuickUnlockPolicy::Standard,
        )
    }

    pub(crate) fn seal_with_policy(
        vault_path: PathBuf,
        database_id: Uuid,
        composite_key: &[u8; 32],
        ttl: Duration,
        policy: QuickUnlockPolicy,
    ) -> Result<Self, BiometricError> {
        #[cfg(any(not(any(target_os = "macos", target_os = "linux")), test))]
        let (protected_key, os_protected) = {
            let mut buf = Zeroizing::new(*composite_key);
            let protected = protect_memory_in_place(&mut buf)?;
            (buf, protected)
        };
        Ok(Self {
            token_id: Uuid::new_v4(),
            policy,
            vault_path,
            database_id,
            #[cfg(all(target_os = "macos", not(test)))]
            wrapped: macos::WrappedKey::seal(composite_key, policy)?,
            #[cfg(all(target_os = "linux", not(test)))]
            wrapped: linux::WrappedKey::seal(composite_key, ttl)?,
            #[cfg(any(not(any(target_os = "macos", target_os = "linux")), test))]
            protected_key,
            #[cfg(any(not(any(target_os = "macos", target_os = "linux")), test))]
            os_protected,
            expires_at: Instant::now() + ttl,
        })
    }

    pub(crate) fn authenticate(
        &self,
        verifier: &dyn BiometricVerifier,
        path: &Path,
        prompt: &str,
        cancelled: &AtomicBool,
    ) -> Result<Zeroizing<[u8; 32]>, BiometricError> {
        // Touch ID and fprintd are checked inside the respective open operations.
        if !cfg!(all(
            any(target_os = "macos", target_os = "linux"),
            not(test)
        )) {
            verifier.verify(prompt)?;
        }
        self.unseal_inner(path, Instant::now(), cancelled)
    }

    /// Returns `true` when this token is still valid for `path` at `now`.
    #[must_use]
    pub fn is_valid_for(&self, path: &Path, now: Instant) -> bool {
        now < self.expires_at && self.vault_path == path
    }

    /// Root group UUID that the reopened vault must still match.
    #[must_use]
    pub const fn database_id(&self) -> Uuid {
        self.database_id
    }

    /// On macOS the OS prompts during decryption. Windows requires prior Hello verification.
    pub fn unseal(&self, path: &Path, now: Instant) -> Result<Zeroizing<[u8; 32]>, BiometricError> {
        self.unseal_inner(path, now, &AtomicBool::new(false))
    }

    fn unseal_inner(
        &self,
        path: &Path,
        now: Instant,
        _cancelled: &AtomicBool,
    ) -> Result<Zeroizing<[u8; 32]>, BiometricError> {
        if now >= self.expires_at {
            return Err(BiometricError::Expired);
        }
        if self.vault_path != path {
            return Err(BiometricError::VaultMismatch);
        }
        #[cfg(all(target_os = "macos", not(test)))]
        let out = self.wrapped.open()?;
        #[cfg(all(target_os = "linux", not(test)))]
        let out = self.wrapped.open(_cancelled)?;
        #[cfg(any(not(any(target_os = "macos", target_os = "linux")), test))]
        let out = {
            let mut out = self.protected_key.clone();
            if self.os_protected {
                unprotect_memory_in_place(&mut out)?;
            }
            out
        };
        if Instant::now() >= self.expires_at {
            return Err(BiometricError::Expired);
        }
        Ok(out)
    }
}

/// Platform biometric / user-presence verification backend (injectable for tests).
pub trait BiometricVerifier: Send + Sync {
    /// Returns `true` if biometric / OS user verification is configured and ready.
    fn is_available(&self) -> bool;

    /// A temporarily inaccessible sensor may still support creating a protected token.
    fn can_seal(&self) -> bool {
        self.is_available()
    }

    /// Prompts the user for OS biometric/PIN verification and blocks until resolved.
    fn verify(&self, prompt: &str) -> Result<(), BiometricError>;
}

/// Default OS-backed biometric verifier.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemBiometricVerifier;

impl BiometricVerifier for SystemBiometricVerifier {
    fn is_available(&self) -> bool {
        platform_is_available()
    }

    #[cfg(target_os = "macos")]
    fn can_seal(&self) -> bool {
        macos::can_seal()
    }

    fn verify(&self, prompt: &str) -> Result<(), BiometricError> {
        platform_verify(prompt)
    }
}

// ---------------------------------------------------------------------------
// Platform memory protection (DPAPI CryptProtectMemory on Windows)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn protect_memory_in_place(buf: &mut [u8; 32]) -> Result<bool, BiometricError> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
    };
    // SAFETY: `buf` is 32 bytes, an exact multiple of CRYPTPROTECTMEMORY_BLOCK_SIZE (16).
    let ok = unsafe {
        CryptProtectMemory(
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            CRYPTPROTECTMEMORY_SAME_PROCESS,
        )
    };
    if ok == 0 {
        return Err(BiometricError::Failed(
            "CryptProtectMemory failed".to_string(),
        ));
    }
    Ok(true)
}

#[cfg(windows)]
fn unprotect_memory_in_place(buf: &mut [u8; 32]) -> Result<(), BiometricError> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECTMEMORY_SAME_PROCESS, CryptUnprotectMemory,
    };
    // SAFETY: `buf` was encrypted in this process with `CRYPTPROTECTMEMORY_SAME_PROCESS`.
    let ok = unsafe {
        CryptUnprotectMemory(
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            CRYPTPROTECTMEMORY_SAME_PROCESS,
        )
    };
    if ok == 0 {
        return Err(BiometricError::Failed(
            "CryptUnprotectMemory failed".to_string(),
        ));
    }
    Ok(())
}

#[cfg(all(
    not(windows),
    any(not(any(target_os = "macos", target_os = "linux")), test)
))]
fn protect_memory_in_place(_buf: &mut [u8; 32]) -> Result<bool, BiometricError> {
    Ok(false)
}

#[cfg(all(
    not(windows),
    any(not(any(target_os = "macos", target_os = "linux")), test)
))]
fn unprotect_memory_in_place(_buf: &mut [u8; 32]) -> Result<(), BiometricError> {
    Ok(())
}

// ---------------------------------------------------------------------------
// Platform biometric verification (Windows Hello on Windows; stub elsewhere)
// ---------------------------------------------------------------------------

#[cfg(windows)]
struct WinRt;

#[cfg(windows)]
impl WinRt {
    fn initialize() -> Result<Self, BiometricError> {
        use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
        // SAFETY: called on the probe or verification worker. Drop balances successful calls.
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.map_err(|_| BiometricError::Unavailable)?;
        Ok(Self)
    }
}

#[cfg(windows)]
impl Drop for WinRt {
    fn drop(&mut self) {
        // SAFETY: this guard stays on the worker which initialized WinRT.
        unsafe { windows::Win32::System::WinRT::RoUninitialize() };
    }
}

#[cfg(windows)]
fn platform_is_available() -> bool {
    use windows::Security::Credentials::UI::{
        UserConsentVerifier, UserConsentVerifierAvailability,
    };
    let Ok(_runtime) = WinRt::initialize() else {
        return false;
    };
    UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.join())
        .is_ok_and(|avail| avail == UserConsentVerifierAvailability::Available)
}

#[cfg(windows)]
fn platform_verify(prompt: &str) -> Result<(), BiometricError> {
    use windows::Foundation::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::core::{HSTRING, factory};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };

    let _runtime = WinRt::initialize()?;

    let avail = UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.join())
        .map_err(|e| BiometricError::Failed(e.to_string()))?;
    if avail != UserConsentVerifierAvailability::Available {
        return Err(BiometricError::Unavailable);
    }

    let interop: IUserConsentVerifierInterop =
        factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
            .map_err(|e| BiometricError::Failed(e.to_string()))?;

    // Never attach a Hello request to an unrelated foreground application.
    // SAFETY: the OS returns a borrowed handle and owner points to a live u32.
    let mut owner = 0;
    let raw_hwnd = unsafe { GetForegroundWindow() };
    if raw_hwnd.is_null()
        || unsafe { GetWindowThreadProcessId(raw_hwnd, &mut owner) } == 0
        || owner != std::process::id()
    {
        return Err(BiometricError::Cancelled);
    }
    let hwnd = HWND(raw_hwnd);
    let message = HSTRING::from(prompt);

    // SAFETY: `hwnd` is a valid Win32 window handle and `message` outlives the interop call.
    let op: IAsyncOperation<UserConsentVerificationResult> =
        unsafe { interop.RequestVerificationForWindowAsync(hwnd, &message) }
            .map_err(|e| BiometricError::Failed(e.to_string()))?;
    let result = op
        .join()
        .map_err(|e| BiometricError::Failed(e.to_string()))?;

    match result {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::Canceled => Err(BiometricError::Cancelled),
        UserConsentVerificationResult::DeviceNotPresent
        | UserConsentVerificationResult::NotConfiguredForUser
        | UserConsentVerificationResult::DisabledByPolicy => Err(BiometricError::Unavailable),
        other => Err(BiometricError::Failed(format!(
            "Windows Hello verification did not succeed ({other:?})"
        ))),
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn platform_is_available() -> bool {
    false
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform_verify(_prompt: &str) -> Result<(), BiometricError> {
    Err(BiometricError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_quick_unlock_roundtrips_and_enforces_path_and_expiry() {
        let key = [0xA5u8; 32];
        let path = PathBuf::from("vault.kdbx");
        let db_id = Uuid::new_v4();

        let sealed = SealedQuickUnlock::seal(path.clone(), db_id, &key, Duration::from_secs(60))
            .expect("seal");
        assert_eq!(sealed.database_id(), db_id);
        #[cfg(windows)]
        {
            assert!(sealed.os_protected);
            assert_ne!(
                &*sealed.protected_key, &key,
                "composite key must not sit in plaintext RAM on Windows"
            );
        }

        let now = Instant::now();
        assert!(sealed.is_valid_for(&path, now));
        assert!(!sealed.is_valid_for(Path::new("other.kdbx"), now));

        let unsealed = sealed.unseal(&path, now).expect("unseal");
        assert_eq!(*unsealed, key);

        assert_eq!(
            sealed.unseal(Path::new("other.kdbx"), now),
            Err(BiometricError::VaultMismatch)
        );
        let expired = now + Duration::from_secs(120);
        assert!(!sealed.is_valid_for(&path, expired));
        assert_eq!(sealed.unseal(&path, expired), Err(BiometricError::Expired));
    }

    struct MockVerifier {
        available: bool,
        allow: std::sync::atomic::AtomicBool,
    }

    impl BiometricVerifier for MockVerifier {
        fn is_available(&self) -> bool {
            self.available
        }

        fn verify(&self, _prompt: &str) -> Result<(), BiometricError> {
            if self.allow.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(())
            } else {
                Err(BiometricError::Cancelled)
            }
        }
    }

    #[test]
    fn gui_quick_unlock_seals_on_lock_handles_cancel_and_reopens_vault() {
        use crate::app::{RustPassApp, VaultSession};
        use crate::cli::GuiCliArgs;
        use crate::crypto::kdf::MasterCredentials;
        use crate::i18n::Language;
        use crate::model::{Argon2Variant, Database, Entry, KdfConfig};
        use crate::ui::palette::PaletteAction;
        use eframe::egui;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let ctx = egui::Context::default();
        let path = std::env::temp_dir().join(format!(
            "rustpass_bio_test_{}_{}.kdbx",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let creds = MasterCredentials::with_password("BioMaster#2026!");
        let mut db = Database::new("BioVault");
        db.kdf = KdfConfig::Argon2 {
            variant: Argon2Variant::Argon2id,
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
            version: 0x13,
            salt: [8u8; 32],
        };
        db.root.entries.push(Entry::new("SecretEntry"));
        let fp = db.save_atomic_with_fingerprint(&path, &creds).unwrap();

        let mock = Arc::new(MockVerifier {
            available: true,
            allow: AtomicBool::new(false),
        });
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.enable_quick_unlock_for_test(true);
        app.set_biometric_verifier_for_test(Arc::clone(&mock) as Arc<dyn BiometricVerifier>);
        app.push_session_for_test(VaultSession::from_unlocked_with_fingerprint(
            Some(path.clone()),
            creds,
            db,
            Some(fp),
        ));

        // 1. Lock -> seals composite key in memory, drops plaintext credentials and db.
        app.trigger_action_for_test(PaletteAction::LockVault);
        {
            let sess = app.active_session_for_test().unwrap();
            assert!(sess.db.is_none());
            assert!(sess.credentials.composite_key().is_err());
            assert!(sess.sealed_quick_unlock.is_some());
        }

        // Render locked tab screen across all shipped languages without panic.
        for &lang in Language::ALL {
            app.set_language_for_test(lang);
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| app.render_frame(ui));
            out.textures_delta.clear();
        }

        // 2. Cancelled verification leaves vault locked and preserves retry token.
        app.start_tab_quick_unlock_for_test();
        let deadline = Instant::now() + Duration::from_secs(15);
        while app.bg_op_active_for_test() {
            assert!(Instant::now() < deadline);
            app.poll_background_op_for_test(&ctx);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(app.active_session_for_test().unwrap().db.is_none());
        assert!(
            app.active_session_for_test()
                .unwrap()
                .unlock_error
                .is_none()
        );
        assert!(
            app.active_session_for_test()
                .unwrap()
                .sealed_quick_unlock
                .is_some()
        );

        // Revoking quick unlock while the OS prompt is in flight must discard success.
        mock.allow.store(true, Ordering::SeqCst);
        app.start_tab_quick_unlock_for_test();
        app.enable_quick_unlock_for_test(false);
        let deadline = Instant::now() + Duration::from_secs(15);
        while app.bg_op_active_for_test() {
            assert!(Instant::now() < deadline);
            app.poll_background_op_for_test(&ctx);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(app.active_session_for_test().unwrap().db.is_none());

        // Suspending a laptop while the prompt is open invalidates a late success.
        app.enable_quick_unlock_for_test(true);
        app.start_tab_quick_unlock_for_test();
        app.suspend_for_test();
        let deadline = Instant::now() + Duration::from_secs(15);
        while app.bg_op_active_for_test() {
            assert!(Instant::now() < deadline);
            app.poll_background_op_for_test(&ctx);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(app.active_session_for_test().unwrap().db.is_none());

        // A new, explicit verification after wake may still use the token.
        app.start_tab_quick_unlock_for_test();
        let deadline = Instant::now() + Duration::from_secs(15);
        while app.bg_op_active_for_test() {
            assert!(Instant::now() < deadline);
            app.poll_background_op_for_test(&ctx);
            std::thread::sleep(Duration::from_millis(5));
        }
        let sess = app.active_session_for_test().unwrap();
        let reopened = sess.db.as_ref().expect("vault unlocked via quick unlock");
        assert!(reopened.resolve_entry("SecretEntry").is_ok());
        assert!(sess.sealed_quick_unlock.is_none());

        let _ = std::fs::remove_file(&path);
    }
}
