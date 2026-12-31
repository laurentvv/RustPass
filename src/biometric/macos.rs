//! macOS authentication gates the private key operation itself. No persistent Keychain item.
use super::{BiometricError, QuickUnlockPolicy, Zeroizing};
use objc2_local_authentication::{LABiometryType, LAContext, LAPolicy};
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token},
};
use security_framework_sys::access_control::{
    kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
    kSecAccessControlUserPresence,
};

pub(super) fn platform_is_available() -> bool {
    availability(false)
}

pub(super) fn can_seal() -> bool {
    availability(true)
}

fn availability(sealing: bool) -> bool {
    // SAFETY: the context stays on this thread and the policy is a valid system constant.
    // Apple populates biometryType only after evaluating policy availability.
    objc2::rc::autoreleasepool(|_| unsafe {
        let context = LAContext::new();
        let policy =
            context.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics);
        let kind = context.biometryType();
        #[cfg(test)]
        {
            eprintln!(
                "LocalAuthentication: biometryType={} (Touch ID={})",
                kind.0,
                LABiometryType::TouchID.0
            );
            if let Err(error) = &policy {
                eprintln!(
                    "canEvaluatePolicy failed: {} ({}) {}",
                    error.domain(),
                    error.code(),
                    error.localizedDescription()
                );
            }
        }
        // A closed lid can return LAErrorSystemCancel (-4) while Touch ID is
        // still configured. Only permit trying to create the protected key.
        // Decryption always requires the access control chosen at lock time.
        kind == LABiometryType::TouchID
            && (policy.is_ok() || (sealing && policy.is_err_and(|e| e.code() == -4)))
    })
}

const ALGORITHM: Algorithm = Algorithm::ECIESEncryptionStandardX963SHA256AESGCM;

#[derive(Clone)]
pub(super) struct WrappedKey {
    private: SecKey,
    ciphertext: Vec<u8>,
}

fn access_flags(policy: QuickUnlockPolicy) -> usize {
    let authentication = match policy {
        QuickUnlockPolicy::Standard => kSecAccessControlBiometryCurrentSet,
        QuickUnlockPolicy::MacUserPresence => kSecAccessControlUserPresence,
    };
    authentication | kSecAccessControlPrivateKeyUsage
}

impl WrappedKey {
    pub(super) fn seal(key: &[u8; 32], policy: QuickUnlockPolicy) -> Result<Self, BiometricError> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            access_flags(policy),
        )
        .map_err(|_error| {
            #[cfg(test)]
            eprintln!("access control failed: {_error:?}");
            BiometricError::Unavailable
        })?;
        // Leaving location unset sets kSecAttrIsPermanent=false on both keys.
        let private = SecKey::new(
            GenerateKeyOptions::default()
                .set_key_type(KeyType::ec_sec_prime_random())
                .set_size_in_bits(256)
                .set_token(Token::SecureEnclave)
                .set_access_control(access),
        )
        .map_err(|_error| {
            #[cfg(test)]
            eprintln!("Secure Enclave key generation failed: {_error:?}");
            BiometricError::Unavailable
        })?;
        let public = private.public_key().ok_or(BiometricError::Unavailable)?;
        let ciphertext = public.encrypt_data(ALGORITHM, key).map_err(|_error| {
            #[cfg(test)]
            eprintln!("encryption failed: {_error:?}");
            BiometricError::Unavailable
        })?;
        Ok(Self {
            private,
            ciphertext,
        })
    }

    pub(super) fn open(&self) -> Result<Zeroizing<[u8; 32]>, BiometricError> {
        let bytes = Zeroizing::new(
            self.private
                .decrypt_data(ALGORITHM, &self.ciphertext)
                .map_err(|err| {
                    #[cfg(test)]
                    eprintln!("Touch ID decryption failed: {err:?}");
                    decryption_error(&err.domain().to_string(), err.code())
                })?,
        );
        let mut out = Zeroizing::new([0; 32]);
        if bytes.len() != out.len() {
            return Err(BiometricError::Unavailable);
        }
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

fn decryption_error(domain: &str, code: isize) -> BiometricError {
    // LAErrorUserCancel and errSecUserCanceled. A system cancellation (e.g.
    // the lid is closed) does not mean the user dismissed the prompt.
    match (domain, code) {
        ("com.apple.LocalAuthentication", -2) | ("NSOSStatusErrorDomain", -128) => {
            BiometricError::Cancelled
        }
        _ => BiometricError::Unavailable,
    }
}

#[test]
fn only_user_cancellation_is_silent() {
    for (domain, code) in [
        ("com.apple.LocalAuthentication", -2),
        ("NSOSStatusErrorDomain", -128),
    ] {
        assert_eq!(decryption_error(domain, code), BiometricError::Cancelled);
    }
    for (domain, code) in [
        ("com.apple.LocalAuthentication", -4),
        ("com.apple.LocalAuthentication", -1),
        ("NSOSStatusErrorDomain", -2),
    ] {
        assert_eq!(decryption_error(domain, code), BiometricError::Unavailable);
    }
}

#[test]
#[ignore = "requires a Mac with enrolled Touch ID and manual cancellation"]
fn touch_id_cancel() {
    assert!(platform_is_available());
    let wrapped = WrappedKey::seal(&[0x52; 32], QuickUnlockPolicy::Standard)
        .expect("Secure Enclave key creation and encryption");
    eprintln!("Select Cancel in the Touch ID dialog.");
    assert_eq!(wrapped.open().err(), Some(BiometricError::Cancelled));
}

#[cfg(test)]
#[test]
#[ignore = "requires a Mac with enrolled Touch ID and interactive approval"]
fn touch_id_round_trip() {
    assert!(
        platform_is_available(),
        "Touch ID unavailable. See LocalAuthentication diagnostics above."
    );
    let key = [0x52; 32];
    let wrapped = WrappedKey::seal(&key, QuickUnlockPolicy::Standard)
        .expect("Secure Enclave key creation and encryption");
    assert_ne!(wrapped.ciphertext.as_slice(), key);
    assert_eq!(*wrapped.open().expect("Touch ID approval"), key);
}

// Only the interactive test needs the physical lid position. The app uses
// LocalAuthentication so that a working external sensor stays usable.
#[cfg(test)]
fn parse_lid_closed(output: &str) -> Option<bool> {
    output.lines().find_map(|line| {
        let (_, value) = line.split_once("\"AppleClamshellState\"")?;
        match value.trim().strip_prefix('=')?.trim() {
            "Yes" => Some(true),
            "No" => Some(false),
            _ => None,
        }
    })
}

#[test]
fn lid_state_is_independent_of_sleep_policy() {
    assert_eq!(
        parse_lid_closed(r#""AppleClamshellCausesSleep" = Yes"#),
        None
    );
    assert_eq!(
        parse_lid_closed(r#"  | "AppleClamshellState" = No"#),
        Some(false)
    );
    assert_eq!(
        parse_lid_closed(r#""AppleClamshellState" = Yes"#),
        Some(true)
    );
    assert_eq!(parse_lid_closed(""), None);
}

#[cfg(test)]
fn wait_for_lid(closed: bool) {
    use std::time::{Duration, Instant};
    let state = if closed { "closed" } else { "open" };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let output = std::process::Command::new("/usr/sbin/ioreg")
            .args([
                "-r",
                "-k",
                "AppleClamshellState",
                "-d",
                "4",
                "-l",
                "-w",
                "0",
            ])
            .output()
            .expect("Run ioreg");
        let detected = parse_lid_closed(&String::from_utf8_lossy(&output.stdout));
        if detected == Some(closed) {
            eprintln!("Lid detected as {state}.");
            return;
        }
        if detected.is_none() {
            eprintln!(
                "Lid status unavailable. Type {state} and press Return to confirm the lid is {state}."
            );
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .expect("Read lid confirmation");
            assert_eq!(answer.trim(), state, "Lid position not confirmed");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "Timed out waiting for lid to be {state}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
#[ignore = "requires a MacBook, an external display and interactive Touch ID approval"]
fn touch_id_after_opening_lid() {
    eprintln!("Close the lid now. Keep the Mac awake on an external display.");
    wait_for_lid(true);
    std::thread::sleep(std::time::Duration::from_secs(3));
    eprintln!(
        "Touch ID available with lid closed: {}",
        platform_is_available()
    );
    assert!(
        can_seal(),
        "Touch ID is not configured or the OS denied sealing"
    );
    let key = [0x52; 32];
    let wrapped = WrappedKey::seal(&key, QuickUnlockPolicy::Standard)
        .expect("Create protected token with lid closed");
    eprintln!("Open the lid now, then approve Touch ID when prompted.");
    wait_for_lid(false);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
    while !platform_is_available() {
        assert!(
            std::time::Instant::now() < deadline,
            "Sensor did not return"
        );
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    assert_eq!(
        *wrapped.open().expect("Touch ID approval after opening lid"),
        key
    );
}

#[test]
fn password_fallback_requires_explicit_opt_in() {
    assert_eq!(
        access_flags(QuickUnlockPolicy::Standard),
        kSecAccessControlBiometryCurrentSet | kSecAccessControlPrivateKeyUsage
    );
    assert_eq!(
        access_flags(QuickUnlockPolicy::MacUserPresence),
        kSecAccessControlUserPresence | kSecAccessControlPrivateKeyUsage
    );
}

#[test]
#[ignore = "interactive: choose Use Password or leave the MacBook lid closed"]
fn mac_password_round_trip() {
    assert!(can_seal(), "Touch ID must be configured on this Mac");
    let key = [0x52; 32];
    let wrapped = WrappedKey::seal(&key, QuickUnlockPolicy::MacUserPresence)
        .expect("Create a Secure Enclave key allowing macOS authentication");
    eprintln!("Use your Mac login password in the macOS dialog. Do not type it in the terminal.");
    assert_eq!(*wrapped.open().expect("macOS approval"), key);
}
