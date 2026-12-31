//! Touch ID gates the private key operation itself. No persistent Keychain item.
use super::{BiometricError, Zeroizing};
use objc2_local_authentication::{LABiometryType, LAContext, LAPolicy};
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token},
};
use security_framework_sys::access_control::{
    kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
};

pub(super) fn platform_is_available() -> bool {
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
        policy.is_ok() && kind == LABiometryType::TouchID
    })
}

const ALGORITHM: Algorithm = Algorithm::ECIESEncryptionStandardX963SHA256AESGCM;

#[derive(Clone)]
pub(super) struct WrappedKey {
    private: SecKey,
    ciphertext: Vec<u8>,
}

impl WrappedKey {
    pub(super) fn seal(key: &[u8; 32]) -> Result<Self, BiometricError> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            kSecAccessControlBiometryCurrentSet | kSecAccessControlPrivateKeyUsage,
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
    let wrapped =
        WrappedKey::seal(&[0x52; 32]).expect("Secure Enclave key creation and encryption");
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
    let wrapped = WrappedKey::seal(&key).expect("Secure Enclave key creation and encryption");
    assert_ne!(wrapped.ciphertext.as_slice(), key);
    assert_eq!(*wrapped.open().expect("Touch ID approval"), key);
}
