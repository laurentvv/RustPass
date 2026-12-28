//! KeePassXC 2.7.7+ compatible `KPEX_PASSKEY_*` custom attribute storage on KDBX 4 entries.

use crate::model::{Entry, ProtectedString};
use std::fmt;

/// Prefix of all KeePassXC passkey custom attributes.
pub const KPEX_PASSKEY_PREFIX: &str = "KPEX_PASSKEY_";
/// Base64url-encoded credential ID.
pub const KPEX_PASSKEY_CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
/// PKCS#8 PEM private key (always stored with `<Value Protected="True">` in KDBX).
pub const KPEX_PASSKEY_PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
/// Relying Party ID (e.g. `github.com`).
pub const KPEX_PASSKEY_RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
/// Account username associated with the passkey.
pub const KPEX_PASSKEY_USERNAME: &str = "KPEX_PASSKEY_USERNAME";
/// Base64url-encoded WebAuthn user handle.
pub const KPEX_PASSKEY_USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
/// WebAuthn Backup Eligibility flag (`"1"` or `"0"`).
pub const KPEX_PASSKEY_FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
/// WebAuthn Backup State flag (`"1"` or `"0"`).
pub const KPEX_PASSKEY_FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";

/// Supported COSE WebAuthn key algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    /// COSE `-7`: ECDSA w/ SHA-256 on NIST P-256 (`secp256r1`).
    Es256,
    /// COSE `-8`: EdDSA on Ed25519.
    Ed25519,
}

impl PasskeyAlgorithm {
    /// COSE algorithm identifier.
    #[must_use]
    pub const fn cose_id(self) -> i32 {
        match self {
            Self::Es256 => -7,
            Self::Ed25519 => -8,
        }
    }

    /// Human-readable label for the Entry Inspector.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Es256 => "ES256 (P-256)",
            Self::Ed25519 => "EdDSA (Ed25519)",
        }
    }
}

/// Returns `true` if `key` is one of the `KPEX_PASSKEY_*` custom attributes.
#[must_use]
pub fn is_passkey_attribute(key: &str) -> bool {
    key.starts_with(KPEX_PASSKEY_PREFIX)
}

/// Passkey credential stored in a KDBX entry via `KPEX_PASSKEY_*` attributes.
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyRecord {
    /// Base64url (no-pad) credential identifier.
    pub credential_id: String,
    /// PKCS#8 PEM private key (zeroized on drop, redacted in Debug/Serialize).
    pub private_key_pem: ProtectedString,
    /// Relying Party ID (domain).
    pub relying_party: String,
    /// Passkey account username.
    pub username: String,
    /// Base64url (no-pad) user handle.
    pub user_handle: String,
    /// Backup Eligibility (`BE`) flag.
    pub backup_eligible: bool,
    /// Backup State (`BS`) flag.
    pub backup_state: bool,
}

impl fmt::Debug for PasskeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRecord")
            .field("credential_id", &self.credential_id)
            .field("relying_party", &self.relying_party)
            .field("username", &self.username)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .finish_non_exhaustive()
    }
}

impl PasskeyRecord {
    /// Extracts a [`PasskeyRecord`] from `entry` if the required `KPEX_PASSKEY_*` fields are present.
    #[must_use]
    pub fn from_entry(entry: &Entry) -> Option<Self> {
        let credential_id = entry.get_attribute(KPEX_PASSKEY_CREDENTIAL_ID)?.trim();
        let private_key_pem = entry.get_attribute(KPEX_PASSKEY_PRIVATE_KEY_PEM)?.trim();
        let relying_party = entry.get_attribute(KPEX_PASSKEY_RELYING_PARTY)?.trim();
        if credential_id.is_empty() || private_key_pem.is_empty() || relying_party.is_empty() {
            return None;
        }
        let username = entry
            .get_attribute(KPEX_PASSKEY_USERNAME)
            .unwrap_or("")
            .trim()
            .to_string();
        let user_handle = entry
            .get_attribute(KPEX_PASSKEY_USER_HANDLE)
            .unwrap_or("")
            .trim()
            .to_string();
        let backup_eligible = entry
            .get_attribute(KPEX_PASSKEY_FLAG_BE)
            .is_none_or(|v| v.trim() != "0");
        let backup_state = entry
            .get_attribute(KPEX_PASSKEY_FLAG_BS)
            .is_none_or(|v| v.trim() != "0");

        Some(Self {
            credential_id: credential_id.to_string(),
            private_key_pem: ProtectedString::new(private_key_pem),
            relying_party: relying_party.to_ascii_lowercase(),
            username,
            user_handle,
            backup_eligible,
            backup_state,
        })
    }

    /// Writes all `KPEX_PASSKEY_*` attributes onto `entry`, marking the private key PEM protected.
    pub fn store_in_entry(&self, entry: &mut Entry) {
        entry.set_custom_attribute(KPEX_PASSKEY_CREDENTIAL_ID, &self.credential_id, false);
        entry.set_custom_attribute(
            KPEX_PASSKEY_PRIVATE_KEY_PEM,
            self.private_key_pem.as_str(),
            true,
        );
        entry.set_custom_attribute(KPEX_PASSKEY_RELYING_PARTY, &self.relying_party, false);
        entry.set_custom_attribute(KPEX_PASSKEY_USERNAME, &self.username, false);
        entry.set_custom_attribute(KPEX_PASSKEY_USER_HANDLE, &self.user_handle, false);
        entry.set_custom_attribute(
            KPEX_PASSKEY_FLAG_BE,
            if self.backup_eligible { "1" } else { "0" },
            false,
        );
        entry.set_custom_attribute(
            KPEX_PASSKEY_FLAG_BS,
            if self.backup_state { "1" } else { "0" },
            false,
        );
    }

    /// Detects the algorithm of the stored PKCS#8 private key PEM.
    #[must_use]
    pub fn algorithm(&self) -> Option<PasskeyAlgorithm> {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        if p256::SecretKey::from_pkcs8_pem(self.private_key_pem.as_str()).is_ok() {
            Some(PasskeyAlgorithm::Es256)
        } else if ed25519_dalek::SigningKey::from_pkcs8_pem(self.private_key_pem.as_str()).is_ok() {
            Some(PasskeyAlgorithm::Ed25519)
        } else {
            None
        }
    }
}
