//! WebAuthn / FIDO2 Passkey engine and KeePassXC 2.7.7+ compatible `KPEX_PASSKEY_*` KDBX 4
//! storage (`ES256` P-256 and `EdDSA` Ed25519).

pub mod storage;
pub mod webauthn;

pub use storage::{
    KPEX_PASSKEY_CREDENTIAL_ID, KPEX_PASSKEY_FLAG_BE, KPEX_PASSKEY_FLAG_BS, KPEX_PASSKEY_PREFIX,
    KPEX_PASSKEY_PRIVATE_KEY_PEM, KPEX_PASSKEY_RELYING_PARTY, KPEX_PASSKEY_USER_HANDLE,
    KPEX_PASSKEY_USERNAME, PasskeyAlgorithm, PasskeyRecord, is_passkey_attribute,
};
pub use webauthn::{
    find_matching_passkeys, get_passkey_assertion, register_passkey, validate_origin_and_rpid,
};
