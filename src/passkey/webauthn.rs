//! Pure-Rust WebAuthn / FIDO2 registration (`passkeys-register`) and assertion (`passkeys-get`)
//! engine supporting COSE `ES256` (-7) and `EdDSA` (-8) with canonical RFC 8949 CBOR encoding.

use crate::crypto::random_array;
use crate::error::{Result, RustPassError};
use crate::model::{Database, Entry, ProtectedString};
use crate::passkey::storage::{PasskeyAlgorithm, PasskeyRecord};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

/// RustPass software authenticator AAGUID (16 bytes).
const RUSTPASS_AAGUID: [u8; 16] = [
    0x52, 0x75, 0x73, 0x74, 0x50, 0x61, 0x73, 0x73, 0x57, 0x65, 0x62, 0x41, 0x75, 0x74, 0x68, 0x6e,
];

/// WebAuthn authenticatorData flags.
const FLAG_UP: u8 = 0x01; // User Present
const FLAG_UV: u8 = 0x04; // User Verified
const FLAG_BE: u8 = 0x08; // Backup Eligible
const FLAG_BS: u8 = 0x10; // Backup State
const FLAG_AT: u8 = 0x40; // Attested Credential Data included

/// Matched passkey candidate inside an unlocked vault.
#[derive(Debug, Clone)]
pub struct MatchedPasskey {
    pub entry_uuid: Uuid,
    pub entry_title: String,
    pub record: PasskeyRecord,
}

/// Validates a WebAuthn `origin` and optional `rpId`, returning `(normalized_origin, rp_id)`.
///
/// Enforces WebAuthn origin rules:
/// - `https://` is required (except `http://localhost` and `http://127.0.0.1` for local dev).
/// - `rp_id` must equal the origin host or be a registrable parent domain (never a bare TLD, IP
///   parent, or shared public suffix from `proxy::is_subdomain_match_allowed`).
pub fn validate_origin_and_rpid(origin: &str, rp_id: Option<&str>) -> Result<(String, String)> {
    let trimmed = origin.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        RustPassError::InvalidArgument("WebAuthn origin must include scheme".to_string())
    })?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .find(']')
            .map(|end| &authority[..=end])
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };

    if host.is_empty() || host.contains("..") || host.starts_with('.') {
        return Err(RustPassError::InvalidArgument(
            "Invalid WebAuthn origin host".to_string(),
        ));
    }
    let is_localhost = host == "localhost" || host == "127.0.0.1" || host == "[::1]";
    if scheme_lower != "https" && !(scheme_lower == "http" && is_localhost) {
        return Err(RustPassError::InvalidArgument(
            "WebAuthn requires an https:// origin (or http://localhost)".to_string(),
        ));
    }

    let resolved_rp = match rp_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rp) => {
            let rp_lower = rp.trim_end_matches('.').to_ascii_lowercase();
            if rp_lower == host
                || (crate::proxy::is_registrable_parent_domain(&rp_lower)
                    && host.ends_with(&format!(".{rp_lower}")))
            {
                rp_lower
            } else {
                return Err(RustPassError::InvalidArgument(format!(
                    "WebAuthn rpId '{rp_lower}' is not valid for origin host '{host}'"
                )));
            }
        }
        None => host,
    };

    Ok((trimmed.to_string(), resolved_rp))
}

/// Finds all active passkeys in `db` (excluding the Recycle Bin) matching `rp_id` and an optional
/// `allowCredentials` list of Base64url credential IDs.
#[must_use]
pub fn find_matching_passkeys(
    db: &Database,
    rp_id: &str,
    allow_ids: &[String],
) -> Vec<MatchedPasskey> {
    let rp_lower = rp_id.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for (_, entry) in db.all_entries(false) {
        if let Some(rec) = PasskeyRecord::from_entry(entry)
            && rec.relying_party == rp_lower
            && (allow_ids.is_empty() || allow_ids.iter().any(|id| id == &rec.credential_id))
        {
            out.push(MatchedPasskey {
                entry_uuid: entry.uuid,
                entry_title: entry.title.clone(),
                record: rec,
            });
        }
    }
    out
}

/// Registers a new WebAuthn passkey for `public_key_options` and `origin`.
///
/// Returns `(PasskeyRecord, browser_response_json)`.
pub fn register_passkey(
    db: &Database,
    origin: &str,
    public_key_options: &Value,
) -> Result<(PasskeyRecord, Value)> {
    let rp_id_opt = public_key_options
        .get("rp")
        .and_then(|rp| rp.get("id"))
        .and_then(Value::as_str);
    let (norm_origin, rp_id) = validate_origin_and_rpid(origin, rp_id_opt)?;

    let challenge = public_key_options
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RustPassError::InvalidArgument("passkeys-register missing challenge".to_string())
        })?;

    // Respect excludeCredentials: refuse creating a duplicate credential for this RP.
    let exclude_ids = extract_credential_ids(public_key_options.get("excludeCredentials"));
    if !exclude_ids.is_empty() && !find_matching_passkeys(db, &rp_id, &exclude_ids).is_empty() {
        return Err(RustPassError::InvalidArgument(
            "A matching passkey is already registered (excludeCredentials)".to_string(),
        ));
    }

    let user = public_key_options.get("user").ok_or_else(|| {
        RustPassError::InvalidArgument("passkeys-register missing user".to_string())
    })?;
    let user_handle = user
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let username = user
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| user.get("displayName").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();

    let alg = choose_algorithm(public_key_options.get("pubKeyCredParams"))?;
    let cred_id_bytes = random_array::<32>()?;
    let cred_id_b64url = URL_SAFE_NO_PAD.encode(cred_id_bytes);

    let (private_pem, cose_pub_key) = generate_keypair_and_cose(alg)?;

    let client_data = json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": norm_origin,
        "crossOrigin": false,
    });
    let client_data_json = serde_json::to_vec(&client_data)
        .map_err(|e| RustPassError::CorruptedFormat(e.to_string()))?;

    let mut auth_data = Vec::with_capacity(37 + 18 + cred_id_bytes.len() + cose_pub_key.len());
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&RUSTPASS_AAGUID);
    auth_data.extend_from_slice(&(cred_id_bytes.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id_bytes);
    auth_data.extend_from_slice(&cose_pub_key);

    let attestation_obj = cbor_attestation_none(&auth_data);

    let record = PasskeyRecord {
        credential_id: cred_id_b64url.clone(),
        private_key_pem: private_pem,
        relying_party: rp_id,
        username,
        user_handle,
        backup_eligible: true,
        backup_state: true,
    };

    let response = json!({
        "id": cred_id_b64url,
        "rawId": cred_id_b64url,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data_json),
            "attestationObject": URL_SAFE_NO_PAD.encode(&attestation_obj),
            "transports": ["internal"],
        },
    });

    Ok((record, response))
}

/// Signs a WebAuthn assertion (`passkeys-get`) using `record` for `origin` and `public_key_options`.
pub fn get_passkey_assertion(
    record: &PasskeyRecord,
    origin: &str,
    public_key_options: &Value,
) -> Result<Value> {
    let rp_id_opt = public_key_options.get("rpId").and_then(Value::as_str);
    let (norm_origin, rp_id) = validate_origin_and_rpid(origin, rp_id_opt)?;
    if rp_id != record.relying_party {
        return Err(RustPassError::InvalidArgument(format!(
            "Passkey RP '{}' does not match requested rpId '{rp_id}'",
            record.relying_party
        )));
    }
    let challenge = public_key_options
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RustPassError::InvalidArgument("passkeys-get missing challenge".to_string())
        })?;

    let client_data = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": norm_origin,
        "crossOrigin": false,
    });
    let client_data_json = serde_json::to_vec(&client_data)
        .map_err(|e| RustPassError::CorruptedFormat(e.to_string()))?;
    let client_data_hash = Sha256::digest(&client_data_json);

    let mut flags = FLAG_UP | FLAG_UV;
    if record.backup_eligible {
        flags |= FLAG_BE;
    }
    if record.backup_state {
        flags |= FLAG_BS;
    }
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());

    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    let signature = sign_with_pkcs8_pem(record.private_key_pem.as_str(), &signed_payload)?;

    Ok(json!({
        "id": record.credential_id,
        "rawId": record.credential_id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data_json),
            "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
            "signature": URL_SAFE_NO_PAD.encode(&signature),
            "userHandle": record.user_handle,
        },
    }))
}

/// Extracts credential ID strings from `allowCredentials` or `excludeCredentials`.
#[must_use]
pub fn extract_credential_ids(list: Option<&Value>) -> Vec<String> {
    list.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Convenience helper: attaches `record` to `entry` and sets sensible defaults if empty.
pub fn apply_passkey_to_entry(entry: &mut Entry, record: &PasskeyRecord, origin: &str) {
    if entry.username.is_empty() && !record.username.is_empty() {
        entry.username.clone_from(&record.username);
    }
    if entry.url.is_empty() && !origin.is_empty() {
        entry.url = origin.to_string();
    }
    record.store_in_entry(entry);
    entry.times.touch_modified();
}

fn choose_algorithm(params: Option<&Value>) -> Result<PasskeyAlgorithm> {
    let Some(arr) = params.and_then(Value::as_array) else {
        return Ok(PasskeyAlgorithm::Es256);
    };
    if arr.is_empty() {
        return Ok(PasskeyAlgorithm::Es256);
    }
    for item in arr {
        match item.get("alg").and_then(Value::as_i64) {
            Some(-7) => return Ok(PasskeyAlgorithm::Es256),
            Some(-8) => return Ok(PasskeyAlgorithm::Ed25519),
            _ => {}
        }
    }
    Err(RustPassError::UnsupportedFeature(
        "No supported WebAuthn algorithm in pubKeyCredParams (supported: ES256 -7, EdDSA -8)"
            .to_string(),
    ))
}

fn generate_keypair_and_cose(alg: PasskeyAlgorithm) -> Result<(ProtectedString, Vec<u8>)> {
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
    use p256::pkcs8::LineEnding;

    match alg {
        PasskeyAlgorithm::Es256 => {
            let mut seed = Zeroizing::new(random_array::<32>()?);
            let secret = p256::SecretKey::from_slice(&*seed)
                .map_err(|e| RustPassError::Crypto(format!("P-256 keygen failed: {e}")))?;
            *seed = [0u8; 32];
            let pem = secret
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| RustPassError::Crypto(format!("P-256 PKCS#8 PEM failed: {e}")))?;
            let pub_point = secret.public_key().to_encoded_point(false);
            let x = pub_point
                .x()
                .ok_or_else(|| RustPassError::Crypto("missing P-256 X coord".into()))?;
            let y = pub_point
                .y()
                .ok_or_else(|| RustPassError::Crypto("missing P-256 Y coord".into()))?;
            let cose = cbor_cose_es256(x.as_slice(), y.as_slice());
            Ok((ProtectedString::new(pem.as_str()), cose))
        }
        PasskeyAlgorithm::Ed25519 => {
            let seed = Zeroizing::new(random_array::<32>()?);
            let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
            let pem = signing
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| RustPassError::Crypto(format!("Ed25519 PKCS#8 PEM failed: {e}")))?;
            let cose = cbor_cose_ed25519(signing.verifying_key().as_bytes());
            Ok((ProtectedString::new(pem.as_str()), cose))
        }
    }
}

fn sign_with_pkcs8_pem(pem: &str, payload: &[u8]) -> Result<Vec<u8>> {
    use ed25519_dalek::Signer as _;
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;

    if let Ok(secret) = p256::SecretKey::from_pkcs8_pem(pem) {
        let signing = p256::ecdsa::SigningKey::from(secret);
        let sig: p256::ecdsa::DerSignature = signing.sign(payload);
        return Ok(sig.as_bytes().to_vec());
    }
    if let Ok(signing) = ed25519_dalek::SigningKey::from_pkcs8_pem(pem) {
        let sig = signing.sign(payload);
        return Ok(sig.to_bytes().to_vec());
    }
    Err(RustPassError::Crypto(
        "Unsupported or corrupt KPEX_PASSKEY_PRIVATE_KEY_PEM".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// Minimal canonical RFC 8949 CBOR encoders for WebAuthn COSE keys & attestation
// ---------------------------------------------------------------------------

fn cbor_head(out: &mut Vec<u8>, major: u8, val: usize) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= 0xff {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= 0xffff {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    }
}

fn cbor_int(out: &mut Vec<u8>, val: i32) {
    if val >= 0 {
        cbor_head(out, 0, val as usize);
    } else {
        cbor_head(out, 1, (-1 - val) as usize);
    }
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

/// Canonical CBOR COSE_Key map for ES256 (kty=2, alg=-7, crv=1, x, y).
fn cbor_cose_es256(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    cbor_head(&mut out, 5, 5); // map(5)
    cbor_int(&mut out, 1);
    cbor_int(&mut out, 2); // kty: EC2
    cbor_int(&mut out, 3);
    cbor_int(&mut out, -7); // alg: ES256
    cbor_int(&mut out, -1);
    cbor_int(&mut out, 1); // crv: P-256
    cbor_int(&mut out, -2);
    cbor_bytes(&mut out, x);
    cbor_int(&mut out, -3);
    cbor_bytes(&mut out, y);
    out
}

/// Canonical CBOR COSE_Key map for EdDSA (kty=1 OKP, alg=-8, crv=6 Ed25519, x).
fn cbor_cose_ed25519(pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    cbor_head(&mut out, 5, 4); // map(4)
    cbor_int(&mut out, 1);
    cbor_int(&mut out, 1); // kty: OKP
    cbor_int(&mut out, 3);
    cbor_int(&mut out, -8); // alg: EdDSA
    cbor_int(&mut out, -1);
    cbor_int(&mut out, 6); // crv: Ed25519
    cbor_int(&mut out, -2);
    cbor_bytes(&mut out, pk);
    out
}

/// Canonical CBOR attestationObject `{ "fmt": "none", "attStmt": {}, "authData": bstr }`.
fn cbor_attestation_none(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(auth_data.len() + 48);
    cbor_head(&mut out, 5, 3); // map(3)
    cbor_text(&mut out, "fmt");
    cbor_text(&mut out, "none");
    cbor_text(&mut out, "attStmt");
    cbor_head(&mut out, 5, 0); // map(0)
    cbor_text(&mut out, "authData");
    cbor_bytes(&mut out, auth_data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::MasterCredentials;
    use crate::model::{Argon2Variant, KdfConfig};
    use p256::ecdsa::signature::Verifier as _;

    #[test]
    fn origin_and_rpid_validation_blocks_phishing_and_public_suffixes() {
        assert_eq!(
            validate_origin_and_rpid("https://app.github.com", Some("github.com")).unwrap(),
            (
                "https://app.github.com".to_string(),
                "github.com".to_string()
            )
        );
        assert_eq!(
            validate_origin_and_rpid("http://localhost:3000", Some("localhost")).unwrap(),
            ("http://localhost:3000".to_string(), "localhost".to_string())
        );
        // Reject HTTP non-localhost, unrelated RP ID, and shared public suffix!
        assert!(validate_origin_and_rpid("http://example.com", None).is_err());
        assert!(validate_origin_and_rpid("https://evil.com", Some("github.com")).is_err());
        assert!(validate_origin_and_rpid("https://evil.github.io", Some("github.io")).is_err());
    }

    #[test]
    fn es256_and_ed25519_register_sign_verify_and_kdbx4_roundtrip() {
        for alg in [-7, -8] {
            let mut db = Database::new("PasskeyVault");
            db.kdf = KdfConfig::Argon2 {
                variant: Argon2Variant::Argon2id,
                memory_bytes: 1024 * 1024,
                iterations: 2,
                parallelism: 1,
                version: 0x13,
                salt: [3u8; 32],
            };

            let create_opts = json!({
                "challenge": "Y2hhbGxlbmdlLTEyMzQ",
                "rp": { "id": "example.com", "name": "Example" },
                "user": { "id": "dXNlci0x", "name": "alice@example.com" },
                "pubKeyCredParams": [{ "type": "public-key", "alg": alg }],
            });

            let (record, reg_resp) =
                register_passkey(&db, "https://login.example.com", &create_opts).expect("register");
            assert_eq!(record.relying_party, "example.com");
            assert_eq!(record.username, "alice@example.com");
            assert_eq!(reg_resp["type"], "public-key");

            // Store on entry and round-trip through real encrypted KDBX 4 binary!
            let mut entry = Entry::new("Example Passkey");
            apply_passkey_to_entry(&mut entry, &record, "https://login.example.com");
            assert!(
                entry
                    .custom_attributes
                    .iter()
                    .find(|a| a.key == crate::passkey::KPEX_PASSKEY_PRIVATE_KEY_PEM)
                    .unwrap()
                    .protected,
                "private key PEM must be protected in KDBX"
            );
            db.root.entries.push(entry);

            let creds = MasterCredentials::with_password("PasskeyMaster#2026!");
            let raw = db.to_kdbx_bytes(&creds).expect("kdbx4 encode");
            let reopened = Database::from_kdbx_bytes(&raw, &creds).expect("kdbx4 decode");

            // excludeCredentials must refuse duplicate registration
            let dup_opts = json!({
                "challenge": "Y2hhbGxlbmdlLTk5",
                "rp": { "id": "example.com", "name": "Example" },
                "user": { "id": "dXNlci0x", "name": "alice@example.com" },
                "excludeCredentials": [{ "type": "public-key", "id": record.credential_id }],
            });
            assert!(register_passkey(&reopened, "https://login.example.com", &dup_opts).is_err());

            // Sign assertion and cryptographically verify the signature!
            let matched = find_matching_passkeys(&reopened, "example.com", &[]);
            assert_eq!(matched.len(), 1);
            let get_opts = json!({
                "challenge": "YXNzZXJ0aW9uLTU2Nzg",
                "rpId": "example.com",
            });
            let assertion =
                get_passkey_assertion(&matched[0].record, "https://login.example.com", &get_opts)
                    .expect("assertion");

            let auth_data = URL_SAFE_NO_PAD
                .decode(assertion["response"]["authenticatorData"].as_str().unwrap())
                .unwrap();
            let client_data = URL_SAFE_NO_PAD
                .decode(assertion["response"]["clientDataJSON"].as_str().unwrap())
                .unwrap();
            let sig_bytes = URL_SAFE_NO_PAD
                .decode(assertion["response"]["signature"].as_str().unwrap())
                .unwrap();
            let mut signed_msg = auth_data;
            signed_msg.extend_from_slice(&Sha256::digest(&client_data));

            if alg == -7 {
                use p256::pkcs8::DecodePrivateKey as _;
                let sk =
                    p256::SecretKey::from_pkcs8_pem(matched[0].record.private_key_pem.as_str())
                        .unwrap();
                let vk = p256::ecdsa::VerifyingKey::from(sk.public_key());
                let der = p256::ecdsa::DerSignature::try_from(sig_bytes.as_slice()).unwrap();
                vk.verify(&signed_msg, &der).expect("valid ES256 signature");
            } else {
                use ed25519_dalek::pkcs8::DecodePrivateKey as _;
                let sk = ed25519_dalek::SigningKey::from_pkcs8_pem(
                    matched[0].record.private_key_pem.as_str(),
                )
                .unwrap();
                let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
                sk.verifying_key()
                    .verify_strict(&signed_msg, &sig)
                    .expect("valid Ed25519 signature");
            }
        }
    }
}
