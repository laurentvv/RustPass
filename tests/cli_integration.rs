//! End-to-end CLI integration tests and real bidirectional KDBX 3.1 / 4.0 interoperability tests
//! against the host installation of `C:\Program Files\KeePassXC\keepassxc-cli.exe`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn rustpass_cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rustpass-cli"))
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rustpass_it_{tag}_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_bin(
    bin: &Path,
    cwd: Option<&Path>,
    args: &[&str],
    stdin_bytes: &[u8],
) -> (bool, String, String) {
    let mut cmd = Command::new(bin);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn binary");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn full_rustpass_cli_subcommand_lifecycle() {
    let dir = temp_test_dir("lifecycle");
    let vault = dir.join("vault4.kdbx");
    let vault_str = vault.to_str().expect("utf8 path");
    let bin = rustpass_cli_bin();

    // 1. db-create (KDBX 4.0 Argon2id + ChaCha20)
    let (ok, _, stderr) = run_bin(
        &bin,
        None,
        &["db-create", "-q", "-p", "-t", "100", vault_str],
        b"MasterPass#2026\nMasterPass#2026\n",
    );
    assert!(ok, "db-create failed: {stderr}");
    assert!(vault.is_file());

    // 2. mkdir + add with TOTP
    let (ok, _, stderr) = run_bin(
        &bin,
        None,
        &["mkdir", "-q", vault_str, "Infra/Cloud"],
        b"MasterPass#2026\n",
    );
    assert!(ok, "mkdir failed: {stderr}");

    let (ok, _, stderr) = run_bin(
        &bin,
        None,
        &[
            "add",
            "-q",
            "-u",
            "devops",
            "--url",
            "https://console.aws.example",
            "--notes",
            "Root prod login",
            "--totp",
            "JBSWY3DPEHPK3PXP",
            "-p",
            vault_str,
            "Infra/Cloud/AWS",
        ],
        b"MasterPass#2026\nEntrySecret!99\n",
    );
    assert!(ok, "add failed: {stderr}");

    // 3. attachment-import & attachment-export --stdout
    let sample_file = dir.join("cert.pem");
    let pem_bytes = b"-----BEGIN CERTIFICATE-----\nCLEANROOM2026\n-----END CERTIFICATE-----\n";
    std::fs::write(&sample_file, pem_bytes).expect("write pem");
    let (ok, _, stderr) = run_bin(
        &bin,
        None,
        &[
            "attachment-import",
            "-q",
            vault_str,
            "Infra/Cloud/AWS",
            "cert.pem",
            sample_file.to_str().expect("utf8"),
        ],
        b"MasterPass#2026\n",
    );
    assert!(ok, "attachment-import failed: {stderr}");

    let (ok, stdout, stderr) = run_bin(
        &bin,
        None,
        &[
            "attachment-export",
            "-q",
            "--stdout",
            vault_str,
            "Infra/Cloud/AWS",
            "cert.pem",
        ],
        b"MasterPass#2026\n",
    );
    assert!(ok, "attachment-export failed: {stderr}");
    assert_eq!(stdout.as_bytes(), pem_bytes);

    // 4. show -s, show -t, search, analyze, export csv/xml/html
    let (ok, stdout, _) = run_bin(
        &bin,
        None,
        &["show", "-q", "-s", vault_str, "Infra/Cloud/AWS"],
        b"MasterPass#2026\n",
    );
    assert!(ok);
    assert!(stdout.contains("UserName: devops"));
    assert!(stdout.contains("Password: EntrySecret!99"));

    let (ok, totp_out, _) = run_bin(
        &bin,
        None,
        &["show", "-q", "-t", vault_str, "Infra/Cloud/AWS"],
        b"MasterPass#2026\n",
    );
    assert!(ok);
    assert_eq!(totp_out.trim().len(), 6);
    assert!(totp_out.trim().chars().all(|c| c.is_ascii_digit()));

    let (ok, search_out, _) = run_bin(
        &bin,
        None,
        &["search", "-q", vault_str, "u:devops is:totp"],
        b"MasterPass#2026\n",
    );
    assert!(ok);
    assert!(search_out.contains("/Infra/Cloud/AWS"));

    let (ok, csv_out, _) = run_bin(
        &bin,
        None,
        &["export", "-q", "-f", "csv", vault_str],
        b"MasterPass#2026\n",
    );
    assert!(ok);
    assert!(csv_out.contains("\"AWS\",\"devops\",\"EntrySecret!99\""));

    // 5. generator, diceware, estimate, and explicit YubiKey rejection
    let (ok, gen_out, _) = run_bin(
        &bin,
        None,
        &[
            "generate",
            "-L",
            "28",
            "-l",
            "-U",
            "-n",
            "-s",
            "--every-group",
        ],
        b"",
    );
    assert!(ok);
    assert_eq!(gen_out.trim().chars().count(), 28);

    let (ok, dw_out, _) = run_bin(&bin, None, &["diceware", "-W", "5"], b"");
    assert!(ok);
    assert_eq!(dw_out.split_whitespace().count(), 5);

    let (ok_yk, _, err_yk) = run_bin(
        &bin,
        None,
        &["db-info", "-y", "1:12345", vault_str],
        b"MasterPass#2026\n",
    );
    assert!(!ok_yk);
    assert!(err_yk.to_lowercase().contains("yubikey"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bidirectional_interoperability_with_real_keepassxc_cli() {
    let kpxc_dir = Path::new(r"C:\Program Files\KeePassXC");
    let kpxc_bin = kpxc_dir.join("keepassxc-cli.exe");
    if !kpxc_bin.is_file() {
        eprintln!("Skipping real keepassxc-cli test because binary is absent on this machine.");
        return;
    }

    let dir = temp_test_dir("kpxc_interop");
    let rp_bin = rustpass_cli_bin();

    // =========================================================================
    // Direction 1: Created & populated by real `keepassxc-cli.exe` -> read & edited by `rustpass-cli.exe` -> verified by `keepassxc-cli.exe`
    // =========================================================================
    let db_from_kpxc = dir.join("from_keepassxc.kdbx");
    let kf_from_kpxc = dir.join("from_keepassxc.keyx");
    let db1 = db_from_kpxc.to_str().expect("utf8");
    let kf1 = kf_from_kpxc.to_str().expect("utf8");

    let (ok, _, err) = run_bin(
        &kpxc_bin,
        Some(kpxc_dir),
        &[
            "db-create",
            "-q",
            "-p",
            "--set-key-file",
            kf1,
            "-t",
            "100",
            db1,
        ],
        b"CrossVault#1\nCrossVault#1\n",
    );
    assert!(ok, "keepassxc-cli db-create failed: {err}");

    let (ok, _, err) = run_bin(
        &kpxc_bin,
        Some(kpxc_dir),
        &["mkdir", "-q", "-k", kf1, db1, "Servers"],
        b"CrossVault#1\n",
    );
    assert!(ok, "keepassxc-cli mkdir failed: {err}");

    let (ok, _, err) = run_bin(
        &kpxc_bin,
        Some(kpxc_dir),
        &[
            "add",
            "-q",
            "-k",
            kf1,
            "-u",
            "ubuntu",
            "--url",
            "https://srv01.example.org",
            "-p",
            db1,
            "Servers/Bastion",
        ],
        b"CrossVault#1\nBastion#Pass42!\n",
    );
    assert!(ok, "keepassxc-cli add failed: {err}");

    // Open and inspect with `rustpass-cli`!
    let (ok, rp_show, err) = run_bin(
        &rp_bin,
        None,
        &["show", "-q", "-s", "-k", kf1, db1, "Servers/Bastion"],
        b"CrossVault#1\n",
    );
    assert!(
        ok,
        "rustpass-cli failed to open keepassxc-created vault: {err}"
    );
    assert!(rp_show.contains("UserName: ubuntu"));
    assert!(rp_show.contains("Password: Bastion#Pass42!"));
    assert!(rp_show.contains("URL: https://srv01.example.org"));

    // Mutate that vault with `rustpass-cli` and verify `keepassxc-cli` reads it cleanly!
    let (ok, _, err) = run_bin(
        &rp_bin,
        None,
        &[
            "add",
            "-q",
            "-k",
            kf1,
            "-u",
            "grafana",
            "-p",
            db1,
            "Servers/Metrics",
        ],
        b"CrossVault#1\nGrafana$9000\n",
    );
    assert!(ok, "rustpass-cli add onto v3.1 vault failed: {err}");

    let (ok, kpxc_verify, err) = run_bin(
        &kpxc_bin,
        Some(kpxc_dir),
        &["show", "-q", "-s", "-k", kf1, db1, "Servers/Metrics"],
        b"CrossVault#1\n",
    );
    assert!(
        ok,
        "keepassxc-cli failed to read rustpass-updated vault: {err}"
    );
    assert!(kpxc_verify.contains("grafana"));
    assert!(kpxc_verify.contains("Grafana$9000"));

    // =========================================================================
    // Direction 2: KDBX 4.0 (Argon2id + ChaCha20 + Inner Header Attachment + .keyx v2.0 + TOTP)
    // created from scratch by `rustpass-cli` -> opened & verified by real `keepassxc-cli.exe`!
    // =========================================================================
    let db_from_rp = dir.join("from_rustpass_v4.kdbx");
    let kf_from_rp = dir.join("from_rustpass_v4.keyx");
    let att_src = dir.join("payload.bin");
    let att_bytes: Vec<u8> = (0u8..=255).collect();
    std::fs::write(&att_src, &att_bytes).expect("write binary attachment");

    let db2 = db_from_rp.to_str().expect("utf8");
    let kf2 = kf_from_rp.to_str().expect("utf8");

    let (ok, _, err) = run_bin(
        &rp_bin,
        None,
        &[
            "db-create",
            "-q",
            "-p",
            "--set-key-file",
            kf2,
            "-t",
            "100",
            db2,
        ],
        b"Kdbx4$Master!\nKdbx4$Master!\n",
    );
    assert!(ok, "rustpass-cli KDBX 4.0 db-create failed: {err}");

    let (ok, _, err) = run_bin(
        &rp_bin,
        None,
        &[
            "add",
            "-q",
            "-k",
            kf2,
            "-u",
            "alice@rustpass.dev",
            "--url",
            "https://vault.rustpass.dev",
            "--notes",
            "Created by RustPass KDBX 4.0 engine",
            "--totp",
            "otpauth://totp/RustPass:alice?secret=JBSWY3DPEHPK3PXP&issuer=RustPass",
            "-p",
            db2,
            "Engineering/CoreVault",
        ],
        b"Kdbx4$Master!\nUltra$trongKdbx4Pass!\n",
    );
    assert!(ok, "rustpass-cli KDBX 4.0 add failed: {err}");

    let (ok, _, err) = run_bin(
        &rp_bin,
        None,
        &[
            "attachment-import",
            "-q",
            "-k",
            kf2,
            db2,
            "Engineering/CoreVault",
            "payload.bin",
            att_src.to_str().expect("utf8"),
        ],
        b"Kdbx4$Master!\n",
    );
    assert!(ok, "rustpass-cli KDBX 4.0 attachment-import failed: {err}");

    // Verify with real `keepassxc-cli.exe`!
    let (ok, kpxc_show_v4, err) = run_bin(
        &kpxc_bin,
        Some(kpxc_dir),
        &["show", "-q", "-s", "-k", kf2, db2, "Engineering/CoreVault"],
        b"Kdbx4$Master!\n",
    );
    assert!(
        ok,
        "Real keepassxc-cli failed to open RustPass KDBX 4.0 Argon2id+ChaCha20 vault! stderr: {err}"
    );
    assert!(kpxc_show_v4.contains("alice@rustpass.dev"));
    assert!(kpxc_show_v4.contains("Ultra$trongKdbx4Pass!"));
    assert!(kpxc_show_v4.contains("https://vault.rustpass.dev"));

    // Verify real `keepassxc-cli.exe` computes a valid 6-digit TOTP from our `otp` attribute!
    let (ok, kpxc_totp, err) = run_bin(
        &kpxc_bin,
        Some(kpxc_dir),
        &["show", "-q", "-t", "-k", kf2, db2, "Engineering/CoreVault"],
        b"Kdbx4$Master!\n",
    );
    assert!(ok, "keepassxc-cli TOTP read failed: {err}");
    assert_eq!(kpxc_totp.trim().len(), 6);

    // Verify real `keepassxc-cli.exe` extracts our KDBX 4.0 Inner Header binary attachment byte-for-byte!
    let exported_by_kpxc = dir.join("exported_by_keepassxc.bin");
    let (ok, _, err) = run_bin(
        &kpxc_bin,
        Some(kpxc_dir),
        &[
            "attachment-export",
            "-q",
            "-k",
            kf2,
            db2,
            "Engineering/CoreVault",
            "payload.bin",
            exported_by_kpxc.to_str().expect("utf8"),
        ],
        b"Kdbx4$Master!\n",
    );
    assert!(
        ok,
        "keepassxc-cli attachment-export on KDBX 4 failed: {err}"
    );
    let extracted_bytes = std::fs::read(&exported_by_kpxc).expect("read exported attachment");
    assert_eq!(extracted_bytes, att_bytes);

    let _ = std::fs::remove_dir_all(&dir);
}

/// `rustpass-cli check`: read-only `rp://` reference validation that never prints values and
/// never touches the KDBX file.
#[test]
fn check_validates_rp_references_without_leaking_values() {
    use rustpass::crypto::kdf::MasterCredentials;
    use rustpass::model::{CustomAttribute, Database, Entry, ProtectedString};

    const SECRET: &str = "Unique-Dummy-Secret-4b1d9e";
    const MASTER: &str = "CheckMaster#2026";

    let dir = temp_test_dir("check");
    let vault = dir.join("refs.kdbx");
    let vault_str = vault.to_str().expect("utf8 path");
    let bin = rustpass_cli_bin();

    let mut db = Database::new("Refs");
    let mut grafana = Entry::new("Grafana");
    grafana.url = "https://grafana.example".to_string();
    grafana.password = ProtectedString::new(SECRET);
    grafana.custom_attributes.push(CustomAttribute {
        key: "API_TOKEN".to_string(),
        value: ProtectedString::new(SECRET),
        protected: true,
    });
    let grafana_uuid = grafana.uuid;
    db.add_entry_at_path("Monitoring/Grafana", grafana)
        .expect("add grafana");
    let creds = MasterCredentials::new(Some(MASTER.to_string()), None).expect("creds");
    db.save_atomic(&vault, &creds).expect("save vault");
    let before = std::fs::read(&vault).expect("read vault");

    let env_ok = dir.join(".env.rp");
    std::fs::write(
        &env_ok,
        format!(
            "# references only\nGRAFANA_URL=rp://Monitoring/Grafana/url\nGRAFANA_TOKEN=rp://Monitoring/Grafana/API_TOKEN\nDB_PASSWORD=rp://uuid/{grafana_uuid}/password\n"
        ),
    )
    .expect("write env");
    let stdin = format!("{MASTER}\n");

    // All references resolve: exit 0, text report, no values anywhere.
    let (ok, stdout, stderr) = run_bin(
        &bin,
        None,
        &["check", "-q", "-e", env_ok.to_str().unwrap(), vault_str],
        stdin.as_bytes(),
    );
    assert!(ok, "check failed: {stdout} {stderr}");
    assert!(stdout.contains("GRAFANA_TOKEN  OK"), "{stdout}");
    assert!(stdout.contains("3 of 3 variables ready"), "{stdout}");
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));

    // Broken bindings (renamed field, literal value): non-zero exit, JSON with codes only.
    let env_bad = dir.join("bad.env");
    std::fs::write(
        &env_bad,
        format!(
            "GRAFANA_TOKEN=rp://Monitoring/Grafana/Read-only%20token\nLITERAL={SECRET}\nGRAFANA_URL=rp://Monitoring/Grafana/url\n"
        ),
    )
    .expect("write env");
    let (ok, stdout, stderr) = run_bin(
        &bin,
        None,
        &[
            "check",
            "-q",
            "--json",
            "-e",
            env_bad.to_str().unwrap(),
            vault_str,
        ],
        stdin.as_bytes(),
    );
    assert!(!ok, "check must fail on broken bindings");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json report");
    assert_eq!(report["version"], 1);
    assert_eq!(report["ok"], false);
    assert_eq!(report["results"][0]["status"], "MISSING_FIELD");
    assert_eq!(report["results"][1]["status"], "INVALID_REFERENCE");
    assert_eq!(report["results"][2]["status"], "OK");
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));

    // Env-file errors are reported before any unlock attempt and without values.
    let env_dup = dir.join("dup.env");
    std::fs::write(&env_dup, format!("A={SECRET}\nA={SECRET}\n")).expect("write env");
    let (ok, stdout, stderr) = run_bin(
        &bin,
        None,
        &["check", "-q", "-e", env_dup.to_str().unwrap(), vault_str],
        b"",
    );
    assert!(!ok);
    assert!(stderr.contains("duplicate variable A"), "{stderr}");
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));

    // An empty file checks nothing: it must not look like success.
    let env_empty = dir.join("empty.env");
    std::fs::write(&env_empty, "# nothing yet\n").expect("write env");
    let args = ["check", "-q", "-e", env_empty.to_str().unwrap(), vault_str];
    let (ok, _, stderr) = run_bin(&bin, None, &args, b"");
    assert!(!ok);
    assert!(stderr.contains("no variables defined"), "{stderr}");

    // The vault bytes are untouched by every run.
    assert_eq!(before, std::fs::read(&vault).expect("reread vault"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `rustpass-cli check --manifest` + `rustpass-cli docs --check` + move/rotation/duplicate tests.
#[test]
fn manifest_check_docs_and_entry_lifecycle_invariants() {
    use rustpass::crypto::kdf::MasterCredentials;
    use rustpass::model::{CustomAttribute, Database, Entry, ProtectedString};
    use rustpass::reference::manifest::{DOCS_END_MARKER, DOCS_START_MARKER};

    const SECRET: &str = "RotSecret-9a8b7c-DUMMY";
    const BAD_URL: &str = "http://insecure-internal-leak-777.local";
    const MASTER: &str = "ManifestMaster#2026";

    let dir = temp_test_dir("manifest");
    let vault = dir.join("proj.kdbx");
    let vault_str = vault.to_str().expect("utf8 path");
    let bin = rustpass_cli_bin();

    let mut db = Database::new("Proj");
    let mut grafana = Entry::new("Grafana");
    grafana.url = BAD_URL.to_string();
    grafana.password = ProtectedString::new(SECRET);
    grafana.custom_attributes.push(CustomAttribute {
        key: "API_TOKEN".to_string(),
        value: ProtectedString::new(SECRET),
        protected: true,
    });
    let grafana_uuid = grafana.uuid;
    db.add_entry_at_path("Monitoring/Grafana", grafana)
        .expect("add grafana");
    // Two entries with duplicate title in the same group
    let dup_grp = db.mkdir_p("Dup");
    dup_grp.entries.push(Entry::new("Same"));
    dup_grp.entries.push(Entry::new("Same"));

    let creds = MasterCredentials::new(Some(MASTER.to_string()), None).expect("creds");
    db.save_atomic(&vault, &creds).expect("save vault");

    let manifest_path = dir.join("rustpass.project.toml");
    std::fs::write(
        &manifest_path,
        r#"
version = 1

[variables.GRAFANA_URL]
type = "https_url"
required = true
description = "Dashboard base URL"

[variables.GRAFANA_PASS]
type = "secret"
required = true
description = "Service password"

[variables.OPT_HOOK]
type = "url"
required = false
description = "Optional webhook"
"#,
    )
    .expect("write manifest");

    let env_path = dir.join(".env.rp");
    std::fs::write(
        &env_path,
        format!(
            "GRAFANA_URL=rp://Monitoring/Grafana/url\nGRAFANA_PASS=rp://uuid/{grafana_uuid}/password\n"
        ),
    )
    .expect("write env");
    let stdin = format!("{MASTER}\n");

    // 1. Malformed URL (http instead of https) -> INVALID_VALUE, never echoes BAD_URL or SECRET.
    let (ok, stdout, stderr) = run_bin(
        &bin,
        None,
        &[
            "check",
            "-q",
            "--json",
            "-m",
            manifest_path.to_str().unwrap(),
            "-e",
            env_path.to_str().unwrap(),
            vault_str,
        ],
        stdin.as_bytes(),
    );
    assert!(!ok);
    let rep: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(rep["results"][0]["status"], "INVALID_VALUE");
    assert_eq!(rep["results"][1]["status"], "OK");
    assert_eq!(rep["results"][2]["status"], "OPTIONAL_UNSET");
    assert!(!stdout.contains(BAD_URL) && !stderr.contains(BAD_URL));
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));

    // 2. Fix URL, rotate password, and move entry to Archive: UUID binding stays OK while path breaks.
    db.resolve_entry_mut("Monitoring/Grafana").unwrap().url = "https://grafana.example".to_string();
    db.resolve_entry_mut("Monitoring/Grafana").unwrap().password =
        ProtectedString::new("Rotated-New-Pass-1234!");
    let _ = db.mkdir_p("Archive");
    db.move_entry("Monitoring/Grafana", "Archive")
        .expect("move");
    db.save_atomic(&vault, &creds).expect("resave vault");

    let (ok, stdout, _) = run_bin(
        &bin,
        None,
        &[
            "check",
            "-q",
            "--json",
            "-m",
            manifest_path.to_str().unwrap(),
            "-e",
            env_path.to_str().unwrap(),
            vault_str,
        ],
        stdin.as_bytes(),
    );
    assert!(!ok);
    let rep: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(rep["results"][0]["status"], "MISSING_ENTRY"); // moved path
    assert_eq!(rep["results"][1]["status"], "OK"); // UUID survives move + password rotation

    // 3. Duplicate entry title -> AMBIGUOUS_ENTRY
    let dup_env = dir.join("dup_title.env");
    std::fs::write(&dup_env, "DUP=rp://Dup/Same/title\n").expect("write");
    let (ok, stdout, _) = run_bin(
        &bin,
        None,
        &[
            "check",
            "-q",
            "--json",
            "-e",
            dup_env.to_str().unwrap(),
            vault_str,
        ],
        stdin.as_bytes(),
    );
    assert!(!ok);
    let rep: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(rep["results"][0]["status"], "AMBIGUOUS_ENTRY");

    // 4. `rustpass-cli docs --check` works offline without any vault or stdin.
    let doc_path = dir.join("SETUP.md");
    std::fs::write(
        &doc_path,
        format!("# Env\n\n{DOCS_START_MARKER}\nold\n{DOCS_END_MARKER}\n\nKeep me.\n"),
    )
    .expect("write doc");
    let (ok, _, _) = run_bin(
        &bin,
        None,
        &[
            "docs",
            "-m",
            manifest_path.to_str().unwrap(),
            "-o",
            doc_path.to_str().unwrap(),
            "--check",
        ],
        b"",
    );
    assert!(!ok, "stale doc must fail --check");

    let (ok, _, stderr) = run_bin(
        &bin,
        None,
        &[
            "docs",
            "-m",
            manifest_path.to_str().unwrap(),
            "-o",
            doc_path.to_str().unwrap(),
        ],
        b"",
    );
    assert!(ok, "docs update failed: {stderr}");
    let updated = std::fs::read_to_string(&doc_path).expect("read doc");
    assert!(updated.contains("Keep me."));
    assert!(updated.contains("| `GRAFANA_URL` | `https_url` | yes |"));

    let (ok, _, stderr) = run_bin(
        &bin,
        None,
        &[
            "docs",
            "-m",
            manifest_path.to_str().unwrap(),
            "-o",
            doc_path.to_str().unwrap(),
            "--check",
        ],
        b"",
    );
    assert!(ok, "synced doc must pass --check: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// `init` then `check --profile`: the user approves each mapping, the project cannot.
#[test]
fn init_records_approvals_outside_the_project() {
    use rustpass::crypto::kdf::MasterCredentials;
    use rustpass::model::{CustomAttribute, Database, Entry, ProtectedString};

    const SECRET: &str = "Unique-Dummy-Secret-91c2e7";
    const MASTER: &str = "InitMaster#2026";

    let dir = temp_test_dir("init");
    let project = dir.join("project");
    std::fs::create_dir_all(&project).expect("project dir");
    let vault = dir.join("team.kdbx");
    let store = dir.join("config").join("profiles.json");
    let env_file = project.join(".env.rp");
    let (vault_str, store_str, env_str) = (
        vault.to_str().unwrap(),
        store.to_str().unwrap(),
        env_file.to_str().unwrap(),
    );
    let bin = rustpass_cli_bin();

    let mut db = Database::new("Team");
    let mut grafana = Entry::new("Grafana");
    grafana.custom_attributes.push(CustomAttribute {
        key: "API_TOKEN".to_string(),
        value: ProtectedString::new(SECRET),
        protected: true,
    });
    db.add_entry_at_path("Monitoring/Grafana", grafana)
        .expect("add grafana");
    let mut pg = Entry::new("PostgreSQL");
    pg.password = ProtectedString::new(SECRET);
    db.add_entry_at_path("Databases/PostgreSQL", pg)
        .expect("add postgres");
    let creds = MasterCredentials::new(Some(MASTER.to_string()), None).expect("creds");
    db.save_atomic(&vault, &creds).expect("save vault");
    let before = std::fs::read(&vault).expect("read vault");
    std::fs::write(
        project.join(".env.example"),
        format!("GRAFANA_TOKEN={SECRET}\nDB_PASSWORD=\nSMTP_HOST=\n"),
    )
    .expect("write example");

    let init = |answers: &str| {
        let args = [
            "init",
            "-q",
            "-e",
            env_str,
            "--profile-store",
            store_str,
            vault_str,
        ];
        let out = run_bin(&bin, None, &args, format!("{MASTER}\n{answers}").as_bytes());
        assert!(!out.1.contains(SECRET) && !out.2.contains(SECRET));
        out
    };
    let check = || {
        let args = [
            "check",
            "-q",
            "-e",
            env_str,
            "--profile",
            "dev",
            "--profile-store",
            store_str,
        ];
        let out = run_bin(&bin, None, &args, format!("{MASTER}\n").as_bytes());
        assert!(!out.1.contains(SECRET) && !out.2.contains(SECRET));
        out
    };

    // Input that ends early, or a refusal, writes nothing.
    let (ok, _, stderr) = init("1\n");
    assert!(!ok && stderr.contains("nothing was written"), "{stderr}");
    let (ok, stdout, _) = init("1\n\n\nn\n");
    assert!(ok && stdout.contains("nothing was written"), "{stdout}");
    assert!(!env_file.exists() && !store.exists());

    // First suggestion, then a search, then a skipped variable, then the approval.
    let (ok, stdout, stderr) = init("1\npostgres pass\n1\n\ny\n");
    assert!(ok, "{stdout} {stderr}");
    assert!(stdout.contains("2 of 3 variables mapped"), "{stdout}");
    assert_eq!(
        std::fs::read_to_string(&env_file).expect("env file"),
        "GRAFANA_TOKEN=rp://Monitoring/Grafana/API_TOKEN\n\
         DB_PASSWORD=rp://Databases/PostgreSQL/password\n"
    );
    let saved = std::fs::read_to_string(&store).expect("profiles");
    assert!(!saved.contains(SECRET) && !saved.contains(MASTER));

    // The profile remembers the database.
    let (ok, stdout, stderr) = check();
    assert!(ok, "{stdout} {stderr}");

    // A pull that redirects a variable is refused until it is approved again.
    std::fs::write(
        &env_file,
        "GRAFANA_TOKEN=rp://Databases/PostgreSQL/password\n\
         DB_PASSWORD=rp://Databases/PostgreSQL/password\n",
    )
    .expect("edit env");
    let (ok, stdout, _) = check();
    assert!(!ok);
    assert!(stdout.contains("GRAFANA_TOKEN  UNAPPROVED"), "{stdout}");
    assert!(stdout.contains("DB_PASSWORD    OK"), "{stdout}");
    let (ok, stdout, _) = init("\n\ny\n");
    assert!(
        ok && stdout.contains("DB_PASSWORD  already approved"),
        "{stdout}"
    );
    let (ok, stdout, _) = check();
    assert!(ok, "{stdout}");

    // Another database is not accepted under the same profile.
    let mut other = Database::new("Other");
    other.save_atomic(&vault, &creds).expect("replace vault");
    let (ok, _, stderr) = check();
    assert!(
        !ok && stderr.contains("not the database approved"),
        "{stderr}"
    );
    std::fs::write(&vault, &before).expect("restore vault");
    let (ok, _, _) = check();
    assert!(ok);
    assert_eq!(before, std::fs::read(&vault).expect("reread vault"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_status_and_rp_reveal_only_what_was_asked() {
    use rustpass::crypto::kdf::MasterCredentials;
    use rustpass::model::{Database, Entry, ProtectedString};

    const SECRET: &str = "Unique-Dummy-Secret-5d20ab";
    const MASTER: &str = "ReadMaster#2026";

    let dir = temp_test_dir("read");
    let project = dir.join("project");
    std::fs::create_dir_all(&project).expect("project dir");
    let vault = dir.join("team.kdbx");
    let store = dir.join("profiles.json");
    let env_file = project.join(".env.rp");
    let (vault_str, store_str, env_str) = (
        vault.to_str().unwrap(),
        store.to_str().unwrap(),
        env_file.to_str().unwrap(),
    );
    let mut db = Database::new("Team");
    let mut grafana = Entry::new("Grafana");
    grafana.password = ProtectedString::new(SECRET);
    db.add_entry_at_path("Monitoring/Grafana", grafana)
        .expect("add entry");
    let creds = MasterCredentials::new(Some(MASTER.to_string()), None).expect("creds");
    db.save_atomic(&vault, &creds).expect("save vault");
    let before = std::fs::read(&vault).expect("read vault");

    // `rp` and `rustpass-cli` must not differ in anything.
    let rp = PathBuf::from(env!("CARGO_BIN_EXE_rp"));
    let both = |args: &[&str], stdin: &str| {
        let long = run_bin(&rustpass_cli_bin(), None, args, stdin.as_bytes());
        assert_eq!(long, run_bin(&rp, None, args, stdin.as_bytes()));
        long
    };
    let unlock = format!("{MASTER}\n");
    const REFERENCE: &str = "rp://Monitoring/Grafana/password";

    // The value alone on stdout, nothing else anywhere.
    let out = both(&["read", "-q", REFERENCE, vault_str], &unlock);
    assert_eq!(out, (true, format!("{SECRET}\n"), String::new()));
    let out = both(&["read", "-q", "-n", REFERENCE, vault_str], &unlock);
    assert_eq!(out.1, SECRET);

    // A failure prints a code, never what was typed or read. The first two need no password.
    for (typed, code, stdin) in [
        (SECRET, "INVALID_REFERENCE", ""),
        ("rp://Monitoring/Grafana/notes", "UNSUPPORTED_FIELD", ""),
        ("rp://Monitoring/Grafana/url", "EMPTY", unlock.as_str()),
        ("rp://Monitoring/Other/password", "MISSING_ENTRY", &unlock),
    ] {
        let (ok, stdout, stderr) = both(&["read", "-q", typed, vault_str], stdin);
        assert!(!ok && stdout.is_empty(), "{typed}: {stdout}");
        assert!(
            stderr.contains(code) && !stderr.contains(SECRET),
            "{stderr}"
        );
    }

    // Without a profile or an env file, `status` still answers, and it never reads stdin.
    let status = |extra: &[&str]| {
        let mut args = vec!["status", "-e", env_str, "--profile-store", store_str];
        args.extend(extra);
        both(&args, "")
    };
    let (ok, stdout, stderr) = status(&[]);
    assert!(ok && stdout.contains("(not found)"), "{stdout} {stderr}");
    assert!(stdout.contains("No profile yet"), "{stdout}");
    assert!(!status(&["--profile", "dev"]).0);

    std::fs::write(project.join(".env.example"), "TOKEN=\nSMTP_HOST=\n").expect("example");
    let init = [
        "init",
        "-q",
        "-e",
        env_str,
        "--profile-store",
        store_str,
        vault_str,
    ];
    let answers = format!("{MASTER}\n{REFERENCE}\n\ny\n");
    let (ok, stdout, stderr) = run_bin(&rp, None, &init, answers.as_bytes());
    assert!(ok, "{stdout} {stderr}");
    let (ok, stdout, _) = status(&[]);
    assert!(ok, "{stdout}");
    assert!(
        stdout.contains("1 approved, 0 unapproved, 1 unbound"),
        "{stdout}"
    );
    assert!(stdout.contains("UNBOUND  SMTP_HOST"), "{stdout}");

    // The profile knows the database.
    let read = [
        "read",
        "-q",
        "-e",
        env_str,
        "--profile",
        "dev",
        "--profile-store",
        store_str,
        REFERENCE,
    ];
    assert_eq!(both(&read, &unlock).1, format!("{SECRET}\n"));

    // An edited reference and a database that is gone are both reported.
    std::fs::write(&env_file, "TOKEN=rp://Monitoring/Grafana/username\n").expect("edit env");
    assert_eq!(std::fs::read(&vault).expect("read vault"), before);
    std::fs::remove_file(&vault).expect("remove vault");
    let (ok, stdout, _) = status(&["--json"]);
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert!(ok);
    assert_eq!(report["version"], 1);
    assert_eq!(report["variables"], 1);
    let profile = &report["profiles"][0];
    assert_eq!(profile["database_found"], false);
    assert_eq!(profile["unapproved"], serde_json::json!(["TOKEN"]));
    assert_eq!(profile["unbound"], serde_json::json!(["SMTP_HOST"]));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Temporary project with an approved `TOKEN`, away from the real settings of the user.
struct ProjectFixture {
    dir: PathBuf,
    env_file: PathBuf,
    store: PathBuf,
    vault: PathBuf,
}

const PROJECT_MASTER: &str = "ProjectMaster#2026";
const PROJECT_SECRET: &str = "Unique-Dummy-Secret-77c1e0";

impl ProjectFixture {
    fn new(tag: &str) -> Self {
        use rustpass::crypto::kdf::MasterCredentials;
        use rustpass::model::{Database, Entry, KdfConfig};

        let dir = temp_test_dir(tag);
        let project = dir.join("project");
        std::fs::create_dir_all(&project).expect("project dir");
        let fixture = Self {
            env_file: project.join(".env.rp"),
            store: dir.join("profiles.json"),
            vault: dir.join("team.kdbx"),
            dir,
        };
        let mut db = Database::new("Team");
        // These tests open it many times; the cost of a real database is measured elsewhere.
        db.kdf = KdfConfig::AesKdf {
            rounds: 1_000,
            seed: [7; 32],
        };
        let mut entry = Entry::new("API");
        entry.password = PROJECT_SECRET.into();
        entry.url = "https://api.example".to_string();
        db.add_entry_at_path("Lab/API", entry).expect("add entry");
        let creds = MasterCredentials::with_password(PROJECT_MASTER);
        db.save_atomic(&fixture.vault, &creds).expect("save vault");
        fixture.approve("TOKEN=rp://Lab/API/password\nAPI_URL=rp://Lab/API/url\n");
        fixture
    }

    /// Writes the env file and approves all of it under `dev`.
    fn approve(&self, env: &str) {
        std::fs::write(&self.env_file, env).expect("env file");
        let names: String = env
            .lines()
            .map(|l| format!("{}=\n", l.split('=').next().unwrap()))
            .collect();
        std::fs::write(self.env_file.with_file_name(".env.example"), &names).expect("example");
        let enters = "\n".repeat(env.lines().count());
        let answers = format!("{PROJECT_MASTER}\n{enters}y\n");
        let vault = self.vault.to_str().unwrap();
        let out = self.run("", "init", &["-q", vault], &answers);
        assert_eq!(out.code, Some(0), "{} {}", out.stdout, out.stderr);
    }

    /// Runs `rustpass-cli <command>` on this project with the session `token`.
    fn run(&self, token: &str, command: &str, args: &[&str], stdin: &str) -> Output {
        let mut cmd = Command::new(rustpass_cli_bin());
        cmd.arg(command)
            .args(["-e", self.env_file.to_str().unwrap()])
            .args(["--profile-store", self.store.to_str().unwrap()])
            .args(args);
        self.finish(cmd, token, stdin)
    }

    fn finish(&self, mut cmd: Command, token: &str, stdin: &str) -> Output {
        cmd.env("RUSTPASS_SESSION", token)
            .env("RUSTPASS_SESSION_DIR", self.dir.join("sessions"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn binary");
        let mut input = child.stdin.take().unwrap();
        let _ = input.write_all(stdin.as_bytes());
        drop(input);
        let out = child.wait_with_output().expect("wait binary");
        Output {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn unlock(&self) -> String {
        let args = ["--profile", "dev"];
        let out = self.run("", "unlock", &args, &format!("{PROJECT_MASTER}\n"));
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        assert!(!out.stderr.contains(out.stdout.trim()), "{}", out.stderr);
        out.stdout.trim().to_string()
    }
}

impl Drop for ProjectFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Output {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

#[test]
fn a_session_replaces_the_password_until_lock() {
    let project = ProjectFixture::new("session");
    let read = |token: &str, stdin: &str| {
        let args = ["--profile", "dev", "rp://Lab/API/password"];
        project.run(token, "read", &args, stdin)
    };
    assert_ne!(read("", "").code, Some(0), "no session yet");

    let token = project.unlock();
    assert_eq!(read(&token, "").stdout.trim(), PROJECT_SECRET);
    assert_eq!(
        project.run(&token, "check", &["--profile", "dev"], "").code,
        Some(0)
    );
    let status = project.run(&token, "status", &["--json"], "").stdout;
    assert!(status.contains("\"unlocked\": true"), "{status}");
    assert!(!status.contains(&token) && !status.contains("\"session_expires\": null"));

    // Another database is asked for its own password, and commands that save always ask.
    let copy = project.dir.join("copy.kdbx");
    std::fs::copy(&project.vault, &copy).expect("copy vault");
    let copy = copy.to_str().unwrap();
    let mut other = Command::new(rustpass_cli_bin());
    other.args(["read", "rp://Lab/API/password", copy]);
    let out = project.finish(other, &token, "");
    assert!(
        out.code != Some(0) && out.stderr.contains("for another database"),
        "{}",
        out.stderr
    );
    let mut remove = Command::new(rustpass_cli_bin());
    remove.args(["rm", project.vault.to_str().unwrap(), "/Lab/API"]);
    assert_ne!(project.finish(remove, &token, "").code, Some(0));

    // A wrong token never opens anything, and the password still works.
    let mut wrong = token.clone();
    let last = if wrong.pop() == Some('0') { '1' } else { '0' };
    wrong.push(last);
    let out = read(&wrong, "");
    assert!(out.code != Some(0) && !out.stdout.contains(PROJECT_SECRET));
    assert!(!out.stderr.contains(&wrong), "{}", out.stderr);
    let out = read(&wrong, &format!("{PROJECT_MASTER}\n"));
    assert_eq!(out.stdout.trim(), PROJECT_SECRET);

    // `lock` needs no token.
    let mut lock = Command::new(rustpass_cli_bin());
    lock.arg("lock");
    assert_eq!(
        project.finish(lock, "", "").stdout.trim(),
        "Sessions ended: 1"
    );
    let out = read(&token, "");
    assert!(
        out.code != Some(0) && out.stderr.contains("has ended"),
        "{}",
        out.stderr
    );
}

/// Command line that runs `windows` with `cmd` or `unix` with `sh`.
fn shell<'a>(windows: &'a str, unix: &'a str) -> [&'a str; 4] {
    if cfg!(windows) {
        ["--", "cmd", "/c", windows]
    } else {
        ["--", "sh", "-c", unix]
    }
}

#[test]
fn run_gives_approved_values_to_the_program_only() {
    const HIDDEN: &str = "<concealed by RustPass>";
    let project = ProjectFixture::new("run");
    let token = project.unlock();
    let run = |args: &[&str], stdin: &str| project.run(&token, "run", args, stdin);
    let lines = |text: &str| -> Vec<String> { text.lines().map(|l| l.trim().into()).collect() };

    // Output and errors are masked, and the exit code is the one of the program.
    let show = shell(
        "echo %TOKEN%& echo %API_URL%& (1>&2 echo %TOKEN%)& exit 7",
        "echo $TOKEN; echo $API_URL; echo $TOKEN >&2; exit 7",
    );
    let out = run(&show, "");
    assert_eq!(out.code, Some(7), "{}", out.stderr);
    assert_eq!(lines(&out.stdout), [HIDDEN, "https://api.example"]);
    assert_eq!(lines(&out.stderr), [HIDDEN]);
    let mut open = vec!["--no-masking"];
    open.extend(show);
    let out = run(&open, "");
    assert_eq!(out.code, Some(7));
    assert_eq!(lines(&out.stdout)[0], PROJECT_SECRET);

    // The program gets its input, but never the session.
    let probe = shell(
        "if defined RUSTPASS_SESSION (echo leaked) else (findstr x)",
        "if [ -n \"$RUSTPASS_SESSION\" ]; then echo leaked; else grep x; fi",
    );
    assert_eq!(run(&probe, "x marks\n").stdout.trim(), "x marks");
    // A password read from the same pipe leaves nothing for it.
    let stdin = format!("{PROJECT_MASTER}\nx marks\n");
    let out = project.run("", "run", &probe, &stdin);
    assert_eq!(out.stdout.trim(), "", "{}", out.stderr);
    assert_eq!(out.code, Some(1), "{}", out.stderr);

    let out = run(&["--", "rustpass-no-such-program"], "");
    assert_eq!(out.code, Some(127));
    assert!(!out.stderr.contains(PROJECT_SECRET), "{}", out.stderr);
}

#[test]
fn run_starts_nothing_when_something_is_wrong() {
    let project = ProjectFixture::new("run_refused");
    let token = project.unlock();
    let marker = project.dir.join("started");
    let touch = format!("echo x>{}", marker.display());
    let command = shell(&touch, &touch);
    let refused = |token: &str, extra: &[&str], expected: &str| {
        let args: Vec<&str> = extra.iter().chain(&command).copied().collect();
        let out = project.run(token, "run", &args, "");
        assert_eq!(out.code, Some(125), "{expected}: {}", out.stderr);
        assert!(out.stderr.contains(expected), "{}", out.stderr);
        assert!(!out.stderr.contains(PROJECT_SECRET) && out.stdout.is_empty());
        assert!(!marker.exists(), "{expected}: the program was started");
    };
    let good = std::fs::read_to_string(&project.env_file).expect("env file");
    let write = |text: &str| std::fs::write(&project.env_file, text).expect("env file");

    refused("", &[], "EOF");
    refused(&token, &["--profile", "prod"], "no profile 'prod'");
    write(&format!("{good}NEW=rp://Lab/API/password\n"));
    refused(&token, &[], "NEW  UNAPPROVED");
    write(&good.replace("/url", "/username"));
    refused(&token, &[], "API_URL  UNAPPROVED");
    write(&good.replace("rp://Lab/API/url", PROJECT_SECRET));
    refused(&token, &[], "API_URL  INVALID_REFERENCE");

    // A shared manifest can ask for more, never for less.
    write(&good);
    let manifest = project.dir.join("project.toml");
    let text = "version = 1\n[variables.SMTP_HOST]\ntype = \"nonempty\"\nrequired = true\n";
    std::fs::write(&manifest, text).expect("manifest");
    refused(
        &token,
        &["-m", manifest.to_str().unwrap()],
        "SMTP_HOST  UNBOUND",
    );

    // Even approved, some names are refused, before any password is asked.
    project
        .approve("LD_PRELOAD=rp://Lab/API/url\nToken=rp://Lab/API/url\nTOKEN=rp://Lab/API/url\n");
    refused("", &[], "LD_PRELOAD: this name can take control");
    refused("", &[], "TOKEN: differs from Token only by case");

    project.approve(&good);
    let out = project.run(&token, "run", &command, "");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(marker.exists(), "the same command works once all is well");
}

#[test]
fn inject_writes_a_whole_file_or_nothing() {
    let project = ProjectFixture::new("inject");
    let token = project.unlock();
    let template = project.dir.join("app.yml.tpl");
    let out_file = project.dir.join("app.yml");
    let (template_str, out_str) = (template.to_str().unwrap(), out_file.to_str().unwrap());
    let inject = |args: &[&str]| project.run(&token, "inject", args, "");
    let refused = |args: &[&str], expected: &str| {
        let out = inject(args);
        assert_eq!(out.code, Some(1), "{expected}");
        assert!(out.stderr.contains(expected), "{}", out.stderr);
        assert!(out.stdout.is_empty() && !out.stderr.contains(PROJECT_SECRET));
    };

    std::fs::write(
        &template,
        "token: {{ rp://Lab/API/password }}\nname: {{ name }}\n",
    )
    .unwrap();
    let expected = format!("token: {PROJECT_SECRET}\nname: {{{{ name }}}}\n");
    let out = inject(&[template_str]);
    assert_eq!(
        (out.code, out.stdout),
        (Some(0), expected.clone()),
        "{}",
        out.stderr
    );
    assert!(!out_file.exists(), "a file only with --out");

    let to_file = [template_str, "--out", out_str];
    let out = inject(&to_file);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.is_empty() && out.stderr.contains("plaintext"));
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), expected);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Nothing is replaced silently, and never the template.
    std::fs::write(&out_file, "mine").unwrap();
    refused(&to_file, "already exists");
    refused(
        &[template_str, "--out", template_str, "--force"],
        "the template itself",
    );
    refused(
        &[template_str, "--out", project.dir.to_str().unwrap()],
        "is a directory",
    );
    std::fs::write(
        &template,
        "{{ rp://Lab/API/url }}\n{{ rp://Lab/API/username }}\n",
    )
    .unwrap();
    refused(
        &[template_str, "--out", out_str, "--force"],
        "line 2  UNAPPROVED",
    );
    refused(&[template_str], "line 2  UNAPPROVED");
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "mine");

    std::fs::write(&template, "{{ rp://Lab/API/url }}").unwrap();
    let out = inject(&[template_str, "--out", out_str, "--force"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap(),
        "https://api.example"
    );
    let left = std::fs::read_dir(&project.dir).unwrap();
    let mut left = left.map(|e| e.unwrap().file_name().into_string().unwrap());
    assert!(!left.any(|name| name.ends_with(".tmp")));
}

/// Windows PowerShell on a UTF-8 console puts a byte order mark before what it pipes.
#[test]
fn piped_password_may_start_with_a_byte_order_mark() {
    let dir = temp_test_dir("bom");
    let vault = dir.join("bom.kdbx");
    let vault_str = vault.to_str().expect("utf8 path");
    let bin = rustpass_cli_bin();
    let create = ["db-create", "-q", "-p", "-t", "100", vault_str];
    let (ok, _, stderr) = run_bin(&bin, None, &create, b"dummy-master\ndummy-master\n");
    assert!(ok, "db-create failed: {stderr}");
    let open = |stdin: &str| run_bin(&bin, None, &["ls", "-q", vault_str], stdin.as_bytes());
    let (ok, _, stderr) = open("\u{feff}dummy-master\r\n");
    assert!(ok, "the mark is not part of the password: {stderr}");
    let (ok, _, stderr) = open("\u{feff}\u{feff}dummy-master\r\n");
    assert!(!ok, "only one mark is dropped: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}
