//! Checks with the installed `keepassxc-cli.exe` that what `RustPass` stores beyond the basic
//! fields survives an edit made by another application, and can be read there.

use rustpass::crypto::kdf::MasterCredentials;
use rustpass::layout::Layout;
use rustpass::model::{Attachment, Database, Entry, KdfConfig};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASSWORD: &str = "Interop#1";
const KEEPASSXC_DIR: &str = r"C:\Program Files\KeePassXC";

/// Runs `keepassxc-cli` on a vault and returns its output; `None` when it is not installed.
fn keepassxc(args: &[&str]) -> Option<String> {
    let bin = Path::new(KEEPASSXC_DIR).join("keepassxc-cli.exe");
    if !bin.is_file() {
        eprintln!("Skipping: keepassxc-cli is not installed on this machine.");
        return None;
    }
    let mut child = Command::new(bin)
        .current_dir(KEEPASSXC_DIR)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start keepassxc-cli");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(stdin, "{PASSWORD}").expect("send the password");
    drop(stdin);
    let output = child.wait_with_output().expect("wait for keepassxc-cli");
    assert!(
        output.status.success(),
        "keepassxc-cli {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Temporary vault, deleted with its folder at the end of the test.
struct TestVault {
    path: PathBuf,
}

impl TestVault {
    fn new(tag: &str, db: &mut Database) -> Self {
        let dir = std::env::temp_dir().join(format!("rustpass_{tag}_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temporary folder");
        if let KdfConfig::Argon2 {
            memory_bytes,
            iterations,
            ..
        } = &mut db.kdf
        {
            (*memory_bytes, *iterations) = (1024 * 1024, 1);
        }
        let vault = Self {
            path: dir.join("vault.kdbx"),
        };
        vault.save(db);
        vault
    }

    fn save(&self, db: &mut Database) {
        db.save_atomic(&self.path, &MasterCredentials::with_password(PASSWORD))
            .expect("save");
    }

    fn open(&self) -> Database {
        Database::open(&self.path, &MasterCredentials::with_password(PASSWORD)).expect("open")
    }

    fn arg(&self) -> &str {
        self.path.to_str().expect("UTF-8 path")
    }
}

impl Drop for TestVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path.parent().expect("folder"));
    }
}

fn entry<'a>(db: &'a Database, title: &str) -> &'a Entry {
    db.all_entries(false)
        .into_iter()
        .map(|(_, e)| e)
        .find(|e| e.title == title)
        .expect("entry")
}

#[test]
fn additional_urls_are_shared_with_keepassxc() {
    let mut db = Database::new("Urls");
    let mut server = Entry::new("Server");
    server.url = "https://main.example".into();
    server.add_additional_url("https://10.0.0.5:8443");
    server.add_additional_url("https://backup.example");
    db.root.entries.push(server);
    let vault = TestVault::new("urls", &mut db);

    let show = ["show", "-q", "-a", "KP2A_URL", "-a", "KP2A_URL_1"];
    let Some(shown) = keepassxc(&[&show[..], &[vault.arg(), "Server"]].concat()) else {
        return;
    };
    let lines: Vec<&str> = shown.lines().map(str::trim).collect();
    assert_eq!(lines, ["https://10.0.0.5:8443", "https://backup.example"]);

    keepassxc(&["edit", "-q", "-u", "root", vault.arg(), "Server"]).expect("installed");
    let reopened = vault.open();
    let server = entry(&reopened, "Server");
    assert_eq!(server.username, "root");
    assert_eq!(server.url, "https://main.example");
    let urls: Vec<&str> = server.additional_urls().collect();
    assert_eq!(urls, ["https://10.0.0.5:8443", "https://backup.example"]);
}

#[test]
fn sections_and_links_survive_an_edit_by_keepassxc() {
    let template = &rustpass::template::TEMPLATES[1];
    let mut db = Database::new("Sections");
    let mut server = Entry::new("Server");
    server.password = "first".into();
    server.otp = Some("otpauth://totp/Server?secret=JBSWY3DPEHPK3PXP".into());
    server.set_custom_attribute("SSH host", "10.0.0.9", false);
    server.set_custom_attribute("RAID password", "raid-secret", true);
    server.attachments.push(Attachment {
        name: "rack.txt".into(),
        data: b"row 4".to_vec(),
        protected: false,
    });
    template.layout().store(&mut server);
    let links = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
    rustpass::links::store(&mut server, &links);
    server.push_history_snapshot(10);
    server.password = "second".into();
    db.root.entries.push(server.clone());
    let vault = TestVault::new("sections", &mut db);

    let show = ["show", "-q", "-s", "-a", "SSH host", "-a", "RAID password"];
    let Some(shown) = keepassxc(&[&show[..], &[vault.arg(), "Server"]].concat()) else {
        return;
    };
    let lines: Vec<&str> = shown.lines().map(str::trim).collect();
    assert_eq!(lines, ["10.0.0.9", "raid-secret"]);

    keepassxc(&["edit", "-q", "-u", "root", vault.arg(), "Server"]).expect("installed");
    let mut reopened = vault.open();
    // Written once more by RustPass, then read again.
    vault.save(&mut reopened);
    let reopened = vault.open();
    let after = entry(&reopened, "Server");
    assert_eq!(after.username, "root");
    assert_eq!(after.uuid, server.uuid);
    assert_eq!(Layout::of(after), Ok(template.layout()));
    assert_eq!(rustpass::links::of(after), Ok(links.to_vec()));
    // KeePassXC marks every attachment it writes as protected; name and content must not change.
    assert_eq!(after.attachments.len(), 1);
    assert_eq!(after.attachments[0].name, "rack.txt");
    assert_eq!(after.attachments[0].data, b"row 4");
    assert_eq!(after.otp, server.otp);
    assert_eq!(after.history.len(), 2, "ours and the edit by KeePassXC");
    assert_eq!(after.history[0].password.as_str(), "first");
    for key in ["SSH host", "RAID password"] {
        assert_eq!(after.get_attribute(key), server.get_attribute(key));
    }
}
