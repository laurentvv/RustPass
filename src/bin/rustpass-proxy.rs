//! `rustpass-proxy` — Chrome / Firefox / Edge Native Messaging host (`u32 LE` JSON framing).
//!
//! By default (when launched by a browser extension without `--database`), relays Native
//! Messaging frames over the local IPC endpoint (Windows Named Pipe / Unix Domain Socket) to
//! the running `rustpass` desktop GUI. When `--database <PATH>` is passed, runs in standalone
//! headless mode for local integration testing.

use clap::Parser;
use rustpass::crypto::kdf::MasterCredentials;
use rustpass::model::Database;
use rustpass::proxy::ipc::{IpcEndpoint, IpcStream, read_ipc_json, write_ipc_json};
use rustpass::proxy::manifest::{
    BrowserTarget, default_proxy_exe_path, generate_firefox_native_manifest,
    install_native_manifest,
};
use rustpass::proxy::{
    BrowserSession, generate_chromium_native_manifest, handle_browser_message,
    plaintext_error_reply, read_native_message, write_native_message,
};
use serde_json::Value;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "rustpass-proxy",
    version,
    about = "KeePassXC-Browser compatible Native Messaging stdio host for RustPass"
)]
struct ProxyArgs {
    /// Print a ready-to-register Chrome/Edge Native Messaging host manifest JSON and exit.
    #[arg(long = "print-chromium-manifest")]
    print_chromium_manifest: bool,

    /// Print a ready-to-register Firefox Native Messaging host manifest JSON and exit.
    #[arg(long = "print-firefox-manifest")]
    print_firefox_manifest: bool,

    /// Install the Native Messaging host manifest for a browser (chrome|edge|brave|chromium|firefox).
    #[arg(long = "install-manifest", value_name = "BROWSER")]
    install_manifest: Option<String>,

    /// Optional custom IPC pipe/socket address (defaults to KeePassXC-Browser per-user endpoint).
    #[arg(long = "ipc", value_name = "ENDPOINT")]
    ipc_endpoint: Option<String>,

    /// Optional `.kdbx` vault unlocked directly for standalone headless browser integration tests.
    #[arg(long = "database")]
    database: Option<PathBuf>,

    /// Optional key file for `--database`.
    #[arg(long = "key-file")]
    key_file: Option<PathBuf>,

    /// Browser extension origin argument passed automatically by Chrome/Edge/Firefox (ignored).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    browser_args: Vec<String>,
}

fn main() -> ExitCode {
    let args = ProxyArgs::parse();
    let _ = &args.browser_args;

    if args.print_chromium_manifest {
        let exe = default_proxy_exe_path().display().to_string();
        println!("{}", generate_chromium_native_manifest(&exe));
        return ExitCode::SUCCESS;
    }

    if args.print_firefox_manifest {
        let exe = default_proxy_exe_path().display().to_string();
        println!("{}", generate_firefox_native_manifest(&exe));
        return ExitCode::SUCCESS;
    }

    if let Some(ref browser_name) = args.install_manifest {
        let Some(target) = BrowserTarget::parse(browser_name) else {
            eprintln!(
                "Unknown browser '{browser_name}'. Expected one of: chrome, edge, brave, chromium, firefox."
            );
            return ExitCode::FAILURE;
        };
        let exe = std::env::current_exe().unwrap_or_else(|_| default_proxy_exe_path());
        match install_native_manifest(target, &exe) {
            Ok(path) => {
                println!(
                    "Installed {} Native Messaging manifest at {}",
                    target.label(),
                    path.display()
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("Failed to install manifest for {}: {e}", target.label());
                return ExitCode::FAILURE;
            }
        }
    }

    let stdin = std::io::stdin();
    if stdin.is_terminal() && args.database.is_none() {
        eprintln!(
            "rustpass-proxy {}: Native Messaging stdio host ready (pass --install-manifest <chrome|edge|firefox> to register).",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }

    // Standalone headless mode when `--database` is explicitly provided (integration tests).
    if let Some(ref path) = args.database {
        return run_standalone(path, args.key_file.as_deref());
    }

    // Live GUI relay mode: forward Native Messaging frames to the running `rustpass` GUI over IPC.
    let endpoint = match args.ipc_endpoint {
        Some(addr) => IpcEndpoint::custom(addr),
        None => IpcEndpoint::default_for_current_user(),
    };
    run_gui_relay(&endpoint)
}

fn run_gui_relay(endpoint: &IpcEndpoint) -> ExitCode {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut writer = std::io::stdout().lock();
    let mut ipc: Option<IpcStream> = IpcStream::connect(endpoint).ok();

    loop {
        let msg = match read_native_message(&mut reader) {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(e) => {
                eprintln!("rustpass-proxy frame error: {e}");
                return ExitCode::FAILURE;
            }
        };

        if ipc.is_none() {
            ipc = IpcStream::connect(endpoint).ok();
        }

        let response = match ipc.as_mut() {
            Some(stream) => match write_ipc_json(stream, &msg).and_then(|()| read_ipc_json(stream))
            {
                Ok(Some(resp)) => resp,
                Ok(None) | Err(_) => {
                    ipc = None;
                    not_connected_error(&msg)
                }
            },
            None => not_connected_error(&msg),
        };

        if let Err(e) = write_native_message(&mut writer, &response) {
            eprintln!("rustpass-proxy write error: {e}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

/// Answer when the GUI cannot be reached. No nonce: the official extension pairs an error with
/// its request only when the error carries none.
fn not_connected_error(req: &Value) -> Value {
    let action = req
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    plaintext_error_reply(
        action,
        "RustPass is not running or browser integration is disabled",
        "1",
    )
}

fn run_standalone(path: &std::path::Path, key_file: Option<&std::path::Path>) -> ExitCode {
    let pw = std::env::var("RUSTPASS_PROXY_PASSWORD").ok();
    if pw.is_some() {
        eprintln!(
            "warning: RUSTPASS_PROXY_PASSWORD is visible in the process environment; \
             use this mode for local testing only"
        );
    }
    let open_db =
        match MasterCredentials::new(pw, key_file).and_then(|creds| Database::open(path, &creds)) {
            Ok(db) => db,
            Err(e) => {
                eprintln!("rustpass-proxy failed to open vault: {e}");
                return ExitCode::FAILURE;
            }
        };

    let allow_plaintext_logins =
        std::env::var("RUSTPASS_ALLOW_PLAINTEXT_LOGINS").as_deref() == Ok("1");
    if allow_plaintext_logins {
        eprintln!(
            "warning: RUSTPASS_ALLOW_PLAINTEXT_LOGINS=1 — get-logins will return \
             unencrypted credentials over this pipe; testing only"
        );
    }
    let mut session = BrowserSession::new(Some(&open_db));
    session.allow_plaintext_logins = allow_plaintext_logins;

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut writer = std::io::stdout().lock();

    loop {
        match read_native_message(&mut reader) {
            Ok(Some(msg)) => {
                let response = handle_browser_message(&msg, &mut session);
                if let Err(e) = write_native_message(&mut writer, &response) {
                    eprintln!("rustpass-proxy write error: {e}");
                    return ExitCode::FAILURE;
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("rustpass-proxy frame error: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The official extension pairs an error with its request only when the error carries no
    /// nonce: the "not connected" reply must not echo the request's.
    #[test]
    fn not_connected_reply_carries_no_nonce() {
        let req = json!({
            "action": "get-logins",
            "nonce": "MDEyMzQ1Njc4OWFiY2RlZg",
            "message": "box",
        });
        let resp = not_connected_error(&req);
        assert_eq!(resp["action"], "get-logins");
        assert_eq!(resp["errorCode"], "1");
        assert!(resp["error"].as_str().is_some_and(|e| !e.is_empty()));
        assert!(resp.get("nonce").is_none(), "{resp}");
    }
}
