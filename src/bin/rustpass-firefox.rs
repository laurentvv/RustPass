//! One Firefox native port maps to one desktop connection, including its lifetime.
use rustpass::proxy::ipc::{IpcEndpoint, IpcStream, read_ipc_json, write_ipc_json};
use rustpass::proxy::{read_native_message, write_native_message};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--install")) {
        return install();
    }
    let mut reader = IpcStream::connect(&IpcEndpoint::firefox()?)?;
    let mut writer = reader.try_clone()?;
    // Either EOF must end the host even when the opposite side is idle.
    std::thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        while let Ok(Some(request)) = read_native_message(&mut input) {
            if write_ipc_json(&mut writer, &request).is_err() {
                break;
            }
        }
        std::process::exit(0);
    });
    let mut output = std::io::stdout().lock();
    while let Some(response) = read_ipc_json(&mut reader)? {
        write_native_message(&mut output, &response)?;
    }
    Ok(())
}
fn install() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    let dir = dirs::data_local_dir()
        .ok_or("Missing local app data")?
        .join("RustPass/native-messaging");
    #[cfg(target_os = "macos")]
    let dir = dirs::home_dir()
        .ok_or("Missing home")?
        .join("Library/Application Support/Mozilla/NativeMessagingHosts");
    #[cfg(all(unix, not(target_os = "macos")))]
    let dir = dirs::home_dir()
        .ok_or("Missing home")?
        .join(".mozilla/native-messaging-hosts");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("org.rustpass.browser.json");
    let manifest = serde_json::json!({
        "name": "org.rustpass.browser",
        "description": "RustPass Firefox connection",
        "path": std::env::current_exe()?,
        "type": "stdio",
        "allowed_extensions": ["firefox-connection@rustpass.invalid"]
    });
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest)?)?;
    #[cfg(windows)]
    windows_registry::CURRENT_USER
        .create(r"Software\Mozilla\NativeMessagingHosts\org.rustpass.browser")?
        .set_string("", path.display().to_string())?;
    eprintln!("Installed {}", path.display());
    Ok(())
}
