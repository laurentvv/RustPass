//! Native Messaging host manifest generator and per-user installer for Chrome, Edge, Brave,
//! Chromium, and Firefox (`org.keepassxc.keepassxc_browser`).

use crate::error::{Result, RustPassError};
use serde_json::json;
use std::path::{Path, PathBuf};

/// Official KeePassXC-Browser Native Messaging host identifier.
pub const NATIVE_HOST_NAME: &str = "org.keepassxc.keepassxc_browser";

/// Supported desktop browsers for Native Messaging registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserTarget {
    Chrome,
    Edge,
    Brave,
    Chromium,
    Firefox,
}

impl BrowserTarget {
    /// All supported browser targets.
    pub const ALL: [Self; 5] = [
        Self::Chrome,
        Self::Edge,
        Self::Brave,
        Self::Chromium,
        Self::Firefox,
    ];

    /// Parses a CLI browser identifier (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chrome" | "google-chrome" => Some(Self::Chrome),
            "edge" | "msedge" => Some(Self::Edge),
            "brave" => Some(Self::Brave),
            "chromium" => Some(Self::Chromium),
            "firefox" | "mozilla" => Some(Self::Firefox),
            _ => None,
        }
    }

    /// Human-readable browser name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Edge => "Edge",
            Self::Brave => "Brave",
            Self::Chromium => "Chromium",
            Self::Firefox => "Firefox",
        }
    }

    /// Whether this target uses Firefox's `allowed_extensions` manifest schema.
    #[must_use]
    pub const fn is_firefox(self) -> bool {
        matches!(self, Self::Firefox)
    }
}

/// Generates a Firefox Native Messaging host manifest JSON pointing at `proxy_exe_path`.
#[must_use]
pub fn generate_firefox_native_manifest(proxy_exe_path: &str) -> String {
    let manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "RustPass Native Messaging Host (KeePassXC-Browser compatible)",
        "path": proxy_exe_path,
        "type": "stdio",
        "allowed_extensions": [
            "keepassxc-browser@keepassxc.org"
        ]
    });
    serde_json::to_string_pretty(&manifest).expect("static manifest JSON serializes")
}

/// Resolves the sibling `rustpass-proxy` binary path next to the currently running executable.
#[must_use]
pub fn default_proxy_exe_path() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "rustpass-proxy.exe"
    } else {
        "rustpass-proxy"
    };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join(bin_name)))
        .unwrap_or_else(|| PathBuf::from(bin_name))
}

/// Installs the Native Messaging host manifest for `target` pointing at `proxy_exe`.
///
/// Returns the manifest file path written on disk.
pub fn install_native_manifest(target: BrowserTarget, proxy_exe: &Path) -> Result<PathBuf> {
    let exe_str = proxy_exe.display().to_string();
    let content = if target.is_firefox() {
        generate_firefox_native_manifest(&exe_str)
    } else {
        crate::proxy::generate_chromium_native_manifest(&exe_str)
    };

    #[cfg(windows)]
    {
        let dir = dirs::data_local_dir()
            .ok_or_else(|| {
                RustPassError::InvalidArgument("LocalAppData directory unavailable".to_string())
            })?
            .join("RustPass")
            .join("native-messaging");
        std::fs::create_dir_all(&dir)?;
        let file_name = if target.is_firefox() {
            format!("{NATIVE_HOST_NAME}_firefox.json")
        } else {
            format!("{NATIVE_HOST_NAME}_chromium.json")
        };
        let manifest_path = dir.join(file_name);
        std::fs::write(&manifest_path, content.as_bytes())?;

        let subkey = windows_registry_subkey(target);
        let key = windows_registry::CURRENT_USER
            .create(subkey)
            .map_err(|e| RustPassError::InvalidArgument(format!("registry error: {e}")))?;
        key.set_string("", manifest_path.display().to_string())
            .map_err(|e| RustPassError::InvalidArgument(format!("registry write error: {e}")))?;
        Ok(manifest_path)
    }

    #[cfg(unix)]
    {
        let manifest_path = unix_manifest_path(target).ok_or_else(|| {
            RustPassError::InvalidArgument("Home directory unavailable".to_string())
        })?;
        if let Some(parent) = manifest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&manifest_path, content.as_bytes())?;
        Ok(manifest_path)
    }
}

#[cfg(windows)]
const fn windows_registry_subkey(target: BrowserTarget) -> &'static str {
    match target {
        BrowserTarget::Chrome => {
            r"Software\Google\Chrome\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        }
        BrowserTarget::Edge => {
            r"Software\Microsoft\Edge\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        }
        BrowserTarget::Brave => {
            r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        }
        BrowserTarget::Chromium => {
            r"Software\Chromium\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        }
        BrowserTarget::Firefox => {
            r"Software\Mozilla\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        }
    }
}

#[cfg(target_os = "macos")]
fn unix_manifest_path(target: BrowserTarget) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let rel = match target {
        BrowserTarget::Chrome => "Library/Application Support/Google/Chrome/NativeMessagingHosts",
        BrowserTarget::Edge => "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
        BrowserTarget::Brave => {
            "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        }
        BrowserTarget::Chromium => "Library/Application Support/Chromium/NativeMessagingHosts",
        BrowserTarget::Firefox => "Library/Application Support/Mozilla/NativeMessagingHosts",
    };
    Some(home.join(rel).join(format!("{NATIVE_HOST_NAME}.json")))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn unix_manifest_path(target: BrowserTarget) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let rel = match target {
        BrowserTarget::Chrome => ".config/google-chrome/NativeMessagingHosts",
        BrowserTarget::Edge => ".config/microsoft-edge/NativeMessagingHosts",
        BrowserTarget::Brave => ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        BrowserTarget::Chromium => ".config/chromium/NativeMessagingHosts",
        BrowserTarget::Firefox => ".mozilla/native-messaging-hosts",
    };
    Some(home.join(rel).join(format!("{NATIVE_HOST_NAME}.json")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firefox_manifest_uses_allowed_extensions() {
        let raw = generate_firefox_native_manifest("/usr/bin/rustpass-proxy");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["name"], NATIVE_HOST_NAME);
        assert_eq!(parsed["type"], "stdio");
        assert_eq!(
            parsed["allowed_extensions"][0],
            "keepassxc-browser@keepassxc.org"
        );
    }

    #[test]
    fn browser_target_parser_accepts_known_names() {
        assert_eq!(BrowserTarget::parse("Chrome"), Some(BrowserTarget::Chrome));
        assert_eq!(BrowserTarget::parse("msedge"), Some(BrowserTarget::Edge));
        assert_eq!(
            BrowserTarget::parse("firefox"),
            Some(BrowserTarget::Firefox)
        );
        assert_eq!(BrowserTarget::parse("unknown"), None);
    }
}
