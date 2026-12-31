//! Persistent user preferences (`settings.json`) for the `RustPass` desktop application.

use crate::generator::{DicewareOptions, PasswordGeneratorOptions};
use crate::i18n::Language;
use crate::template::TemplateSettings;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Interface spacing density preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiDensity {
    Compact,
    #[default]
    Standard,
    Comfortable,
}

const fn default_font_scale_pct() -> u16 {
    100
}

const fn default_true() -> bool {
    true
}

/// Selectable visual themes in `RustPass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeChoice {
    /// Follow OS light/dark preference dynamically.
    FollowSystem,
    /// KeePassXC-inspired Emerald Dark (deep slate + emerald accent).
    EmeraldDark,
    /// Relay Dark (deep forest surfaces + mint accent), the default for new installs.
    #[default]
    RelayDark,
    /// Obsidian Dark (graphite surfaces + warm amber accent).
    ObsidianDark,
    /// Windows 11 Fluent Dark.
    FluentDark,
    /// Solarized Dark.
    SolarizedDark,
    /// Workspace Light (soft slate sidebar + crisp white cards + blue accent).
    WorkspaceLight,
    /// Windows 11 Fluent Light.
    FluentLight,
    /// Crisp Classic Light with emerald accent.
    ClassicLight,
}

impl ThemeChoice {
    /// All selectable themes in menu order.
    pub const ALL: [Self; 9] = [
        Self::FollowSystem,
        Self::RelayDark,
        Self::WorkspaceLight,
        Self::SolarizedDark,
        Self::ObsidianDark,
        Self::EmeraldDark,
        Self::FluentDark,
        Self::FluentLight,
        Self::ClassicLight,
    ];

    /// Display label under the theme preview.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::FollowSystem => "Follow Windows Theme",
            Self::EmeraldDark => "Emerald Vault Dark",
            Self::RelayDark => "Relay Dark",
            Self::ObsidianDark => "Obsidian Dark",
            Self::FluentDark => "Fluent Dark",
            Self::SolarizedDark => "Solarized Dark",
            Self::WorkspaceLight => "Workspace Light",
            Self::FluentLight => "Fluent Light",
            Self::ClassicLight => "Classic Emerald Light",
        }
    }

    /// Parses a CLI `--theme` identifier (case-insensitive).
    #[must_use]
    pub fn from_cli_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "system" | "follow" => Some(Self::FollowSystem),
            "emerald" | "emerald-dark" => Some(Self::EmeraldDark),
            "relay" | "relay-dark" => Some(Self::RelayDark),
            "obsidian" | "obsidian-dark" => Some(Self::ObsidianDark),
            "fluent-dark" => Some(Self::FluentDark),
            "solarized" | "solarized-dark" => Some(Self::SolarizedDark),
            "workspace" | "workspace-light" => Some(Self::WorkspaceLight),
            "fluent-light" => Some(Self::FluentLight),
            "classic" | "classic-light" => Some(Self::ClassicLight),
            _ => None,
        }
    }
}

/// Persistent desktop settings saved under `%APPDATA%\RustPass\settings.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    /// Selected visual theme.
    pub theme: ThemeChoice,
    /// Interface spacing density.
    #[serde(default)]
    pub density: UiDensity,
    /// UI font scale percentage (`90` to `120`, in steps of 10).
    #[serde(default = "default_font_scale_pct")]
    pub font_scale_pct: u16,
    /// Selected interface language.
    pub language: Language,
    /// Resolve the interface language from the OS when starting the desktop app.
    #[serde(default)]
    pub follow_system_language: bool,
    /// Seconds before copied secrets are automatically wiped from the OS clipboard (`0` = disabled).
    pub clipboard_clear_seconds: u64,
    /// Seconds of UI inactivity before locking open vaults automatically (`0` = disabled).
    pub auto_lock_idle_seconds: u64,
    /// Automatically lock open vaults when the OS session is locked (e.g. Win+L, screen lock).
    #[serde(default = "default_true")]
    pub lock_on_session_lock: bool,
    /// Automatically lock open vaults when the system suspends or sleeps (e.g. lid close).
    #[serde(default = "default_true")]
    pub lock_on_suspend: bool,
    /// Allow session-scoped biometric quick unlock (Windows Hello / Touch ID) after initial unlock.
    #[serde(default)]
    pub quick_unlock_enabled: bool,
    /// Explicit opt-in to macOS account password as an alternative to Touch ID.
    #[serde(default)]
    pub allow_mac_password: bool,
    /// Expose local KeePassXC-Browser IPC server (Named Pipe / Unix Socket) for browser extensions.
    #[serde(default)]
    pub browser_integration_enabled: bool,
    /// Register a system-wide Global Auto-Type shortcut (`Ctrl+Alt+A` on Windows).
    #[serde(default)]
    pub global_autotype_enabled: bool,
    /// Automatically save the `.kdbx` vault immediately after creating/editing/deleting an entry.
    pub auto_save_on_change: bool,
    /// Hide passwords behind `••••••••` in the Entry Inspector by default.
    pub mask_passwords_by_default: bool,
    /// Request OS capture exclusion where supported. The live window stays visible.
    #[serde(default)]
    pub screen_privacy: bool,
    /// Recently opened `.kdbx` file paths (most recent first, max 10).
    pub recent_databases: Vec<PathBuf>,
    /// Saved character generator options.
    pub password_generator: PasswordGeneratorOptions,
    /// Saved Diceware passphrase options.
    pub diceware_generator: DicewareOptions,
    /// Entry templates made by the user, and the order of the list.
    #[serde(default)]
    pub templates: TemplateSettings,
    /// Keeps preferences in memory only, so tests never touch the user's `settings.json`.
    #[serde(skip)]
    pub in_memory: bool,
    /// Optional explicit config path (`--config`), kept out of the serialized JSON.
    #[serde(skip)]
    pub path_override: Option<PathBuf>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeChoice::RelayDark,
            density: UiDensity::Standard,
            font_scale_pct: 100,
            language: Language::English,
            follow_system_language: false,
            clipboard_clear_seconds: 12,
            auto_lock_idle_seconds: 300,
            lock_on_session_lock: true,
            lock_on_suspend: true,
            quick_unlock_enabled: false,
            allow_mac_password: false,
            browser_integration_enabled: false,
            global_autotype_enabled: false,
            auto_save_on_change: false,
            mask_passwords_by_default: true,
            screen_privacy: false,
            recent_databases: Vec::new(),
            password_generator: PasswordGeneratorOptions::default(),
            diceware_generator: DicewareOptions {
                separator: "-".to_string(),
                capitalize: true,
                include_number: true,
                ..DicewareOptions::default()
            },
            templates: TemplateSettings::default(),
            in_memory: false,
            path_override: None,
        }
    }
}

impl AppSettings {
    /// Path to `settings.json` inside the platform config directory.
    #[must_use]
    pub fn config_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("RustPass").join("settings.json"))
    }

    /// Destination path used when persisting these settings (`path_override` or default config).
    #[must_use]
    pub fn effective_path(&self) -> Option<PathBuf> {
        self.path_override.clone().or_else(Self::config_path)
    }

    /// Loads `AppSettings` from the default platform config path.
    #[must_use]
    pub fn load() -> Self {
        Self::load_for(None)
    }

    /// Loads `AppSettings` from `override_path` if provided, otherwise from [`Self::config_path`].
    ///
    /// A corrupt file resets to defaults **with a stderr warning** (never silent); a missing file
    /// is treated as a normal first run while preserving `override_path` for subsequent saves.
    #[must_use]
    pub fn load_for(override_path: Option<PathBuf>) -> Self {
        let Some(path) = override_path.clone().or_else(Self::config_path) else {
            return Self::default();
        };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self {
                path_override: override_path,
                ..Self::default()
            };
        };
        match serde_json::from_str::<Self>(&raw) {
            Ok(mut settings) => {
                settings.path_override = override_path;
                settings
            }
            Err(e) => {
                eprintln!(
                    "warning: {} is corrupt ({e}); resetting preferences to defaults",
                    path.display()
                );
                Self {
                    path_override: override_path,
                    ..Self::default()
                }
            }
        }
    }

    /// Saves `AppSettings` atomically (sibling `.tmp` + `sync_all` + rename) so a crash mid-write
    /// can never destroy the previous preferences.
    ///
    /// Does nothing when [`Self::in_memory`] is set.
    pub fn save(&self) {
        use std::io::Write as _;

        if self.in_memory {
            return;
        }
        let Some(path) = self.effective_path() else {
            return;
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            eprintln!(
                "warning: could not create config directory {}: {e}",
                parent.display()
            );
            return;
        }
        let json = match serde_json::to_string_pretty(self) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("warning: could not serialize settings: {e}");
                return;
            }
        };
        let tmp_name = format!(
            "{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("settings.json")
        );
        let tmp = path.with_file_name(tmp_name);
        let write_result = std::fs::File::create(&tmp).and_then(|mut file| {
            file.write_all(json.as_bytes())?;
            file.sync_all()
        });
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp);
            eprintln!(
                "warning: could not write settings temp file {}: {e}",
                tmp.display()
            );
            return;
        }
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            eprintln!(
                "warning: could not save settings to {}: {e}",
                path.display()
            );
        }
    }

    /// Pushes `path` to the front of `recent_databases` (deduplicated, capped at 10).
    pub fn record_recent(&mut self, path: PathBuf) {
        self.recent_databases.retain(|p| p != &path);
        self.recent_databases.insert(0, path);
        self.recent_databases.truncate(10);
        self.save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_catalog_preserves_other_preferences() {
        let mut json = serde_json::to_value(AppSettings::default()).unwrap();
        json["language"] = serde_json::json!("unavailable");
        json["screen_privacy"] = serde_json::json!(true);
        json["clipboard_clear_seconds"] = serde_json::json!(47);
        let restored: AppSettings = serde_json::from_value(json).unwrap();
        assert_eq!(restored.language, Language::English);
        assert!(restored.screen_privacy);
        assert_eq!(restored.clipboard_clear_seconds, 47);
    }

    #[test]
    fn interface_starts_in_english() {
        assert_eq!(AppSettings::default().language, Language::English);
    }

    #[test]
    fn settings_written_before_custom_templates_still_load() {
        let mut json = serde_json::to_value(AppSettings::default()).expect("serialize");
        json.as_object_mut().expect("object").remove("templates");
        json.as_object_mut()
            .expect("object")
            .remove("follow_system_language");
        json.as_object_mut()
            .expect("object")
            .remove("screen_privacy");
        json.as_object_mut()
            .expect("object")
            .remove("lock_on_session_lock");
        json.as_object_mut()
            .expect("object")
            .remove("lock_on_suspend");
        json.as_object_mut()
            .expect("object")
            .remove("quick_unlock_enabled");
        json.as_object_mut()
            .expect("object")
            .remove("allow_mac_password");
        json.as_object_mut()
            .expect("object")
            .remove("browser_integration_enabled");
        json.as_object_mut()
            .expect("object")
            .remove("global_autotype_enabled");
        let read: AppSettings = serde_json::from_value(json).expect("older settings");
        assert_eq!(read.templates, TemplateSettings::default());
        assert!(!read.follow_system_language);
        assert!(!read.screen_privacy);
        assert!(read.lock_on_session_lock);
        assert!(read.lock_on_suspend);
        assert!(!read.quick_unlock_enabled);
        assert!(!read.allow_mac_password);
        assert!(!read.browser_integration_enabled);
        assert!(!read.global_autotype_enabled);
    }

    #[test]
    fn mac_password_opt_in_round_trips() {
        let settings = AppSettings {
            quick_unlock_enabled: true,
            allow_mac_password: true,
            ..AppSettings::default()
        };
        let json = serde_json::to_value(settings).expect("serialize opt-in");
        assert_eq!(json["allow_mac_password"], true);
        let read: AppSettings = serde_json::from_value(json).expect("read opt-in");
        assert!(read.quick_unlock_enabled && read.allow_mac_password);
    }

    #[test]
    fn in_memory_settings_never_reach_the_disk() {
        let on_disk = || AppSettings::config_path().and_then(|p| std::fs::read(p).ok());
        let before = on_disk();
        let mut settings = AppSettings {
            in_memory: true,
            ..AppSettings::default()
        };
        settings.record_recent(PathBuf::from("in-memory-only.kdbx"));
        assert_eq!(settings.recent_databases.len(), 1);
        assert_eq!(on_disk(), before);
        // The flag itself is never stored, so saved preferences stay saveable once loaded.
        let json = serde_json::to_string(&settings).expect("serialize");
        assert!(!json.contains("in_memory"));
        assert!(!json.contains("path_override"));
    }

    #[test]
    fn custom_config_path_loads_and_saves_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "rustpass_settings_test_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let custom_path = dir.join("custom.cfg");

        // Missing file starts with defaults while keeping the override path for save().
        let mut settings = AppSettings::load_for(Some(custom_path.clone()));
        assert_eq!(settings.effective_path(), Some(custom_path.clone()));
        settings.language = Language::French;
        settings.follow_system_language = true;
        settings.screen_privacy = true;
        settings.clipboard_clear_seconds = 25;
        settings.save();

        assert!(custom_path.is_file());
        assert!(!custom_path.with_file_name("custom.cfg.tmp").exists());

        let reloaded = AppSettings::load_for(Some(custom_path.clone()));
        assert_eq!(reloaded.language, Language::French);
        assert!(reloaded.follow_system_language);
        assert!(reloaded.screen_privacy);
        assert_eq!(reloaded.clipboard_clear_seconds, 25);
        assert_eq!(reloaded.effective_path(), Some(custom_path));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
