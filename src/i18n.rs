//! Static UI strings compiled from locales/*.toml.
include!(concat!(env!("OUT_DIR"), "/catalogs.rs"));

/// Integer cardinal forms for counts displayed by the UI.
pub struct Plural {
    rule: &'static str,
    one: &'static str,
    few: &'static str,
    other: &'static str,
}
impl Plural {
    pub fn select(&self, n: usize) -> &'static str {
        match self.rule {
            "one" if n == 1 => self.one,
            "zero_one" if n <= 1 => self.one,
            "lithuanian" if !(11..=19).contains(&(n % 100)) => match n % 10 {
                1 => self.one,
                2..=9 => self.few,
                _ => self.other,
            },
            _ => self.other,
        }
    }
}
// A build may omit a community catalog selected in an earlier version.
// Preserve unrelated settings, including privacy and clipboard policies.
impl<'de> serde::Deserialize<'de> for Language {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self::parse(&value).unwrap_or_default())
    }
}

impl Language {
    fn from_locale(locale: &str) -> Option<Self> {
        let code = locale.split(['-', '_', '.', '@']).next()?;
        Self::ALL
            .iter()
            .copied()
            .find(|l| l.code().eq_ignore_ascii_case(code))
    }
    pub fn parse(input: &str) -> Option<Self> {
        match input.to_ascii_lowercase().as_str() {
            "english" => Some(Self::English),
            "french" | "francais" | "français" => Some(Self::French),
            _ => Self::from_locale(input),
        }
    }
    pub fn next_language(self) -> Self {
        let i = Self::ALL
            .iter()
            .position(|l| *l == self)
            .unwrap_or_default();
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
    /// Called at startup or after an explicit selection, never on every frame.
    pub fn system_default() -> Self {
        // Finder launches do not necessarily inherit a terminal locale.
        #[cfg(target_os = "macos")]
        if let Ok(output) = std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output()
            && output.status.success()
            && let Some(lang) = String::from_utf8_lossy(&output.stdout)
                .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '"' | ','))
                .find_map(Self::from_locale)
        {
            return lang;
        }
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .into_iter()
            .filter_map(|key| std::env::var(key).ok())
            .find(|value| !value.is_empty())
            .and_then(|value| Self::from_locale(&value))
            .unwrap_or_default()
    }
}
/// Substitutes `{}` placeholders in a translated template with `args`, in order.
///
/// `format!` only accepts literal format strings, so localized templates that carry
/// runtime values go through this helper instead.
#[must_use]
pub fn fill(template: &str, args: &[&dyn std::fmt::Display]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    for arg in args {
        match rest.find("{}") {
            Some(pos) => {
                out.push_str(&rest[..pos]);
                out.push_str(&arg.to_string());
                rest = &rest[pos + 2..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    out
}

/// Translate keyboard modifiers without changing the actual binding.
pub fn shortcut_label(label: &str) -> String {
    if cfg!(target_os = "macos") {
        label
            .replace("Ctrl", "Cmd")
            .replace("Alt+", "Option+")
            .replace("Alt +", "Option +")
    } else {
        label.to_owned()
    }
}

#[cfg(test)]
mod locale_tests {
    use super::Language;

    #[test]
    fn locale_matching_respects_language_boundaries() {
        assert_eq!(Language::from_locale("fr-CA"), Some(Language::French));
        assert_eq!(
            Language::from_locale("en_US.UTF-8"),
            Some(Language::English)
        );
        assert_eq!(Language::from_locale("unsupported-XX"), None);
        assert_eq!(Language::from_locale("french"), None);
    }
}

#[cfg(test)]
mod plural_tests {
    use super::*;
    #[test]
    fn integer_cardinals() {
        let lt = Plural {
            rule: "lithuanian",
            one: "one",
            few: "few",
            other: "other",
        };
        for n in [1, 21, 101] {
            assert_eq!(lt.select(n), "one");
        }
        for n in [2, 9, 22, 109] {
            assert_eq!(lt.select(n), "few");
        }
        for n in [0, 10, 11, 12, 19, 20, 111] {
            assert_eq!(lt.select(n), "other");
        }
        let en = &texts(Language::English).st_restored_all;
        let fr = &texts(Language::French).st_restored_all;
        assert_ne!(en.select(0), en.select(1));
        assert_eq!(fr.select(0), fr.select(1));
        assert_ne!(fr.select(1), fr.select(2));
    }
}
