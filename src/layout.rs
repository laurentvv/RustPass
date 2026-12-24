//! Sections of an entry: which custom fields belong together, under which title.
//!
//! Values stay ordinary custom attributes, readable by `KeePass` and `KeePassXC`. Only their
//! grouping is stored, as versioned JSON in the entry's `CustomData`, which other applications
//! keep when they edit the entry. Data that cannot be understood is never rewritten.

use crate::model::{CustomAttribute, Entry};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Prefix of everything `RustPass` stores in the `CustomData` of an entry.
///
/// KDBX 3.1 has no such place, so these items are left out of 3.1 files.
pub const CUSTOM_DATA_PREFIX: &str = "RustPass.";

const LAYOUT_KEY: &str = "RustPass.Layout";
const LAYOUT_VERSION: u64 = 1;

/// How the value of a field is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineKind {
    Text,
    Secret,
    Website,
    Multiline,
    SecretMultiline,
}

impl LineKind {
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Secret | Self::SecretMultiline)
    }

    #[must_use]
    pub const fn is_multiline(self) -> bool {
        matches!(self, Self::Multiline | Self::SecretMultiline)
    }
}

/// One custom attribute of a section. It may be missing from the entry: a field left empty is
/// not stored, but it keeps its place in the editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Name of the custom attribute.
    pub key: String,
    /// Whether an existing value is masked depends on the attribute alone, not on this.
    pub kind: LineKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section {
    pub title: String,
    #[serde(default)]
    pub fields: Vec<Field>,
}

/// Sections of an entry, and the names given to its standard fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Layout {
    /// Title above the username, password and websites, such as "iDRAC / IPMI".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<Section>,
}

/// The entry has sections that this version cannot read: damaged, or written by a newer one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

impl Layout {
    /// Sections stored in `entry`; an entry without any has an empty layout.
    ///
    /// # Errors
    /// [`Unreadable`] when there are some but they must be left alone.
    pub fn of(entry: &Entry) -> Result<Self, Unreadable> {
        let Some(text) = entry.custom_data.get(LAYOUT_KEY) else {
            return Ok(Self::default());
        };
        let mut json: serde_json::Value = serde_json::from_str(text).map_err(|_| Unreadable)?;
        let version = json.as_object_mut().and_then(|o| o.remove("version"));
        if version.and_then(|v| v.as_u64()) != Some(LAYOUT_VERSION) {
            return Err(Unreadable);
        }
        let mut layout: Self = serde_json::from_value(json).map_err(|_| Unreadable)?;
        // A field has one place only, and additional websites are listed with the first one.
        let mut seen = HashSet::new();
        for section in &mut layout.sections {
            section.fields.retain(|f| {
                !f.key.starts_with(crate::model::ADDITIONAL_URL_PREFIX)
                    && seen.insert(f.key.clone())
            });
        }
        Ok(layout)
    }

    /// Stores the layout in `entry`, or removes the stored one when there is nothing to keep.
    pub fn store(&self, entry: &mut Entry) {
        if *self == Self::default() {
            entry.custom_data.remove(LAYOUT_KEY);
            return;
        }
        let mut json = serde_json::json!(self);
        json["version"] = LAYOUT_VERSION.into();
        entry
            .custom_data
            .insert(LAYOUT_KEY.to_string(), json.to_string());
    }

    pub fn fields(&self) -> impl Iterator<Item = &Field> {
        self.sections.iter().flat_map(|s| &s.fields)
    }

    /// Section and position of the field `key`.
    #[must_use]
    pub fn find(&self, key: &str) -> Option<(usize, usize)> {
        let mut sections = self.sections.iter().enumerate();
        sections.find_map(|(i, s)| Some((i, s.fields.iter().position(|f| f.key == key)?)))
    }

    /// Custom attributes of `entry` that no section claims; additional websites are left out.
    pub fn outside<'a>(&self, entry: &'a Entry) -> impl Iterator<Item = &'a CustomAttribute> {
        entry
            .custom_attributes
            .iter()
            .filter(|a| !a.is_additional_url() && self.find(&a.key).is_none())
    }

    pub fn rename_field(&mut self, old: &str, new: &str) {
        if let Some((s, f)) = self.find(old) {
            self.sections[s].fields[f].key = new.to_string();
        }
    }

    pub fn remove_field(&mut self, key: &str) -> Option<Field> {
        let (s, f) = self.find(key)?;
        Some(self.sections[s].fields.remove(f))
    }
}

/// Exchanges the item at `index` with its neighbor; does nothing at the end of the list.
pub fn move_item<T>(items: &mut [T], index: usize, down: bool) {
    let other = if down {
        index + 1
    } else {
        index.wrapping_sub(1)
    };
    if index < items.len() && other < items.len() {
        items.swap(index, other);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: &str, kind: LineKind) -> Field {
        Field {
            key: key.to_string(),
            kind,
        }
    }

    #[test]
    fn a_layout_survives_storage_and_disappears_when_empty() {
        let mut entry = Entry::new("Server");
        assert_eq!(Layout::of(&entry), Ok(Layout::default()));
        let layout = Layout {
            credentials: Some("iDRAC / IPMI".into()),
            password: Some("Passphrase".into()),
            sections: vec![Section {
                title: "RAID \"A\" <é>".into(),
                fields: vec![
                    field("RAID username", LineKind::Text),
                    field("Key", LineKind::SecretMultiline),
                ],
            }],
            ..Layout::default()
        };
        layout.store(&mut entry);
        assert_eq!(Layout::of(&entry), Ok(layout));
        Layout::default().store(&mut entry);
        assert!(entry.custom_data.is_empty());
    }

    #[test]
    fn damaged_or_newer_layouts_are_reported_instead_of_guessed() {
        for text in [
            "",
            "[]",
            "{",
            r#"{"sections":[]}"#,
            r#"{"version":2,"sections":[]}"#,
            r#"{"version":1,"columns":2}"#,
            r#"{"version":1,"sections":[{"title":"A","fields":[{"key":"B","kind":"map"}]}]}"#,
        ] {
            let mut entry = Entry::new("Server");
            entry.custom_data.insert(LAYOUT_KEY.into(), text.into());
            assert_eq!(Layout::of(&entry), Err(Unreadable), "{text}");
        }
    }

    #[test]
    fn a_field_listed_twice_keeps_its_first_place() {
        let mut entry = Entry::new("Server");
        let twice = |title: &str| Section {
            title: title.into(),
            fields: vec![
                field("Port", LineKind::Text),
                field("KP2A_URL", LineKind::Text),
            ],
        };
        let layout = Layout {
            sections: vec![twice("One"), twice("Two")],
            ..Layout::default()
        };
        layout.store(&mut entry);
        let read = Layout::of(&entry).expect("readable");
        assert_eq!(read.find("Port"), Some((0, 0)));
        assert_eq!(read.fields().count(), 1);
    }
}
