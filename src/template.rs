//! Entry templates, built-in or made by the user: which fields a new entry starts with.
//!
//! Templates live in the application only. An entry created from one is an ordinary `KDBX` entry:
//! extra fields are plain custom attributes, so `KeePass` and `KeePassXC` read them as usual, and
//! changing a template never touches existing entries. The entry gets its own copy of the
//! sections, see [`crate::layout`].

use crate::i18n::Language;
use crate::layout::{Field, Layout, LineKind, Section};
use serde::{Deserialize, Deserializer, Serialize};

/// Text available in both interface languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label {
    en: &'static str,
    fr: &'static str,
}

impl Label {
    #[must_use]
    pub const fn get(self, lang: Language) -> &'static str {
        match lang {
            Language::English => self.en,
            Language::French => self.fr,
        }
    }
}

const fn l(en: &'static str, fr: &'static str) -> Label {
    Label { en, fr }
}

/// Where the value of a template field is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Standard `UserName` string.
    Username,
    /// Standard `Password` string.
    Password,
    /// Standard `URL` string.
    Url,
    /// Standard `Notes` string.
    Notes,
    /// Custom attribute shown in clear.
    Text,
    /// Custom attribute protected in memory and on screen.
    Secret,
    /// Custom attribute that may span several lines.
    Multiline,
    /// Protected custom attribute that may span several lines (keys, certificates).
    SecretMultiline,
}

impl FieldKind {
    /// Whether the field is stored as a custom attribute rather than a standard `KeePass` string.
    #[must_use]
    pub const fn is_custom(self) -> bool {
        matches!(
            self,
            Self::Text | Self::Secret | Self::Multiline | Self::SecretMultiline
        )
    }

    /// Whether the value must be protected and masked.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Password | Self::Secret | Self::SecretMultiline)
    }
}

/// One field of a template section.
#[derive(Debug, Clone, Copy)]
pub struct TemplateField {
    pub label: Label,
    pub kind: FieldKind,
}

impl TemplateField {
    /// Name of the custom attribute holding the value.
    ///
    /// It does not follow the interface language: `rp://` references, Auto-Type and scripts
    /// must find the same field whoever created the entry. Only the label is translated.
    #[must_use]
    pub const fn key(&self) -> &'static str {
        self.label.en
    }
}

/// Label of a custom attribute: translated when a template defines it, else its own name.
#[must_use]
pub fn attribute_label(key: &str, lang: Language) -> &str {
    TEMPLATES
        .iter()
        .flat_map(|t| t.sections)
        .flat_map(|s| s.fields)
        .find(|f| f.kind.is_custom() && f.key() == key)
        .map_or(key, |f| f.label.get(lang))
}

/// Title of a section: translated when a template defines it, else as stored.
#[must_use]
pub fn section_label(title: &str, lang: Language) -> &str {
    TEMPLATES
        .iter()
        .flat_map(|t| t.sections)
        .find(|s| s.title.en == title)
        .map_or(title, |s| s.title.get(lang))
}

/// Name given by a template to a standard field: translated likewise.
#[must_use]
pub fn standard_field_label(label: &str, lang: Language) -> &str {
    TEMPLATES
        .iter()
        .flat_map(|t| t.sections)
        .flat_map(|s| s.fields)
        .find(|f| !f.kind.is_custom() && f.label.en == label)
        .map_or(label, |f| f.label.get(lang))
}

/// Fields that belong together, such as the management controller of a server.
#[derive(Debug, Clone, Copy)]
pub struct TemplateSection {
    pub title: Label,
    pub fields: &'static [TemplateField],
}

/// Starting point for a new entry.
#[derive(Debug, Clone, Copy)]
pub struct EntryTemplate {
    pub name: Label,
    /// Standard `KeePass` icon number given to the entry.
    pub icon_id: u32,
    /// Whether to fill in the default username and a generated password.
    ///
    /// Only useful for new accounts: other templates describe credentials that already exist.
    pub suggest_credentials: bool,
    pub sections: &'static [TemplateSection],
}

impl EntryTemplate {
    /// Name given to the standard field `kind`, when the template uses it.
    #[must_use]
    pub fn standard_label(&self, kind: FieldKind) -> Option<Label> {
        self.sections
            .iter()
            .flat_map(|s| s.fields)
            .find(|f| f.kind == kind && !kind.is_custom())
            .map(|f| f.label)
    }

    /// Sections given to an entry created from this template.
    ///
    /// Names are stored in English whatever the interface language, like [`TemplateField::key`].
    #[must_use]
    pub fn layout(&self) -> Layout {
        // The usual names are left out: they are what an entry without layout shows anyway.
        let renamed = |kind, usual: &str| {
            let label = self.standard_label(kind)?.en;
            (label != usual).then(|| label.to_string())
        };
        let sections = self.sections.iter().filter_map(|section| {
            let fields: Vec<Field> = section
                .fields
                .iter()
                .filter_map(|f| {
                    let kind = match f.kind {
                        FieldKind::Text => LineKind::Text,
                        FieldKind::Secret => LineKind::Secret,
                        FieldKind::Multiline => LineKind::Multiline,
                        FieldKind::SecretMultiline => LineKind::SecretMultiline,
                        _ => return None,
                    };
                    Some(Field {
                        key: f.key().to_string(),
                        kind,
                    })
                })
                .collect();
            (!fields.is_empty()).then(|| Section {
                title: section.title.en.to_string(),
                fields,
            })
        });
        Layout {
            credentials: self.credentials_title().map(|l| l.en.to_string()),
            username: renamed(FieldKind::Username, "Username"),
            password: renamed(FieldKind::Password, "Password"),
            url: renamed(FieldKind::Url, "Website"),
            sections: sections.collect(),
        }
    }

    /// Title of the section holding only standard credentials, such as "iDRAC / IPMI".
    /// Notes are left out: the editor already names them.
    #[must_use]
    pub fn credentials_title(&self) -> Option<Label> {
        let standard = |f: &TemplateField| !f.kind.is_custom() && f.kind != FieldKind::Notes;
        self.sections
            .iter()
            .find(|s| !s.fields.is_empty() && s.fields.iter().all(standard))
            .map(|s| s.title)
    }
}

const fn f(kind: FieldKind, en: &'static str, fr: &'static str) -> TemplateField {
    TemplateField {
        label: l(en, fr),
        kind,
    }
}

const USERNAME: TemplateField = f(FieldKind::Username, "Username", "Nom d’utilisateur");
const PASSWORD: TemplateField = f(FieldKind::Password, "Password", "Mot de passe");
const CREDENTIALS: Label = l("Credentials", "Identifiants");
const SSH_ACCESS: Label = l("SSH access", "Accès SSH");

/// Templates offered by the picker, in display order.
pub const TEMPLATES: &[EntryTemplate] = &[
    EntryTemplate {
        name: l("Login", "Identifiant"),
        icon_id: 0,
        suggest_credentials: true,
        sections: &[TemplateSection {
            title: CREDENTIALS,
            fields: &[USERNAME, PASSWORD, f(FieldKind::Url, "Website", "Site web")],
        }],
    },
    EntryTemplate {
        name: l("Physical server", "Serveur physique"),
        icon_id: 3,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Server information", "Informations du serveur"),
                fields: &[
                    f(FieldKind::Text, "Model", "Modèle"),
                    f(FieldKind::Text, "Location", "Emplacement"),
                    f(FieldKind::Text, "Serial number", "Numéro de série"),
                ],
            },
            TemplateSection {
                title: l("iDRAC / IPMI", "iDRAC / IPMI"),
                fields: &[f(FieldKind::Url, "Website", "Site web"), USERNAME, PASSWORD],
            },
            TemplateSection {
                title: l("RAID controller", "Contrôleur RAID"),
                fields: &[
                    f(FieldKind::Text, "RAID username", "Nom d’utilisateur RAID"),
                    f(FieldKind::Secret, "RAID password", "Mot de passe RAID"),
                ],
            },
            TemplateSection {
                title: SSH_ACCESS,
                fields: &[
                    f(FieldKind::Text, "SSH host", "Hôte SSH"),
                    f(FieldKind::Text, "SSH username", "Nom d’utilisateur SSH"),
                    f(FieldKind::Secret, "SSH password", "Mot de passe SSH"),
                ],
            },
        ],
    },
    EntryTemplate {
        name: l("Virtual machine", "Machine virtuelle"),
        icon_id: 23,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Virtual machine", "Machine virtuelle"),
                fields: &[
                    f(FieldKind::Text, "Host", "Hôte"),
                    f(FieldKind::Text, "Hypervisor", "Hyperviseur"),
                ],
            },
            TemplateSection {
                title: SSH_ACCESS,
                fields: &[
                    USERNAME,
                    PASSWORD,
                    f(FieldKind::Text, "SSH port", "Port SSH"),
                ],
            },
        ],
    },
    EntryTemplate {
        name: l("Network device", "Équipement réseau"),
        icon_id: 35,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Management", "Administration"),
                fields: &[
                    f(FieldKind::Url, "Management URL", "URL d’administration"),
                    USERNAME,
                    PASSWORD,
                ],
            },
            TemplateSection {
                title: l("Console", "Console"),
                fields: &[
                    f(FieldKind::Text, "Console port", "Port console"),
                    f(
                        FieldKind::Secret,
                        "Console password",
                        "Mot de passe console",
                    ),
                ],
            },
            TemplateSection {
                title: SSH_ACCESS,
                fields: &[
                    f(FieldKind::Text, "SSH host", "Hôte SSH"),
                    f(FieldKind::Text, "SSH port", "Port SSH"),
                ],
            },
        ],
    },
    EntryTemplate {
        name: l("Database", "Base de données"),
        icon_id: 6,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Connection", "Connexion"),
                fields: &[
                    f(FieldKind::Text, "Host", "Hôte"),
                    f(FieldKind::Text, "Port", "Port"),
                    f(FieldKind::Text, "Database", "Base"),
                ],
            },
            TemplateSection {
                title: CREDENTIALS,
                fields: &[USERNAME, PASSWORD],
            },
        ],
    },
    EntryTemplate {
        name: l("SSH key", "Clé SSH"),
        icon_id: 29,
        suggest_credentials: false,
        sections: &[TemplateSection {
            title: l("Key pair", "Paire de clés"),
            fields: &[
                USERNAME,
                f(FieldKind::Password, "Passphrase", "Phrase secrète"),
                f(FieldKind::Multiline, "Public key", "Clé publique"),
                f(FieldKind::SecretMultiline, "Private key", "Clé privée"),
            ],
        }],
    },
    EntryTemplate {
        name: l("VPN", "VPN"),
        icon_id: 1,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Connection", "Connexion"),
                fields: &[
                    f(FieldKind::Text, "Gateway", "Passerelle"),
                    f(FieldKind::Text, "Protocol", "Protocole"),
                ],
            },
            TemplateSection {
                title: CREDENTIALS,
                fields: &[USERNAME, PASSWORD],
            },
        ],
    },
    EntryTemplate {
        name: l("API credentials", "Accès API"),
        icon_id: 33,
        suggest_credentials: false,
        sections: &[TemplateSection {
            title: l("API", "API"),
            fields: &[
                f(FieldKind::Url, "Endpoint", "Point d’accès"),
                f(FieldKind::Password, "API token", "Jeton d’API"),
            ],
        }],
    },
    EntryTemplate {
        name: l("Secure note", "Note sécurisée"),
        icon_id: 7,
        suggest_credentials: false,
        sections: &[TemplateSection {
            title: l("Content", "Contenu"),
            fields: &[f(FieldKind::Notes, "Notes", "Notes")],
        }],
    },
    EntryTemplate {
        name: l("Blank entry", "Entrée vide"),
        icon_id: 0,
        suggest_credentials: false,
        sections: &[],
    },
];

/// Template made by the user, kept in the local settings. It names fields and never holds a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomTemplate {
    pub id: String,
    pub name: String,
    /// Standard `KeePass` icon number given to the entry.
    #[serde(default)]
    pub icon_id: u32,
    /// See [`EntryTemplate::suggest_credentials`].
    #[serde(default)]
    pub suggest_credentials: bool,
    #[serde(default)]
    pub layout: Layout,
}

impl CustomTemplate {
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            icon_id: 0,
            suggest_credentials: false,
            layout: Layout::default(),
        }
    }
}

/// One template of the list, whoever made it.
#[derive(Debug, Clone, Copy)]
pub enum Template<'a> {
    BuiltIn(&'static EntryTemplate),
    Custom(&'a CustomTemplate),
}

impl<'a> Template<'a> {
    /// Stable name used by the settings: the English one for a built-in template.
    #[must_use]
    pub fn id(&self) -> &'a str {
        match self {
            Self::BuiltIn(t) => t.name.en,
            Self::Custom(t) => &t.id,
        }
    }

    #[must_use]
    pub fn name(&self, lang: Language) -> &'a str {
        match self {
            Self::BuiltIn(t) => t.name.get(lang),
            Self::Custom(t) => &t.name,
        }
    }

    #[must_use]
    pub const fn icon_id(&self) -> u32 {
        match self {
            Self::BuiltIn(t) => t.icon_id,
            Self::Custom(t) => t.icon_id,
        }
    }

    /// Editable copy with its own identity.
    #[must_use]
    pub fn duplicate(&self, name: &str) -> CustomTemplate {
        let copy = CustomTemplate::new(name);
        match self {
            Self::BuiltIn(t) => CustomTemplate {
                icon_id: t.icon_id,
                suggest_credentials: t.suggest_credentials,
                layout: t.layout(),
                ..copy
            },
            Self::Custom(t) => CustomTemplate {
                id: copy.id,
                name: copy.name,
                ..(*t).clone()
            },
        }
    }
}

/// The user's templates and the way the list is arranged.
///
/// Built-in templates are part of the application: they can be hidden, never lost.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TemplateSettings {
    #[serde(deserialize_with = "readable_templates")]
    pub custom: Vec<CustomTemplate>,
    /// Identifiers in display order; templates missing from it come last.
    pub order: Vec<String>,
    pub hidden: Vec<String>,
}

/// Skips the templates that cannot be read, so that one of them never costs all preferences.
fn readable_templates<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<CustomTemplate>, D::Error> {
    let items = Vec::<serde_json::Value>::deserialize(d)?;
    let read = |item| match serde_json::from_value(item) {
        Ok(template) => Some(template),
        Err(e) => {
            eprintln!("warning: an entry template of the settings was skipped ({e})");
            None
        }
    };
    Ok(items.into_iter().filter_map(read).collect())
}

impl TemplateSettings {
    /// Every template in display order, hidden ones included.
    #[must_use]
    pub fn all(&self) -> Vec<Template<'_>> {
        let mut list: Vec<Template<'_>> = TEMPLATES.iter().map(Template::BuiltIn).collect();
        list.extend(self.custom.iter().map(Template::Custom));
        let rank = |t: &Template<'_>| {
            let place = self.order.iter().position(|id| id == t.id());
            place.unwrap_or(usize::MAX)
        };
        list.sort_by_key(rank);
        list
    }

    /// The templates offered by the picker, in display order.
    #[must_use]
    pub fn shown(&self, with_hidden: bool) -> Vec<Template<'_>> {
        let mut list = self.all();
        list.retain(|t| with_hidden || !self.is_hidden(t.id()));
        list
    }

    #[must_use]
    pub fn is_hidden(&self, id: &str) -> bool {
        self.hidden.iter().any(|h| h == id)
    }

    /// Hides or shows a template. The last visible one stays: the list is never empty.
    pub fn set_hidden(&mut self, id: &str, hidden: bool) {
        self.hidden.retain(|h| h != id);
        if hidden && self.shown(false).len() > 1 {
            self.hidden.push(id.to_string());
        }
    }

    /// Puts the template `id` right after, or right before, the template `other`.
    pub fn place(&mut self, id: &str, other: &str, after: bool) {
        let all = self.all();
        let mut order: Vec<String> = all.iter().map(|t| t.id().to_string()).collect();
        order.retain(|o| o != id);
        if let Some(index) = order.iter().position(|o| o == other) {
            order.insert(index + usize::from(after), id.to_string());
            self.order = order;
        }
    }

    /// Adds `template`, or replaces the one with the same identity.
    pub fn save(&mut self, template: CustomTemplate) {
        match self.custom.iter_mut().find(|t| t.id == template.id) {
            Some(existing) => *existing = template,
            None => self.custom.push(template),
        }
    }

    /// Deletes a template made by the user; built-in ones are left alone.
    pub fn delete(&mut self, id: &str) {
        let before = self.custom.len();
        self.custom.retain(|t| t.id != id);
        if self.custom.len() < before {
            self.order.retain(|o| o != id);
            self.hidden.retain(|h| h != id);
            if self.shown(false).is_empty() {
                self.hidden.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_section_title_has_a_place_in_the_editor() {
        for template in TEMPLATES {
            let standard_only: Vec<_> = template
                .sections
                .iter()
                .filter(|s| s.fields.iter().all(|f| !f.kind.is_custom()))
                .filter(|s| s.fields.iter().any(|f| f.kind != FieldKind::Notes))
                .map(|s| s.title)
                .collect();
            let shown: Vec<_> = template.credentials_title().into_iter().collect();
            assert_eq!(standard_only, shown, "{}", template.name.en);
        }
    }

    #[test]
    fn template_fields_map_to_distinct_kdbx_strings() {
        // Names `Entry::get_attribute` answers itself, whatever their case.
        let reserved = [
            "title", "username", "user", "password", "url", "notes", "otp",
        ];
        for template in TEMPLATES {
            for lang in [Language::English, Language::French] {
                let mut keys = HashSet::new();
                let mut standard = Vec::new();
                for field in template.sections.iter().flat_map(|s| s.fields) {
                    let label = field.label.get(lang);
                    assert!(!label.is_empty());
                    if field.kind.is_custom() {
                        let name = label.to_lowercase();
                        assert!(!reserved.contains(&name.as_str()), "{label} is standard");
                        assert!(keys.insert(name), "{label} appears twice");
                        assert_eq!(attribute_label(field.key(), lang), label);
                    } else {
                        assert!(!standard.contains(&field.kind), "{label} is stored twice");
                        standard.push(field.kind);
                    }
                }
            }
        }
    }

    #[test]
    fn arranging_the_list_never_loses_a_template() {
        let mut settings = TemplateSettings::default();
        let ids = |s: &TemplateSettings, hidden: bool| -> Vec<String> {
            let list = s.shown(hidden);
            list.iter().map(|t| t.id().to_string()).collect()
        };
        let built_in = ids(&settings, true);
        let mine = Template::BuiltIn(&TEMPLATES[1]).duplicate("Mine");
        let id = mine.id.clone();
        settings.save(mine);
        assert_eq!(ids(&settings, true).last(), Some(&id));

        settings.place(&id, "Login", false);
        assert_eq!(
            ids(&settings, false)[..2],
            [id.clone(), "Login".to_string()]
        );
        settings.place(&id, "Physical server", true);
        assert_eq!(ids(&settings, false)[2], id);

        for hidden in &built_in {
            settings.set_hidden(hidden, true);
        }
        assert_eq!(ids(&settings, false), std::slice::from_ref(&id));
        settings.set_hidden(&id, true);
        assert_eq!(
            ids(&settings, false),
            std::slice::from_ref(&id),
            "the last one stays"
        );
        settings.delete("Login");
        settings.delete(&id);
        assert_eq!(
            ids(&settings, false),
            built_in,
            "built-in templates come back"
        );
    }

    #[test]
    fn unreadable_templates_do_not_cost_the_others() {
        let mine = CustomTemplate::new("Mine");
        let json = serde_json::json!({
            "custom": [{"name": 3}, mine, {"id": "x", "name": "x", "layout": {"later": 1}}],
        });
        let settings: TemplateSettings = serde_json::from_value(json).expect("readable");
        assert_eq!(settings.custom, [mine]);
    }
}
