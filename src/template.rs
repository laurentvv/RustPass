//! Built-in entry templates: which fields a new entry starts with.
//!
//! Templates live in the application only. An entry created from one is an ordinary `KDBX` entry:
//! extra fields are plain custom attributes, so `KeePass` and `KeePassXC` read them as usual, and
//! changing a template never touches existing entries. The entry gets its own copy of the
//! sections, see [`crate::layout`].

use crate::i18n::Language;
use crate::layout::{Field, Layout, LineKind, Section};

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
}
