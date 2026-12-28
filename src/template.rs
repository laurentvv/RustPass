//! Entry templates, built-in or made by the user: which fields a new entry starts with.
//!
//! Templates live in the application only. An entry created from one is an ordinary `KDBX` entry:
//! extra fields are plain custom attributes, so `KeePass` and `KeePassXC` read them as usual, and
//! changing a template never touches existing entries. The entry gets its own copy of the
//! sections, see [`crate::layout`].

use crate::i18n::Language;
use crate::layout::{Field, Layout, LineKind, Section};
use serde::{Deserialize, Deserializer, Serialize};

/// Stable storage key and its localized display label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label {
    en: &'static str,
    id: TemplateLabel,
}

impl Label {
    #[must_use]
    pub const fn get(self, lang: Language) -> &'static str {
        let t = crate::i18n::texts(lang);
        match self.id {
            TemplateLabel::UsernameField => t.template_username_field,
            TemplateLabel::PasswordField => t.template_password_field,
            TemplateLabel::CredentialsTitle => t.template_credentials_title,
            TemplateLabel::SshAccessTitle => t.template_ssh_access_title,
            TemplateLabel::LoginTitle => t.template_login_title,
            TemplateLabel::WebsiteField => t.template_website_field,
            TemplateLabel::PhysicalServerTitle => t.template_physical_server_title,
            TemplateLabel::ServerInformationTitle => t.template_server_information_title,
            TemplateLabel::ModelField => t.template_model_field,
            TemplateLabel::LocationField => t.template_location_field,
            TemplateLabel::SerialNumberField => t.template_serial_number_field,
            TemplateLabel::IDracIpmiTitle => t.template_i_drac_ipmi_title,
            TemplateLabel::RaidControllerTitle => t.template_raid_controller_title,
            TemplateLabel::RaidUsernameField => t.template_raid_username_field,
            TemplateLabel::RaidPasswordField => t.template_raid_password_field,
            TemplateLabel::SshHostField => t.template_ssh_host_field,
            TemplateLabel::SshUsernameField => t.template_ssh_username_field,
            TemplateLabel::SshPasswordField => t.template_ssh_password_field,
            TemplateLabel::VirtualMachineTitle => t.template_virtual_machine_title,
            TemplateLabel::HostField => t.template_host_field,
            TemplateLabel::HypervisorField => t.template_hypervisor_field,
            TemplateLabel::SshPortField => t.template_ssh_port_field,
            TemplateLabel::NetworkDeviceTitle => t.template_network_device_title,
            TemplateLabel::ManagementTitle => t.template_management_title,
            TemplateLabel::ManagementUrlField => t.template_management_url_field,
            TemplateLabel::ConsoleTitle => t.template_console_title,
            TemplateLabel::ConsolePortField => t.template_console_port_field,
            TemplateLabel::ConsolePasswordField => t.template_console_password_field,
            TemplateLabel::DatabaseTitle => t.template_database_title,
            TemplateLabel::ConnectionTitle => t.template_connection_title,
            TemplateLabel::PortField => t.template_port_field,
            TemplateLabel::DatabaseField => t.template_database_field,
            TemplateLabel::SshKeyTitle => t.template_ssh_key_title,
            TemplateLabel::KeyPairTitle => t.template_key_pair_title,
            TemplateLabel::PassphraseField => t.template_passphrase_field,
            TemplateLabel::PublicKeyField => t.template_public_key_field,
            TemplateLabel::PrivateKeyField => t.template_private_key_field,
            TemplateLabel::VpnTitle => t.template_vpn_title,
            TemplateLabel::GatewayField => t.template_gateway_field,
            TemplateLabel::ProtocolField => t.template_protocol_field,
            TemplateLabel::ApiCredentialsTitle => t.template_api_credentials_title,
            TemplateLabel::ApiTitle => t.template_api_title,
            TemplateLabel::EndpointField => t.template_endpoint_field,
            TemplateLabel::ApiTokenField => t.template_api_token_field,
            TemplateLabel::SecureNoteTitle => t.template_secure_note_title,
            TemplateLabel::ContentTitle => t.template_content_title,
            TemplateLabel::NotesField => t.template_notes_field,
            TemplateLabel::BlankEntryTitle => t.template_blank_entry_title,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemplateLabel {
    UsernameField,
    PasswordField,
    CredentialsTitle,
    SshAccessTitle,
    LoginTitle,
    WebsiteField,
    PhysicalServerTitle,
    ServerInformationTitle,
    ModelField,
    LocationField,
    SerialNumberField,
    IDracIpmiTitle,
    RaidControllerTitle,
    RaidUsernameField,
    RaidPasswordField,
    SshHostField,
    SshUsernameField,
    SshPasswordField,
    VirtualMachineTitle,
    HostField,
    HypervisorField,
    SshPortField,
    NetworkDeviceTitle,
    ManagementTitle,
    ManagementUrlField,
    ConsoleTitle,
    ConsolePortField,
    ConsolePasswordField,
    DatabaseTitle,
    ConnectionTitle,
    PortField,
    DatabaseField,
    SshKeyTitle,
    KeyPairTitle,
    PassphraseField,
    PublicKeyField,
    PrivateKeyField,
    VpnTitle,
    GatewayField,
    ProtocolField,
    ApiCredentialsTitle,
    ApiTitle,
    EndpointField,
    ApiTokenField,
    SecureNoteTitle,
    ContentTitle,
    NotesField,
    BlankEntryTitle,
}
const fn l(en: &'static str, id: TemplateLabel) -> Label {
    Label { en, id }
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

const fn f(kind: FieldKind, label: Label) -> TemplateField {
    TemplateField { label, kind }
}

const USERNAME: TemplateField = f(
    FieldKind::Username,
    l("Username", TemplateLabel::UsernameField),
);
const PASSWORD: TemplateField = f(
    FieldKind::Password,
    l("Password", TemplateLabel::PasswordField),
);
const CREDENTIALS: Label = l("Credentials", TemplateLabel::CredentialsTitle);
const SSH_ACCESS: Label = l("SSH access", TemplateLabel::SshAccessTitle);

/// Templates offered by the picker, in display order.
pub const TEMPLATES: &[EntryTemplate] = &[
    EntryTemplate {
        name: l("Login", TemplateLabel::LoginTitle),
        icon_id: 0,
        suggest_credentials: true,
        sections: &[TemplateSection {
            title: CREDENTIALS,
            fields: &[
                USERNAME,
                PASSWORD,
                f(FieldKind::Url, l("Website", TemplateLabel::WebsiteField)),
            ],
        }],
    },
    EntryTemplate {
        name: l("Physical server", TemplateLabel::PhysicalServerTitle),
        icon_id: 3,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Server information", TemplateLabel::ServerInformationTitle),
                fields: &[
                    f(FieldKind::Text, l("Model", TemplateLabel::ModelField)),
                    f(FieldKind::Text, l("Location", TemplateLabel::LocationField)),
                    f(
                        FieldKind::Text,
                        l("Serial number", TemplateLabel::SerialNumberField),
                    ),
                ],
            },
            TemplateSection {
                title: l("iDRAC / IPMI", TemplateLabel::IDracIpmiTitle),
                fields: &[
                    f(FieldKind::Url, l("Website", TemplateLabel::WebsiteField)),
                    USERNAME,
                    PASSWORD,
                ],
            },
            TemplateSection {
                title: l("RAID controller", TemplateLabel::RaidControllerTitle),
                fields: &[
                    f(
                        FieldKind::Text,
                        l("RAID username", TemplateLabel::RaidUsernameField),
                    ),
                    f(
                        FieldKind::Secret,
                        l("RAID password", TemplateLabel::RaidPasswordField),
                    ),
                ],
            },
            TemplateSection {
                title: SSH_ACCESS,
                fields: &[
                    f(FieldKind::Text, l("SSH host", TemplateLabel::SshHostField)),
                    f(
                        FieldKind::Text,
                        l("SSH username", TemplateLabel::SshUsernameField),
                    ),
                    f(
                        FieldKind::Secret,
                        l("SSH password", TemplateLabel::SshPasswordField),
                    ),
                ],
            },
        ],
    },
    EntryTemplate {
        name: l("Virtual machine", TemplateLabel::VirtualMachineTitle),
        icon_id: 23,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Virtual machine", TemplateLabel::VirtualMachineTitle),
                fields: &[
                    f(FieldKind::Text, l("Host", TemplateLabel::HostField)),
                    f(
                        FieldKind::Text,
                        l("Hypervisor", TemplateLabel::HypervisorField),
                    ),
                ],
            },
            TemplateSection {
                title: SSH_ACCESS,
                fields: &[
                    USERNAME,
                    PASSWORD,
                    f(FieldKind::Text, l("SSH port", TemplateLabel::SshPortField)),
                ],
            },
        ],
    },
    EntryTemplate {
        name: l("Network device", TemplateLabel::NetworkDeviceTitle),
        icon_id: 35,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Management", TemplateLabel::ManagementTitle),
                fields: &[
                    f(
                        FieldKind::Url,
                        l("Management URL", TemplateLabel::ManagementUrlField),
                    ),
                    USERNAME,
                    PASSWORD,
                ],
            },
            TemplateSection {
                title: l("Console", TemplateLabel::ConsoleTitle),
                fields: &[
                    f(
                        FieldKind::Text,
                        l("Console port", TemplateLabel::ConsolePortField),
                    ),
                    f(
                        FieldKind::Secret,
                        l("Console password", TemplateLabel::ConsolePasswordField),
                    ),
                ],
            },
            TemplateSection {
                title: SSH_ACCESS,
                fields: &[
                    f(FieldKind::Text, l("SSH host", TemplateLabel::SshHostField)),
                    f(FieldKind::Text, l("SSH port", TemplateLabel::SshPortField)),
                ],
            },
        ],
    },
    EntryTemplate {
        name: l("Database", TemplateLabel::DatabaseTitle),
        icon_id: 6,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Connection", TemplateLabel::ConnectionTitle),
                fields: &[
                    f(FieldKind::Text, l("Host", TemplateLabel::HostField)),
                    f(FieldKind::Text, l("Port", TemplateLabel::PortField)),
                    f(FieldKind::Text, l("Database", TemplateLabel::DatabaseField)),
                ],
            },
            TemplateSection {
                title: CREDENTIALS,
                fields: &[USERNAME, PASSWORD],
            },
        ],
    },
    EntryTemplate {
        name: l("SSH key", TemplateLabel::SshKeyTitle),
        icon_id: 29,
        suggest_credentials: false,
        sections: &[TemplateSection {
            title: l("Key pair", TemplateLabel::KeyPairTitle),
            fields: &[
                USERNAME,
                f(
                    FieldKind::Password,
                    l("Passphrase", TemplateLabel::PassphraseField),
                ),
                f(
                    FieldKind::Multiline,
                    l("Public key", TemplateLabel::PublicKeyField),
                ),
                f(
                    FieldKind::SecretMultiline,
                    l("Private key", TemplateLabel::PrivateKeyField),
                ),
            ],
        }],
    },
    EntryTemplate {
        name: l("VPN", TemplateLabel::VpnTitle),
        icon_id: 1,
        suggest_credentials: false,
        sections: &[
            TemplateSection {
                title: l("Connection", TemplateLabel::ConnectionTitle),
                fields: &[
                    f(FieldKind::Text, l("Gateway", TemplateLabel::GatewayField)),
                    f(FieldKind::Text, l("Protocol", TemplateLabel::ProtocolField)),
                ],
            },
            TemplateSection {
                title: CREDENTIALS,
                fields: &[USERNAME, PASSWORD],
            },
        ],
    },
    EntryTemplate {
        name: l("API credentials", TemplateLabel::ApiCredentialsTitle),
        icon_id: 33,
        suggest_credentials: false,
        sections: &[TemplateSection {
            title: l("API", TemplateLabel::ApiTitle),
            fields: &[
                f(FieldKind::Url, l("Endpoint", TemplateLabel::EndpointField)),
                f(
                    FieldKind::Password,
                    l("API token", TemplateLabel::ApiTokenField),
                ),
            ],
        }],
    },
    EntryTemplate {
        name: l("Secure note", TemplateLabel::SecureNoteTitle),
        icon_id: 7,
        suggest_credentials: false,
        sections: &[TemplateSection {
            title: l("Content", TemplateLabel::ContentTitle),
            fields: &[f(FieldKind::Notes, l("Notes", TemplateLabel::NotesField))],
        }],
    },
    EntryTemplate {
        name: l("Blank entry", TemplateLabel::BlankEntryTitle),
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
