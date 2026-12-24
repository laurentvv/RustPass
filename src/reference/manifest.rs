//! Shared project variable manifest (`rustpass.project.toml`), typed validation, and
//! deterministic Markdown setup documentation (`rustpass-cli docs`).
//!
//! Security invariants:
//! - Manifests live in Git and contain ONLY public metadata (variable names, types, required
//!   flags, descriptions) — never values, KDBX paths, entry UUIDs, or executable commands.
//! - Unknown sections/keys, duplicate variables, control characters, and unsupported versions
//!   are rejected before any vault unlock prompt.
//! - Validation errors never echo field values (including malformed URLs).

use crate::model::Database;
use crate::reference::{
    CheckReport, CheckResult, CheckStatus, EnvBinding, ParseError, parse_reference, resolve,
    valid_name,
};
use std::collections::HashMap;

/// Default manifest file name.
pub const DEFAULT_MANIFEST_FILE: &str = "rustpass.project.toml";

/// Marker comment starting a managed Markdown docs block.
pub const DOCS_START_MARKER: &str = "<!-- rustpass:docs:start -->";
/// Marker comment ending a managed Markdown docs block.
pub const DOCS_END_MARKER: &str = "<!-- rustpass:docs:end -->";

/// Declared value type for a manifest variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarType {
    /// Must be a syntactically valid `https://` URL (no whitespace or control chars).
    HttpsUrl,
    /// Must be a syntactically valid `http://` or `https://` URL.
    Url,
    /// Any non-empty secret string.
    Secret,
    /// Any non-empty non-secret string.
    NonEmpty,
}

impl VarType {
    /// Canonical schema name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpsUrl => "https_url",
            Self::Url => "url",
            Self::Secret => "secret",
            Self::NonEmpty => "nonempty",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "https_url" => Some(Self::HttpsUrl),
            "url" => Some(Self::Url),
            "secret" => Some(Self::Secret),
            "nonempty" => Some(Self::NonEmpty),
            _ => None,
        }
    }

    /// Validates a non-empty resolved value without ever returning or logging it.
    #[must_use]
    pub fn validates(self, value: &str) -> bool {
        if value.is_empty() {
            return false;
        }
        match self {
            Self::Secret | Self::NonEmpty => true,
            Self::HttpsUrl => is_valid_url(value, true),
            Self::Url => is_valid_url(value, false),
        }
    }
}

fn is_valid_url(raw: &str, require_https: bool) -> bool {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let rest = if let Some(r) = raw.strip_prefix("https://") {
        r
    } else if !require_https && let Some(r) = raw.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host_port.split('@').next_back().unwrap_or("");
    let host_only = host.split(':').next().unwrap_or("");
    !host_only.is_empty()
}

/// One declared variable in a project manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableSpec {
    /// Environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub name: String,
    /// Declared validation type.
    pub var_type: VarType,
    /// Whether the variable must be bound and non-empty.
    pub required: bool,
    /// Public human-readable description.
    pub description: String,
}

/// Parsed v1 project manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectManifest {
    /// Schema version (currently `1`).
    pub version: u32,
    /// Variables in declaration order.
    pub variables: Vec<VariableSpec>,
}

/// Manifest parse error (never echoes secret data).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// Missing or unsupported `version = 1`.
    #[error("unsupported or missing manifest version (expected version = 1)")]
    UnsupportedVersion,
    /// Syntax error on a specific line.
    #[error("line {line}: {detail}")]
    Syntax {
        /// 1-based line number.
        line: usize,
        /// Safe diagnostic detail.
        detail: String,
    },
    /// Duplicate `[variables.NAME]` section.
    #[error("line {line}: duplicate variable {name}")]
    DuplicateVariable {
        /// 1-based line number.
        line: usize,
        /// Variable name.
        name: String,
    },
}

fn strip_inline_comment(s: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return s[..i].trim_end(),
            _ => {}
        }
    }
    s.trim_end()
}

fn parse_toml_string(raw: &str, line: usize) -> Result<String, ManifestError> {
    let s = raw.trim();
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return Err(ManifestError::Syntax {
            line,
            detail: "expected double-quoted string".to_string(),
        });
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                _ => {
                    return Err(ManifestError::Syntax {
                        line,
                        detail: "unsupported string escape".to_string(),
                    });
                }
            }
        } else if ch.is_control() {
            return Err(ManifestError::Syntax {
                line,
                detail: "control character in string".to_string(),
            });
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Parses a strict v1 `rustpass.project.toml` manifest.
///
/// # Errors
/// See [`ManifestError`].
pub fn parse_manifest(text: &str) -> Result<ProjectManifest, ManifestError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut version: Option<u32> = None;
    let mut variables: Vec<VariableSpec> = Vec::new();
    let mut current: Option<usize> = None;
    let mut seen_keys: Vec<String> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line = idx + 1;
        let clean = strip_inline_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }

        if clean.starts_with('[') && clean.ends_with(']') {
            let header = clean[1..clean.len() - 1].trim();
            let Some(name) = header.strip_prefix("variables.") else {
                return Err(ManifestError::Syntax {
                    line,
                    detail: "only [variables.<NAME>] sections are allowed".to_string(),
                });
            };
            if !valid_name(name) {
                return Err(ManifestError::Syntax {
                    line,
                    detail: "invalid variable name".to_string(),
                });
            }
            if variables.iter().any(|v| v.name == name) {
                return Err(ManifestError::DuplicateVariable {
                    line,
                    name: name.to_string(),
                });
            }
            variables.push(VariableSpec {
                name: name.to_string(),
                var_type: VarType::Secret,
                required: true,
                description: String::new(),
            });
            current = Some(variables.len() - 1);
            seen_keys.clear();
            continue;
        }

        let (key, val) = clean.split_once('=').ok_or_else(|| ManifestError::Syntax {
            line,
            detail: "expected key = value".to_string(),
        })?;
        let key = key.trim();
        let val = val.trim();

        match current {
            None => {
                if key != "version" {
                    return Err(ManifestError::Syntax {
                        line,
                        detail: "only 'version = 1' is allowed at top level".to_string(),
                    });
                }
                if version.is_some() {
                    return Err(ManifestError::Syntax {
                        line,
                        detail: "duplicate version key".to_string(),
                    });
                }
                let parsed: u32 = val.parse().map_err(|_| ManifestError::UnsupportedVersion)?;
                version = Some(parsed);
            }
            Some(var_idx) => {
                if seen_keys.iter().any(|k| k == key) {
                    return Err(ManifestError::Syntax {
                        line,
                        detail: format!("duplicate key '{key}'"),
                    });
                }
                seen_keys.push(key.to_string());
                let spec = &mut variables[var_idx];
                match key {
                    "type" => {
                        let s = parse_toml_string(val, line)?;
                        spec.var_type =
                            VarType::parse(&s).ok_or_else(|| ManifestError::Syntax {
                                line,
                                detail: format!("unknown variable type '{s}'"),
                            })?;
                    }
                    "required" => match val {
                        "true" => spec.required = true,
                        "false" => spec.required = false,
                        _ => {
                            return Err(ManifestError::Syntax {
                                line,
                                detail: "expected boolean (true or false)".to_string(),
                            });
                        }
                    },
                    "description" => {
                        spec.description = parse_toml_string(val, line)?;
                    }
                    _ => {
                        return Err(ManifestError::Syntax {
                            line,
                            detail: format!("unknown key '{key}'"),
                        });
                    }
                }
            }
        }
    }

    if version != Some(1) {
        return Err(ManifestError::UnsupportedVersion);
    }

    Ok(ProjectManifest {
        version: 1,
        variables,
    })
}

/// Validates every variable declared in `manifest` against `bindings` and `db` (read-only).
/// Never returns or prints any resolved value.
#[must_use]
pub fn check_with_manifest(
    db: &Database,
    manifest: &ProjectManifest,
    bindings: &[EnvBinding],
) -> CheckReport {
    let by_name: HashMap<&str, &str> = bindings
        .iter()
        .map(|b| (b.name.as_str(), b.value.as_str()))
        .collect();

    let results: Vec<CheckResult> = manifest
        .variables
        .iter()
        .map(|spec| {
            let status = match by_name.get(spec.name.as_str()) {
                None => {
                    if spec.required {
                        CheckStatus::Unbound
                    } else {
                        CheckStatus::OptionalUnset
                    }
                }
                Some(raw_ref) => match parse_reference(raw_ref) {
                    Ok(reference) => match resolve(db, &reference) {
                        Ok("") => {
                            if spec.required {
                                CheckStatus::Empty
                            } else {
                                CheckStatus::OptionalUnset
                            }
                        }
                        Ok(val) => {
                            if spec.var_type.validates(val) {
                                CheckStatus::Ok
                            } else {
                                CheckStatus::InvalidValue
                            }
                        }
                        Err(s) => s,
                    },
                    Err(ParseError::UnsupportedField) => CheckStatus::UnsupportedField,
                    Err(_) => CheckStatus::InvalidReference,
                },
            };
            CheckResult {
                name: spec.name.clone(),
                status,
            }
        })
        .collect();

    let ok = results
        .iter()
        .all(|r| matches!(r.status, CheckStatus::Ok | CheckStatus::OptionalUnset));

    CheckReport {
        version: 1,
        ok,
        results,
    }
}

/// Renders a deterministic Markdown table of declared variables from `manifest` alone.
#[must_use]
pub fn render_markdown_docs(manifest: &ProjectManifest) -> String {
    let mut out = String::new();
    out.push_str("| Variable | Type | Required | Description |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for v in &manifest.variables {
        let req = if v.required { "yes" } else { "no" };
        let desc = v.description.replace('|', "\\|").replace('\n', " ");
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            v.name,
            v.var_type.as_str(),
            req,
            desc
        ));
    }
    out
}

/// Merges `table` into `existing` between [`DOCS_START_MARKER`] and [`DOCS_END_MARKER`],
/// preserving surrounding handwritten text. If markers are absent, returns `table` directly.
#[must_use]
pub fn sync_markdown_document(existing: &str, table: &str) -> String {
    if let Some(start) = existing.find(DOCS_START_MARKER)
        && let Some(rel_end) = existing[start + DOCS_START_MARKER.len()..].find(DOCS_END_MARKER)
    {
        let end = start + DOCS_START_MARKER.len() + rel_end;
        let mut out = String::with_capacity(existing.len() + table.len());
        out.push_str(&existing[..start + DOCS_START_MARKER.len()]);
        out.push('\n');
        out.push_str(table);
        out.push_str(&existing[end..]);
        return out;
    }
    table.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CustomAttribute, Entry, ProtectedString};
    use crate::reference::parse_env_file;

    const SAMPLE_MANIFEST: &str = r#"
version = 1

[variables.GRAFANA_URL]
type = "https_url"
required = true
description = "Dashboard base URL"

[variables.GRAFANA_TOKEN]
type = "secret"
required = true
description = "Read-only access to dashboards"

[variables.OPTIONAL_WEBHOOK]
type = "url"
required = false
description = "Optional alert webhook"
"#;

    #[test]
    fn parses_manifest_and_rejects_invalid_schemas() {
        let m = parse_manifest(SAMPLE_MANIFEST).unwrap();
        assert_eq!(m.version, 1);
        assert_eq!(m.variables.len(), 3);
        assert_eq!(m.variables[0].var_type, VarType::HttpsUrl);
        assert!(m.variables[0].required);
        assert!(!m.variables[2].required);

        assert_eq!(
            parse_manifest("version = 2\n"),
            Err(ManifestError::UnsupportedVersion)
        );
        assert!(matches!(
            parse_manifest("version = 1\n[commands]\nrun = \"rm -rf\"\n"),
            Err(ManifestError::Syntax { .. })
        ));
        assert!(matches!(
            parse_manifest("version = 1\n[variables.A]\n[variables.A]\n"),
            Err(ManifestError::DuplicateVariable { .. })
        ));
    }

    #[test]
    fn validates_types_and_optional_vars_without_leaking_values() {
        let mut db = Database::new("Root");
        let mut grafana = Entry::new("Grafana");
        grafana.url = "http://not-https.internal/secret-path-999".to_string();
        grafana.custom_attributes.push(CustomAttribute {
            key: "API_TOKEN".to_string(),
            value: ProtectedString::new("tok-secret-42"),
            protected: true,
        });
        db.add_entry_at_path("Monitoring/Grafana", grafana).unwrap();

        let manifest = parse_manifest(SAMPLE_MANIFEST).unwrap();
        let bindings = parse_env_file(
            "GRAFANA_URL=rp://Monitoring/Grafana/url\nGRAFANA_TOKEN=rp://Monitoring/Grafana/API_TOKEN\n",
        )
        .unwrap();

        let report = check_with_manifest(&db, &manifest, &bindings);
        assert!(!report.ok);
        assert_eq!(report.results[0].status, CheckStatus::InvalidValue);
        assert_eq!(report.results[1].status, CheckStatus::Ok);
        assert_eq!(report.results[2].status, CheckStatus::OptionalUnset);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("not-https"));
        assert!(!json.contains("tok-secret-42"));

        // Fix URL to https:// -> report becomes OK even with OPTIONAL_WEBHOOK unset.
        db.resolve_entry_mut("Monitoring/Grafana").unwrap().url =
            "https://grafana.example".to_string();
        let report_ok = check_with_manifest(&db, &manifest, &bindings);
        assert!(report_ok.ok);
        assert_eq!(report_ok.results[0].status, CheckStatus::Ok);
        assert_eq!(report_ok.results[2].status, CheckStatus::OptionalUnset);
    }

    #[test]
    fn renders_and_syncs_deterministic_markdown_docs() {
        let manifest = parse_manifest(SAMPLE_MANIFEST).unwrap();
        let table = render_markdown_docs(&manifest);
        assert!(table.contains("| `GRAFANA_URL` | `https_url` | yes | Dashboard base URL |"));
        assert!(table.contains("| `OPTIONAL_WEBHOOK` | `url` | no | Optional alert webhook |"));

        let doc = format!(
            "# Setup\n\nHandwritten intro.\n\n{DOCS_START_MARKER}\nstale\n{DOCS_END_MARKER}\n\nFooter.\n"
        );
        let synced = sync_markdown_document(&doc, &table);
        assert!(synced.contains("Handwritten intro."));
        assert!(synced.contains("Footer."));
        assert!(synced.contains("| `GRAFANA_URL` |"));
        assert!(!synced.contains("\nstale\n"));
    }
}
