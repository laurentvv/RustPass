use std::{collections::BTreeMap, fmt::Write};
use toml::{Value, value::Table};

fn text(v: &Value) -> &str {
    let s = v.as_str().expect("expected text");
    assert!(
        !s.trim().is_empty() && !s.contains('\0'),
        "blank or NUL-containing translation"
    );
    s
}
fn tokens(s: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut rest = s;
    while let Some((before, tail)) = rest.split_once('{') {
        assert!(!before.contains('}'), "unmatched brace in {s}");
        let (name, next) = tail.split_once('}').expect("unclosed placeholder");
        assert!(!name.contains('{'), "nested placeholder");
        result.push(name);
        rest = next;
    }
    assert!(!rest.contains('}'), "unmatched brace in {s}");
    result.sort_unstable();
    result
}
fn translated(key: &str, src: &Value, dst: &Value) -> String {
    if let Some(items) = src.as_array() {
        let other = dst.as_array().expect("expected list");
        assert_eq!(items.len(), other.len(), "{key}: wrong list length");
        let parts: Vec<_> = items
            .iter()
            .zip(other)
            .map(|(a, b)| {
                if key == "shortcut_rows" {
                    let pair = b.as_array().expect("expected shortcut pair");
                    assert_eq!(pair.len(), 2);
                    assert_eq!(a[0], pair[0], "shortcut binding changed");
                    format!(
                        "({:?},{})",
                        text(&pair[0]),
                        translated("description", &a[1], &pair[1])
                    )
                } else {
                    translated("item", a, b)
                }
            })
            .collect();
        return format!("&[{}]", parts.join(","));
    }
    let value = text(dst);
    assert_eq!(
        tokens(text(src)),
        tokens(value),
        "{key}: placeholder mismatch"
    );
    format!("{value:?}")
}

fn plural(key: &str, src: &Value, dst: &Value, rule: &str) -> String {
    let forms = dst.as_table().expect("expected plural table");
    let expected = match rule {
        "one" | "zero_one" => &["one", "other"][..],
        "lithuanian" => &["one", "few", "other"][..],
        "other" => &["other"][..],
        _ => panic!("unknown plural rule {rule}"),
    };
    assert_eq!(forms.len(), expected.len(), "{key}: invalid plural forms");
    for name in expected {
        assert!(forms.contains_key(*name), "{key}: missing {name}");
    }
    let form = |name: &str| {
        translated(
            key,
            &src["other"],
            forms.get(name).unwrap_or(&forms["other"]),
        )
    };
    format!(
        "Plural{{rule:{rule:?},one:{},few:{},other:{}}}",
        form("one"),
        form("few"),
        form("other")
    )
}

fn table<'a>(root: &'a Table, key: &str) -> &'a Table {
    root.get(key)
        .and_then(Value::as_table)
        .unwrap_or_else(|| panic!("expected [{key}]"))
}

pub fn generate(inputs: Vec<(String, String)>) -> String {
    let mut catalogs = BTreeMap::new();
    for (code, raw) in inputs {
        let id = code.to_ascii_lowercase();
        assert!(
            (2..=3).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_lowercase()),
            "invalid language code {code}"
        );
        let data = raw.parse::<Value>().unwrap_or_else(|e| panic!("{id}: {e}"));
        let root = data.as_table().expect("expected catalog");
        for k in root.keys() {
            assert!(
                matches!(k.as_str(), "name" | "rule" | "strings" | "plurals"),
                "{id}: unknown section {k}"
            );
        }
        assert!(
            catalogs.insert(id, data).is_none(),
            "duplicate locale {code}"
        );
    }
    let en = catalogs["en"].as_table().unwrap();
    assert!(catalogs.contains_key("fr"));
    let mut out = String::new();
    let mut variants = String::new();
    let mut ids = Vec::new();
    let mut labels = String::new();
    let mut codes = String::new();
    let mut tables = String::new();
    let mut fields = String::new();
    for section in ["strings", "plurals"] {
        for (k, v) in table(en, section) {
            assert!(
                k.starts_with(|c: char| c.is_ascii_lowercase())
                    && k.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "invalid key {k}"
            );
            let ty = match (section, k.as_str()) {
                ("plurals", _) => "Plural",
                (_, "shortcut_rows") => "&'static [(&'static str,&'static str)]",
                (_, "about_details") => "&'static [&'static str]",
                _ => {
                    text(v);
                    "&'static str"
                }
            };
            writeln!(fields, "pub {k}: {ty},").unwrap();
        }
    }
    let mut order = vec!["en", "fr"];
    order.extend(
        catalogs
            .keys()
            .map(String::as_str)
            .filter(|s| !matches!(*s, "en" | "fr")),
    );
    for code in order {
        let root = catalogs[code].as_table().unwrap();
        let name = text(&root["name"]);
        let rule = text(&root["rule"]);
        assert!(
            matches!(rule, "one" | "zero_one" | "lithuanian" | "other"),
            "{code}: invalid plural rule"
        );
        let id = match code {
            "en" => "English".to_owned(),
            "fr" => "French".to_owned(),
            _ => format!("Locale{}", code.to_ascii_uppercase()),
        };
        let attr = match code {
            "en" => "#[default]".into(),
            "fr" => String::new(),
            _ => format!("#[serde(rename={code:?})]"),
        };
        writeln!(variants, "{attr} {id},").unwrap();
        ids.push(format!("Self::{id}"));
        writeln!(labels, "Self::{id}=>{name:?},").unwrap();
        writeln!(codes, "Self::{id}=>{code:?},").unwrap();
        writeln!(tables, "Language::{id}=>&Texts{{lang:Language::{id},").unwrap();
        let mut missing = Vec::new();
        let mut total = 0;
        for section in ["strings", "plurals"] {
            let source = table(en, section);
            let empty = Table::new();
            let local = match root.get(section) {
                Some(v) => v.as_table().expect("expected table"),
                None => &empty,
            };
            for k in local.keys() {
                assert!(source.contains_key(k), "{code}: unknown {section}.{k}");
            }
            for (k, v) in source {
                total += 1;
                let (value, r) = match local.get(k) {
                    Some(x) => (x, rule),
                    None => {
                        missing.push(k.as_str());
                        (v, text(&en["rule"]))
                    }
                };
                let repr = if section == "strings" {
                    translated(k, v, value)
                } else {
                    plural(k, v, value, r)
                };
                writeln!(tables, "{k}: {repr},").unwrap();
            }
        }
        tables.push_str("},\n");
        if !missing.is_empty() {
            assert!(!matches!(code, "en" | "fr"), "{code}: missing {missing:?}");
            println!(
                "cargo:warning={code} {}/{} ({:.2}%) missing: {}",
                total - missing.len(),
                total,
                100.0 * (total - missing.len()) as f64 / total as f64,
                missing.join(", ")
            );
        }
    }
    let all = ids.join(",");
    write!(
        out,
        r#"
 #[derive(Debug,Clone,Copy,PartialEq,Eq,Default,serde::Serialize)]
 pub enum Language {{ {variants} }}
 impl Language {{
 pub const ALL:&'static [Self]=&[{all}];
 pub const fn label(self)->&'static str {{match self{{ {labels} }} }}
 pub const fn code(self)->&'static str {{match self{{ {codes} }} }}
 }}
 pub struct Texts {{ pub lang: Language, {fields} }}
 pub const fn texts(lang:Language)->&'static Texts {{match lang{{ {tables} }} }}
 "#
    )
    .unwrap();
    out
}

#[cfg(not(test))]
pub fn build() {
    use std::{fs, path::Path};
    println!("cargo:rerun-if-changed=locales");
    println!("cargo:rerun-if-changed=build_support/catalog.rs");
    let mut inputs = Vec::new();
    for entry in fs::read_dir("locales").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "toml") {
            let code = path.file_stem().unwrap().to_str().unwrap().to_owned();
            inputs.push((code, fs::read_to_string(path).unwrap()));
        }
    }
    let file = Path::new(&std::env::var_os("OUT_DIR").unwrap()).join("catalogs.rs");
    fs::write(file, generate(inputs)).unwrap();
}
