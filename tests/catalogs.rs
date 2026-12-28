//! Exercise the same generator as build.rs without changing production locales.
#[path = "../build_support/catalog.rs"]
mod catalog;

use rustpass::i18n::{Language, texts};
const EN: &str = include_str!("../locales/en.toml");
const FR: &str = include_str!("../locales/fr.toml");
const SAMPLE: &str = include_str!("fixtures/zz.toml");

fn inputs() -> Vec<(String, String)> {
    vec![("en".into(), EN.into()), ("fr".into(), FR.into())]
}

#[test]
fn community_catalog_inherits_english_and_keeps_own_plurals() {
    let mut files = inputs();
    files.push(("zz".into(), SAMPLE.into()));
    let output = catalog::generate(files);
    let third = output.split("Language::LocaleZZ=>&Texts").nth(1).unwrap();
    assert!(third.contains("menu_database: \"Test database\""));
    assert!(third.contains("menu_entries: \"Entries\""));
    assert!(third.contains("st_save_remaining: Plural{rule:\"lithuanian\""));
    assert!(third.contains("st_restored_all: Plural{rule:\"one\""));
}
#[test]
fn invalid_catalogs_are_rejected() {
    for (id, raw) in [
        ("FR", FR),
        ("zz", "[broken"),
        ("zz", "name='Test'\nrule='one'\n[strings]\nunknown='x'"),
        ("zz", "name='Test'\nrule='one'\n[strings]\nst_saved='Saved'"),
        (
            "zz",
            "name='Test'\nrule='one'\n[strings]\ned_at_seq_label='{WRONG}'",
        ),
        (
            "zz",
            "name='Test'\nrule='one'\n[strings]\nmenu_database=' '",
        ),
        (
            "zz",
            "name='Test'\nrule='lithuanian'\n[plurals.st_save_remaining]\none='{}'\nother='{}'",
        ),
    ] {
        let mut files = inputs();
        files.push((id.into(), raw.into()));
        assert!(
            std::panic::catch_unwind(|| catalog::generate(files)).is_err(),
            "accepted {id}"
        );
    }
    let mut files = inputs();
    files[1].1 = "name='Test'\nrule='one'".into();
    assert!(std::panic::catch_unwind(|| catalog::generate(files)).is_err());
}
#[test]
fn registry_round_trips_and_cycles() {
    let mut active = Language::English;
    for &lang in Language::ALL {
        assert_eq!(active, lang);
        assert_eq!(Language::parse(lang.code()), Some(lang));
        assert_eq!(texts(lang).lang, lang);
        let json = serde_json::to_string(&lang).unwrap();
        assert_eq!(serde_json::from_str::<Language>(&json).unwrap(), lang);
        active = active.next_language();
    }
    assert_eq!(active, Language::English);
    assert_eq!(Language::parse("francais"), Some(Language::French));
    assert_eq!(
        serde_json::to_string(&Language::English).unwrap(),
        r#""English""#
    );
    assert_eq!(
        serde_json::to_string(&Language::French).unwrap(),
        r#""French""#
    );
}
