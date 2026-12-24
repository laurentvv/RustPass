//! Pins how vault dates are read, written and displayed.
//!
//! These tests only use the public XML, CSV, JSON and audit surfaces and never name a date type,
//! so they hold whatever date/time crate is used underneath.

use rustpass::crypto::cipher::InnerStream;
use rustpass::health::{FindingKind, analyze_database};
use rustpass::io::{ExportFormat, export_csv, export_database, import_csv_into};
use rustpass::kdbx::xml::{XmlSerializeMode, parse_keepass_xml, serialize_keepass_xml};
use rustpass::model::{Database, InnerStreamAlgorithm, Times};

/// Unix timestamp of `2026-12-24T10:20:30Z`.
const SAMPLE_UNIX: i64 = 1_798_107_630;
/// Seconds between `0001-01-01T00:00:00Z` and the Unix epoch.
const YEAR_ONE_OFFSET: i64 = 62_135_596_800;

fn no_stream() -> InnerStream {
    InnerStream::new(InnerStreamAlgorithm::None, &[])
}

/// KDBX 4 text of a Unix timestamp: Base64 of the little-endian seconds since year 1.
fn kdbx4(unix_secs: i64) -> String {
    kdbx4_raw(unix_secs + YEAR_ONE_OFFSET)
}

fn kdbx4_raw(seconds_since_year_one: i64) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(seconds_since_year_one.to_le_bytes())
}

/// Opens a one-entry vault where every date field holds `stamp`.
fn open_with(stamp: &str, expires: bool) -> rustpass::error::Result<Database> {
    let expires = if expires { "True" } else { "False" };
    let times = format!(
        "<Times><CreationTime>{stamp}</CreationTime>\
         <LastModificationTime>{stamp}</LastModificationTime>\
         <LastAccessTime>{stamp}</LastAccessTime><ExpiryTime>{stamp}</ExpiryTime>\
         <Expires>{expires}</Expires><UsageCount>0</UsageCount>\
         <LocationChanged>{stamp}</LocationChanged></Times>"
    );
    let xml = format!(
        "<KeePassFile><Meta><DatabaseName>Dates</DatabaseName>\
         <DatabaseNameChanged>{stamp}</DatabaseNameChanged>\
         <DatabaseDescriptionChanged>{stamp}</DatabaseDescriptionChanged>\
         <DefaultUserNameChanged>{stamp}</DefaultUserNameChanged>\
         <MasterKeyChanged>{stamp}</MasterKeyChanged>\
         <RecycleBinChanged>{stamp}</RecycleBinChanged></Meta>\
         <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name>{times}\
         <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>{times}\
         <String><Key>Title</Key><Value>Dated</Value></String></Entry></Group>\
         <DeletedObjects><DeletedObject><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>\
         <DeletionTime>{stamp}</DeletionTime></DeletedObject></DeletedObjects></Root></KeePassFile>"
    );
    let (meta, root, deleted_objects) = parse_keepass_xml(&xml, &mut no_stream(), &[])?;
    let mut db = Database::new("Dates");
    db.meta = meta;
    db.root = root;
    db.deleted_objects = deleted_objects;
    Ok(db)
}

fn write(db: &Database, is_kdbx4: bool) -> String {
    let mode = XmlSerializeMode {
        is_kdbx4,
        encrypt_protected: is_kdbx4,
    };
    let (xml, _) = serialize_keepass_xml(db, mode, &mut no_stream()).expect("serialize");
    xml.to_string()
}

/// Text of every date element of a vault document.
fn stamps(xml: &str) -> Vec<String> {
    const TAGS: [&str; 11] = [
        "CreationTime",
        "LastModificationTime",
        "LastAccessTime",
        "ExpiryTime",
        "LocationChanged",
        "DatabaseNameChanged",
        "DatabaseDescriptionChanged",
        "DefaultUserNameChanged",
        "MasterKeyChanged",
        "RecycleBinChanged",
        "DeletionTime",
    ];
    let doc = roxmltree::Document::parse(xml).expect("well-formed");
    doc.descendants()
        .filter(|n| TAGS.contains(&n.tag_name().name()))
        .map(|n| n.text().unwrap_or("").to_string())
        .collect()
}

/// Reads `input` in every date field, then checks what KDBX 4 and KDBX 3.1 write back.
fn assert_rewritten(input: &str, unix_secs: i64, iso: &str) {
    let db = open_with(input, false).unwrap_or_else(|e| panic!("{input:?} rejected: {e}"));
    for (is_kdbx4, expected) in [(true, kdbx4(unix_secs)), (false, iso.to_string())] {
        let found = stamps(&write(&db, is_kdbx4));
        // 5 in <Meta>, 5 for the group, 5 for the entry and 1 tombstone.
        assert_eq!(found.len(), 16, "{input:?}");
        for stamp in found {
            assert_eq!(stamp, expected, "{input:?} (KDBX 4: {is_kdbx4})");
        }
    }
}

#[test]
fn kdbx4_timestamps_are_base64_seconds_since_year_one() {
    // Literal bytes, so that a mistake in the helper cannot hide one in the code.
    assert_eq!(kdbx4_raw(0), "AAAAAAAAAAA=");
    assert_eq!(kdbx4(0), "APeRdw4AAAA=");
    assert_rewritten("AAAAAAAAAAA=", -YEAR_ONE_OFFSET, "0001-01-01T00:00:00Z");
    assert_rewritten("APeRdw4AAAA=", 0, "1970-01-01T00:00:00Z");
    assert_rewritten(&kdbx4(SAMPLE_UNIX), SAMPLE_UNIX, "2026-12-24T10:20:30Z");
    assert_rewritten(&kdbx4(-1), -1, "1969-12-31T23:59:59Z");
    assert_rewritten(&kdbx4(951_782_400), 951_782_400, "2000-02-29T00:00:00Z");
}

#[test]
fn kdbx4_far_dates_survive_a_rewrite() {
    // The .NET `DateTime.MaxValue` second, which KeePass can store as "never".
    assert_rewritten(
        &kdbx4(253_402_300_799),
        253_402_300_799,
        "9999-12-31T23:59:59Z",
    );
    // A vault holding a date after year 9999 or before year 1 must still open.
    assert_rewritten(
        &kdbx4(253_402_300_800),
        253_402_300_800,
        "+10000-01-01T00:00:00Z",
    );
    assert_rewritten(
        &kdbx4(4_000_000_000_000),
        4_000_000_000_000,
        "+128724-12-15T07:06:40Z",
    );
    assert_rewritten(&kdbx4_raw(-1), -YEAR_ONE_OFFSET - 1, "0000-12-31T23:59:59Z");
    assert_rewritten(
        &kdbx4(-62_167_219_201),
        -62_167_219_201,
        "-0001-12-31T23:59:59Z",
    );
}

#[test]
fn kdbx31_timestamps_are_iso_8601_utc() {
    for (input, unix_secs, iso) in [
        ("2026-12-24T10:20:30Z", SAMPLE_UNIX, "2026-12-24T10:20:30Z"),
        ("2026-12-24t10:20:30z", SAMPLE_UNIX, "2026-12-24T10:20:30Z"),
        ("2026-12-24 10:20:30Z", SAMPLE_UNIX, "2026-12-24T10:20:30Z"),
        // Offsets are converted to UTC.
        (
            "2026-12-24T12:20:30+02:00",
            SAMPLE_UNIX,
            "2026-12-24T10:20:30Z",
        ),
        (
            "2026-12-23T23:50:30-10:30",
            SAMPLE_UNIX,
            "2026-12-24T10:20:30Z",
        ),
        // Fractions are dropped on write, always towards the past.
        (
            "2026-12-24T10:20:30.999999999Z",
            SAMPLE_UNIX,
            "2026-12-24T10:20:30Z",
        ),
        ("1969-12-31T23:59:59.5Z", -1, "1969-12-31T23:59:59Z"),
        (
            "0001-01-01T00:00:00Z",
            -YEAR_ONE_OFFSET,
            "0001-01-01T00:00:00Z",
        ),
        (
            "9999-12-31T23:59:59Z",
            253_402_300_799,
            "9999-12-31T23:59:59Z",
        ),
    ] {
        assert_rewritten(input, unix_secs, iso);
    }
}

#[test]
fn empty_timestamp_is_the_unix_epoch() {
    assert_rewritten("", 0, "1970-01-01T00:00:00Z");
}

#[test]
fn invalid_or_out_of_range_timestamps_are_rejected() {
    let too_late = kdbx4_raw(i64::MAX);
    let too_early = kdbx4_raw(i64::MIN);
    for input in [
        "garbage!!",
        // ISO 8601 text that is not a full RFC 3339 date and time.
        "2026-12-24",
        "2026-12-24T10:20:30",
        "2026-12-24T10:20Z",
        "2026-1-2T10:20:30Z",
        "2026-12-24T10:20:30+0200",
        "+10000-01-01T00:00:00Z",
        "10000-01-01T00:00:00Z",
        // Dates and times that do not exist.
        "2026-13-01T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2026-12-24T24:00:00Z",
        "2026-12-24T10:60:00Z",
        // Base64 of 4 bytes instead of 8.
        "AAAAAA==",
        too_late.as_str(),
        too_early.as_str(),
    ] {
        assert!(open_with(input, false).is_err(), "{input:?} was accepted");
    }
}

#[test]
fn expiry_compares_with_the_current_time() {
    let expired = |stamp: &str, expires: bool| {
        let db = open_with(stamp, expires).expect("open");
        db.root.entries[0].times.is_expired()
    };
    assert!(expired("2000-01-01T00:00:00Z", true));
    assert!(!expired("2000-01-01T00:00:00Z", false));
    assert!(!expired("9999-12-31T23:59:59Z", true));
    assert!(!expired(&kdbx4(253_402_300_799), true));
}

#[test]
fn audit_shows_the_expiry_day() {
    let db = open_with("2001-02-03T23:59:59Z", true).expect("open");
    let report = analyze_database(&db, None).expect("audit");
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::Expired)
        .expect("expired finding");
    assert_eq!(finding.detail, "Expired on 2001-02-03");
}

#[test]
fn csv_dates_are_written_and_read_as_iso_8601_utc() {
    let csv = export_csv(&open_with("2026-12-24T10:20:30.75Z", false).expect("open"));
    assert!(
        csv.trim_end()
            .ends_with("\"2026-12-24T10:20:30Z\",\"2026-12-24T10:20:30Z\""),
        "{csv}"
    );

    let mut db = Database::new("Imported");
    let shifted = csv.replacen("2026-12-24T10:20:30Z", "2026-12-24T12:20:30+02:00", 1);
    assert_eq!(import_csv_into(&mut db, &shifted).expect("import"), 1);
    let again = export_csv(&db);
    assert!(
        again
            .trim_end()
            .ends_with("\"2026-12-24T10:20:30Z\",\"2026-12-24T10:20:30Z\""),
        "{again}"
    );

    // An unreadable date is ignored: the entry keeps its import time.
    let broken = csv.replace("2026-12-24T10:20:30Z", "24/12/2026");
    let mut db = Database::new("Imported");
    assert_eq!(import_csv_into(&mut db, &broken).expect("import"), 1);
    assert!(!export_csv(&db).contains("24/12/2026"));
}

#[test]
fn html_export_shows_its_date_to_the_minute() {
    let html = export_database(&Database::new("Printed"), ExportFormat::Html).expect("export");
    let shown = regex::Regex::new(r"on \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC ").expect("regex");
    assert!(shown.is_match(&html), "{html}");
}

#[test]
fn json_dates_are_rfc_3339_strings() {
    let times = open_with("2026-12-24T10:20:30Z", false)
        .expect("open")
        .root
        .entries[0]
        .times
        .clone();
    let json = serde_json::to_value(&times).expect("serialize");
    for field in [
        "creation_time",
        "last_modification_time",
        "last_access_time",
        "expiry_time",
        "location_changed",
    ] {
        assert_eq!(json[field], "2026-12-24T10:20:30Z", "{field}");
    }
    let back: Times = serde_json::from_value(json).expect("deserialize");
    assert_eq!(back, times);
}

#[test]
fn new_dates_match_the_system_clock() {
    let unix_now = || {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        i64::try_from(since.expect("clock after 1970").as_secs()).expect("fits")
    };
    let before = unix_now();
    let xml = write(&Database::new("Now"), true);
    let after = unix_now();
    let accepted: Vec<String> = (before..=after).map(kdbx4).collect();
    let found = stamps(&xml);
    assert!(!found.is_empty());
    for stamp in found {
        assert!(accepted.contains(&stamp), "{stamp} not in {accepted:?}");
    }
}
