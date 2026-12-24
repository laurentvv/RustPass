//! UTC instant used for every vault date, and the only module that names the date/time crate.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, UtcDateTime};

/// An instant in UTC.
///
/// Years go far beyond 9999 (`large-dates` feature of `time`): KDBX 4 stores a 64-bit number of
/// seconds, and a vault holding a very distant date must still open and be saved unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(UtcDateTime);

impl Timestamp {
    /// `1970-01-01T00:00:00Z`, used for dates a vault leaves empty.
    pub const UNIX_EPOCH: Self = Self(UtcDateTime::UNIX_EPOCH);

    /// Current time of the system clock.
    #[must_use]
    pub fn now() -> Self {
        Self(UtcDateTime::now())
    }

    /// Instant `secs` seconds after the Unix epoch, or `None` when it is out of range.
    #[must_use]
    pub fn from_unix_seconds(secs: i64) -> Option<Self> {
        UtcDateTime::from_unix_timestamp(secs).ok().map(Self)
    }

    /// Whole seconds since the Unix epoch, rounded towards the past.
    #[must_use]
    pub fn unix_seconds(self) -> i64 {
        self.0.unix_timestamp()
    }

    /// Reads an RFC 3339 date and time and converts its offset to UTC.
    #[must_use]
    pub fn parse_rfc3339(text: &str) -> Option<Self> {
        let parsed = OffsetDateTime::parse(text, &Rfc3339).ok()?;
        Some(Self(parsed.to_utc()))
    }

    /// `2026-12-24T10:20:30Z`, the KDBX 3.1, XML and CSV format.
    #[must_use]
    pub fn iso8601(self) -> String {
        format!("{}T{}Z", self.date(), self.time_of_day())
    }

    /// `2026-12-24`.
    #[must_use]
    pub fn date(self) -> String {
        self.0
            .format(format_description!("[year]-[month]-[day]"))
            .expect("a UTC date has a year, a month and a day")
    }

    /// `2026-12-24 10:20`.
    #[must_use]
    pub fn date_and_minutes(self) -> String {
        format!(
            "{} {:02}:{:02}",
            self.date(),
            self.0.hour(),
            self.0.minute()
        )
    }

    /// `2026-12-24 10:20:30`.
    #[must_use]
    pub fn date_and_seconds(self) -> String {
        format!("{} {}", self.date(), self.time_of_day())
    }

    fn time_of_day(self) -> String {
        let (hour, minute, second) = self.0.as_hms();
        format!("{hour:02}:{minute:02}:{second:02}")
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let text = self.0.format(&Rfc3339).map_err(ser::Error::custom)?;
        serializer.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse_rfc3339(&text).ok_or_else(|| de::Error::custom("invalid RFC 3339 date"))
    }
}
