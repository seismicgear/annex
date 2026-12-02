//! UTC timestamps used by Annex's stored records and signed federation payloads.
//!
//! Calendar validation and arithmetic use the maintained `time` crate. The small
//! parsing/formatting boundary preserves Annex's existing Chrono 0.4 wire and
//! SQLite behavior: AutoSi fractional widths, explicit UTC suffixes, leap-second
//! representation, and the two distinct SQLite input formats. Changing these
//! details can change signatures or expiration decisions for retained records.

use std::fmt;
use time::{Date, Month, OffsetDateTime};

const NANOS_PER_SECOND: u32 = 1_000_000_000;
const MIN_YEAR: i32 = -262_143;
const MAX_YEAR: i32 = 262_142;

/// A UTC instant with the leap-second representation already used by Annex.
///
/// `seconds` is the Unix second before a leap second; `nanos` may then range
/// from 1,000,000,000 through 1,999,999,999. Ordering keeps that leap second
/// after the preceding ordinary second and before the next ordinary second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    seconds: i64,
    nanos: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampError {
    Invalid,
    OutOfRange,
    TooShort,
    Trailing,
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "input contains invalid characters",
            Self::OutOfRange => "input is out of range",
            Self::TooShort => "premature end of input",
            Self::Trailing => "trailing input",
        })
    }
}

impl std::error::Error for TimestampError {}

impl Timestamp {
    pub fn now() -> Self {
        let now = OffsetDateTime::now_utc();
        Self {
            seconds: now.unix_timestamp(),
            nanos: now.nanosecond(),
        }
    }

    pub fn from_ymd_hms(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Option<Self> {
        Self::from_components(year, month, day, hour, minute, second, 0).ok()
    }

    fn from_components(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        fraction: u32,
    ) -> Result<Self, TimestampError> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) || second > 60 || fraction >= NANOS_PER_SECOND {
            return Err(TimestampError::OutOfRange);
        }
        let date = Date::from_calendar_date(
            year,
            Month::try_from(month).map_err(|_| TimestampError::OutOfRange)?,
            day,
        )
        .map_err(|_| TimestampError::OutOfRange)?;
        let value = date
            .with_hms(hour, minute, second.min(59))
            .map_err(|_| TimestampError::OutOfRange)?
            .assume_utc();
        Ok(Self {
            seconds: value.unix_timestamp(),
            nanos: fraction + if second == 60 { NANOS_PER_SECOND } else { 0 },
        })
    }

    /// Parse the exact RFC3339 forms previously accepted for federation.
    ///
    /// Lowercase T/Z, the single space separator, Unicode minus in an offset,
    /// and arbitrary fractional width are retained. Excess fractional digits
    /// are truncated, never rounded. No leading or trailing input is ignored.
    pub fn parse_rfc3339(value: &str) -> Result<Self, TimestampError> {
        if value.len() < 19 {
            return Err(TimestampError::TooShort);
        }
        let mut input = value;
        let year = fixed_number(&mut input, 4)? as i32;
        literal(&mut input, "-")?;
        let month = fixed_number(&mut input, 2)? as u8;
        literal(&mut input, "-")?;
        let day = fixed_number(&mut input, 2)? as u8;
        // Chrono validates the complete date before consuming the time portion.
        Date::from_calendar_date(
            year,
            Month::try_from(month).map_err(|_| TimestampError::OutOfRange)?,
            day,
        )
        .map_err(|_| TimestampError::OutOfRange)?;
        match input.as_bytes().first() {
            Some(b'T' | b't' | b' ') => input = &input[1..],
            _ => return Err(TimestampError::Invalid),
        }
        let hour = fixed_number(&mut input, 2)? as u8;
        literal(&mut input, ":")?;
        let minute = fixed_number(&mut input, 2)? as u8;
        literal(&mut input, ":")?;
        let second = fixed_number(&mut input, 2)? as u8;
        let fraction = fraction(&mut input)?;
        // Preserve error ordering when both the local time and offset are malformed.
        let mut parsed = Self::from_components(year, month, day, hour, minute, second, fraction)?;
        let offset_seconds = if input.starts_with('Z') || input.starts_with('z') {
            input = &input[1..];
            0
        } else {
            let negative = if let Some(rest) = input.strip_prefix('+') {
                input = rest;
                false
            } else if let Some(rest) = input.strip_prefix('-').or_else(|| input.strip_prefix('−'))
            {
                input = rest;
                true
            } else {
                return Err(if input.is_empty() {
                    TimestampError::TooShort
                } else {
                    TimestampError::Invalid
                });
            };
            let hours = fixed_number(&mut input, 2)?;
            literal(&mut input, ":")?;
            let minutes = fixed_number(&mut input, 2)?;
            if minutes > 59 {
                return Err(TimestampError::OutOfRange);
            }
            let seconds = i64::from(hours * 3_600 + minutes * 60);
            if negative {
                -seconds
            } else {
                seconds
            }
        };
        if !input.is_empty() {
            return Err(TimestampError::Trailing);
        }
        if offset_seconds.abs() >= 86_400 {
            return Err(TimestampError::OutOfRange);
        }
        // Offset conversion preserves the leap-second marker, unlike duration arithmetic.
        parsed.seconds -= offset_seconds;
        Ok(parsed)
    }

    /// Parse the existing whole-second SQLite format used by expiration and edit gates.
    pub fn parse_sqlite(value: &str) -> Result<Self, TimestampError> {
        Self::parse_sqlite_inner(value, false)
    }

    /// Parse SQLite creation timestamps, including optional fractional seconds.
    pub fn parse_sqlite_fractional(value: &str) -> Result<Self, TimestampError> {
        Self::parse_sqlite_inner(value, true)
    }

    fn parse_sqlite_inner(value: &str, fractions: bool) -> Result<Self, TimestampError> {
        let mut input = value.trim_start();
        let negative = input.starts_with('-');
        let signed = negative || input.starts_with('+');
        if signed {
            input = &input[1..];
        }
        let year = number(&mut input, if signed { usize::MAX } else { 4 })?;
        let year = if negative {
            -i64::from(year)
        } else {
            i64::from(year)
        };
        let year = i32::try_from(year).map_err(|_| TimestampError::OutOfRange)?;
        literal(&mut input, "-")?;
        let month = sqlite_number(&mut input)?;
        if !(1..=12).contains(&month) {
            return Err(TimestampError::OutOfRange);
        }
        literal(&mut input, "-")?;
        let day = sqlite_number(&mut input)?;
        if !(1..=31).contains(&day) {
            return Err(TimestampError::OutOfRange);
        }
        let hour = sqlite_number(&mut input)?;
        if !(0..=23).contains(&hour) {
            return Err(TimestampError::OutOfRange);
        }
        literal(&mut input, ":")?;
        let minute = sqlite_number(&mut input)?;
        if !(0..=59).contains(&minute) {
            return Err(TimestampError::OutOfRange);
        }
        literal(&mut input, ":")?;
        let second = sqlite_number(&mut input)?;
        if !(0..=60).contains(&second) {
            return Err(TimestampError::OutOfRange);
        }
        let fraction = if fractions { fraction(&mut input)? } else { 0 };
        if !input.is_empty() {
            return Err(TimestampError::Trailing);
        }
        Self::from_components(year, month, day, hour, minute, second, fraction)
    }

    pub fn timestamp(self) -> i64 {
        self.seconds
    }

    pub fn timestamp_millis(self) -> i64 {
        self.seconds * 1_000 + i64::from(self.nanos / 1_000_000)
    }

    pub fn timestamp_subsec_nanos(self) -> u32 {
        self.nanos
    }

    pub fn year(self) -> i32 {
        self.calendar().year()
    }

    /// Whole elapsed seconds, truncated toward zero, retaining prior leap-second arithmetic.
    pub fn whole_seconds_since(self, earlier: Self) -> i64 {
        let mut seconds = self.seconds - earlier.seconds;
        let this_day_second = self.seconds.rem_euclid(86_400);
        let earlier_day_second = earlier.seconds.rem_euclid(86_400);
        if this_day_second > earlier_day_second && earlier.nanos >= NANOS_PER_SECOND {
            seconds += 1;
        } else if this_day_second < earlier_day_second && self.nanos >= NANOS_PER_SECOND {
            seconds -= 1;
        }
        let nanos = i128::from(seconds) * i128::from(NANOS_PER_SECOND) + i128::from(self.nanos)
            - i128::from(earlier.nanos);
        (nanos / i128::from(NANOS_PER_SECOND)) as i64
    }

    pub fn checked_add_seconds(self, amount: i64) -> Option<Self> {
        let mut seconds = self.seconds.checked_add(amount)?;
        let mut nanos = self.nanos;
        if nanos >= NANOS_PER_SECOND && amount != 0 {
            nanos -= NANOS_PER_SECOND;
            if amount < 0 {
                seconds = seconds.checked_add(1)?;
            }
        }
        let date = OffsetDateTime::from_unix_timestamp(seconds).ok()?;
        if !(MIN_YEAR..=MAX_YEAR).contains(&date.year()) {
            return None;
        }
        Some(Self { seconds, nanos })
    }

    pub fn to_sqlite(self) -> String {
        self.date_time(' ')
    }

    /// The existing default UTC RFC3339 spelling, including +00:00 and AutoSi fractions.
    pub fn to_rfc3339(self) -> String {
        self.rfc3339(false, Precision::Auto)
    }

    /// The existing signed-message normalization, including Z and AutoSi fractions.
    pub fn to_rfc3339_z(self) -> String {
        self.rfc3339(true, Precision::Auto)
    }

    /// The existing authority-header spelling, always exactly three fractional digits.
    pub fn to_rfc3339_millis(self) -> String {
        self.rfc3339(true, Precision::Millis)
    }

    /// The existing edit/redaction envelope spelling, without fractional seconds.
    pub fn to_rfc3339_seconds(self) -> String {
        self.rfc3339(true, Precision::Seconds)
    }

    fn rfc3339(self, zulu: bool, precision: Precision) -> String {
        let mut out = self.date_time('T');
        let nanos = self.nanos % NANOS_PER_SECOND;
        match precision {
            Precision::Seconds => {}
            Precision::Millis => out.push_str(&format!(".{:03}", nanos / 1_000_000)),
            Precision::Auto if nanos == 0 => {}
            Precision::Auto if nanos.is_multiple_of(1_000_000) => {
                out.push_str(&format!(".{:03}", nanos / 1_000_000))
            }
            Precision::Auto if nanos.is_multiple_of(1_000) => {
                out.push_str(&format!(".{:06}", nanos / 1_000))
            }
            Precision::Auto => out.push_str(&format!(".{nanos:09}")),
        }
        out.push_str(if zulu { "Z" } else { "+00:00" });
        out
    }

    fn date_time(self, separator: char) -> String {
        let d = self.calendar();
        let year = match d.year() {
            y if y < 0 => format!("-{:04}", -y),
            y if y > 9999 => format!("+{y}"),
            y => format!("{y:04}"),
        };
        let second = u32::from(d.second()) + self.nanos / NANOS_PER_SECOND;
        format!(
            "{year}-{:02}-{:02}{separator}{:02}:{:02}:{second:02}",
            d.month() as u8,
            d.day(),
            d.hour(),
            d.minute()
        )
    }

    fn calendar(self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.seconds)
            .expect("validated timestamp is within calendar range")
    }
}

enum Precision {
    Auto,
    Millis,
    Seconds,
}

/// Preserve the representable whole-hour range of the prior millisecond-based duration.
pub fn checked_hours_seconds(hours: i64) -> Option<i64> {
    hours
        .checked_mul(3_600_000)
        .map(|milliseconds| milliseconds / 1_000)
}

fn literal(input: &mut &str, expected: &str) -> Result<(), TimestampError> {
    if input.len() < expected.len() {
        return Err(TimestampError::TooShort);
    }
    *input = input
        .strip_prefix(expected)
        .ok_or(TimestampError::Invalid)?;
    Ok(())
}

fn number(input: &mut &str, width: usize) -> Result<u32, TimestampError> {
    let length = input
        .bytes()
        .take(width)
        .take_while(u8::is_ascii_digit)
        .count();
    if length == 0 {
        return Err(if input.is_empty() {
            TimestampError::TooShort
        } else {
            TimestampError::Invalid
        });
    }
    let value = input[..length]
        .parse()
        .map_err(|_| TimestampError::OutOfRange)?;
    *input = &input[length..];
    Ok(value)
}

fn fixed_number(input: &mut &str, width: usize) -> Result<u32, TimestampError> {
    if input.len() < width {
        return Err(TimestampError::TooShort);
    }
    let prefix = input.get(..width).ok_or(TimestampError::Invalid)?;
    if !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TimestampError::Invalid);
    }
    let value = prefix.parse().map_err(|_| TimestampError::OutOfRange)?;
    *input = &input[width..];
    Ok(value)
}

fn sqlite_number(input: &mut &str) -> Result<u8, TimestampError> {
    *input = input.trim_start();
    Ok(number(input, 2)? as u8)
}

fn fraction(input: &mut &str) -> Result<u32, TimestampError> {
    let Some(rest) = input.strip_prefix('.') else {
        return Ok(0);
    };
    let length = rest.bytes().take_while(u8::is_ascii_digit).count();
    if length == 0 {
        return Err(if rest.is_empty() {
            TimestampError::TooShort
        } else {
            TimestampError::Invalid
        });
    }
    let kept = length.min(9);
    let value: u32 = rest[..kept]
        .parse()
        .map_err(|_| TimestampError::OutOfRange)?;
    *input = &rest[length..];
    Ok(value * 10_u32.pow((9 - kept) as u32))
}
