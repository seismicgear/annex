//! Expectations captured from the actual pre-repair timestamp implementation.
//! The fixture retains its baseline source, lock, output, and execution receipt identities.

use annex_types::clock::{checked_hours_seconds, Timestamp};
use serde_json::Value;

fn observations() -> Vec<Value> {
    serde_json::from_str::<Value>(include_str!("../testdata/clock-chrono-0.4.45.json")).unwrap()
        ["observations"]
        .as_array()
        .unwrap()
        .clone()
}

fn check_parsed(
    actual: Result<Timestamp, annex_types::clock::TimestampError>,
    expected: &Value,
    input: &str,
) {
    if expected["ok"] == false {
        let error = actual.expect_err(input);
        assert_eq!(
            error.to_string(),
            expected["error"].as_str().unwrap(),
            "{input:?}"
        );
        return;
    }
    let actual = actual.expect(input);
    assert_eq!(
        actual.timestamp(),
        expected["seconds"].as_i64().unwrap(),
        "{input:?}"
    );
    assert_eq!(
        u64::from(actual.timestamp_subsec_nanos()),
        expected["nanos"].as_u64().unwrap(),
        "{input:?}"
    );
    assert_eq!(
        actual.to_rfc3339_z(),
        expected["autoZ"].as_str().unwrap(),
        "{input:?}"
    );
    if let Some(value) = expected["default"].as_str() {
        assert_eq!(actual.to_rfc3339(), value, "{input:?}");
    }
    if let Some(value) = expected["sqlite"].as_str() {
        assert_eq!(actual.to_sqlite(), value, "{input:?}");
    }
}

#[test]
fn federation_parser_and_signed_bytes_match_recorded_baseline() {
    let cases: Vec<_> = observations()
        .into_iter()
        .filter(|v| v["kind"] == "rfc3339")
        .collect();
    assert_eq!(
        cases.len(),
        24,
        "do not silently lose baseline observations"
    );
    for case in cases {
        let input = case["input"].as_str().unwrap();
        check_parsed(Timestamp::parse_rfc3339(input), &case["chrono"], input);
    }
}

#[test]
fn separate_sqlite_gate_and_outbound_formats_match_recorded_baseline() {
    let cases: Vec<_> = observations()
        .into_iter()
        .filter(|v| v["kind"] == "sqlite")
        .collect();
    assert_eq!(
        cases.len(),
        11,
        "do not silently lose baseline observations"
    );
    for case in cases {
        let input = case["input"].as_str().unwrap();
        check_parsed(Timestamp::parse_sqlite(input), &case["chronoStrict"], input);
        check_parsed(
            Timestamp::parse_sqlite_fractional(input),
            &case["chronoFractional"],
            input,
        );
    }
}

#[test]
fn freshness_uses_whole_seconds_truncated_toward_zero() {
    let now = Timestamp::parse_rfc3339("2026-05-12T12:34:56.100Z").unwrap();
    let cases: Vec<_> = observations()
        .into_iter()
        .filter(|v| v["kind"] == "whole_seconds")
        .collect();
    assert_eq!(cases.len(), 4, "do not silently lose baseline observations");
    for case in cases {
        let parsed = Timestamp::parse_rfc3339(case["input"].as_str().unwrap()).unwrap();
        assert_eq!(
            now.whole_seconds_since(parsed),
            case["chrono"].as_i64().unwrap()
        );
    }
}

#[test]
fn authority_milliseconds_and_edit_seconds_keep_their_distinct_spellings() {
    for (input, millis, seconds) in [
        (
            "2026-05-12T12:34:56Z",
            "2026-05-12T12:34:56.000Z",
            "2026-05-12T12:34:56Z",
        ),
        (
            "2026-05-12T12:34:56.123999Z",
            "2026-05-12T12:34:56.123Z",
            "2026-05-12T12:34:56Z",
        ),
        (
            "2016-12-31T23:59:60.999999999Z",
            "2016-12-31T23:59:60.999Z",
            "2016-12-31T23:59:60Z",
        ),
    ] {
        let date = Timestamp::parse_rfc3339(input).unwrap();
        assert_eq!(date.to_rfc3339_millis(), millis);
        assert_eq!(date.to_rfc3339_seconds(), seconds);
    }
}

#[test]
fn negative_epoch_milliseconds_floor_the_signed_timestamp() {
    let date = Timestamp::parse_rfc3339("1969-12-31T23:59:59.999999999Z").unwrap();
    assert_eq!(date.timestamp(), -1);
    assert_eq!(date.timestamp_millis(), -1);
    let date = Timestamp::parse_rfc3339("1969-12-31T23:59:59.000000001Z").unwrap();
    assert_eq!(date.timestamp_millis(), -1000);
}

#[test]
fn calendar_and_duration_bounds_do_not_widen_invite_inputs() {
    for input in [
        "+262143-01-01 00:00:00",
        "-262144-12-31 23:59:59",
        "2026-02-29 00:00:00",
        "2026-01-01 24:00:00",
    ] {
        assert!(Timestamp::parse_sqlite(input).is_err(), "{input:?}");
    }
    let max = Timestamp::parse_sqlite("+262142-12-31 23:59:59").unwrap();
    assert!(max.checked_add_seconds(1).is_none());
    let min = Timestamp::parse_sqlite("-262143-01-01 00:00:00").unwrap();
    assert!(min.checked_add_seconds(-1).is_none());
    assert_eq!(checked_hours_seconds(1), Some(3600));
    assert_eq!(checked_hours_seconds(-1), Some(-3600));
    assert!(checked_hours_seconds(i64::MAX).is_none());
    assert!(checked_hours_seconds(i64::MIN).is_none());
    let last_invite_year = Timestamp::parse_sqlite("9999-12-31 23:59:59").unwrap();
    assert_eq!(
        last_invite_year.checked_add_seconds(1).unwrap().year(),
        10000
    );
    // The create-invite handler retains its separate explicit 0..=9999 year gate.
}

#[test]
fn ordinary_offsets_normalize_without_losing_fraction_or_leap_marker() {
    let utc = Timestamp::parse_rfc3339("2016-12-31T23:59:60.125Z").unwrap();
    assert_eq!(
        Timestamp::parse_rfc3339("2017-01-01T01:59:60.125+02:00").unwrap(),
        utc
    );
    assert_eq!(
        Timestamp::parse_rfc3339("2016-12-31T18:59:60.125−05:00").unwrap(),
        utc
    );
    assert_eq!(utc.to_rfc3339_z(), "2016-12-31T23:59:60.125Z");
}

#[test]
fn malformed_timestamps_keep_recorded_and_primary_source_error_ordering() {
    let failed: Value =
        serde_json::from_str(include_str!("../testdata/clock-differential-53aab.json")).unwrap();
    let cases = failed["diagnosticDifferences"].as_array().unwrap();
    assert_eq!(
        cases.len(),
        4,
        "retain every failed differential observation"
    );
    for case in cases {
        let input = case["input"].as_str().unwrap();
        check_parsed(Timestamp::parse_rfc3339(input), &case["baseline"], input);
    }
    // Chrono 0.4.45 validates RFC date, local time, trailing input, then offset range.
    for (input, error) in [
        ("2000-02-29T23:59:00.Z", "input contains invalid characters"),
        ("2026-05-12T24:00:00x", "input is out of range"),
        ("2026-05-12T00:00:00+24:00x", "trailing input"),
        ("2026-05-12T00:00:00+24:00", "input is out of range"),
        ("2026-05-12T00:00:00+00:60x", "input is out of range"),
    ] {
        assert_eq!(
            Timestamp::parse_rfc3339(input).unwrap_err().to_string(),
            error,
            "{input:?}"
        );
    }
    // SQLite numeric setters validate individual fields before consuming the next token.
    for (input, error) in [
        ("2026-13x", "input is out of range"),
        ("2026-01-32x", "input is out of range"),
        ("2026-01-01 24x", "input is out of range"),
        ("2026-01-01 00:60x", "input is out of range"),
        ("2026-01-01 00:00:61x", "input is out of range"),
        ("2026-02-29 00:00:00x", "trailing input"),
        ("-2147483648x", "input contains invalid characters"),
    ] {
        assert_eq!(
            Timestamp::parse_sqlite(input).unwrap_err().to_string(),
            error,
            "{input:?}"
        );
        assert_eq!(
            Timestamp::parse_sqlite_fractional(input)
                .unwrap_err()
                .to_string(),
            error,
            "{input:?}"
        );
    }
}
