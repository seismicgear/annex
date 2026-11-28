# Timestamp compatibility prerequisite — November 28, 2026

Status: source candidate; not yet compiled or runtime-qualified.

The dependency-security gate at main `c89600d6ea80ecf45bcb6af448299a2be75a552a`
reports [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
for Chrono 0.4.45. The advisory concerns maintenance status; this record does not
assert an exploitable Chrono vulnerability or malicious introduction. This is a
linked prerequisite of the dependency repair blocking PR351. Its process-ownership
changes remain on their existing branch and are not included here.

## Preserved behavior

A direct substitution with the existing maintained `time` dependency changed
signed RFC3339 fraction widths and the UTC suffix, collapsed leap seconds, and
rejected SQLite forms previously accepted by the application. An actual isolated
Rust 1.96.0 comparison produced 39 retained observations: 24 RFC3339 inputs, 11
SQLite inputs tested with both parser modes, and four whole-second durations.
The committed fixture records the original observations and their exact source,
lockfile, stdout SHA256, and host operation identity. These measurements establish
the compatibility requirement; they do not qualify this candidate.

The shared `annex_types::clock::Timestamp` boundary uses `time` for calendar
validation and arithmetic while preserving the existing spellings and decisions:

- Default UTC RFC3339 keeps `+00:00`; normalized message timestamps keep `Z`.
- Automatic fraction precision remains zero, three, six, or nine digits. Authority
  event headers keep fixed milliseconds; edit/redaction envelopes keep seconds.
- The previous leap-second representation and whole-second duration truncation
  remain explicit. Valid offsets normalize to UTC without rounding fractions.
- Whole-second SQLite expiry/edit parsing stays separate from the fractional
  parser used for outbound creation timestamps. Both retain their existing
  accepted whitespace and numeric-width behavior, with no trailing input ignored.
- The calendar range remains -262143 through 262142. The maintained library's
  `large-dates` feature allows the adapter to retain that range. Invite creation
  still applies its stricter explicit year 0 through 9999 and positive-duration
  controls; malformed stored expirations still fail closed.

Callers retain their existing timing windows, signatures, authorization checks,
storage formats, model/provider choices, and error branches. Existing integration
assertions and expected signed inputs are unchanged; construction helpers now use
the shared timestamp type.

The DTLS regression manifest's Chrono development dependency was unused: all 16
references in its exact vendored `conn_test.rs` are inside disabled block comments.
The full private wire-test source remains selected. No test or gate is removed.

## Qualification still required

Regenerate the root and DTLS-harness lockfiles through Cargo, run the recorded
compatibility controls and broader differential boundary cases, run the affected
native/channel/federation/invite integration checks with their existing proof
artifacts, and run the unchanged dependency-security gate. Review the complete
candidate diff independently. Incorporate the separately verified five dependency
updates, refresh exact remote heads, then integrate and deliver through the normal
project workflow. This source checkpoint has not completed those steps and does
not establish a clean dependency gate, merged repair, release, or consumer result.

Primary implementation references used to preserve compatibility:
[Chrono 0.4.45 parser](https://github.com/chronotope/chrono/blob/v0.4.45/src/format/parse.rs),
[numeric/offset scanning](https://github.com/chronotope/chrono/blob/v0.4.45/src/format/scan.rs),
[calendar bounds](https://github.com/chronotope/chrono/blob/v0.4.45/src/naive/date/mod.rs),
and [leap-second arithmetic](https://github.com/chronotope/chrono/blob/v0.4.45/src/naive/time/mod.rs).
