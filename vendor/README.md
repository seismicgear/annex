# Reviewed dependency backports

## webrtc-dtls 0.10.0

Server negotiation selects the first implemented curve in the client's ordered
supported-groups extension, skipping unknown groups (including GREASE).
Previously it selected the first entry regardless of support, causing current
Windows WebView2 calls to fail after ICE connected with "invalid named curve".
An empty or unknown-only group list still fails with a fatal security alert.
Cipher selection, certificate verification and fingerprint validation are unchanged.
One upstream test line also has trailing whitespace removed; this nonsemantic
change is recorded in the same exact-source manifest.

The pinned archive retains its original version and license. The two regression
tests decode complete ClientHello wire records containing GREASE and unknown
groups, then exercise the server flight through real key generation for X25519,
P-256 and P-384, plus rejection when no supported group exists.

Upstream issue: https://github.com/webrtc-rs/webrtc/issues/417

The November 8, 2026 dependency repair moves only the P-256/P-384 parents to
0.14.0, explicitly enables P-384 ECDH, and aligns sec1 to 0.8. The adapter uses
the current `Generate` and `Sec1Point` APIs. It supports all three original named groups. The active application and DTLS
harness locks resolve elliptic-curve 0.14.3 and crypto-bigint 0.7.10, removing
RUSTSEC-2026-0387 without a local arithmetic backport. Additional tests in the
existing mandatory supported-group filter cover mutual ECDH, independent ring
agreement, invalid SEC1 encodings and private-key/group mismatches.

The original published `Cargo.toml.orig` and `Cargo.lock` remain source-custody
inventory. Cargo uses the explicitly patched normalized manifest and the active
workspace or standalone regression lockfile.

The December 1, 2026 repair upgrades X25519 to 3.0.0, allowing the repaired
curve25519-dalek 5.1 arithmetic (RUSTSEC-2026-0620). Its existing operating-system
RNG fills the 32-byte seed through a fallible API before StaticSecret construction.
No local arithmetic fork or advisory exception is used. The mandatory source and
resolved-graph gate rejects older X25519/curve copies; the independent ring and
wire-negotiation tests remain mandatory.

## webrtc-util 0.9.0

The normalized Unix manifest keeps nix 0.26 `net` enabled and disables
default features. Its unchanged Unix
interface code uses `getifaddrs`, `AddressFamily`, `SockaddrLike` and
`SockaddrStorage`; nix's `net` feature includes `socket` and `memoffset` for those
APIs. The unused default `aio` feature was the path to the unmaintained pin-utils
crate. Windows dependencies remain unchanged.

The full archive and every original source file are pinned by the existing
reconstruction gate. Both active Cargo workspaces patch webrtc-util to this exact
source. Full resolved-graph verification requires the Unix network features and
rejects AIO and pin-utils. The upstream `Cargo.toml.orig` remains unchanged.

API reference: https://docs.rs/crate/nix/0.26.4/features

The Windows adapter decoder also preserves the network-order octets in
`IN6_ADDR.u.Byte`. Its old native-endian `u.Word` conversion reversed each IPv6
segment on Windows: actual installed-app logs showed `::100` instead of `::1`
and `80fe::` instead of `fe80::`, causing invalid-address UDP bind failures.
This is corrected at the address decoder; IPv6 and diagnostic logging stay enabled.

Windows ABI reference:
https://learn.microsoft.com/en-us/windows/win32/api/in6addr/ns-in6addr-in6_addr

After the native Windows build, run
`node scripts/verify-windows-ipv6-adapters.mjs release` (or `debug` for CI).
The harness compiles the actual vendored Windows adapter module against the
Cargo-locked winapi and bitflags libraries, then exercises loopback, link-local,
global and IPv4-mapped addresses and preserves the interface scope ID. Its
receipt binds source, harness and linked-library hashes. Source reconstruction
alone does not establish that this native test or installed-app operation passed.

Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0441.html

These crates retain their published versions and licenses. The original
crates.io archives are preserved in `upstream/`; their SHA-256 values match the
original Cargo registry checksums. This is a compatibility backport, not a
claim that upstream published a newer version.

`scripts/dependency-backports.json` records each archive URL/hash, every changed
file, and exact before/after replacements. `scripts/verify-dependency-backports.mjs`
reconstructs the intended source from those archives and rejects any missing,
extra, or changed vendored file. It also verifies the regression harness bytes.

Cargo-deny does not match registry advisories to path-sourced crates. No GLib
advisory ignore is configured: the independent patch verification is mandatory.
CI passes full locked Cargo metadata to the gate, proving that Cargo resolves these exact local
crates, refuses registry substitution or an additional vulnerable GLib version,
and verifies Ark resolves a repaired tracing subscriber. A broad advisory
ignore, renamed crate, or manufactured version number is not used.

## GLib 0.18.5

The only source change is the official two-line fix for RUSTSEC-2024-0429:
`VariantStrIter::impl_get` uses a mutable C out-pointer and passes `&mut p`.
The optimized regression exercises `next`, `next_back`, `nth`, `nth_back`,
`last`, empty arrays, Unicode, and mixed forward/backward iteration.

Upstream fix: https://github.com/gtk-rs/gtk-rs-core/commit/05dff0ee696f9bcd8617cd48c4b812d046d440cb

Advisory: https://rustsec.org/advisories/RUSTSEC-2024-0429.html

## ark-relations 0.5.1

The normalized Cargo manifest requires tracing-subscriber 0.3.23 with its
registry feature, retaining disabled default features. The no-op Layer callback
is renamed from `new_span` to the current API's `on_new_span`. No constraint,
field, proof, serialization, or arithmetic implementation is changed. The
original `Cargo.toml.orig` remains the untouched published source metadata;
Cargo builds from the normalized, explicitly patched `Cargo.toml`.

This is a narrow compatibility adaptation using the API also adopted upstream,
not the full upstream R1CS-to-GR1CS redesign. Regressions verify nested constraint
span capture, source locations, rendered traces, and constraint filtering with
the current subscriber.

Upstream API reference: https://github.com/arkworks-rs/snark/blob/d4c771c2a0f04954c2ff9f05916221dc5844266a/relations/src/gr1cs/trace.rs

Advisory: https://rustsec.org/advisories/RUSTSEC-2025-0055.html

## tauri-plugin-single-instance 2.5.4

The normalized Linux manifest uses exact zbus 6.0.0. zbus integrated the
previously separate name and wire-format crates; those retired crates must no
longer appear anywhere in the locked application dependency graph. The plugin's
Linux adapter uses zbus's supported `block_on` entry point around its current
asynchronous connection API. Ownership, argument forwarding, cleanup, and all
other platforms are unchanged. Source verification checks every replacement
against the original crates.io archive; Cargo
resolution verification also rejects an older bus or a retired wire/name crate.

Upstream announcement: https://github.com/z-galaxy/zbus/issues/2043

The optimized regression opens a real isolated session bus. It verifies that
an owner continues receiving invite arguments after setup returns, another
connection cannot replace it, and cleanup permits a new owner to acquire the
name. This component check does not substitute for installed-app acceptance.
The Linux build also runs the plugin's upstream primary/secondary process
regression against a real bus: unavailable bus, malformed name, rejected
delivery, successful forwarding, and cleanup. Its test uses the current zbus
builder API; every assertion is retained.

## Verification

The updater 2.14.0 archive is also preserved byte for byte. Its Windows ZIP dependency is exact 9.0.5, with explicit local/central header
consistency validation before any installer bytes are extracted. This addresses
RUSTSEC-2026-0548, whose upstream check is opt-in. Signature verification,
installation and rollback behavior are retained. Cargo
metadata must resolve only that reviewed reader, and the preflight exercises
its actual validation/extraction API with installer bytes, path traversal, and
inconsistent local filename/CRC fixtures.
This is a dependency compatibility patch, not a claimed upstream updater release.
No yanked-package exception or audit bypass is configured.

```sh
node scripts/verify-dependency-backports.mjs --source-only
node --test scripts/tests/dependency-backports.test.mjs
cargo metadata --locked --all-features --format-version 1 > dependency-metadata.json
node scripts/verify-dependency-backports.mjs --metadata dependency-metadata.json
cargo test --locked --release --manifest-path scripts/security-regressions/Cargo.toml
dbus-run-session -- cargo test --locked --release --manifest-path scripts/single-instance-regressions/Cargo.toml
```

The last command runs real GLib and Ark code on Linux with the GLib development
libraries installed. Source verification alone does not claim those optimized
runtime regressions passed. The dependency audit follows both gates in CI.
