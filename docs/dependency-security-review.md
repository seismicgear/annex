# Dependency security review — updated 2026-10-23

## December 1 consolidated native repair

The active workspace uses maintained SQLite bindings (`rusqlite 0.41.1`,
`r2d2_sqlite 0.36`), Ed25519 3 with its matching system-RNG traits, and updated
cookie, URL, Rustix and ZIP dependencies. The complete lockfile also updates
optional QUIC dependencies to `quinn-proto 0.11.19` and `quinn-udp 0.5.16`.
Unsigned wire counters retain their existing representation; checked `SqlU64`
and `SqlUsize` adapters reject negative persisted counters and overflowing
SQLite INTEGER writes. Expiry arithmetic and registry indices are checked.

On existing KI engineering infrastructure, the exact generated workspace lock
SHA-256 `57dbb0275192d6cffb6e182432bac745a85f52eed04a7ee71a049731133ceecd`
passed the all-target workspace check excluding the platform desktop target,
650 Rust tests, and the four affected desktop JavaScript suites. Three existing
optional Rust tests remained ignored. The security gate passed all 28 source
and maintenance tests, five DTLS group regressions, three optimized security
regressions, four updater-archive regressions, and the real D-Bus single-instance
regression. Cargo-deny 0.18.6 passed advisories, bans, licenses and sources;
cargo-audit 0.22.2 found no vulnerable packages in all 784 locked dependencies.
Its five existing maintenance notices remain visible and separately scoped.
No advisory ignore or weaker assertion was added.

Retained execution receipts are `annex-quinn-sql-check-20261202`,
`annex-full-security-20261202`, `annex-security-system-libs-bash-20261202`, and
`annex-security-audit-owned-20261202`. The final audit request SHA-256 is
`4df0de1145b69bb26c9f2a408e3cbef8ea7d919445bfc62a0bedff0e9e6187a4`.
Passing phases were reused after correcting build-environment failures; their
original failed receipts are retained. These results do not claim a completed
Windows build, installation or publication.

For a fresh Linux engineering image, install `libglib2.0-dev`, `libdbus-1-dev`
and `dbus` before running `scripts/check-dependency-security.sh`. Run the script
with Bash and an executable private temporary directory. The pinned official
cargo-deny archive is digest-verified and extracted with `--no-same-owner`, so
verification works with dropped container capabilities. Keep the container
capability and no-new-privileges restrictions; adding `CAP_CHOWN` is unnecessary.

The release audit continues to deny unreviewed advisories, yanked packages,
unknown registries, unknown Git sources, and disallowed licenses. A successful
build alone is not security acceptance. This review distinguishes repaired
security defects from upstream maintenance notices; maintenance is not claimed
as a vulnerability fix.

## Release repair addendum — 2026-11-08

The managed Array release repair updates the active workspace and standalone
DTLS regression lockfiles. These changes address the following RustSec findings
without adding an advisory ignore or changing an existing maintenance disposition:

| Advisory | Repaired dependency or parent path |
| --- | --- |
| [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html) | ctutils 0.4.8 supplies the upstream constant-time mask and comparison repairs. |
| [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382.html) | rustls-webpki 0.103.16 rejects the distrusted certificate public keys. |
| [RUSTSEC-2026-0381](https://rustsec.org/advisories/RUSTSEC-2026-0381.html) | webpki-roots 1.0.10 removes the affected trust anchor. |
| [RUSTSEC-2026-0383](https://rustsec.org/advisories/RUSTSEC-2026-0383.html) | webpki-root-certs 1.0.10 repairs the additional root-certificate path reached through rustls-platform-verifier in the all-features graph. |
| [RUSTSEC-2026-0441](https://rustsec.org/advisories/RUSTSEC-2026-0441.html) | Hyper 1.9.0 removes its pin-utils dependency. The exact webrtc-util 0.9.0 source is retained with nix default features disabled and its required net feature enabled, removing the unused AIO path to pin-utils. |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) | DTLS uses p256/p384 0.14.0, elliptic-curve 0.14.3 and crypto-bigint 0.7.10. No affected crypto-bigint 0.5 arithmetic is copied or relabeled. |

The curve-parent migration also uses sec1 0.8.1 and the corresponding maintained
ECDH APIs. P-256, P-384 and X25519 remain supported, with the original wire
identifiers and uncompressed NIST public-key encoding. X25519 keeps its existing
rand_core 0.6 generator. P-256/P-384 use the new parents' fallible system-random
generation API; failure returns a DTLS error before a keypair is accepted.
Shared hybrid-array and typenum patch updates satisfy the new parents' bounds.

The existing mandatory `supported_group_regression` filter now also checks
mutual ECDH and independent agreement with ring for all three groups, expected
public/shared-secret lengths, invalid SEC1 points, and every private-key/group
mismatch. The existing ClientHello/GREASE and unsupported-group rejection tests
remain in that same gate. Source reconstruction records every adapted file and
the regression manifests/locks. Resolved-graph verification additionally requires
the Unix network features and rejects AIO or any remaining pin-utils package.

Both certificate-data packages have individual license exceptions limited to
exactly 1.0.10. Their unchanged CDLA-Permissive-2.0 text is bundled in
`THIRD_PARTY_NOTICES.md`. The original four maintenance dispositions below retain
their exact package, parent, feature and checksum scope and 2027-01-13 expiry.

The `Cargo.lock` files inside published vendor archives remain byte-for-byte
upstream inventory. They do not resolve the application or the standalone DTLS
regression harness; those use the two updated active lockfiles. Keeping archive
inventory intact preserves the existing source-custody proof.

Upstream repair references: [ctutils](https://github.com/RustCrypto/utils/pull/1569),
[webpki](https://github.com/rustls/webpki/pull/546),
[root certificates](https://github.com/rustls/webpki-roots/pull/133),
[Hyper](https://github.com/hyperium/hyper/pull/4023),
[nix feature definitions](https://docs.rs/crate/nix/0.26.4/features),
[crypto-bigint](https://github.com/RustCrypto/crypto-bigint/pull/1365).

Verification on November 8: locked all-features Cargo metadata resolves 785
packages; exact-source/resolved-path and all four maintenance-disposition checks
pass. Cargo-deny 0.18.6 reports `advisories ok, bans ok, licenses ok, sources ok`
against the official RustSec database at
`309392b18f6b17022f82c701f300433126901068`. The database was freshly fetched with
the Git CLI after the embedded transport failed, then the unchanged repository
policy was checked against that cache. The database contains no separate
webrtc-util advisory hidden by its path dependency.

All five mandatory DTLS supported-group tests pass, including the three new
cryptographic behavior tests. All 49 focused Node tests pass across source
custody, maintenance policy, managed release and desktop staging. Formatting
checks pass for the touched Rust files. An independent nix-only compile check
also passes; live interface enumeration is unavailable in this environment
because both the unchanged system `getifaddrs` call and its Rust wrapper return
EPERM.

These dependency checks do not establish signed, installed native-app acceptance.

## October 23 lockfile audit

Release preflight `39958646388` correctly rejected `ctutils 0.4.3` after
[RUSTSEC-2026-0385](https://github.com/RustSec/advisory-db/blob/main/crates/ctutils/RUSTSEC-2026-0385.md)
was disclosed. The production SHA-2/HMAC/HKDF graph uses this package. The
lockfile selected the compatible upstream `0.4.4` fix (subsequently updated to
`0.4.8` in the November 8 addendum above); no advisory exception or other
dependency update was introduced. Earlier 0.1.3 candidates are superseded and
require rebuilding and exact-package native qualification. A prior clean audit
does not qualify them against the newly disclosed advisory.

## October 20 lockfile audit

The late October 20 gate in run `39485170900` discovered newly published
[RUSTSEC-2026-0381](https://github.com/RustSec/advisory-db/blob/main/crates/webpki-roots/RUSTSEC-2026-0381.md)
and [RUSTSEC-2026-0382](https://github.com/RustSec/advisory-db/blob/main/crates/rustls-webpki/RUSTSEC-2026-0382.md).
The complete-lockfile audit also found
[RUSTSEC-2026-0383](https://github.com/RustSec/advisory-db/blob/main/crates/webpki-root-certs/RUSTSEC-2026-0383.md).
All concern trust paths involving distrusted emSign intermediate public keys.
The production graph now selects `rustls-webpki 0.103.16`, `webpki-roots 1.0.10`
and `webpki-root-certs 1.0.10`; the standalone DTLS regression lockfile also uses
the fixed verifier. A fresh complete-lockfile audit reports zero vulnerabilities.
No advisory ignore was added. Draft `418685781` from `87550094` is superseded:
its native functional receipts do not make the vulnerable bytes distributable.
Replacement packages require their own native verification.

A fresh full-lockfile audit found `quinn-proto 0.11.13` retained behind optional
HTTP/QUIC features even though the resolved-feature release gate passed.
The lockfile now selects compatible `0.11.18`, covering RUSTSEC-2026-0037,
RUSTSEC-2026-0185, RUSTSEC-2026-0338, RUSTSEC-2026-0339,
RUSTSEC-2026-0340 and RUSTSEC-2026-0342. The refreshed audit reports zero
vulnerabilities. The four existing maintenance notices below remain separately
reviewed; no new ignore was added.

The shared blocking security gate now runs pinned `cargo-audit 0.22.2` against
the complete `Cargo.lock` after the existing cargo-deny, provenance, maintenance
and behavioral backport checks. Optional and other-target dependencies are
therefore checked even when absent from the current enabled feature graph.

## JavaScript advisory exposure — October 20

October 23 refresh: the development-only Vitest family is pinned by the lockfile
to upstream `4.1.12`, fixing
[GHSA-qxg6-89mg-rqv8](https://github.com/vitest-dev/vitest/security/advisories/GHSA-qxg6-89mg-rqv8)
and [GHSA-xp26-3454-mjgp](https://github.com/vitest-dev/vitest/security/advisories/GHSA-xp26-3454-mjgp).
The full client audit now reports 20 low-severity package entries and zero
moderate, high or critical entries. The production-only client and ZK audits
remain the separately reviewed 15 low-severity entries below. This tooling
patch changes no application imports or UI.

Both current npm lockfiles report 15 low-severity affected package entries and
zero moderate, high or critical entries. These are one advisory propagated
through `circomlibjs 0.1.7 → ethers 5 → elliptic 6.6.1`, not 15 independent
cryptographic defects. [GHSA-848j-6mx2-7j84](https://github.com/advisories/GHSA-848j-6mx2-7j84)
concerns ECDSA signing and lists no patched version. npm's proposed
`circomlibjs 0.0.8` downgrade is not an accepted proof-system repair.

The October 20 production Vite build's rendered-module inventory contained no
`elliptic`, ethers `signing-key`, `transactions`, `hdnode` or `wallet` code.
Some ethers byte/encoding utilities remain. Annex uses circomlibjs's Poseidon
implementation for identity commitments; its application signatures use the
existing Ed25519/WebCrypto implementations, not elliptic ECDSA. Real proof
round-trips and browser identity/encryption journeys remain required.

The low advisory is retained in the installed Node dependency graph. This
exposure assessment does not mean npm audit is clean and must be repeated if
crypto imports, bundling or dependencies change. Review expires 2027-01-13.
The existing blocking production npm audit remains enabled without advisory
ignores.

## Concrete defects

Compatible lockfile updates repair the reported anyhow, crossbeam-epoch,
event-listener, h2, quick-xml, rand 0.8/0.9, rustls and rustls-webpki defects.
Spin 0.9.9 replaces the yanked 0.9.8. Tauri 2.12.4 and its official plugin family
remove the older rand 0.7 / kuchikiki chain and the unmaintained UNIC crates.
The JavaScript API is aligned to 2.12.4; the official pinned CLI remains 2.11.2,
whose source checks Rust/API and Rust/plugin-JavaScript major/minor agreement,
not equality between the CLI and framework version.

The GTK3-compatible GLib 0.18.5 mutability fix and the Ark 0.5.1 tracing adapter
are retained as exact upstream-source backports. See `../vendor/README.md`.
Versions are not relabeled. Source and resolved dependency provenance plus
optimized behavioral regression tests run before the audit in CI and release
preflight. Cargo-deny does not match registry advisories to path packages, so no
GLib advisory ignore is added. The separate exact-source and resolved-path gate is
mandatory: the unpatched registry source must never be accepted.

## Maintenance findings requiring individual disposition

These are upstream maintenance-status notices. None of the four retained advisories
identifies an exploitable code defect. Any disposition is limited to the exact
package version, direct parent versions, enabled features, and review period;
new advisories remain blocking. Review expires 2027-01-13.

| Advisory and package | Exact direct parents | Exposure and replacement assessment |
| --- | --- | --- |
| [RUSTSEC-2024-0388](https://rustsec.org/advisories/RUSTSEC-2024-0388.html), derivative 2.2.0 | ark-crypto-primitives 0.5.0 | Procedural derive macro executed at compilation; not a runtime parser. Enabled feature is `use_core`. Latest ark-crypto-primitives 0.6.0 also depends on derivative ^2. A maintained derive replacement requires upstream-equivalent generated trait implementations and proof-system regression tests. |
| [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html), paste 1.0.15 | ark-ff 0.5.0; tokenizers 0.23.2 | Procedural token-concatenation macro executed at compilation; no enabled features. Tokenizers 0.23.2 is the current stable release and retains paste. `pastey` is a maintained candidate, requiring parent manifest changes and macro expansion compatibility tests. An Ark family change also affects proof interoperability and cannot be presented as a trivial package substitution. |
| [RUSTSEC-2024-0370](https://rustsec.org/advisories/RUSTSEC-2024-0370.html), proc-macro-error 1.0.4 | glib-macros 0.18.5; gtk3-macros 0.18.2 | Build-time diagnostics used by the GTK procedural macros. Features: default, syn, syn-error. GTK3-compatible published parents still retain it. Upstream removal commits are [GLib c74a40a](https://github.com/gtk-rs/gtk-rs-core/commit/c74a40a16b23a1b9c8e67842d32d02bc187f551d) and [GTK 4578225](https://github.com/gtk-rs/gtk3-rs/commit/45782251fa35ecf8bfe759ffceb3db32659a0c97); applying these requires separate macro diagnostic and generated-code regression work. |

The remaining fxhash notice is removed through scraper 0.27.0 / selectors
0.38.0. The Annex link-preview parser uses public APIs preserved by this update;
its existing parser and handler tests remain required.

## Certificate-root data license

webpki-roots 1.0.10 and webpki-root-certs 1.0.10 contain certificate-root data under
[CDLA-Permissive-2.0](https://spdx.org/licenses/CDLA-Permissive-2.0.html).
Section 2.1 permits sharing with the agreement text. The exact crate LICENSE
text is included in `../THIRD_PARTY_NOTICES.md`, which desktop bundles and the
server container ship. Both updated crates' LICENSE bytes match the previously
bundled text (SHA-256
`e271993808fec50ab29350b39539cdec611a9103f827e0aa26d61da70e2d33f8`).
The license exceptions are limited to these exact 1.0.10 data packages.
The v0.1.0 binaries retain their original bundled license. The public-readiness pass adopts Annex Community License 2.0 on main with an additional KI-owned-code grant for v0.1.0; see [licensing](licensing.md).

## Post-release WebRTC proposal (October 15, 2026)

The proposed webrtc 0.17.2 migration failed the existing real-SRTP publication
rejoin test in CI. It is deferred; see [dependency decisions](dependency-upgrades.md).
Both the published tag and this integration retain webrtc 0.11 and its reviewed
webrtc-dtls 0.10.0 / bincode 1.3.3 graph. All four maintenance dispositions keep
the exact reviewed versions, checksums, features, parents, and expiry. No
additional advisory exception is introduced and no acceptance test is weakened.
