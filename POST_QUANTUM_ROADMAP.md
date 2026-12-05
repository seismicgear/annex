# Post-quantum migration roadmap: annex

**Review date:** December 4, 2026 (America/Denver).  
**Repository:** seismicgear/annex.  
**Target branch:** `release/consolidated` (already exists).  
**Reviewed source:** [`0038aed90f3dc7f8f26daede65075694b04bc136`](https://github.com/seismicgear/annex/commit/0038aed90f3dc7f8f26daede65075694b04bc136).  
**Execution revision:** December 5, 2026. Implement the changes below, build them, fix failures and verify the required workflows.

## Execution

Implement this repository through compilation, tests and its authorized runtime workflow before advancing to unrelated work. Inspect the files needed for the current change and follow immediate dependencies as they are reached. Enter another repository only to implement a dependency this change needs, then return.

Reproduce failures, repair their cause and rerun the failing operation using existing authorized resources. Keep compiler errors, native bindings, toolchain setup and provider integration in the active task until they work. A checkpoint or dependency label never substitutes for the repair.

Use the specified cryptographic profile. Resolve implementation questions in source or a focused experiment, then continue the code. Preserve the required security, recovery and performance tests. Publish through existing branch policy and preserve custody, tenant isolation, owner Stop and spending controls. Report the changed commit, actual check result and next executable action concisely.


## Objective and architecture boundaries

Migrate Annex's authenticated host tunnel, device certificates, channel-key envelopes, membership/epoch manifests, attachments and desktop updates. Track text/files and live audio/video as separate protection boundaries; a post-quantum signaling connection does not establish post-quantum media confidentiality.

Preserve content blindness where it exists, owner/device custody, pseudonymity, permissioned history and atomic membership updates. Do not replace membership proofs with plaintext identifiers or weaken user-visible feature semantics to claim a completed migration.

This review follows the root [AGENTS.md](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/AGENTS.md) for a new root document. Existing files and functions are named only where observed at the pinned revision. New wire versions, suites, tests and artifacts below are proposed work, not claims that those components already exist. Use these paths to start implementation; inspect current callers and dependencies when a change reaches them. Preserve the feature → release → main lifecycle, current production-only deployment controls and owner custody. This document changes no hosting, budgets, paid services, previews, credentials, runtime permits, legal policy, AGENTS/CLAUDE instructions or Windows/Azure signing configuration.

## Observed source and remaining gaps

| Inspected existing path | Finding and migration consequence |
| --- | --- |
| [client/src/lib/host-tunnel-crypto.ts](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/client/src/lib/host-tunnel-crypto.ts) | clientHello uses X25519, Ed25519 authenticates the transcript, and directional keys use HKDF-SHA256 with ChaCha20-Poly1305 packets. This is currently a classical authenticated tunnel. |
| [client/src/lib/device-certificate.ts](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/client/src/lib/device-certificate.ts) | Device certificates bind X25519/Ed25519 device keys to Groth16 bn128 membership evidence and pinned verifier context. |
| [client/src/lib/e2e-v2.ts](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/client/src/lib/e2e-v2.ts) | The e2e2 message protocol wraps channel keys using X25519 and binds epochs/messages/attachments. A protected outer connection leaves this recipient envelope classical. |
| [client/src/lib/e2e-manifest.ts](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/client/src/lib/e2e-manifest.ts) | Signed membership events and wrap authorization implement sequence, previous-hash and authority binding with Ed25519. Preserve their atomic lineage and admission rules. |
| [docs/ENCRYPTION.md](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/docs/ENCRYPTION.md) | Defines the current encryption boundaries and limitations; use it to keep media/server-visible processing distinct from endpoint-encrypted content. |
| [crates/annex-desktop/src/updates.rs](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/crates/annex-desktop/src/updates.rs) | Native updater maps Minisign/signature failures and owns update state; retain this existing check and add mandatory PQ verification before installation. |
| [Cargo.lock](https://github.com/seismicgear/annex/blob/0038aed90f3dc7f8f26daede65075694b04bc136/Cargo.lock) | Locks Groth16/BN254 0.5.0, rustls 0.23.46, reqwest 0.12.28 and 0.13.2, and classical signing/key-agreement crates. Two reqwest versions require separate feature tracing. |

## Repository-specific implementation sequence

### 1. Implement the host tunnel and its certificate verifier

Start in host-tunnel-crypto.ts and device-certificate.ts, then update their Rust peers and immediate callers together. Preserve pseudonymous identity, recipient admission, revocation and channel authority. Extend verification through account/device enrollment, certificate issuance, host pairing, channel join, epoch transition, text, attachments, history access and desktop update as those paths change. Read the affected verifier's proof contract before changing its wire format. Verify actual plaintext endpoints for voice/video and speech processing while implementing their separate media protection.

### 2. Version the host tunnel and device certificate together

Introduce a reviewed authenticated hybrid key-establishment protocol with a transcript binding both classical and PQ components, roles, server identity, device identity, nonce, suite and epoch. Preserve directional encryption keys, sequence checking, padding limits and transcript authentication. Require existing Ed25519 plus ML-DSA, with 87 preferred for high-value device/host authority after qualification. Implement the required FORGE membership-proof dependency using the original relation and verify its PQ soundness separately from the dual signatures. Return to the Annex certificate integration and complete its enforcement. Reject altered suite advertisements, reflected client/server roles, replayed handshakes and mismatched certificate keys.

### 3. Migrate channel epochs, key wraps and attachments atomically

Design a successor to e2e-v2.ts's envelope with authenticated hybrid recipient key establishment and an explicit cipher/suite version. Bind channel, authority, membership head, epoch, recipient device, key identifier and attachment identity to key wrapping and AEAD. Extend e2e-manifest.ts with mandatory classical-and-PQ signatures before admitting new epoch material. Stage capabilities, publish one atomic membership/recipient state, distribute wraps only to admitted devices and then start new writes. Never offer an independent classical wrap for the same new channel key. Test concurrent member removal/addition, device replacement, dropped epoch events, malicious history offers, swapped valid wraps, attachment substitution and restore from a stale manifest.

### 4. Qualify compromise resistance and media independently

State exactly which static recipient keys and retained backups permit historical decryption. Fresh sender ephemeral keys alone do not provide forward secrecy against later compromise of a static recipient secret. Evaluate a reviewed continuous PQ ratchet if forward-secrecy/post-compromise goals require it, preserving group membership semantics; do not improvise a ratchet by rotating a label. For voice/video, implement the required protection at the actual DTLS/SRTP, SFU and speech-service boundaries while preserving their specified visibility. Where endpoint media protection is required, qualify a compatible SFrame/encoded-frame construction and separately authenticated PQ group key distribution. Test browser/native support and the intended effects on recording/moderation/speech features without silently removing them. Resolve unsupported paths in the affected protocol and client implementation, then rerun their real peer tests.

### 5. Enforce native update provenance and real mixed-client behavior

Retain Tauri/Minisign and current Array-managed installation checks. Add mandatory ML-DSA-87 provenance over exact installer/native-helper digests and platform/version/stream policy before update bytes execute. Provision new roots through existing authenticated custody and qualify offline SLH-DSA root checkpoints. Exercise actual browser/native peers, direct and relayed host paths, real membership changes, text/attachments and each supported media path. Old clients must receive a precise upgrade requirement at the new floor; they must not silently fall back or gain unauthorized history. Test cancellation and interrupted installation without weakening provenance.

## Cross-repository order and live acceptance

Coordinate FORGE's original membership relation and new device certificates first, then host and channel verifier compatibility, then dual-signed manifests and new wraps. Store/Array release trust must understand the new updater provenance before enforcement. Browser native crypto availability cannot be assumed from server Node support; qualify the exact existing compatible maintained implementation and browser matrix.

Require actual two-peer acceptance evidence for text, attachments, epoch transition, revoked-device refusal, authorized recovery and native update. Capture transport group separately from envelope suite and device/proof authentication. For each media path record the real key establishment and plaintext endpoints. Complete proof, media and required ratchet implementations and repair their measured end-to-end tests before advancing to unrelated work.

### Verification and publication discipline

Document checks validate names and pinned evidence. Implementation requires cross-language protocol vectors, malformed-certificate tests, membership/epoch races, real attachment round trips, native updater tests and the existing actual-device acceptance lanes. Passing only a crypto unit test or browser mock is insufficient. Use existing capacity without previews or additional spend.

ci.yml runs main pushes and all PRs. release-desktop.yml publishes on tags or specific manual paths and has diagnostic dry-run/unsigned modes; no release tag, dispatch or installer publication belongs to this documentation task. Preserve existing Windows managed/waived signing decisions and Array ownership; do not activate Azure or alter publisher trust policy. Inspect the full matching native acceptance workflow when an implementation phase is selected.

Media/ratchet implementation references: [SFrame RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html), [PQXDH](https://signal.org/docs/specifications/pqxdh/) and [SPQR](https://signal.org/blog/spqr/). PQXDH itself retains classical identity authentication; a reference design is not proof that Annex implements its properties.

## Cryptographic implementation profile

Use TLS 1.3 with **X25519MLKEM768 as the interoperable hybrid floor** at every controllable private network boundary. Implement a stronger standardized group where this roadmap requires it and both endpoints implement it; ML-KEM-1024 cannot be substituted into a named TLS group by changing a parameter. A CDN handshake, certificate, library dependency, or endpoint marketing statement does not prove the next hop or application envelope. Record negotiated group and authentication separately. Implement the supported browser and issuer integration paths and verify their actual boundaries.

For KI-controlled authority, require the existing classical signature **and** ML-DSA on the same domain-separated, canonical, versioned object. ML-DSA-65 is the operational minimum. Benchmark ML-DSA-87 for high-value routine authority and select it whenever qualified latency and capacity permit. Durable licenses, release manifests, evidence roots, recovery policies and long-lived provenance require ML-DSA-87 plus the existing classical signature. High-consequence offline roots/checkpoints also require an independently protected SLH-DSA-SHA2-256s companion signature. X25519 plus ML-KEM does not diversify the post-quantum mathematical family. Authenticate suite, object type, issuer, subject, tenant, key identifiers, epoch, expiry and artifact digest inside signed bytes. An optional extra signature or accept-either verifier does not satisfy this profile.

Preserve correctly implemented AES-256-GCM or ChaCha20-Poly1305 bulk encryption with fresh nonces, strong random keys and authenticated context. KEMs establish secrets; they do not encrypt arbitrary content. New recipient envelopes need a reviewed composition, recipient authentication and domain-separated key derivation. Pure ML-KEM CMS under [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) is not a classical-plus-PQ hybrid envelope and cannot close a required hybrid-envelope control. A second independent classical-only decryption route defeats the intended protection. Rewrapping cannot erase recorded old wraps; retained sensitive ciphertext may need fresh data keys and re-encryption, with owner recovery proven before retirement. Keep password-hardening and secret-custody protections; algorithm migration does not improve a weak password or leaked endpoint key.

Select maintained implementations already compatible with the actual native, Node and browser runtimes. Pin implementation, build flags, dependencies, wire format, known-answer vectors and security analysis. Benchmark the specified profile on actual operations, including p50/p95/p99 latency, cold start, memory, transmitted bytes, concurrency, cancellation and recovery. No unmeasured claim of the fastest combination is accepted. Keep the implementation on this specified profile. Apply maintenance and security fixes needed by the selected implementation while completing the active feature. Never lower the floor to conceal a performance regression.

### Required KQRS latency qualification

Adopt KQRS-LAT-001's complete-session limits, with tighter existing product SLOs retained. **LAT-N** (native/service endpoints): added fresh-session p95 ≤10 ms and p99 ≤25 ms; cold local initialization plus first session p95 ≤250 ms and p99 ≤500 ms. **LAT-W** (any supported browser endpoint, including workers/WASM): added fresh-session p95 ≤30 ms and p99 ≤100 ms; cold local p95 ≤1,000 ms and p99 ≤2,000 ms; no attributable browser main-thread segment >50 ms. Both require established authenticated bulk throughput ≥95% of a matched baseline. These are shared qualification ceilings, not measured results or per-hop allowances. Offline/batch LAT-D work requires a registered turnaround commitment and does not inherit an interactive pass.

Before measurement, register actual least-capable supported hardware, exact software/parameters, admitted load, absolute service SLO, estimator and matched baseline. Preserve every proof, authorization, queue, retry, storage and effect fence in the complete operation. For each warm/fresh cell collect ≥10,000 completed observations plus all failures in each of three separate repetitions; cold cells require ≥1,000 independent starts plus failures in each of three repetitions. Report each run separately with p50/p95/p99, errors, timeouts, resource use and bytes. Pass using a predeclared one-sided 95% upper confidence bound, including baseline uncertainty and temporal correlation; retain raw distributions/histograms, monotonic timing and coordinated-omission treatment. Non-security failure rate may not increase by >0.1 percentage points, and any unauthorized effect/disclosure fails regardless of speed.

Include 1/16/64 KiB and real/max payloads, fresh/resumed/cold/reconnect/rotation workloads, single/normal/max admitted load and a 150% overload burst. Use the shared network fixtures (RTT/bandwidth/loss: 1 ms/100 Mbps/0%; 50 ms/25 Mbps/0.1%; 150 ms/5 Mbps/1%) where applicable. Measure Stop arrival-to-authoritative-fence and fence-to-quiescence separately; never replay an uncertain effect or remove a security check to improve the result. These implementation gates do not require running a performance campaign for this documentation-only commit.

## Downgrade prevention, recovery and evidence

Deploy versioned readers/verifiers before writers, cross-sign new trust roots through independently authenticated existing custody, then enable new writes and advance a persisted minimum accepted suite/epoch. Negative tests must reject stripped PQ signatures, a valid classical signature with an invalid PQ component and the reverse, unknown/duplicate algorithms, substituted keys or tenants, altered context, expired credentials, replay, stale epochs and protocol rollback. Apply the same policy to offline import, backup restore and emergency recovery. Preserve immutable historical records with their original verification status; historical reading never grants current execution authority.

Rollback means a previously qualified application build that understands and enforces the current cryptographic floor, or a forward corrective release. It never means restoring a weak verifier, revoked authority, old key floor or classical-only current write path. Test interrupted migration, concurrent old/new clients, lost keys, revoked recipients, stale backups, no network and crash recovery before retiring a path. Publish bounded, redacted evidence identifying source commit, executable/artifact digest, target host, runtime/provider versions, suite, command, result, verifier and invalidation conditions. A CI pass, source presence, simulated provider response, signature unit test or merged PR alone is insufficient live workflow evidence.

Map the evidence to KQRS: **Q-01** actual transport; **Q-02** primitives/composition; **Q-03** authentication/provenance; **Q-04** storage/envelopes; **Q-05** downgrade/replay; **Q-06** inventory/agility; **Q-07** performance; **Q-08** compromise properties; **Q-09** proof systems; **Q-10** custody/entropy. Use **P-02/P-08** for content blindness and recovery, and **V-01/V-04/V-07** for version binding, independent challenge and invalidation. Record justified non-applicability rather than claiming every control passes. Keep any local KQRS mirrors unchanged; this roadmap supplies the repository-specific adoption and work sequence against the shared 0.4.1 requirements, cryptographic qualification and latency profiles.

## Implementation references

The [NIST December 3 statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) and [CIRG statement](https://cirg.org/statements/1/) motivate accelerated migration, stronger supported parameters and mathematical diversity. Faster mathematical and automated research can shorten uncertain planning horizons. Neither supplies a reliable date for a practical break of this stack; this roadmap makes no such forecast.

The algorithm references are [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [NIST migration guidance](https://csrc.nist.gov/pubs/ir/8547/final), and [cryptographic agility guidance](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final). Consult the exact current [rustls releases](https://github.com/rustls/rustls/releases), [AWS-LC-RS releases](https://github.com/aws/aws-lc-rs/releases), [Node crypto documentation](https://nodejs.org/api/crypto.html), and [OpenSSL supported releases](https://openssl-library.org/source/) at implementation time. A historical feature-introduction version is not a safe patch target. Check the selected dependency's current protocol status, security advisories, applicable audit scope and interoperability as part of integrating it. Invalidate affected evidence and rerun the corresponding checks whenever a bound dependency, key, schema, authorization relation or deployment hop changes.
