# Vendored WebRTC — Provenance

This directory and its sibling `third_party/rtc/` contain the WebRTC stack that
the `somatic` crate's `satellite` feature builds against.  It was vendored into
the `cortex.os` repository so a clean checkout builds **without** fetching any
external Git dependency (previously `webrtc = { git = "https://github.com/webrtc-rs/webrtc.git", tag = "v0.11.0" }`,
which is unreachable from the build environment and returned HTTP 403).

The source is committed as ordinary repository-owned files. **No Git submodule
is used** (the upstream `.gitmodules` pointing `rtc` at `github.com/webrtc-rs/rtc`
was dropped, and the submodule contents were materialized as real files).

## Upstream sources and exact commits

| Component | Upstream repository                     | Branch  | Commit                                     | Version          | Vendored to              |
|-----------|-----------------------------------------|---------|--------------------------------------------|------------------|--------------------------|
| webrtc    | https://github.com/seismicgear/webrtc   | master  | `f8068d9a4c5cc5ac4d9bdbf37ea41b718aba0a49` | `0.20.0-beta.1`  | `third_party/webrtc/`    |
| rtc       | https://github.com/seismicgear/rtc      | master  | `b08bc3afa39f53608dfedd536b35ee3662502d6b` | `0.20.0-beta.2`  | `third_party/rtc/`       |

`seismicgear/webrtc` is the async, runtime-agnostic WebRTC API built on top of
the Sans‑I/O `rtc` protocol core (`seismicgear/rtc`).  In the upstream layout
`rtc` is a Git submodule checked out at `webrtc/rtc/`; here it is vendored as a
sibling directory (`third_party/rtc/`) and `third_party/webrtc/Cargo.toml`
references it via the `../rtc/rtc` path dependency.

## Layout

```
third_party/
├── webrtc/                 # seismicgear/webrtc — high-level async WebRTC crate
│   ├── Cargo.toml          # `rtc`/`signal` path deps repointed to ../rtc/...
│   ├── src/ examples/ tests/
│   └── PROVENANCE.md       # this file
└── rtc/                    # seismicgear/rtc — Sans-I/O protocol core (was the submodule)
    ├── rtc/                # the `rtc` facade crate (package `rtc`)
    ├── rtc-shared/ rtc-dtls/ rtc-ice/ rtc-sctp/ rtc-srtp/ rtc-stun/ rtc-turn/
    ├── rtc-rtp/ rtc-rtcp/ rtc-sdp/ rtc-mdns/ rtc-media/ rtc-datachannel/
    ├── rtc-interceptor/ rtc-interceptor-derive/
    └── examples/           # rtc examples (incl. the `rtc-signal` helper crate)
```

## Modifications applied during vendoring

These changes were required to make the tree self-contained and to let it live
inside the `cortex.os` Cargo workspace without conflicting with it.  They are the
*only* deviations from upstream source.

1. **Submodule materialized, not nested.**  `seismicgear/rtc` was placed at
   `third_party/rtc/` (a sibling of `webrtc/`) instead of the upstream submodule
   path `webrtc/rtc/`.  In `third_party/webrtc/Cargo.toml` the `rtc` and
   `signal` path dependencies were repointed from `rtc/rtc` /
   `rtc/examples/examples/signal` to `../rtc/rtc` / `../rtc/examples/examples/signal`.
   The upstream `.gitmodules` was removed.

2. **`rtc` workspace de-inherited.**  Cargo cannot reliably resolve a nested
   workspace that uses `*.workspace = true` manifest inheritance when that
   workspace lives inside an *enclosing* workspace directory (here, `cortex.os`):
   the outer workspace hijacks the inheritance root.  To make the `rtc` crates
   independent of any workspace root, every `<field>.workspace = true` and
   `<dep> = { workspace = true, ... }` in the `rtc-*` / `rtc` manifests was
   expanded to the concrete value from the former
   `third_party/rtc/Cargo.toml` `[workspace.package]` / `[workspace.dependencies]`
   tables (internal path dependencies rewritten relative to each crate).  The
   `third_party/rtc/Cargo.toml` workspace manifest was then removed.  No crate
   versions, features, or dependency versions were changed by this expansion.

3. **`cortex.os` workspace excludes the vendored trees.**  The root
   `Cargo.toml` `[workspace].exclude` lists `third_party/webrtc` and
   `third_party/rtc` so they are consumed only as path dependencies and their
   dev-dependencies are not pulled into the cortex.os lockfile.

4. **Legacy `webrtc = "0.14.0"` dev-dependency dropped.**  Upstream `rtc`
   declares `webrtc = "0.14.0"` (the pre-Sans‑I/O crates.io crate this vendoring
   replaces) purely for its own cross-implementation interop tests.  It is
   removed from `third_party/rtc/rtc/Cargo.toml` so the cortex.os lockfile never
   references the old stack.  `rtc`'s library build is unaffected; only `rtc`'s
   own `*_interop.rs` tests (not run by MABOS) would need it.

5. **Large runtime sample-media omitted.**  The ~6.9 MB of sample video/audio
   under `rtc/examples/examples/test-data/` (`output.264`, `output.265`,
   `output.ogg`, `*.ivf`, …) was not vendored.  Those files are loaded at
   runtime only by specific playback examples; no crate references them at
   compile time (no `include_bytes!`), so every library and the cortex.os
   integration build is unaffected.

## Consumer

`crates/somatic/src/satellite.rs` (`satellite` feature) is the sole consumer.
It was adapted from the webrtc-rs 0.11 closure-based API to the seismicgear
async API: a single `PeerConnectionEventHandler` trait object replaces the
per-event `on_*` closures, data channels and remote tracks are polled for
events, `RTCConfiguration` is built via `RTCConfigurationBuilder`, and the
peer connection is created through `PeerConnectionBuilder` with explicit UDP
bind addresses.

## Reproducing / refreshing the vendor

```bash
# from the cortex.os repo root
git clone https://github.com/seismicgear/webrtc /tmp/webrtc   # checkout f8068d9
git clone https://github.com/seismicgear/rtc    /tmp/rtc      # checkout b08bc3a
# copy /tmp/webrtc -> third_party/webrtc (minus .git/.github/.gitmodules)
# copy /tmp/rtc    -> third_party/rtc    (minus .git/.github, minus examples/examples/test-data)
# then re-apply modifications 1–4 above.
```
