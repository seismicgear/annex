# Verified Linux packaging tools

Before a Linux x86_64 Tauri bundle, run this from the repository root with a
job-owned absolute cache path:

```sh
export XDG_CACHE_HOME="$RUNNER_TEMP/annex-linux-bundler"
node scripts/prepare-linux-bundler.mjs
# Keep the same XDG_CACHE_HOME for the subsequent Tauri build.
```

Both CI and the desktop release workflow perform this step. The committed
`scripts/linux-bundler-tools.json` pins the five files consumed by Tauri CLI
2.11.2's AppImage bundler. Binary downloads use checksum-pinned release assets; shell plugins use exact
commits of Tauri's upstream forks.
Every file must match its byte count and SHA-256 before entering Tauri's cache.
Transient transport errors receive bounded retries; integrity errors fail closed.

Tauri changes bytes 8–10 of linuxdeploy during bundling. Verified original
downloads therefore live separately from the mutable `tauri/` cache. Every
preparation restores fresh verified executable copies, including on repeat
builds. Links and unsafe cache entries are refused; unrelated files are retained.
These are build tools, not additional shipped application resources.

When updating the CLI, review the upstream bundler's cache paths, tool names,
source revisions, and mutations before changing pins. Obtain hashes from the
official downloaded bytes and compare published upstream digests where present.
Run the Linux bundler and desktop download regression tests and the actual Linux bundle and
installed-package audits; helper tests alone do not qualify an installer.

The AppImage output plugin's old upstream continuous-build asset was deleted.
Its replacement is preserved byte-for-byte in the existing Annex tooling release
`tools-linuxdeploy-appimage-20261201`, not the application release stream.
The original successful upstream build is run `46669275166`, source
`536b068787179ea901964bd7dabc7bf61e4941c3`; the reviewed binary is 16,529,912 bytes,
SHA-256 `31e9f25d8f6169cd27cf443facf36232f95a47dd890b007adcda375cacc1b098`.
Source archive, upstream MIT license, provenance and checksums accompany it.
Custody run `46793086415` verified the upstream digest, published with
`prerelease=true` and `make_latest=false`, then anonymously downloaded and
verified the preserved bytes. Do not overwrite that tag's assets.

For a future tool revision, review the upstream source/run and digest, update
the narrow custody request and script on a feature branch, syntax-check the
exact source, then advance `release/tooling-custody`. Its workflow triggers
only on the custody intent; it does not build Annex or deploy Vercel.
Use a new dated tag for new bytes. Update the packaging pin only after the
custody run confirms an actual public download. Preserve all existing digest,
byte-count, unsafe-path and cache-restoration checks.
