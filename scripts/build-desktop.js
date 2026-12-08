#!/usr/bin/env node
// build-desktop.js — Builds ZK artifacts, Piper TTS, Whisper STT, and the client for Tauri
// desktop packaging.
//
// Cross-platform replacement for build-desktop.sh.
// Invoked by `tauri.conf.json`'s `beforeBuildCommand`.
//
// Usage:
//   node scripts/build-desktop.js                              # dev (default)
//   ANNEX_BUILD_PROFILE=production node scripts/build-desktop.js
//                                                              # production
//   SKIP_ZK=1 node scripts/build-desktop.js                    # skip ZK (dev only)
//   SKIP_PIPER=1 node scripts/build-desktop.js                 # skip Piper setup
//   node scripts/build-desktop.js --check-speech-assets       # verify STT bundle inputs
//
// Whisper is supplied as a platform runtime and ggml model. Provision the
// assets/whisper directory and assets/models/ggml-base.en.bin, or set
// ANNEX_STT_BINARY_PATH and ANNEX_STT_MODEL_PATH to stage existing local files.
//
// Profiles:
//   dev (default)  — prepares the tracked pinned prover and client copies.
//                    The verifier must match the independently shipped device
//                    certificate trust anchor. Does not run the release-only
//                    ceremony-chain and full asset gates.
//
//   production     — runs `node zk/scripts/verify-artifacts.js` against the
//                    pinned manifest for EVERY enabled circuit (membership,
//                    membership_v2, channel_eligibility, link_pseudonyms,
//                    federation_attestation). NEVER generates new keys.
//                    Hard-fails if any circuit's manifest is missing or its
//                    artifacts don't match the pinned hash — so a release can't
//                    bundle unverified v2/capability keys for the default
//                    identity path. Use for bundle / release builds.
//
// See docs/refactor/zk-merkle-production.md.

const { execSync, execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const isWindows = process.platform === "win32";

const ROOT_DIR = execSync("git rev-parse --show-toplevel", { encoding: "utf-8" }).trim();
const CLIENT_DIR = path.join(ROOT_DIR, "client");

const ASSETS_DIR = path.join(ROOT_DIR, "assets");
const PIPER_DIR = path.join(ASSETS_DIR, "piper");
const VOICES_DIR = path.join(ASSETS_DIR, "voices");
const PIPER_BIN = path.join(PIPER_DIR, isWindows ? "piper.exe" : "piper");
const VOICE_MODEL = path.join(VOICES_DIR, "en_US-lessac-medium.onnx");
const WHISPER_DIR = path.join(ASSETS_DIR, "whisper");
const WHISPER_MODEL = path.join(ASSETS_DIR, "models", "ggml-base.en.bin");

const PROFILE = (process.env.ANNEX_BUILD_PROFILE || "dev").trim().toLowerCase();
if (PROFILE !== "dev" && PROFILE !== "production" && PROFILE !== "release") {
  console.error(
    `[build-desktop] ERROR: ANNEX_BUILD_PROFILE=${process.env.ANNEX_BUILD_PROFILE} ` +
      `is not a recognised profile. Use "dev" or "production".`
  );
  process.exit(1);
}
const IS_PRODUCTION = PROFILE === "production" || PROFILE === "release";

function run(cmd, cwd) {
  console.log(`[build-desktop]   $ ${cmd}`);
  execSync(cmd, { cwd, stdio: "inherit" });
}

function log(msg) {
  console.log(`[build-desktop] ${msg}`);
}

function fatal(msg) {
  console.error(`[build-desktop] ERROR: ${msg}`);
  process.exit(1);
}

function ensureWhisperAssets() {
  const binarySource = process.env.ANNEX_STT_BINARY_PATH;
  if (binarySource) {
    const source = path.resolve(binarySource);
    if (!fs.statSync(source, { throwIfNoEntry: false })?.isFile()) {
      fatal(`ANNEX_STT_BINARY_PATH is not a file: ${source}`);
    }
    fs.mkdirSync(WHISPER_DIR, { recursive: true });
    const target = path.join(WHISPER_DIR, isWindows ? "whisper-cli.exe" : "whisper-cli");
    if (source !== target) fs.copyFileSync(source, target);
    // Copy runtime dependencies, not unrelated executables from a system bin
    // directory. Bundle the resulting whole Whisper directory in Tauri.
    const sourceDir = path.dirname(source);
    if (sourceDir !== WHISPER_DIR) {
      for (const name of fs.readdirSync(sourceDir)) {
        if (/\.(dll|dylib|so(?:\.\d+)*)$/i.test(name) || /^(license|copying)(\.|$)/i.test(name)) {
          const dependency = path.join(sourceDir, name);
          if (fs.statSync(dependency).isFile()) fs.copyFileSync(dependency, path.join(WHISPER_DIR, name));
        }
      }
      const libraries = path.join(sourceDir, "lib");
      if (fs.statSync(libraries, { throwIfNoEntry: false })?.isDirectory()) {
        fs.cpSync(libraries, path.join(WHISPER_DIR, "lib"), { recursive: true, dereference: true });
      }
    }
  }
  const modelSource = process.env.ANNEX_STT_MODEL_PATH;
  if (modelSource && path.resolve(modelSource) !== WHISPER_MODEL) {
    if (!fs.statSync(modelSource, { throwIfNoEntry: false })?.isFile()) {
      fatal(`ANNEX_STT_MODEL_PATH is not a file: ${modelSource}`);
    }
    fs.mkdirSync(path.dirname(WHISPER_MODEL), { recursive: true });
    fs.copyFileSync(modelSource, WHISPER_MODEL);
  }
  const names = isWindows ? ["whisper-cli.exe"] : ["whisper-cli", "whisper"];
  const binary = names.map((name) => path.join(WHISPER_DIR, name))
    .find((file) => fs.statSync(file, { throwIfNoEntry: false })?.isFile());
  if (!binary) {
    fatal(`Whisper runtime missing from ${WHISPER_DIR}. Set ANNEX_STT_BINARY_PATH to a built whisper-cli and ANNEX_STT_MODEL_PATH to its ggml model before packaging.`);
  }
  if (!isWindows) fs.accessSync(binary, fs.constants.X_OK);
  const fd = fs.openSync(WHISPER_MODEL, "r");
  const header = Buffer.alloc(4);
  try {
    // Inspect the opened object, not a path that could be replaced between
    // stat and open. The format check reads from this same descriptor.
    if (!fs.fstatSync(fd).isFile()) {
      throw new Error(`Whisper model is not a regular file: ${WHISPER_MODEL}`);
    }
    if (fs.readSync(fd, header, 0, 4, 0) !== 4 || header.readUInt32LE() !== 0x67676d6c) {
      fatal(`Whisper model is not a ggml model: ${WHISPER_MODEL}`);
    }
  } finally {
    fs.closeSync(fd);
  }
  log(`Whisper bundle inputs ready: ${binary} and ${WHISPER_MODEL}`);
}

if (process.argv.includes("--check-speech-assets")) {
  ensureWhisperAssets();
  process.exit(0);
}

log(`profile: ${IS_PRODUCTION ? "production" : "dev"}`);

if (process.platform === "darwin") {
  execFileSync(process.execPath, [path.join(ROOT_DIR, "scripts", "build-macos-installer.mjs")],
    { cwd: ROOT_DIR, stdio: "inherit" });
}

if (isWindows) {
  log("Verifying the pinned WebView2 installer prerequisite probe...");
  execFileSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
    path.join(ROOT_DIR, "scripts", "prepare-webview2-probe.ps1"), "-VerifyOnly"],
  { cwd: ROOT_DIR, stdio: "inherit", windowsHide: true });
}

// Existing files are not provenance. The release workflow prepares this full
// inventory first; local release builders use the same explicit entry point.
// Verification never downloads, replaces runtime files, or weakens ZK gates.
if (IS_PRODUCTION) {
  log("Verifying pinned desktop speech and embedding resources...");
  run("node scripts/prepare-desktop-assets.mjs --verify", ROOT_DIR);
  if (isWindows) {
    log("Verifying authenticated app-local Windows C++ runtime resources...");
    execFileSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
      path.join(ROOT_DIR, "scripts", "prepare-windows-runtime.ps1"), "-VerifyOnly"],
    { cwd: ROOT_DIR, stdio: "inherit", windowsHide: true });
  }
}

// ── Steps 1–2: Source-built maintained proof provider ──
// The actual npm client build below invokes verify-client-verifier.mjs, which
// admits the independently approved source and compiles all four relations.
// The resulting external provider/WASM is bundled by Vite. Native verification
// uses the same compiled crate; no runtime verification-key file is installed.
if (process.env.SKIP_ZK === "1") fatal("The current proof provider cannot be skipped.");
log("The client prebuild will construct the admitted hiding STARK provider.");

// ── Step 3: Setup Piper TTS (download binary + voice model if missing) ──

if (process.env.SKIP_PIPER === "1") {
  log("Skipping Piper setup (SKIP_PIPER=1)");
} else if (fs.existsSync(PIPER_BIN) && fs.existsSync(VOICE_MODEL)) {
  log("Piper binary and voice model already exist — skipping setup");
} else {
  log("Setting up Piper TTS...");
  if (isWindows) {
    run(
      `powershell -ExecutionPolicy Bypass -File "${path.join(ROOT_DIR, "scripts", "setup-piper.ps1")}"`,
      ROOT_DIR
    );
  } else {
    run(
      `bash "${path.join(ROOT_DIR, "scripts", "setup-piper.sh")}"`,
      ROOT_DIR
    );
  }
  // Verify the setup actually produced the expected files
  if (!fs.existsSync(PIPER_BIN)) {
    console.error(
      `[build-desktop] ERROR: Piper binary not found at ${PIPER_BIN} after setup`
    );
    process.exit(1);
  }
  if (!fs.existsSync(VOICE_MODEL)) {
    console.error(
      `[build-desktop] ERROR: Voice model not found at ${VOICE_MODEL} after setup`
    );
    process.exit(1);
  }
  log("Piper setup complete.");
}

// ── Step 4: Require the real Whisper runtime and model for packaged STT ──

ensureWhisperAssets();

// ── Step 5: Build the client ──

log("Building client...");

if (!fs.existsSync(path.join(CLIENT_DIR, "node_modules"))) {
  log("  Installing client dependencies...");
  run("npm ci", CLIENT_DIR);
}

run("npm run build", CLIENT_DIR);
log("Client build complete.");

// Copy client dist into the Tauri project directory.
//
// Tauri on Windows uses \\?\ extended-length paths which don't follow NTFS
// reparse points (junctions/symlinks). Copying the dist here ensures Tauri
// finds it at ./dist without traversing any junctions. We also use plain
// path.join (no shell quoting) and fs.* primitives throughout so paths with
// spaces — e.g. `C:\Users\My Name\…` — round-trip correctly.
const CLIENT_DIST = path.join(CLIENT_DIR, "dist");
const TAURI_DIST = path.join(ROOT_DIR, "crates", "annex-desktop", "dist");

if (!fs.existsSync(path.join(CLIENT_DIST, "index.html"))) {
  fatal(`client dist not found at ${CLIENT_DIST} — vite build did not produce index.html`);
}

// Replace the Tauri dist atomically-ish: remove the old tree, then copy.
// rmSync({force:true}) so a partial copy from a previous interrupted run
// can't leave us deadlocked. maxRetries handles transient AV/indexer
// locks on Windows that briefly hold files open after the build finishes.
if (fs.existsSync(TAURI_DIST)) {
  fs.rmSync(TAURI_DIST, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}
fs.cpSync(CLIENT_DIST, TAURI_DIST, { recursive: true });

// Verify the copy actually produced the entrypoint Tauri will load.
if (!fs.existsSync(path.join(TAURI_DIST, "index.html"))) {
  fatal(
    `failed to copy client dist into ${TAURI_DIST} — index.html is missing after cpSync`
  );
}
log(`Copied client dist to ${TAURI_DIST}.`);

log("All done.");
