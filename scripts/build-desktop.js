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
// Mutable assets, frontend dependencies and generated providers are staged outside
// the independently admitted source tree.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const isWindows = process.platform === "win32";

async function main() {
const { buildEnvironment, buildPaths, admitBuildSource } = await import('./native-build-environment.mjs');
const ROOT_DIR = path.resolve(process.env.ANNEX_ADMITTED_SOURCE_ROOT || path.join(__dirname, '..'));
const environment = buildEnvironment(ROOT_DIR);
Object.assign(process.env, environment);
const selected = buildPaths(ROOT_DIR, environment);
const admission = await admitBuildSource(ROOT_DIR, environment);

const ASSETS_DIR = selected.desktopAssets;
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
    path.join(ROOT_DIR, "scripts", "prepare-webview2-probe.ps1"), "-AssetsDir", ASSETS_DIR, "-VerifyOnly"],
  { cwd: ROOT_DIR, stdio: "inherit", windowsHide: true });
}

// Existing files are not provenance. The release workflow prepares this full
// inventory first; local release builders use the same explicit entry point.
// Verification never downloads, replaces runtime files, or weakens ZK gates.
if (IS_PRODUCTION) {
  log("Verifying pinned desktop speech and embedding resources...");
  execFileSync(process.execPath, [path.join(ROOT_DIR, "scripts/prepare-desktop-assets.mjs"), "--assets-dir", ASSETS_DIR, "--verify"], { cwd: ROOT_DIR, stdio: "inherit" });
  if (isWindows) {
    log("Verifying authenticated app-local Windows C++ runtime resources...");
    execFileSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
      path.join(ROOT_DIR, "scripts", "prepare-windows-runtime.ps1"), "-AssetsDir", ASSETS_DIR, "-VerifyOnly"],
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
  execFileSync(process.execPath, [path.join(ROOT_DIR, "scripts/prepare-desktop-assets.mjs"), "--assets-dir", ASSETS_DIR], { cwd: ROOT_DIR, stdio: "inherit" });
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

log("Building the client in the external output directory...");
const { buildClient } = await import('./build-client.mjs');
await buildClient(ROOT_DIR, environment);
const current = await admitBuildSource(ROOT_DIR, environment);
if (current.manifestSha256 !== admission.manifestSha256) fatal("The admitted source changed during packaging.");
log("Client and desktop resources are ready.");
}
main().catch(() => { console.error("[build-desktop] Source or packaging admission failed."); process.exitCode = 1; });
