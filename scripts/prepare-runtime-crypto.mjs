#!/usr/bin/env node
// The provider recipe is the unchanged published Forge source, with annex's
// build inputs passed explicitly. It never changes a live process environment.
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";
import { chmodSync, constants, lstatSync, readdirSync, unlinkSync } from "node:fs";
import { appendFile, link, lstat, mkdir, mkdtemp, open, rm } from "node:fs/promises";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { prepareRuntimeCrypto as preparePinnedRuntimeCrypto, verifyOpenSslArchive, OPENSSL_SOURCE } from "./vendor/forge-prepare-runtime-crypto.mjs";
export { OPENSSL_SOURCE };
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const sourceParts = Object.freeze([
  { name: "openssl-3.5.10.tar.gz.part-0", bytes: 8000001,
    sha256: "d0c46a6202070c2dc80f7c7db9e4c0d215454e52214829f04d2ae2a913cbabd2" },
  { name: "openssl-3.5.10.tar.gz.part-1", bytes: 8000001,
    sha256: "c774d62c646994b77f2fe5cc10a24d6b8cdba8a317ba897588313778bd009b46" },
  { name: "openssl-3.5.10.tar.gz.part-2", bytes: 8000001,
    sha256: "737064779538389b899b89fa202484b82074ca593e3e8c442a5eda3a958d96fd" },
  { name: "openssl-3.5.10.tar.gz.part-3", bytes: 8000001,
    sha256: "3989c1106f7f2e0ba659d3bf9d7b0a4ff02ddbf7023b52135fa75108be742f01" },
  { name: "openssl-3.5.10.tar.gz.part-4", bytes: 8000001,
    sha256: "1e24d9fab0ae684c829e27b6c68cacb83c04860c783cee57bd2871ded6e00284" },
  { name: "openssl-3.5.10.tar.gz.part-5", bytes: 8000001,
    sha256: "025abe72190cb49590d82ede727a706ca6d9480df942bcb6a62d5b65abfa29b1" },
  { name: "openssl-3.5.10.tar.gz.part-6", bytes: 5337287,
    sha256: "b303946698e3e13a7ff4445776e0a5e043a5d45f1bc045dec97053379b7ba536" },
]);

async function ordinaryDirectories(directory, create = false) {
  const resolved = path.resolve(directory);
  for (let current = resolved;; current = path.dirname(current)) {
    try {
      const stat = await lstat(current);
      if (!stat.isDirectory() || stat.isSymbolicLink()) throw Error("OpenSSL source paths require ordinary directories.");
    } catch (error) {
      if (error.code !== "ENOENT" || !create) throw error;
    }
    if (path.dirname(current) === current) break;
  }
  if (create) await mkdir(resolved, { recursive: true, mode: 0o700 });
  return resolved;
}

async function repositorySourceArchive(sourceRoot, buildRoot) {
  const source = await ordinaryDirectories(path.join(sourceRoot, "third_party", "native", "openssl"));
  const cache = await ordinaryDirectories(path.join(buildRoot, ".cache", "forge-crypto", "downloads"), true);
  const archive = path.join(cache, `openssl-${OPENSSL_SOURCE.version}.tar.gz`);
  try { await verifyOpenSslArchive(archive); return archive; }
  catch (error) { if (error.code !== "ENOENT") throw error; }
  const temporary = await mkdtemp(path.join(cache, ".repository-source-"));
  const assembled = path.join(temporary, "source.tar.gz");
  try {
    const output = await open(assembled, "wx", 0o600);
    try {
      for (const part of sourceParts) {
        const filename = path.join(source, part.name);
        const named = await lstat(filename);
        if (!named.isFile() || named.isSymbolicLink() || named.size !== part.bytes)
          throw Error("The owned OpenSSL source part has an invalid type or length.");
        const input = await open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        try {
          const before = await input.stat();
          if (!before.isFile() || before.size !== part.bytes || before.dev !== named.dev || before.ino !== named.ino)
            throw Error("The owned OpenSSL source part changed before opening.");
          const hash = createHash("sha256"), buffer = Buffer.alloc(65536);
          let count = 0;
          for (;;) {
            const { bytesRead } = await input.read(buffer, 0, buffer.length, null);
            if (!bytesRead) break;
            count += bytesRead;
            if (count > part.bytes) throw Error("The owned OpenSSL source exceeds its bound.");
            const bytes = buffer.subarray(0, bytesRead);
            hash.update(bytes); await output.writeFile(bytes);
          }
          const after = await input.stat();
          if (count !== part.bytes || hash.digest("hex") !== part.sha256 || before.size !== after.size ||
              before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs)
            throw Error("The owned OpenSSL source part differs from its pinned bytes.");
        } finally { await input.close(); }
      }
      await output.sync();
    } finally { await output.close(); }
    await verifyOpenSslArchive(assembled);
    // A concurrent preparation may publish the same immutable archive. Never
    // overwrite an existing cache entry, including a corrupt or symlink entry.
    try { await link(assembled, archive); }
    catch (error) { if (error.code !== "EEXIST") throw error; }
    await verifyOpenSslArchive(archive);
    return archive;
  } finally { await rm(temporary, { recursive: true, force: true }); }
}

export async function prepareRuntimeCrypto(options = {}) {
  const input = options.environment ?? process.env;
  const environment = { ...input };
  const sourceRoot = path.resolve(options.sourceRoot ?? root);
  const { admitBuildSource } = await import('./native-build-environment.mjs');
  await admitBuildSource(sourceRoot, input);
  const configuredBuildRoot = options.buildRoot ?? input.ANNEX_CRYPTO_BUILD_ROOT
    ?? path.join(path.dirname(sourceRoot), `${path.basename(sourceRoot)}.native-build`);
  if (!path.isAbsolute(configuredBuildRoot)) throw Error("The native provider build root must be absolute.");
  const buildRoot = path.resolve(configuredBuildRoot);
  const configuredTarget = input.CARGO_TARGET_DIR ?? path.join(buildRoot, "cargo-target");
  if (!path.isAbsolute(configuredTarget)) throw Error("The Cargo output directory must be absolute.");
  const targetDirectory = path.resolve(configuredTarget);
  for (const directory of [buildRoot, targetDirectory]) {
    const relative = path.relative(sourceRoot, directory);
    if (relative === "" || !path.isAbsolute(relative) && relative !== ".." && !relative.startsWith(`..${path.sep}`))
      throw Error("Native provider and Cargo outputs must remain outside the admitted source tree.");
    await ordinaryDirectories(directory, true);
  }
  environment.ANNEX_CRYPTO_BUILD_ROOT = buildRoot;
  environment.CARGO_TARGET_DIR = targetDirectory;
  for (const name of ["OPENSSL_SOURCE_ARCHIVE", "BOOTSTRAP_OPENSSL", "OPENSSL_OFFLINE", "RUNTIME_TARGET"])
    if (input[`ANNEX_${name}`] !== undefined) environment[`FORGE_${name}`] = input[`ANNEX_${name}`];
  // Clean offline builds consume the exact source archive owned by this
  // checkout. The maintained recipe still verifies the locked digest and
  // checks the compiled provider; it never needs a network bootstrap.
  environment.FORGE_OPENSSL_SOURCE_ARCHIVE ??= await repositorySourceArchive(
    sourceRoot, buildRoot,
  );
  if (environment.FORGE_RUNTIME_TARGET === undefined && input.CARGO_BUILD_TARGET !== undefined)
    environment.FORGE_RUNTIME_TARGET = input.CARGO_BUILD_TARGET;
  const baseSpawn = options.spawn ?? spawnSync;
  const isWin = (options.platform ?? process.platform) === "win32";
  const spawn = (program, argv, spawnOptions) => {
    const isWinCmdQuoted = isWin
      && Array.isArray(argv)
      && argv[0] === "/d" && argv[1] === "/s" && argv[2] === "/c";
    const result = baseSpawn(program, argv, isWinCmdQuoted ? { ...spawnOptions, windowsVerbatimArguments: true } : spawnOptions);
    // OpenSSL 3.5 VC-WIN64A install_sw runs util/copy.pl on $(BLDDIR)\include\openssl\*.h
    // without -exclude_re=/__DECC_; on case-insensitive Windows NTFS, *.h matches the two
    // uppercase OpenVMS __DECC_INCLUDE_*.H headers (plus ms/applink.c when uplink is active),
    // which Forge's case-sensitive .h-only header closure check rejects.
    if (isWin && result?.status === 0 && /^nmake(?:\.exe)?$/i.test(path.basename(String(program))) && Array.isArray(argv) && argv.includes("install_sw") && spawnOptions?.cwd) {
      const incDir = path.join(path.dirname(spawnOptions.cwd), "prefix", "include", "openssl");
      let entries = [];
      try {
        entries = readdirSync(incDir);
      } catch (err) {
        if (err?.code !== "ENOENT") throw err;
      }
      for (const name of entries) {
        if (name === "applink.c" || /^__DECC_INCLUDE_(?:PROLOGUE|EPILOGUE)\.H$/i.test(name)) {
          const full = path.join(incDir, name);
          const st = lstatSync(full);
          if (st.isFile() && !st.isSymbolicLink()) {
            try { chmodSync(full, 0o600); } catch {}
            unlinkSync(full);
          }
        } else if (!/^[A-Za-z0-9_.-]+\.h$/.test(name)) {
          process.stderr.write(`[prepare-runtime-crypto] unexpected include/openssl entry: ${JSON.stringify(name)}\n`);
        }
      }
    }
    return result;
  };
  const prepared = await preparePinnedRuntimeCrypto({ ...options, sourceRoot, buildRoot, spawn, environment, offline: true });
  await admitBuildSource(sourceRoot, input);
  return prepared;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const input = process.argv.slice(2), separator = input.indexOf("--cargo");
  const args = separator < 0 ? input : input.slice(0, separator);
  const cargoArgs = separator < 0 ? null : input.slice(separator + 1);
  if (new Set(args).size !== args.length || args.some((arg) => !["--bootstrap", "--offline", "--github-env", "--environment-json"].includes(arg)) ||
      args.includes("--github-env") && args.includes("--environment-json") ||
      cargoArgs && (cargoArgs[0] !== "build" || args.includes("--github-env") || args.includes("--environment-json")))
    throw Error("Usage: prepare-runtime-crypto.mjs [--bootstrap] [--offline] [--github-env|--environment-json|--cargo build ...]");
  const environment = { ...process.env };
  if (cargoArgs) {
    let target, targetDirectory;
    for (let i = 0; i < cargoArgs.length; i++) {
      if (cargoArgs[i] === "--target" || cargoArgs[i].startsWith("--target=")) {
        if (target !== undefined) throw Error("Exactly one Cargo target may select the provider.");
        target = cargoArgs[i] === "--target" ? cargoArgs[++i] : cargoArgs[i].slice(9);
        if (!target || !/^[a-z0-9_-]+$/.test(target)) throw Error("A supported native Cargo target is required.");
      }
      if (cargoArgs[i] === "--target-dir" || cargoArgs[i].startsWith("--target-dir=")) {
        if (targetDirectory !== undefined) throw Error("Exactly one Cargo output directory is permitted.");
        targetDirectory = cargoArgs[i] === "--target-dir" ? cargoArgs[++i] : cargoArgs[i].slice(13);
        if (!targetDirectory) throw Error("The Cargo output directory is required.");
        targetDirectory = path.resolve(root, targetDirectory);
      }
    }
    if (target !== undefined) environment.ANNEX_RUNTIME_TARGET = target;
    if (targetDirectory !== undefined) environment.CARGO_TARGET_DIR = targetDirectory;
  }
  const machineOutput = args.includes("--environment-json");
  const providerSpawn = (program, argv, options) => spawnSync(program, argv, {
    ...options, ...(machineOutput && options.stdio === "inherit" ? { stdio: ["inherit", 2, 2] } : {}),
  });
  const result = await prepareRuntimeCrypto({ environment, spawn: providerSpawn,
    allowBootstrap: args.includes("--bootstrap") || environment.ANNEX_BOOTSTRAP_OPENSSL === "1" || environment.FORGE_BOOTSTRAP_OPENSSL === "1",
    offline: args.includes("--offline") || environment.CARGO_NET_OFFLINE === "true" || environment.ANNEX_OPENSSL_OFFLINE === "1" || environment.FORGE_OPENSSL_OFFLINE === "1" });
  if (args.includes("--github-env") || args.includes("--environment-json")) {
    const values = { OPENSSL_DIR: result.prefix, OPENSSL_STATIC: "1", OPENSSL_NO_VENDOR: "1",
      CARGO_TARGET_DIR: result.env.CARGO_TARGET_DIR, ANNEX_CRYPTO_BUILD_ROOT: result.env.ANNEX_CRYPTO_BUILD_ROOT };
    const targetPrefix = result.recipe.target.replaceAll("-", "_").toUpperCase();
    for (const name of ["OPENSSL_DIR", "OPENSSL_STATIC", "OPENSSL_NO_VENDOR"])
      values[`${targetPrefix}_${name}`] = result.env[`${targetPrefix}_${name}`];
    if (result.recipe.msvc) for (const name of ["PATH", "INCLUDE", "LIB", "LIBPATH"]) if (result.env[name]) values[name] = result.env[name];
    if (Object.values(values).some((value) => /[\r\n]/.test(value))) throw Error("Compiler environment paths must be single lines.");
    if (args.includes("--environment-json")) process.stdout.write(JSON.stringify(values) + "\n");
    else {
      if (!process.env.GITHUB_ENV) throw Error("The existing job environment file is required.");
      await appendFile(process.env.GITHUB_ENV, Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join(""));
    }
  } else if (cargoArgs) {
    // The existing product command receives the exact environment admitted by
    // the maintained provider recipe. No shell evaluation or system-SSL retry.
    const child = spawnSync("cargo", cargoArgs, { cwd: root, env: result.env, stdio: "inherit" });
    if (child.error) throw child.error;
    process.exitCode = child.status ?? 1;
  } else console.log(JSON.stringify({ version: OPENSSL_SOURCE.version, target: result.recipe.target, prefix: result.prefix }));
}
