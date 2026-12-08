import path from 'node:path';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

function outside(source, value, name) {
  if (!path.isAbsolute(value)) throw new Error(`${name} must be absolute`);
  const output = path.normalize(value);
  const relative = path.relative(source, output);
  if (!relative || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative))) {
    throw new Error(`${name} must be outside the immutable source`);
  }
  let cursor = output;
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  const ancestor = fs.realpathSync(cursor);
  const resolved = path.resolve(ancestor, path.relative(cursor, output));
  const actualRelative = path.relative(source, resolved);
  if (!actualRelative || (actualRelative !== '..' && !actualRelative.startsWith(`..${path.sep}`) && !path.isAbsolute(actualRelative))) {
    throw new Error(`${name} resolves inside the immutable source`);
  }
  return output;
}

/** Mutable compiler/provider outputs never enter the admitted source tree. */
export function buildPaths(sourceRoot, environment = process.env) {
  const source = fs.realpathSync(path.resolve(sourceRoot));
  const root = outside(source, environment.ANNEX_CRYPTO_BUILD_ROOT || `${source}.native-build`, 'ANNEX_CRYPTO_BUILD_ROOT');
  const cargoTarget = outside(source, environment.CARGO_TARGET_DIR || path.join(root, 'cargo-target'), 'CARGO_TARGET_DIR');
  const browserGenerated = outside(source, path.join(root, 'browser-generated'), 'browser generated output');
  const selected = (name, suffix) => outside(source, environment[name] || path.join(browserGenerated, suffix), name);
  return Object.freeze({
    sourceRoot: source, root, cargoTarget, browserGenerated,
    desktopAssets: outside(source, environment.ANNEX_DESKTOP_ASSETS_DIR || path.join(root, 'assets'), 'ANNEX_DESKTOP_ASSETS_DIR'),
    clientStaging: outside(source, environment.ANNEX_CLIENT_STAGING_DIR || path.join(root, 'frontend'), 'ANNEX_CLIENT_STAGING_DIR'),
    clientDist: outside(source, environment.ANNEX_CLIENT_OUTPUT_DIR || path.join(root, 'frontend-dist'), 'ANNEX_CLIENT_OUTPUT_DIR'),
    tauriTools: outside(source, environment.ANNEX_TAURI_TOOLS_DIR || path.join(root, 'tauri-cli'), 'ANNEX_TAURI_TOOLS_DIR'),
    membershipProof: selected('ANNEX_MEMBERSHIP_PROOF_OUTPUT', 'membership-proof'),
    browserDtls: selected('ANNEX_BROWSER_DTLS_OUTPUT', 'browser-dtls'),
    browserMedia: selected('ANNEX_BROWSER_MEDIA_OUTPUT', 'browser-media'),
  });
}

export function buildEnvironment(sourceRoot, environment = process.env) {
  const selected = buildPaths(sourceRoot, environment);
  return {
    ...environment,
    ANNEX_ADMITTED_SOURCE_ROOT: selected.sourceRoot,
    ANNEX_CRYPTO_BUILD_ROOT: selected.root,
    CARGO_TARGET_DIR: selected.cargoTarget,
    ANNEX_DESKTOP_ASSETS_DIR: selected.desktopAssets,
    ANNEX_CLIENT_STAGING_DIR: selected.clientStaging,
    ANNEX_CLIENT_OUTPUT_DIR: selected.clientDist,
    ANNEX_TAURI_TOOLS_DIR: selected.tauriTools,
    ANNEX_MEMBERSHIP_PROOF_OUTPUT: selected.membershipProof,
    ANNEX_BROWSER_DTLS_OUTPUT: selected.browserDtls,
    ANNEX_BROWSER_MEDIA_OUTPUT: selected.browserMedia,
  };
}

/** Revalidate the independently installed public source approval. No provider
 * compiler, signing key, network request, or candidate-created root is used. */
export async function admitBuildSource(sourceRoot, environment = process.env) {
  const source = fs.realpathSync(path.resolve(sourceRoot));
  const { readCanonical, digestFile, contained } = await import('../third_party/rtc/tools/release/files.mjs');
  const { admitSdkRuntimeArtifact } = await import('../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs');
  const configurationPath = environment.KI_RTC_SOURCE_CUSTODY;
  if (!configurationPath || !path.isAbsolute(configurationPath) || contained(source, configurationPath))
    throw new Error('ANNEX_SOURCE_CUSTODY_REQUIRED');
  const configuration = readCanonical(configurationPath, 65536, true);
  const value = configuration.value;
  if (value.schema !== 'ki.rtc.source-bootstrap.v1' || !Array.isArray(value.admissions) ||
      value.admissions.length < 1 || value.admissions.length > 4) throw new Error('ANNEX_SOURCE_CUSTODY_INVALID');
  const selected = value.admissions.filter(entry => entry.repository === 'seismicgear/annex' &&
    entry.packageVersion === '0.1.3' && entry.sourceDirectory === source);
  if (selected.length !== 1) throw new Error('ANNEX_SOURCE_SCOPE_REQUIRED');
  const runtime = admitSdkRuntimeArtifact({ manifestFile: environment.KI_SDK_RUNTIME_MANIFEST_FILE,
    manifestSha256: environment.KI_SDK_RUNTIME_MANIFEST_SHA256, protectedInput: true });
  if (runtime.executable !== value.nodeExecutable || digestFile(runtime.executable, 768 * 1024 * 1024).sha256 !== value.nodeSha256 ||
      !path.isAbsolute(value.bootstrapFile) || contained(source, value.bootstrapFile) ||
      digestFile(value.bootstrapFile, 128 * 1024).sha256 !== value.bootstrapSha256)
    throw new Error('ANNEX_SOURCE_BOOTSTRAP_PIN');
  const childEnvironment = {};
  for (const name of ['SystemRoot', 'WINDIR', 'HOME', 'USERPROFILE', 'TMPDIR', 'TEMP', 'TMP'])
    if (environment[name] !== undefined) childEnvironment[name] = environment[name];
  const result = spawnSync(runtime.executable, [value.bootstrapFile, '--configuration', configurationPath,
    '--source-root', source, '--repository', 'seismicgear/annex', '--package-version', '0.1.3'], {
    cwd: path.dirname(value.bootstrapFile), env: childEnvironment,
    stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 120000, maxBuffer: 8192, windowsHide: true,
  });
  if (result.error || result.status !== 0 || !result.stdout || Buffer.byteLength(result.stdout) > 8192)
    throw new Error('ANNEX_SOURCE_ADMISSION_REFUSED');
  let receipt;
  try { receipt = JSON.parse(result.stdout); } catch { throw new Error('ANNEX_SOURCE_ADMISSION_REFUSED'); }
  if (receipt.schema !== 'ki.rtc.native-source-admission.v1' || receipt.repository !== 'seismicgear/annex' ||
      receipt.packageVersion !== '0.1.3' || receipt.manifestSha256 !== selected[0].manifestSha256 ||
      readCanonical(configurationPath, 65536, true).sha256 !== configuration.sha256)
    throw new Error('ANNEX_SOURCE_ADMISSION_CHANGED');
  return Object.freeze(receipt);
}
