/** Source-admitted, maintained hiding proof provider build recipe. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { admitBuildSource, buildEnvironment, buildPaths } from './native-build-environment.mjs';
import { prepareWasmBindgen } from './prepare-wasm-bindgen.mjs';

const CIRCUITS = ['membership_v2', 'channel_eligibility', 'link_pseudonyms', 'federation_attestation'];
const PROTOCOL = 'annex-membership-stark-v3';
const SUITE = 'plonky3-0.8.0-hiding-fri-goldilocks5-sha512';
const WASM_MAXIMUM = 4_294_901_760;
const SOURCE_PEAK = 3_988_004_864;
const MAX_ARTIFACT = 64 * 1024 * 1024;

async function boundedFile(file, maximum) {
  const held = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const before = await held.stat();
    if (!before.isFile() || before.size < 1 || before.size > maximum) throw new Error('Invalid proof build input');
    const bytes = await held.readFile(), after = await held.stat();
    if (bytes.length !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs
      || after.ino !== before.ino || after.dev !== before.dev) throw new Error('Proof build input changed');
    return bytes;
  } finally { await held.close(); }
}

function command(executable, args, options, maximum = 16384) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, { ...options, stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true });
    const chunks = []; let length = 0, failed = false;
    const fail = error => { if (!failed) { failed = true; child.kill(); reject(error); } };
    child.on('error', fail);
    child.stdout.on('data', data => {
      length += data.length;
      if (length > maximum) fail(new Error('Proof build command exceeded its output bound')); else chunks.push(data);
    });
    child.on('close', code => {
      if (!failed) {
        if (code !== 0) fail(new Error(`Proof build command failed: ${path.basename(executable)}`));
        else resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
  });
}

function admitWasmMemory(bytes) {
  if (!bytes.subarray(0, 8).equals(Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]))) throw new Error('Invalid WASM artifact');
  let offset = 8, memories = 0;
  const unsigned = end => {
    let value = 0, shift = 0;
    for (let i = 0; i < 5; i++) {
      if (offset >= end) throw new Error('Truncated WASM section');
      const byte = bytes[offset++];
      if (i === 4 && byte > 15) throw new Error('Invalid WASM integer');
      value += (byte & 127) * 2 ** shift;
      if (!(byte & 128)) return value;
      shift += 7;
    }
    throw new Error('Invalid WASM integer');
  };
  while (offset < bytes.length) {
    const section = bytes[offset++], size = unsigned(bytes.length), end = offset + size;
    if (end > bytes.length) throw new Error('Truncated WASM section');
    if (section === 5) {
      if (memories || unsigned(end) !== 1 || unsigned(end) !== 1) throw new Error('WASM must have one bounded unshared memory');
      const initial = unsigned(end), maximum = unsigned(end);
      if (maximum * 65536 !== WASM_MAXIMUM || initial > maximum || offset !== end) throw new Error('WASM memory differs from the source budget');
      memories = 1;
    }
    offset = end;
  }
  if (memories !== 1) throw new Error('WASM memory bound is absent');
}

function providerSource(artifact) {
  return `// Generated only from the admitted compiled proof provider.\n` +
    `import init, { descriptor, prove, verify } from './membership_proof.js';\n` +
    `import wasmUrl from './membership_proof_bg.wasm?url';\n` +
    `export { descriptor, prove, verify };\n` +
    `export const artifact = Object.freeze(${JSON.stringify(artifact)} as const);\n` +
    `for (const value of Object.values(artifact.descriptors)) Object.freeze(value);\n` +
    `Object.freeze(artifact.descriptors);\n` +
    `let loading: Promise<void> | undefined;\n` +
    `export function initialize(): Promise<void> {\n` +
    `  return loading ??= (async () => {\n` +
    `    const response = await fetch(wasmUrl, { credentials: 'omit', redirect: 'error' });\n` +
    `    if (!response.ok || !response.body) throw new Error('Proof provider unavailable');\n` +
    `    const reader = response.body.getReader(), chunks: Uint8Array[] = []; let size = 0;\n` +
    `    try { for (;;) { const part = await reader.read(); if (part.done) break; size += part.value.length;\n` +
    `      if (size > ${MAX_ARTIFACT}) throw new Error('Proof artifact exceeds bound'); chunks.push(part.value); }\n` +
    `    } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }\n` +
    `    const bytes = new Uint8Array(size); let offset = 0;\n` +
    `    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }\n` +
    `    const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), v => v.toString(16).padStart(2, '0')).join('');\n` +
    `    if (digest !== artifact.wasmSha256) throw new Error('Proof provider integrity failed');\n` +
    `    await init({ module_or_path: bytes });\n` +
    `  })();\n` +
    `}\n`;
}

export async function buildMembershipProof(sourceRoot = process.env.ANNEX_ADMITTED_SOURCE_ROOT
  || fileURLToPath(new URL('..', import.meta.url)), environment = process.env) {
  const selected = buildPaths(sourceRoot, environment), env = buildEnvironment(selected.sourceRoot, environment);
  const receipt = await admitBuildSource(selected.sourceRoot, env);
  const lock = (await boundedFile(path.join(selected.sourceRoot, 'Cargo.lock'), 4 * 1024 * 1024)).toString('utf8');
  const wasmVersion = /\[\[package\]\]\s+name = "wasm-bindgen"\s+version = "([0-9.]+)"/.exec(lock)?.[1];
  if (wasmVersion !== '0.2.108') throw new Error('The proof binding recipe must match the locked wasm-bindgen version');
  await fs.mkdir(path.dirname(selected.membershipProof), { recursive: true });
  const lockPath = `${selected.membershipProof}.build-lock`;
  await fs.mkdir(lockPath);
  let staging;
  try {
    const options = { cwd: selected.sourceRoot, env };
    const compiler = await command('rustc', ['-vV'], options);
    const host = /^host: ([A-Za-z0-9_.-]+)$/m.exec(compiler)?.[1];
    if (!host) throw new Error('The native compiler did not identify its host target');
    const bindgen = await prepareWasmBindgen(selected.sourceRoot, env);
    if ((await command(bindgen, ['--version'], options)).trim() !== `wasm-bindgen ${wasmVersion}`)
      throw new Error('An exact locked wasm-bindgen CLI is required');
    const nativeEnv = { ...env }; delete nativeEnv.RUSTFLAGS; delete nativeEnv.CARGO_ENCODED_RUSTFLAGS;
    await command('cargo', ['build', '--locked', '--offline', '--release', '--target', host,
      '--package', 'annex-membership-proof', '--bin', 'annex-membership-proof'], { ...options, env: nativeEnv });
    const executable = path.join(selected.cargoTarget, host, 'release', process.platform === 'win32'
      ? 'annex-membership-proof.exe' : 'annex-membership-proof');
    const descriptors = {};
    for (const circuit of CIRCUITS) {
      const value = JSON.parse(await command(executable, ['descriptor', circuit], options));
      if (Object.keys(value).sort().join(',') !== 'circuit,program_sha256,protocol,suite' || value.circuit !== circuit
        || value.protocol !== PROTOCOL || value.suite !== SUITE || !/^[0-9a-f]{64}$/.test(value.program_sha256))
        throw new Error('Compiled proof descriptor differs from the build contract');
      descriptors[circuit] = value;
    }
    const resources = JSON.parse(await command(executable, ['resources', 'membership_v2'], options));
    if (resources.schema !== 'annex-membership-memory-v3' || resources.serial !== true
      || resources.wasm_maximum_bytes !== WASM_MAXIMUM || resources.source_derived_peak_bytes !== SOURCE_PEAK
      || resources.allocation_terms.reduce((total, entry) => total + entry[1], 0) !== SOURCE_PEAK)
      throw new Error('Compiled proof resource layout differs from the build contract');
    const wasmEnv = { ...nativeEnv, CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS:
      `-C panic=abort -C link-arg=--max-memory=${WASM_MAXIMUM} -C link-arg=-zstack-size=16777216` };
    await command('cargo', ['build', '--locked', '--offline', '--release', '--target', 'wasm32-unknown-unknown',
      '--package', 'annex-membership-proof', '--lib'], { ...options, env: wasmEnv });
    staging = await fs.mkdtemp(`${selected.membershipProof}.pending-`);
    await command(bindgen, ['--target', 'web', '--out-dir', staging, '--out-name', 'membership_proof',
      path.join(selected.cargoTarget, 'wasm32-unknown-unknown', 'release', 'annex_membership_proof.wasm')], options);
    const wasm = await boundedFile(path.join(staging, 'membership_proof_bg.wasm'), MAX_ARTIFACT);
    admitWasmMemory(wasm);
    const javascript = await boundedFile(path.join(staging, 'membership_proof.js'), MAX_ARTIFACT);
    const artifact = { schema: 'annex-membership-provider-v3', wasmSha256: createHash('sha256').update(wasm).digest('hex'),
      sourceSha256: receipt.manifestSha256, wasmMaximumBytes: WASM_MAXIMUM, peakBytes: SOURCE_PEAK, descriptors, resources };
    await fs.writeFile(path.join(staging, 'provider.ts'), providerSource(artifact), { flag: 'wx', mode: 0o644 });
    await fs.writeFile(path.join(staging, 'artifact.json'), `${JSON.stringify(artifact)}\n`, { flag: 'wx', mode: 0o644 });
    // Owner installation pins this public descriptor independently; the Node
    // worker loads only these held exact provider bytes.
    const nodeProvider = { schema: 'annex-membership-node-provider-v3', sourceSha256: receipt.manifestSha256,
      wasmMaximumBytes: WASM_MAXIMUM, peakBytes: SOURCE_PEAK, descriptors,
      javascript: { file: 'membership_proof.js', sha256: createHash('sha256').update(javascript).digest('hex'), bytes: javascript.length },
      wasm: { file: 'membership_proof_bg.wasm', sha256: artifact.wasmSha256, bytes: wasm.length } };
    await fs.writeFile(path.join(staging, 'node-provider.json'), JSON.stringify(nodeProvider)+'\n', { flag:'wx', mode:0o644 });
    const current = await admitBuildSource(selected.sourceRoot, env);
    if (current.manifestSha256 !== receipt.manifestSha256) throw new Error('Proof source admission changed during compilation');
    const previous = `${selected.membershipProof}.previous-${process.pid}`;
    let retained = false;
    try { await fs.rename(selected.membershipProof, previous); retained = true; }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    try { await fs.rename(staging, selected.membershipProof); staging = undefined; }
    catch (error) { if (retained) await fs.rename(previous, selected.membershipProof); throw error; }
    if (retained) await fs.rm(previous, { recursive: true });
    return Object.freeze(artifact);
  } finally {
    if (staging) await fs.rm(staging, { recursive: true, force: true });
    await fs.rmdir(lockPath);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await buildMembershipProof();
