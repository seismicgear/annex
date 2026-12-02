#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

assert.equal(process.platform, 'win32', 'This regression needs the actual Windows ABI');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const profile = process.argv[2];
assert(['debug', 'release'].includes(profile), 'Select the build profile explicitly');
const target = profile === 'release' ? ['--target', 'x86_64-pc-windows-msvc', '--release'] : [];
const run = (command, args) => {
  const result = spawnSync(command, args, {cwd: root, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024});
  if (result.stderr) process.stderr.write(result.stderr);
  assert.ifError(result.error);
  assert.equal(result.status, 0, command + ' failed: ' + result.stdout);
  return result.stdout;
};
const messages = run('cargo', ['build', '--locked', '--package', 'webrtc-util', '--lib',
  '--message-format=json', ...target]).split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
const dependency = (name, version) => {
  const rows = messages.filter(row => row.reason === 'compiler-artifact' &&
    row.target.name === name && row.package_id.endsWith('#' + name + '@' + version));
  const libraries = [...new Set(rows.flatMap(row => row.filenames.filter(file => file.endsWith('.rlib'))))];
  assert.equal(libraries.length, 1, 'Expected exact locked ' + name + ' ' + version);
  return libraries[0];
};
const winapi = dependency('winapi', '0.3.9');
const bitflags = dependency('bitflags', '1.3.2');
const deps = path.dirname(winapi);
assert.equal(path.dirname(bitflags), deps);
const output = path.join(path.dirname(deps), 'windows-ipv6-regression');
fs.mkdirSync(output, {recursive: true});
const executable = path.join(output, 'adapter-test.exe');
run('rustc', ['--edition=2021', '--test', 'scripts/windows-ipv6-regression.rs',
  '--extern', 'winapi=' + winapi, '--extern', 'bitflags=' + bitflags,
  '-L', 'dependency=' + deps, '-o', executable]);
const result = run(executable, ['windows_ipv6_adapter_bytes_preserve_address_and_scope', '--nocapture']);
process.stdout.write(result);
assert.match(result, /test result: ok\. 1 passed; 0 failed;/, 'The actual Windows decoder regression must run');
const hash = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const receipt = {schemaVersion: 1, platform: process.platform, profile,
  sourceSha256: hash(path.join(root, 'vendor/webrtc-util/src/ifaces/ffi/windows/mod.rs')),
  harnessSha256: hash(path.join(root, 'scripts/windows-ipv6-regression.rs')),
  winapiSha256: hash(winapi), bitflagsSha256: hash(bitflags),
  cases: ['loopback', 'link-local', 'global', 'IPv4-mapped'], scopeIdPreserved: true,
  resultSha256: createHash('sha256').update(result).digest('hex')};
fs.writeFileSync(path.join(output, 'receipt.json'), JSON.stringify(receipt, null, 2) + '\n');
console.log(JSON.stringify(receipt));
