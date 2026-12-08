import { constants, closeSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, readdirSync, realpathSync, writeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { canonicalRecord } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath } from '@kuykendall/constellation-protocol/authority-node';
import { protectCreatedSdkRuntimePath } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

export const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
export const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024;
export const MAX_PACKAGE_BYTES = 8 * 1024 * 1024 * 1024;
export const MAX_PACKAGE_FILES = 65536;
export const hashPattern = /^[a-f0-9]{64}$/;
export function refuse(code) { throw Object.assign(new Error(code), { code }); }
export function exact(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
export function relativePath(value) {
  if (typeof value !== 'string' || !value.length || value.length > 1024 || value.normalize('NFC') !== value ||
      /[\\:\u0000-\u001f\u007f]/.test(value) || value.split('/').some(part => !part || part === '.' || part === '..' ||
        part.length > 255 || /[. ]$/.test(part) || /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(part))) refuse('RTC_RELEASE_PATH');
  return value;
}
export function contained(root, file) {
  const relative = path.relative(root, file);
  return relative === '' || relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}
export function ordinary(file, directory = false) {
  if (!path.isAbsolute(file) || path.resolve(file) !== file || realpathSync(file) !== file) refuse('RTC_RELEASE_PATH');
  for (let current = file;; current = path.dirname(current)) {
    if (lstatSync(current).isSymbolicLink()) refuse('RTC_RELEASE_LINK');
    if (path.dirname(current) === current) break;
  }
  const stat = lstatSync(file);
  if (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1) refuse('RTC_RELEASE_FILE_KIND');
  return stat;
}
export function digestFile(file, maximum = MAX_FILE_BYTES, output) {
  const initial = ordinary(file);
  if (initial.size < 0 || initial.size > maximum) refuse('RTC_RELEASE_FILE_SIZE');
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  const hash = createHash('sha256'), buffer = Buffer.alloc(1024 * 1024); let count = 0;
  try {
    const before = fstatSync(fd);
    if (before.dev !== initial.dev || before.ino !== initial.ino || before.nlink !== 1 || before.size !== initial.size) refuse('RTC_RELEASE_CHANGED');
    for (;;) {
      const length = readSync(fd, buffer, 0, buffer.length, count); if (!length) break;
      count += length; if (count > initial.size || count > maximum) refuse('RTC_RELEASE_CHANGED');
      hash.update(buffer.subarray(0, length));
      if (output !== undefined) { let offset = 0; while (offset < length) { const n = writeSync(output, buffer, offset, length - offset); if (!n) refuse('RTC_RELEASE_WRITE'); offset += n; } }
    }
    const after = fstatSync(fd), retained = lstatSync(file);
    if (count !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs ||
        retained.dev !== before.dev || retained.ino !== before.ino) refuse('RTC_RELEASE_CHANGED');
    return { sha256: hash.digest('hex'), byteLength: count };
  } finally { buffer.fill(0); closeSync(fd); }
}
export function readBytes(file, maximum = MAX_MANIFEST_BYTES) {
  const initial = ordinary(file); if (initial.size < 1 || initial.size > maximum) refuse('RTC_RELEASE_FILE_SIZE');
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)), bytes = Buffer.alloc(initial.size);
  try {
    const before = fstatSync(fd); if (before.dev !== initial.dev || before.ino !== initial.ino || before.size !== initial.size) refuse('RTC_RELEASE_CHANGED');
    let offset = 0;
    while (offset < bytes.length) { const count = readSync(fd, bytes, offset, bytes.length - offset, offset); if (!count) refuse('RTC_RELEASE_CHANGED'); offset += count; }
    const after = fstatSync(fd), retained = lstatSync(file);
    if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || retained.dev !== before.dev || retained.ino !== before.ino)
      refuse('RTC_RELEASE_CHANGED');
    return bytes;
  } finally { closeSync(fd); }
}
export function nativeTarget(file,{platform,architecture}) {
  const stat=ordinary(file),fd=openSync(file,constants.O_RDONLY|(constants.O_NOFOLLOW??0));
  const bytes=Buffer.alloc(Math.min(stat.size,65536));
  try{
    const before=fstatSync(fd);if(before.ino!==stat.ino||before.dev!==stat.dev||before.size!==stat.size)refuse('RTC_RELEASE_CHANGED');
    let offset=0;while(offset<bytes.length){const count=readSync(fd,bytes,offset,bytes.length-offset,offset);if(!count)refuse('RTC_RELEASE_CHANGED');offset+=count;}
    let valid=false;
    if(platform==='linux')valid=bytes.length>=64&&bytes.subarray(0,4).equals(Buffer.from([0x7f,0x45,0x4c,0x46]))&&bytes[4]===2&&bytes[5]===1&&bytes.readUInt16LE(18)===(architecture==='x64'?62:183);
    else if(platform==='win32'&&bytes.length>=64&&bytes[0]===0x4d&&bytes[1]===0x5a){const pe=bytes.readUInt32LE(0x3c);valid=pe>=64&&pe+24<=bytes.length&&bytes.readUInt32LE(pe)===0x00004550&&bytes.readUInt16LE(pe+4)===(architecture==='x64'?0x8664:0xaa64);}
    else if(platform==='darwin')valid=bytes.length>=32&&bytes.readUInt32LE(0)===0xfeedfacf&&bytes.readUInt32LE(4)===(architecture==='x64'?0x01000007:0x0100000c);
    const after=fstatSync(fd);if(!valid||after.size!==before.size||after.mtimeMs!==before.mtimeMs||after.ctimeMs!==before.ctimeMs)refuse('RTC_RELEASE_NATIVE_TARGET');
  }finally{closeSync(fd);}
}
export function readCanonical(file, maximum = MAX_MANIFEST_BYTES, protectedFile = false) {
  if (protectedFile) { assertNodeProtectedPath(path.dirname(file), true); assertNodeProtectedPath(file); }
  const bytes = readBytes(file, maximum); let value, text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); value = JSON.parse(text); }
  catch { refuse('RTC_RELEASE_JSON'); }
  if (canonicalRecord(value, maximum) !== text) refuse('RTC_RELEASE_NONCANONICAL');
  return { value, bytes, sha256: createHash('sha256').update(bytes).digest('hex') };
}
export function syncDirectory(directory) {
  if (process.platform === 'win32') return;
  const fd = openSync(directory, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try { fsyncSync(fd); } finally { closeSync(fd); }
}
export function createPrivateDirectory(directory) {
  assertNodeProtectedPath(path.dirname(directory), true); mkdirSync(directory, { mode: 0o700 });
  protectCreatedSdkRuntimePath(directory, true); syncDirectory(path.dirname(directory)); return directory;
}
/** Explicit first-use provisioning only; an existing path is never repaired or relaxed. */
export function initializePrivateDirectory({directory}) {
  directory=path.resolve(directory);ordinary(path.dirname(directory),true);
  try{mkdirSync(directory,{mode:0o700});}
  catch(error){if(error.code!=='EEXIST')throw error;assertNodeProtectedPath(directory,true);return {directory,created:false};}
  protectCreatedSdkRuntimePath(directory,true);syncDirectory(path.dirname(directory));return {directory,created:true};
}
export function createPrivateFile(file, bytes, mode = 0o600) {
  assertNodeProtectedPath(path.dirname(file), true);
  const fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), mode);
  try {
    protectCreatedSdkRuntimePath(file); let offset = 0;
    while (offset < bytes.length) { const count = writeSync(fd, bytes, offset, bytes.length - offset); if (!count) refuse('RTC_RELEASE_WRITE'); offset += count; }
    fsyncSync(fd);
  } finally { closeSync(fd); }
  syncDirectory(path.dirname(file));
}
export function walkFiles(directory, maximumFiles = MAX_PACKAGE_FILES) {
  ordinary(directory, true); const files = []; let count = 0;
  const walk = (current, prefix) => {
    for (const entry of readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
      const relative = relativePath(prefix + entry.name), absolute = path.join(current, entry.name);
      if (entry.isDirectory() && !entry.isSymbolicLink()) { ordinary(absolute, true); walk(absolute, relative + '/'); }
      else { ordinary(absolute); if (++count > maximumFiles) refuse('RTC_RELEASE_FILE_COUNT'); files.push(relative); }
    }
  };
  walk(directory, ''); return files.sort((a,b)=>a<b?-1:a>b?1:0);
}
