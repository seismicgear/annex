import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureSdkRuntime } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

async function main() {
  if (!await ensureSdkRuntime({ entry: fileURLToPath(import.meta.url) })) return;
  const [operation, flag, file, ...extra] = process.argv.slice(2);
  if (operation === 'check-build-inputs' && flag === '--input' && file && path.isAbsolute(file) &&
      extra.length === 4 && extra[0] === '--bundle' && extra[2] === '--sha256') {
    const { readCanonical } = await import('./files.mjs');
    const input = readCanonical(file, 16 * 1024 * 1024, true).value;
    const result = (await import('./build-inputs.mjs')).checkBuildInputs(input, extra[1], extra[3]);
    process.stdout.write(JSON.stringify(result) + '\n'); return;
  }
  if (operation === 'directory-init' && flag === '--directory' && file && path.isAbsolute(file) && !extra.length) {
    const result = (await import('./files.mjs')).initializePrivateDirectory({ directory: file });
    process.stdout.write(JSON.stringify(result) + '\n'); return;
  }
  if (!operation || flag !== '--input' || !file || !path.isAbsolute(file) || extra.length)
    throw Object.assign(new Error('RTC_RELEASE_ARGUMENTS'), { code: 'RTC_RELEASE_ARGUMENTS' });
  const { readCanonical } = await import('./files.mjs');
  const input = readCanonical(path.resolve(file), 16 * 1024 * 1024, true).value;
  let result;
  if (operation === 'directory-init') result = (await import('./files.mjs')).initializePrivateDirectory(input);
  else if (operation.startsWith('issuer:')) result = await (await import('./custody.mjs')).releaseIssuerCommand(operation.slice(7), input);
  else if (operation === 'export-build-inputs') result = (await import('./build-inputs.mjs')).exportBuildInputs(input);
  else if (operation === 'prepare') result = (await import('./prepare.mjs')).prepareSourceRelease(input);
  else if (operation === 'sign') result = await (await import('./source.mjs')).signSourceRelease(input);
  else if (operation === 'admit') result = (await import('./source.mjs')).admitSourceRelease(input);
  else if (operation === 'authority-init') result = (await import('./source.mjs')).initializeReleaseAuthority(input);
  else if (operation === 'authority-install') result = (await import('./source.mjs')).installReleaseAuthority(input);
  else if (operation === 'root-approve') result = await (await import('./root-transition.mjs')).approveReleaseRootTransition(input);
  else if (operation === 'root-assemble') result = (await import('./root-transition.mjs')).assembleReleaseRootTransition(input);
  else if (operation === 'root-install') result = (await import('./source.mjs')).installReleaseRootTransition(input);
  else if (operation === 'seal-bootstrap') result = (await import('./prepare-bootstrap.mjs')).prepareIndependentBootstrap(input);
  else if (operation === 'configure-bootstrap') result = (await import('./prepare-bootstrap.mjs')).configureSourceBootstrap(input);
  else throw Object.assign(new Error('RTC_RELEASE_OPERATION'), { code: 'RTC_RELEASE_OPERATION' });
  process.stdout.write(JSON.stringify(result) + '\n');
}
main().catch(error => { process.stderr.write(String(error?.code ?? 'RTC_RELEASE_REFUSED') + '\n'); process.exitCode = 1; });
