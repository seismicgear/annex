import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureSdkRuntime } from '../../../rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

async function main() {
  if (!await ensureSdkRuntime({ entry: fileURLToPath(import.meta.url) })) return;
  const [operation, flag, file, ...extra] = process.argv.slice(2);
  if (operation === 'directory-init' && flag === '--directory' && file && path.isAbsolute(file) && !extra.length) {
    const result = (await import('./shared.mjs')).initializePrivateDirectory({ directory: file });
    process.stdout.write(JSON.stringify(result) + '\n'); return;
  }
  if (!operation || flag !== '--input' || !file || !path.isAbsolute(file) || extra.length)
    throw Object.assign(new Error('WEBRTC_RELEASE_ARGUMENTS'), { code: 'WEBRTC_RELEASE_ARGUMENTS' });
  const { readCanonical, refuse } = await import('./shared.mjs');
  const input = readCanonical(path.resolve(file), 16 * 1024 * 1024, true).value;
  let result;
  if (operation === 'prepare') result = (await import('./prepare.mjs')).prepareConsumerRelease(input);
  else if (operation === 'sign') result = await (await import('./source.mjs')).signConsumerRelease(input);
  else if (operation === 'admit') {
    const { admitConsumerRelease, admissionSummary } = await import('./source.mjs');
    result = admissionSummary(admitConsumerRelease(input));
  }
  else if (operation === 'configure-bootstrap') result = (await import('./source.mjs')).configureConsumerBootstrap(input);
  else if (operation === 'seal-bootstrap') result = (await import('./shared.mjs')).prepareIndependentBootstrap(input);
  else if (operation === 'build') result = await (await import('./build.mjs')).buildConsumerRelease(input);
  else if (operation === 'directory-init') result = (await import('./shared.mjs')).initializePrivateDirectory(input);
  else if (operation.startsWith('issuer:')) result = await (await import('../../../rtc/tools/release/custody.mjs')).releaseIssuerCommand(operation.slice(7), input);
  else if (operation === 'authority-init') result = (await import('./shared.mjs')).initializeReleaseAuthority(input);
  else if (operation === 'authority-install') result = (await import('./shared.mjs')).installReleaseAuthority(input);
  else if (operation === 'root-approve') result = await (await import('../../../rtc/tools/release/root-transition.mjs')).approveReleaseRootTransition(input);
  else if (operation === 'root-assemble') result = (await import('../../../rtc/tools/release/root-transition.mjs')).assembleReleaseRootTransition(input);
  else if (operation === 'root-install') result = (await import('./shared.mjs')).installReleaseRootTransition(input);
  else refuse('WEBRTC_RELEASE_OPERATION');
  process.stdout.write(JSON.stringify(result) + '\n');
}
main().catch(error => { process.stderr.write(String(error?.code ?? 'WEBRTC_RELEASE_REFUSED') + '\n'); process.exitCode = 1; });
