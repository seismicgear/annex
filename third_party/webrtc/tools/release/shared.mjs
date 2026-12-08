import { createRequire } from 'node:module';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { contained, ordinary, readBytes, refuse } from '../../../rtc/tools/release/files.mjs';

export * from '../../../rtc/tools/release/files.mjs';
export * from '../../../rtc/tools/release/source.mjs';
export { prepareSourceRelease } from '../../../rtc/tools/release/prepare.mjs';
export { configureSourceBootstrap, prepareIndependentBootstrap } from '../../../rtc/tools/release/prepare-bootstrap.mjs';
export { protectCreatedSdkRuntimePath } from '../../../rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

// Resolve the import-only SDK exports through the pinned RTC package. Looking
// up a bare SDK import from this consumer would search unrelated parent trees.
const packageFile = fileURLToPath(new URL('../../../rtc/tools/release/package.json', import.meta.url));
const releaseRoot = path.dirname(packageFile);
const requireFromRtc = createRequire(packageFile);
const sdkPackageFile = realpathSync(requireFromRtc.resolve('@kuykendall/constellation-protocol/package.json'));
if (!contained(releaseRoot, sdkPackageFile)) refuse('WEBRTC_RELEASE_SDK_SCOPE');
ordinary(sdkPackageFile);
const sdkPackage = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(readBytes(sdkPackageFile, 1024 * 1024)));
if (sdkPackage.name !== '@kuykendall/constellation-protocol' || sdkPackage.version !== '0.2.0') refuse('WEBRTC_RELEASE_SDK_PIN');
async function sdkExport(name, entry) {
  if (sdkPackage.exports?.[name]?.import !== entry) refuse('WEBRTC_RELEASE_SDK_EXPORT');
  const file = path.resolve(path.dirname(sdkPackageFile), entry);
  if (!contained(path.dirname(sdkPackageFile), file)) refuse('WEBRTC_RELEASE_SDK_SCOPE');
  ordinary(file);
  return import(pathToFileURL(file).href);
}
export const { canonicalRecord } = await sdkExport('./authority', './dist/authority.js');
export const { assertNodeProtectedPath } = await sdkExport('./authority-node', './dist/authority-node.js');
