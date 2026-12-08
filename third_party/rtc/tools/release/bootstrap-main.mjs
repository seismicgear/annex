import { requireNodeAuthorityProvider } from '@kuykendall/constellation-protocol/authority-node';
import { admitSourceRelease, recheckSourceFiles } from './source.mjs';
import { refuse } from './files.mjs';

export function admitNativeSource(configuration) {
  requireNodeAuthorityProvider();
  const admission = admitSourceRelease({ directory: configuration.releaseDirectory, sourceDirectory: configuration.sourceDirectory,
    authorityDirectory: configuration.authorityDirectory,
    expected: { repository: configuration.repository, packageVersion: configuration.packageVersion },
    approval: { manifestSha256: configuration.manifestSha256, minimumReleaseSequence: configuration.minimumReleaseSequence,
      minimumSecurityEpoch: configuration.minimumSecurityEpoch } });
  if (admission.manifestSha256 !== configuration.manifestSha256 ||
      BigInt(admission.manifest.releaseSequence) < BigInt(configuration.minimumReleaseSequence) ||
      admission.manifest.securityEpoch < configuration.minimumSecurityEpoch) refuse('RTC_RELEASE_INDEPENDENT_FLOOR');
  recheckSourceFiles(admission);
  return Object.freeze({ schema: 'ki.rtc.native-source-admission.v1', repository: configuration.repository,
    packageVersion: configuration.packageVersion, manifestSha256: admission.manifestSha256,
    sourceCommit: admission.manifest.source.commit, sourceTree: admission.manifest.source.tree,
    securityEpoch: admission.manifest.securityEpoch, releaseSequence: admission.manifest.releaseSequence,
    envelopeSha256: admission.envelopeSha256, policySha256: admission.policySha256 });
}
