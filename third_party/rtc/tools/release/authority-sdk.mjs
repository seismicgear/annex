import path from 'node:path';
import { pathToFileURL } from 'node:url';
import bootstrap from './bootstrap.cjs';
const { loadOwnerVerifier } = bootstrap;

// A build imports the installed, completely pinned verifier closure. Explicit
// owner preparation without source custody keeps the existing package-lock
// installation path; source/build admission itself still requires custody.
const selected = process.env.KI_RTC_SOURCE_CUSTODY
  ? loadOwnerVerifier(process.env.KI_RTC_SOURCE_CUSTODY) : null;
if (selected && !selected.files.has('authority-sdk-provider.mjs'))
  throw new Error('RTC_BOOTSTRAP_DEPENDENCY_PIN');
const provider = await import(selected
  ? pathToFileURL(path.join(selected.root, 'authority-sdk-provider.mjs')).href
  : './authority-sdk-provider.mjs');
export const { authorityDecodeBytes, authorityFingerprint, canonicalRecord, issuerLifecycleBytes,
  provenanceFingerprint, signSdkReleaseProvenance, validateAuthority, validateAuthorityRoots,
  verifySdkReleaseProvenance, assertNodeProtectedPath, loadNodeAuthoritySigner, writeNodeAuthorityDocument,
  NodeAuthorityCustody, approveNodeAuthorityIssuerComponent, createNodeAuthorityUnlock,
  importNodeAuthorityRootKey, loadNodeAuthorityRootSigner, requireNodeAuthorityProvider,
  ed25519, ml_dsa87, slh_dsa_sha2_256s } = provider;
