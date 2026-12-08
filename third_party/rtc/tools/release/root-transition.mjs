import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { authorityDecodeBytes, authorityFingerprint, canonicalRecord, issuerLifecycleBytes, validateAuthority, validateAuthorityRoots } from '@kuykendall/constellation-protocol/authority';
import { loadNodeAuthorityRootSigner, writeNodeAuthorityDocument } from '@kuykendall/constellation-protocol/authority-node';
import { MAX_MANIFEST_BYTES, exact, hashPattern, readCanonical, refuse } from './files.mjs';

const roles=['classical','postQuantum','hashBased'];
const sizes={classical:[32,64],postQuantum:[2592,4627],hashBased:[64,29792]};
const approvalCache=new Map();
function same(left,right){return authorityFingerprint(left)===authorityFingerprint(right);}
function validateTransitionStates(previousAuthority,nextAuthority,previousPins,nextPins) {
  validateAuthority(previousAuthority,{pins:previousPins,allowRetired:true,allowExpired:true});
  const p=nextAuthority.policy;
  if(p.rootEpoch<=previousAuthority.policy.rootEpoch||p.rootsSha256===previousPins.rootsSha256||nextPins.issuer!==previousPins.issuer||nextPins.tenant!==previousPins.tenant||
      nextPins.audience!==previousPins.audience||nextPins.source!==null||nextPins.minimumRootEpoch!==p.rootEpoch||nextPins.minimumIssuerEpoch!==p.issuerEpoch||
      nextPins.minimumTrustEpoch!==p.trustEpoch||nextPins.rootsSha256!==p.rootsSha256)refuse('RTC_RELEASE_ROOT_TRANSITION');
  validateAuthority(nextAuthority,{pins:nextPins,previousPolicy:previousAuthority.policy,allowRetired:true,allowExpired:true});
  const oldRoots=validateAuthorityRoots(previousAuthority.bundle.roots,previousPins.rootsSha256);
  if(roles.some(role=>oldRoots.revokedKeyIds.includes(oldRoots[role].keyId)))refuse('RTC_RELEASE_ROOT_REVOKED');
  return oldRoots;
}
function verifyOldComponent(role,roots,bytes,signature) {
  const [publicSize,signatureSize]=sizes[role],publicKey=authorityDecodeBytes(roots[role].publicKey,publicSize),sig=authorityDecodeBytes(signature,signatureSize);
  let valid=false;
  try{valid=role==='classical'?ed25519.verify(sig,bytes,publicKey,{zip215:false}):role==='postQuantum'?ml_dsa87.verify(sig,bytes,publicKey):slh_dsa_sha2_256s.verify(sig,bytes,publicKey);}catch{}
  if(valid!==true)refuse('RTC_RELEASE_ROOT_SIGNATURE');
}
/** Old and new root components all approve the identical canonical issuer lifecycle statement. */
export function validateReleaseRootTransition(value,previousPins) {
  if(!exact(value,['schema','previousAuthority','nextAuthority','nextPins','oldApprovals'])||value.schema!=='ki.rtc.root-transition.v1'||!exact(value.oldApprovals,roles))refuse('RTC_RELEASE_ROOT_TRANSITION');
  const roots=validateTransitionStates(value.previousAuthority,value.nextAuthority,previousPins,value.nextPins);
  const bytes=issuerLifecycleBytes(value.nextAuthority.bundle.certificate.statement);
  const cacheKey=authorityFingerprint(value,MAX_MANIFEST_BYTES)+':'+authorityFingerprint(previousPins);
  if(!approvalCache.has(cacheKey)){
    for(const role of roles)verifyOldComponent(role,roots,bytes,value.oldApprovals[role]);
    if(approvalCache.size>=16)approvalCache.delete(approvalCache.keys().next().value);approvalCache.set(cacheKey,true);
  }
  return {pins:value.nextPins,authority:value.nextAuthority};
}
export async function approveReleaseRootTransition({previousAuthorityFile,nextAuthorityFile,previousPinsFile,nextPinsFile,expectedNextPolicySha256,role,keyFile,unlockFile,outputFile}) {
  if(!roles.includes(role)||!hashPattern.test(expectedNextPolicySha256))refuse('RTC_RELEASE_ROOT_APPROVAL');
  const previousAuthority=readCanonical(previousAuthorityFile,MAX_MANIFEST_BYTES,true).value,nextAuthority=readCanonical(nextAuthorityFile,MAX_MANIFEST_BYTES,true).value;
  const previousPins=readCanonical(previousPinsFile,MAX_MANIFEST_BYTES,true).value,nextPins=readCanonical(nextPinsFile,MAX_MANIFEST_BYTES,true).value;
  const roots=validateTransitionStates(previousAuthority,nextAuthority,previousPins,nextPins);
  if(authorityFingerprint(nextAuthority.policy)!==expectedNextPolicySha256)refuse('RTC_RELEASE_ROOT_APPROVAL_PIN');
  const signer=await loadNodeAuthorityRootSigner({roots,rootPin:previousPins.rootsSha256,role,keyFile,unlockFile});
  const bytes=issuerLifecycleBytes(nextAuthority.bundle.certificate.statement),signature=await signer.sign(bytes);
  verifyOldComponent(role,roots,bytes,signature);
  const result={schema:'ki.rtc.root-transition-approval.v1',role,previousRootsSha256:previousPins.rootsSha256,
    previousPolicySha256:authorityFingerprint(previousAuthority.policy),nextPolicySha256:expectedNextPolicySha256,signature};
  writeNodeAuthorityDocument(outputFile,result);return result;
}
export function assembleReleaseRootTransition({previousAuthorityFile,nextAuthorityFile,previousPinsFile,nextPinsFile,approvalFiles,outputFile}) {
  if(!exact(approvalFiles,roles))refuse('RTC_RELEASE_ROOT_APPROVAL');
  const previousAuthority=readCanonical(previousAuthorityFile,MAX_MANIFEST_BYTES,true).value,nextAuthority=readCanonical(nextAuthorityFile,MAX_MANIFEST_BYTES,true).value;
  const previousPins=readCanonical(previousPinsFile,MAX_MANIFEST_BYTES,true).value,nextPins=readCanonical(nextPinsFile,MAX_MANIFEST_BYTES,true).value;
  const oldApprovals={};
  for(const role of roles){const approval=readCanonical(approvalFiles[role],MAX_MANIFEST_BYTES,true).value;
    if(!exact(approval,['schema','role','previousRootsSha256','previousPolicySha256','nextPolicySha256','signature'])||approval.schema!=='ki.rtc.root-transition-approval.v1'||approval.role!==role||
        approval.previousRootsSha256!==previousPins.rootsSha256||approval.previousPolicySha256!==authorityFingerprint(previousAuthority.policy)||approval.nextPolicySha256!==authorityFingerprint(nextAuthority.policy))refuse('RTC_RELEASE_ROOT_APPROVAL_PIN');
    oldApprovals[role]=approval.signature;
  }
  const result={schema:'ki.rtc.root-transition.v1',previousAuthority,nextAuthority,nextPins,oldApprovals};
  validateReleaseRootTransition(result,previousPins);writeNodeAuthorityDocument(outputFile,result,{maximumBytes:MAX_MANIFEST_BYTES});
  return {transitionSha256:authorityFingerprint(result,MAX_MANIFEST_BYTES),nextPolicySha256:authorityFingerprint(nextAuthority.policy),rootEpoch:nextAuthority.policy.rootEpoch};
}
