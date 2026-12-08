import path from 'node:path';
import { NodeAuthorityCustody, approveNodeAuthorityIssuerComponent, createNodeAuthorityUnlock, importNodeAuthorityRootKey } from '@kuykendall/constellation-protocol/authority-node';
import { MAX_MANIFEST_BYTES, readCanonical, refuse } from './files.mjs';
import { sourceScope } from './source.mjs';

const roles=['classical','postQuantum','hashBased'];
function pinsAt(file){const pins=readCanonical(path.resolve(file),MAX_MANIFEST_BYTES,true).value;
  const scope=sourceScope(String(pins.issuer).replace(/^https:\/\/github\.com\//,''));
  if(pins.audience!==scope.audience||pins.issuer!==scope.issuer||pins.source!==null)refuse('RTC_RELEASE_AUTHORITY_SCOPE');return pins;}
/** All lifecycle outputs are public statements, hashes and protected paths. */
export async function releaseIssuerCommand(operation,input) {
  const file=name=>{if(typeof input[name]!=='string'||!path.isAbsolute(input[name]))refuse('RTC_RELEASE_CUSTODY_ARGUMENT');return path.resolve(input[name]);};
  if(operation==='create-unlock')return createNodeAuthorityUnlock({file:file('unlockFile')});
  if(operation==='import-root')return importNodeAuthorityRootKey({roots:readCanonical(file('rootsFile'),MAX_MANIFEST_BYTES,true).value,rootPin:input.rootPin,
    role:input.role,encryptedPkcs8File:file('encryptedPkcs8File'),passphraseFile:file('passphraseFile'),keyFile:file('keyFile'),unlockFile:file('unlockFile')});
  if(operation==='approve'){
    if(!roles.includes(input.role))refuse('RTC_RELEASE_CUSTODY_ROLE');pinsAt(file('pinsFile'));
    return approveNodeAuthorityIssuerComponent({requestFile:file('requestFile'),requestPin:input.requestPin,previousFile:input.previousFile?file('previousFile'):null,
      rootsFile:file('rootsFile'),rootPin:input.rootPin,pinsFile:file('pinsFile'),role:input.role,keyFile:file('keyFile'),unlockFile:file('unlockFile'),outputFile:file('outputFile')});
  }
  if(!['prepare','install','current','cancel'].includes(operation))refuse('RTC_RELEASE_CUSTODY_OPERATION');
  const custody=new NodeAuthorityCustody({directory:file('directory'),unlockFile:file('unlockFile')});
  try{
    if(operation==='cancel'){custody.cancelPreparedRequest(input.requestPin);return {cancelled:true,requestPin:input.requestPin};}
    const pins=pinsAt(file('pinsFile'));
    if(operation==='current')return custody.current(pins);
    const roots=readCanonical(file('rootsFile'),MAX_MANIFEST_BYTES,true).value;
    if(operation==='install')return custody.install({requestPin:input.requestPin,roots,pins,approvalFiles:{classical:file('classicalApprovalFile'),postQuantum:file('postQuantumApprovalFile'),hashBased:file('hashBasedApprovalFile')}});
    if(!['enroll','rotate','revoke','recover'].includes(input.action)||(input.action==='recover')!==(input.lostLeafRecovery===true))refuse('RTC_RELEASE_CUSTODY_ACTION');
    return await custody.prepare({roots,pins,action:input.action,purposes:['sdk-release'],notBefore:input.notBefore,expiresAt:input.expiresAt,
      issuerEpoch:input.issuerEpoch,lostLeafRecovery:input.lostLeafRecovery===true});
  }finally{custody.close();}
}
