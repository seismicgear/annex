// Current RTX author production. This module never exports private key bytes.
import { createHash, randomBytes } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { authenticatedFetch, ensureDeviceCertificate, verifiedAuthority, assertAuthorityCurrent } from './live/protocol.mjs';

const SUITE='ed25519+ml-dsa87', PURPOSE='annex-rtx-author';
const MAX_ENVELOPE=98_304, MAX_REGISTRATION=262_144;
const encode=value=>Buffer.from(JSON.stringify(value),'utf8');
const sha=value=>createHash('sha256').update(value).digest('hex');
const sha512=value=>createHash('sha512').update(value).digest('hex');
const fail=()=>{throw new Error('Current independently enrolled RTX author authority is required');};
const integer=value=>Number.isSafeInteger(value)&&value>=0;
function hex(value,length) {
  if(typeof value!=='string'||value.length!==length*2||!/^[0-9a-f]+$/.test(value))fail();
  return Buffer.from(value,'hex');
}
function contextArray(c) {
  if(!c||typeof c!=='object'||!integer(c.trust_epoch)||c.trust_epoch<1||c.audience!==c.server_identity
    ||typeof c.tenant!=='string'||c.tenant.length<1||c.tenant.length>256
    ||typeof c.source_server!=='string'||c.source_server.length>512)fail();
  if(c.server_identity!=='annex-server:'+hex(c.server_identity?.slice(13),32).toString('hex'))fail();
  hex(c.issuer_key_id,32);hex(c.authority_checkpoint_sha256,32);
  return [c.server_identity,c.source_server,c.tenant,c.audience,c.trust_epoch,c.issuer_key_id,c.authority_checkpoint_sha256];
}
function keysBytes(keys) {return Buffer.concat([hex(keys.ed25519_pub_hex,32),hex(keys.ml_dsa87_pub_hex,2592)]);}
const keyId=keys=>sha(Buffer.concat([Buffer.from('annex-rtx-author-key-v2\0'),keysBytes(keys)]));
function signatureBytes(value) {return Buffer.concat([hex(value.signature_hex,64),hex(value.ml_dsa87_signature_hex,4627)]);}
function verifyBoth(publicBytes,message,signature) {
  if(!(publicBytes instanceof Uint8Array)||publicBytes.length!==2624||!(message instanceof Uint8Array))fail();
  const bytes=signature instanceof Uint8Array?signature:signatureBytes(signature);
  if(bytes.length!==4691)return false;
  return ed25519.verify(bytes.subarray(0,64),message,publicBytes.subarray(0,32),{zip215:false})
    &&ml_dsa87.verify(bytes.subarray(64),message,publicBytes.subarray(32));
}
function publicKeys(keys) {return {ed25519_pub_hex:Buffer.from(ed25519.getPublicKey(keys.ed)).toString('hex'),
  ml_dsa87_pub_hex:Buffer.from(keys.ml.publicKey).toString('hex')};}
function newKeys() {
  const ed=randomBytes(32),seed=randomBytes(32);
  try{return {ed,ml:ml_dsa87.keygen(seed)};}catch(error){ed.fill(0);throw error;}finally{seed.fill(0);}
}
function eraseKeys(keys) {keys.ed.fill(0);keys.ml.secretKey.fill(0);}
function sign(keys,input) {
  const message=Buffer.from(input);
  try{return {signature_hex:Buffer.from(ed25519.sign(message,keys.ed)).toString('hex'),
    ml_dsa87_signature_hex:Buffer.from(ml_dsa87.sign(message,keys.ml.secretKey)).toString('hex')};}
  finally{message.fill(0);}
}
function enrollmentBytes(e) {
  contextArray(e.context);hex(e.subject,32);hex(e.device_certificate_sha256,32);hex(e.registration_sha256,32);
  if(e.version!==2||e.suite!==SUITE||e.purpose!==PURPOSE||!['active','revoked'].includes(e.status)
    ||!integer(e.generation)||e.generation<1||keyId(e.public_keys)!==e.key_id
    ||!integer(e.not_before)||!integer(e.expires_at)||e.expires_at<=e.not_before||e.expires_at-e.not_before>86400
    ||typeof e.accepted_handshake_ref!=='string'||!/^vrp:[0-9]+:[0-9]+$/.test(e.accepted_handshake_ref))fail();
  if(e.previous_enrollment_sha256!==null)hex(e.previous_enrollment_sha256,32);
  return encode(['annex-rtx-author-enrollment-v2',e.version,e.suite,e.purpose,e.status,contextArray(e.context),
    e.subject,e.generation,e.previous_enrollment_sha256,e.key_id,e.public_keys.ed25519_pub_hex,e.public_keys.ml_dsa87_pub_hex,
    e.device_certificate_sha256,e.accepted_handshake_ref,e.registration_sha256,e.not_before,e.expires_at]);
}
export function authorEnrollmentDigest(e) {
  hex(e.signature_hex,4691);
  return sha(encode(['annex-rtx-author-enrollment-digest-v2',sha(enrollmentBytes(e)),e.signature_hex]));
}
export function authorPossessionBytes(r) {
  contextArray(r.context);keysBytes(r.public_keys);hex(r.subject,32);hex(r.nonce,32);hex(r.device_certificate_sha256,32);
  if(r.version!==2||!['issue','rotate','revoke','recover'].includes(r.operation)||!integer(r.generation)||r.generation<1
    ||!integer(r.not_before)||!integer(r.expires_at)||r.expires_at<=r.not_before||r.expires_at-r.not_before>86400
    ||typeof r.handshake_json!=='string'||Buffer.byteLength(r.handshake_json)>65536)fail();
  if(r.previous_enrollment_sha256!==null)hex(r.previous_enrollment_sha256,32);
  if(r.previous_floor_sha256!==null)hex(r.previous_floor_sha256,32);
  return encode(['annex-rtx-author-possession-v2',2,SUITE,PURPOSE,r.operation,contextArray(r.context),r.subject,
    r.generation,r.previous_enrollment_sha256,r.previous_floor_sha256,r.public_keys.ed25519_pub_hex,r.public_keys.ml_dsa87_pub_hex,
    r.device_certificate_sha256,sha(Buffer.from(r.handshake_json)),r.nonce,r.not_before,r.expires_at]);
}
export function authorRecoveryBytes(r) {
  if(r.operation!=='recover')fail();
  return encode(['annex-rtx-author-recovery-v2',2,PURPOSE,contextArray(r.context),r.subject,r.generation,
    r.previous_enrollment_sha256,r.previous_floor_sha256,sha(authorPossessionBytes(r))]);
}
function certificateDigest(c) {
  const body=encode(['annex-device-certificate-v2',c.version,c.suite,c.server_identity,c.tenant,c.audience,c.purpose,
    c.trust_epoch,c.issuer_key_id,c.authority_checkpoint_sha256,c.topic,c.pseudonym_id,c.device_id,c.x25519_pub_hex,
    c.ml_kem768_pub_hex,c.ed25519_pub_hex,c.ml_dsa87_pub_hex,c.root_hex,c.commitment_hex,c.nullifier_hex,c.generation,
    c.previous_certificate_sha256]);
  return sha(encode(['annex-device-certificate-digest-v2',sha(body),c.proof.sha256,c.signature_hex,
    c.ml_dsa87_signature_hex,c.issuer_signature_hex]));
}
function authorityCheckpoint(authority,context,current=false) {
  if(authority.server_identity!==context.server_identity||authority.source_server.replace(/\/$/,'')!==context.source_server.replace(/\/$/,'')
    ||!Array.isArray(authority.authority?.checkpoints)||authority.authority.version!==2)fail();
  const head=authority.authority.checkpoints.at(-1);
  if(!head||Date.now()>=head.expires_at*1000||Date.now()<head.not_before*1000
    ||!head.authorized_purposes.includes(PURPOSE)||!head.accepted_epochs.includes(context.trust_epoch)
    ||current&&head.trust_epoch!==context.trust_epoch)fail();
  const issuer=authority.authority.checkpoints.find(item=>item.trust_epoch===context.trust_epoch);
  if(!issuer||issuer.server_identity!==context.server_identity||issuer.tenant!==context.tenant
    ||issuer.audience!==context.audience||issuer.issuer_key_id!==context.issuer_key_id
    ||!issuer.authorized_purposes.includes(PURPOSE))fail();
  // verifiedAuthority already verifies the complete independently pinned root
  // chain. The exact checkpoint digest is retained, never read as a new root.
  const canonical=encode(['annex-device-authority-v2',issuer.version,issuer.suite,issuer.purpose,issuer.server_identity,
    issuer.tenant,issuer.audience,issuer.trust_epoch,issuer.previous_sha256,issuer.not_before,issuer.expires_at,issuer.operation,
    issuer.issuer_public_hex,issuer.issuer_key_id,issuer.authorized_purposes,issuer.accepted_epochs,issuer.revoked_certificates,
    issuer.next_root_public_hex]);
  const digest=sha(encode(['annex-device-authority-checkpoint-v2',canonical.toString('hex'),issuer.signature_hex,issuer.next_root_signature_hex]));
  if(digest!==context.authority_checkpoint_sha256)fail();
  return issuer;
}
export async function verifyAuthorEnrollment(identity,enrollment,{current=false,allowRevoked=false}={}) {
  try {
    const admitted=await verifiedAuthority(identity,PURPOSE);
    const issuer=authorityCheckpoint(admitted,enrollment.context,current);
    if((enrollment.status!=='active'&&!(allowRevoked&&enrollment.status==='revoked'))||Date.now()<enrollment.not_before*1000||Date.now()>=enrollment.expires_at*1000
      ||certificateDigest(enrollment.device_certificate)!==enrollment.device_certificate_sha256
      ||admitted.authority.checkpoints.at(-1).revoked_certificates.includes(enrollment.device_certificate_sha256))return false;
    if(!verifyBoth(hex(issuer.issuer_public_hex,2624),enrollmentBytes(enrollment),hex(enrollment.signature_hex,4691)))return false;
    if(identity.pseudonym!==enrollment.subject)return false;
    const selected=await currentContext(identity);
    return selected.current!==null&&selected.floor!==null&&selected.floor.status===enrollment.status
      &&selected.floor.generation===enrollment.generation
      &&selected.floor.enrollment_sha256===authorEnrollmentDigest(enrollment)
      &&authorEnrollmentDigest(selected.current)===authorEnrollmentDigest(enrollment);
  }catch{return false;}
}
export function authorSigningBytes(bundle,envelope=JSON.parse(bundle.signature)) {
  if(envelope.version!==2||envelope.suite!==SUITE||envelope.purpose!==PURPOSE
    ||envelope.enrollment.status!=='active'||typeof envelope.reasoning_present!=='boolean'
    ||bundle.source_pseudonym!==envelope.enrollment.subject||bundle.source_server!==envelope.enrollment.context.source_server
    ||bundle.vrp_handshake_ref!==envelope.enrollment.accepted_handshake_ref||!integer(bundle.created_at)||bundle.created_at===0)fail();
  hex(envelope.reasoning_commitment,32);
  if(bundle.reasoning_chain!==null&&bundle.reasoning_chain!==undefined) {
    if(typeof bundle.reasoning_chain!=='string'||!envelope.reasoning_present
      ||sha(Buffer.from(bundle.reasoning_chain))!==envelope.reasoning_commitment)fail();
  }else if(!envelope.reasoning_present&&envelope.reasoning_commitment!==sha(Buffer.alloc(0)))fail();
  return encode(['annex-rtx-author-signature-v2',2,SUITE,PURPOSE,authorEnrollmentDigest(envelope.enrollment),
    contextArray(envelope.enrollment.context),envelope.enrollment.subject,envelope.enrollment.key_id,envelope.enrollment.generation,
    envelope.enrollment.context.trust_epoch,bundle.bundle_id,bundle.source_pseudonym,bundle.source_server,String(bundle.created_at),
    bundle.vrp_handshake_ref,bundle.summary,bundle.domain_tags,bundle.caveats,envelope.reasoning_present,envelope.reasoning_commitment]);
}
export async function verifyAuthorBundle(identity,bundle) {
  try {
    if(typeof bundle.signature!=='string'||Buffer.byteLength(bundle.signature)>MAX_ENVELOPE)return false;
    const envelope=JSON.parse(bundle.signature);
    if(!await verifyAuthorEnrollment(identity,envelope.enrollment))return false;
    return verifyBoth(keysBytes(envelope.enrollment.public_keys),authorSigningBytes(bundle,envelope),envelope.signatures);
  }catch{return false;}
}
async function jsonRequest(identity,route,body) {
  const response=await authenticatedFetch(identity,route,{method:body===undefined?'GET':'POST',
    headers:body===undefined?{}:{'content-type':'application/json'},body:body===undefined?undefined:JSON.stringify(body),
    maxResponseBytes:MAX_REGISTRATION});
  if(!response.ok)throw new Error('RTX authority operation was refused');
  return response.json();
}
async function currentContext(identity) {
  const nonce=randomBytes(32).toString('hex');
  const selected=await jsonRequest(identity,'/api/vrp/agent-authority?nonce='+nonce);
  if(selected.version!==2||selected.subject!==identity.pseudonym||selected.nonce!==nonce
    ||!integer(selected.not_before)||!integer(selected.expires_at)||selected.expires_at-selected.not_before>30
    ||selected.expires_at<=selected.not_before||selected.not_before*1000>Date.now()+5000||selected.expires_at*1000<=Date.now())fail();
  const current=selected.current===null?null:authorEnrollmentDigest(selected.current);
  const floor=selected.floor===null?null:[selected.floor.generation,selected.floor.status,selected.floor.sha256,selected.floor.enrollment_sha256];
  const statement=encode(['annex-rtx-author-context-v2',2,contextArray(selected.context),selected.subject,current,floor,
    nonce,selected.not_before,selected.expires_at]);
  if(!await verifyFederationStatement(identity,PURPOSE,statement,selected.authority,{current:true}))fail();
  return selected;
}
export async function createRtxAuthor(identity) {
  let token=identity.token;
  const pseudonym=identity.pseudonym,url=identity.url,commitment=identity.commitment,topic=identity.topic;
  if(typeof token!=='string'||!token||typeof pseudonym!=='string')fail();
  let keys=newKeys(),enrollment=null,pending=null,closed=false,sessionVersion=1,suspended=false,resuming=false;
  const close=()=>{if(closed)return;closed=true;eraseKeys(keys);if(pending?.nextKeys&&pending.nextKeys!==keys)eraseKeys(pending.nextKeys);pending=null;enrollment=null;};
  const sameIdentity=()=>identity.pseudonym===pseudonym&&identity.url===url
    &&identity.commitment===commitment&&identity.topic===topic;
  const current=(expected=sessionVersion)=>{
    if(closed||!sameIdentity()){close();fail();}
    if(suspended||identity.token!==token||expected!==sessionVersion)fail();
    return sessionVersion;
  };
  const resume=async()=>{
    if(closed||resuming||!sameIdentity()){if(!sameIdentity())close();fail();}
    const nextToken=identity.token;
    if(typeof nextToken!=='string'||!nextToken)fail();
    resuming=true;suspended=true;
    if(sessionVersion>=Number.MAX_SAFE_INTEGER){close();fail();}
    const nextVersion=++sessionVersion;
    const unchanged=()=>{
      if(closed||!sameIdentity()||identity.token!==nextToken||sessionVersion!==nextVersion)fail();
    };
    try {
      const device=await ensureDeviceCertificate(identity);unchanged();
      const admitted=await verifiedAuthority(identity,PURPOSE);unchanged();
      const selected=await currentContext(identity);unchanged();
      authorityCheckpoint(admitted,selected.context,true);
      if(selected.subject!==pseudonym||selected.context.source_server!==url.replace(/\/$/,'')
        &&selected.context.source_server!==url)fail();
      const prior=selected.current,floor=selected.floor;
      let adoptedKeys=keys,adoptedEnrollment=enrollment;
      if(prior===null){
        if(floor!==null||enrollment!==null)fail();
        adoptedEnrollment=null;
      }else{
        if(!floor||floor.status!=='active'||prior.status!=='active'
          ||floor.generation!==prior.generation||floor.enrollment_sha256!==authorEnrollmentDigest(prior)
          ||certificateDigest(device.certificate)!==prior.device_certificate_sha256)fail();
        const retained=enrollment&&authorEnrollmentDigest(prior)===authorEnrollmentDigest(enrollment);
        const committed=pending&&prior.registration_sha256===sha(authorPossessionBytes(pending.request))
          &&prior.generation===pending.request.generation
          &&prior.key_id===keyId(pending.request.public_keys)
          &&prior.device_certificate_sha256===pending.request.device_certificate_sha256;
        if(!retained&&!committed)fail();
        adoptedKeys=committed?pending.nextKeys:keys;
        if(prior.key_id!==keyId(publicKeys(adoptedKeys))||!await verifyAuthorEnrollment(identity,prior))fail();
        unchanged();adoptedEnrollment=structuredClone(prior);
      }
      unchanged();assertAuthorityCurrent(admitted);
      if(pending?.nextKeys&&pending.nextKeys!==keys&&pending.nextKeys!==adoptedKeys)eraseKeys(pending.nextKeys);
      if(adoptedKeys!==keys)eraseKeys(keys);
      keys=adoptedKeys;enrollment=adoptedEnrollment;pending=null;token=nextToken;suspended=false;
      return Object.freeze({generation:enrollment?.generation??0,
        enrollment_sha256:enrollment?authorEnrollmentDigest(enrollment):null,device_id:device.certificate.device_id});
    }finally{resuming=false;}
  };
  const prepare=async(handshake,{operation,rotateKeys=false}={})=>{
    const capturedSession=current();
    const handshakeJson=JSON.stringify(handshake);
    if(Buffer.byteLength(handshakeJson)>65536)fail();
    if(pending) {
      if(pending.request.handshake_json!==handshakeJson||operation&&pending.request.operation!==operation)fail();
      return structuredClone(pending.request);
    }
    const device=await ensureDeviceCertificate(identity);current(capturedSession);
    const admitted=await verifiedAuthority(identity,PURPOSE);current(capturedSession);
    const selected=await currentContext(identity);current(capturedSession);
    if(selected.version!==2||selected.subject!==pseudonym)fail();
    authorityCheckpoint(admitted,selected.context,true);
    if(selected.context.source_server!==url.replace(/\/$/,'')&&selected.context.source_server!==url)fail();
    const prior=selected.current, floor=selected.floor;
    operation??=prior?'rotate':'issue';
    if(!['issue','rotate','revoke','recover'].includes(operation))fail();
    if(operation==='issue'&&(prior!==null||floor!==null)||operation!=='issue'&&(!prior||!floor))fail();
    if(prior&&operation!=='recover'&&(!enrollment||authorEnrollmentDigest(prior)!==authorEnrollmentDigest(enrollment))) {
      throw new Error('The existing author requires its retained custody or explicit offline recovery');
    }
    if(prior&&operation!=='recover'&&floor.status!=='active')fail();
    const nextKeys=(rotateKeys||operation==='recover')?newKeys():keys;
    try {
      const now=Math.floor(Date.now()/1000);
      const request={version:2,operation,context:structuredClone(selected.context),subject:pseudonym,
        generation:floor?floor.generation+1:1,previous_enrollment_sha256:prior?authorEnrollmentDigest(prior):null,
        previous_floor_sha256:floor?floor.sha256:null,public_keys:publicKeys(nextKeys),
        device_certificate_sha256:certificateDigest(device.certificate),device_certificate:structuredClone(device.certificate),
        handshake_json:handshakeJson,nonce:randomBytes(32).toString('hex'),not_before:now,
        expires_at:Math.min(now+86400,admitted.expires_at,admitted.authority.checkpoints.at(-1).expires_at),
        device_signatures:{signature_hex:'',ml_dsa87_signature_hex:''},author_signatures:{signature_hex:'',ml_dsa87_signature_hex:''},
        previous_author_signatures:null,recovery_signature_hex:null};
      if(!integer(request.expires_at)||request.expires_at<=now)fail();
      const input=authorPossessionBytes(request);
      request.device_signatures=device.signBoth(input);
      request.author_signatures=sign(nextKeys,input);
      if(operation==='rotate'||operation==='revoke')request.previous_author_signatures=sign(keys,input);
      if(Buffer.byteLength(JSON.stringify(request))>MAX_REGISTRATION)fail();
      current(capturedSession); pending={request,nextKeys,handshake:structuredClone(handshake)};
      return structuredClone(request);
    }catch(error){if(nextKeys!==keys)eraseKeys(nextKeys);throw error;}
  };
  const submit=async({recoveryApproval}={})=>{
    const capturedSession=current();if(!pending)fail();
    const request=structuredClone(pending.request);
    if(request.operation==='recover') {
      if(!recoveryApproval||recoveryApproval.version!==2||recoveryApproval.purpose!==PURPOSE
        ||recoveryApproval.registration_sha256!==sha(authorPossessionBytes(request)))fail();
      hex(recoveryApproval.recovery_signature_hex,34483);
      request.recovery_signature_hex=recoveryApproval.recovery_signature_hex;
    }else if(recoveryApproval!==undefined)fail();
    const response=await jsonRequest(identity,'/api/vrp/agent-handshake',
      {pseudonymId:pseudonym,handshake:pending.handshake,authorEnrollment:request});
    current(capturedSession);
    const issued=response.authorEnrollment;
    if(!issued||issued.subject!==pseudonym||issued.registration_sha256!==sha(authorPossessionBytes(request))
      ||issued.generation!==request.generation||issued.key_id!==keyId(request.public_keys)
      ||issued.device_certificate_sha256!==request.device_certificate_sha256||issued.accepted_handshake_ref!==response.handshakeRef)fail();
    if(!await verifyAuthorEnrollment(identity,issued,{current:true,allowRevoked:request.operation==='revoke'}))fail();
    current(capturedSession);if(pending.nextKeys!==keys){eraseKeys(keys);keys=pending.nextKeys;}
    enrollment=structuredClone(issued);pending=null;return structuredClone(response);
  };
  const api={
    prepare,submit,resume,
    async register(handshake,options={}) {await prepare(handshake,options);return submit(options);},
    async signBundle(value) {
      const capturedSession=current();if(!enrollment||pending||enrollment.status!=='active')fail();
      if(!await verifyAuthorEnrollment(identity,enrollment))fail();current(capturedSession);
      const bundle=structuredClone(value);
      const envelope={version:2,suite:SUITE,purpose:PURPOSE,enrollment:structuredClone(enrollment),
        reasoning_present:bundle.reasoning_chain!==null&&bundle.reasoning_chain!==undefined,
        reasoning_commitment:sha(Buffer.from(bundle.reasoning_chain??'')),
        signatures:{signature_hex:'',ml_dsa87_signature_hex:''}};
      envelope.signatures=sign(keys,authorSigningBytes(bundle,envelope));current(capturedSession);
      bundle.signature=JSON.stringify(envelope);
      if(Buffer.byteLength(bundle.signature)>MAX_ENVELOPE)fail();return bundle;
    },
    enrollment(){current();return enrollment?structuredClone(enrollment):null;},
    close,
  };
  return Object.freeze(api);
}
export async function verifyFederationStatement(identity,purpose,bytes,encoded,{current=false}={}) {
  try {
    if(!(bytes instanceof Uint8Array)||bytes.byteLength>32*1024*1024||typeof encoded!=='string'||Buffer.byteLength(encoded)>16384)return false;
    const token=JSON.parse(encoded),authority=await verifiedAuthority(identity,purpose),head=authority.authority.checkpoints.at(-1);
    if(token.version!==3||token.suite!==SUITE||token.issuer!==authority.server_identity||token.purpose!==purpose||token.audience!==purpose
      ||token.payload_bytes!==bytes.byteLength||token.payload_sha512!==sha512(bytes)||!head.accepted_epochs.includes(token.trust_epoch)
      ||!head.authorized_purposes.includes(purpose)||current&&token.trust_epoch!==head.trust_epoch)return false;
    const issuer=authority.authority.checkpoints.find(item=>item.trust_epoch===token.trust_epoch);
    if(!issuer||issuer.tenant!==token.tenant||issuer.issuer_key_id!==token.key_id||!issuer.authorized_purposes.includes(purpose))return false;
    const checkpoint=encode(['annex-device-authority-v2',issuer.version,issuer.suite,issuer.purpose,issuer.server_identity,
      issuer.tenant,issuer.audience,issuer.trust_epoch,issuer.previous_sha256,issuer.not_before,issuer.expires_at,issuer.operation,
      issuer.issuer_public_hex,issuer.issuer_key_id,issuer.authorized_purposes,issuer.accepted_epochs,issuer.revoked_certificates,issuer.next_root_public_hex]);
    if(sha(encode(['annex-device-authority-checkpoint-v2',checkpoint.toString('hex'),issuer.signature_hex,issuer.next_root_signature_hex]))!==token.checkpoint_sha256)return false;
    const input=encode(['annex-native-authority-v3',3,SUITE,token.issuer,token.tenant,token.audience,token.purpose,token.trust_epoch,
      token.key_id,token.checkpoint_sha256,token.payload_sha512,token.payload_bytes]);
    return verifyBoth(hex(issuer.issuer_public_hex,2624),input,hex(token.signature_hex,4691));
  }catch{return false;}
}

