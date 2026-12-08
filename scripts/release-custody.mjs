#!/usr/bin/env node
/** Explicit packaging/relocation of existing owner-approved custody.
 * The bundle contains public approvals and sealed capsules only. It does not
 * issue roots, enroll keys, sign records, or include an unlock/routing seed. */
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
// Capture the explicitly supplied unlock once, before loading any dependency
// that can start a protected-path/platform helper. Children never inherit it.
let suppliedUnlocks=process.env.ANNEX_CI_UNLOCKS_JSON;
delete process.env.ANNEX_CI_UNLOCKS_JSON;
const [{releaseSourceContext},{downloadHybrid},
  {ordinary,readBytes,digestFile,createPrivateDirectory,createPrivateFile,syncDirectory,nativeTarget,contained,exact},
  {assertNodeProtectedPath,ed25519}]=await Promise.all([
    import('./release-source-context.mjs'),import('./release-hybrid-http.mjs'),
    import('../third_party/rtc/tools/release/files.mjs'),import('../third_party/rtc/tools/release/authority-sdk.mjs'),
  ]);
const MAGIC=Buffer.from('ANXCIC1\n'),MAX_BUNDLE=256*1024*1024,MAX_HEADER=65536,MAX_JSON=4*1024*1024;
const SHA=/^[a-f0-9]{64}$/,COMMIT=/^[a-f0-9]{40}$/;
const fail=()=>{throw new Error('ANNEX_CI_CUSTODY_REFUSED');};
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeMs===b.mtimeMs&&a.ctimeMs===b.ctimeMs;
const now=()=>Math.floor(Date.now()/1000);
const marker=role=>'@custody/'+role;
function requireExact(value,keys){if(!exact(value,keys))fail();return value;}
function integer(value){if(!Number.isSafeInteger(value)||value<1)fail();return value;}
function currentTime(first,last){integer(first);integer(last);if(first>now()||last<=now()||last<=first||last-first>86400)fail();}
function absolute(value){if(typeof value!=='string'||!path.isAbsolute(value)||path.resolve(value)!==value||/[\0\r\n]/.test(value))fail();return value;}
function safeJson(bytes){
  if(!bytes.length||bytes.length>MAX_JSON)fail();
  const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);let at=0;
  const space=()=>{while(/[ \r\n\t]/.test(text[at]||'\0'))at++;};
  const string=()=>{const begin=at++;for(;;){const c=text[at++];if(c===undefined)fail();if(c==='"')return JSON.parse(text.slice(begin,at));if(c==='\\'){if(text[at++]===undefined)fail();}else if(c.charCodeAt(0)<32)fail();}};
  const value=depth=>{
    if(depth>32)fail();space();const c=text[at];
    if(c==='{'){at++;space();const keys=new Set();if(text[at]==='}'){at++;return;}
      for(;;){space();if(text[at]!=='"')fail();const key=string();if(keys.has(key)||['__proto__','prototype','constructor'].includes(key))fail();keys.add(key);space();if(text[at++]!==':')fail();value(depth+1);space();const end=text[at++];if(end==='}')return;if(end!==',')fail();}}
    if(c==='['){at++;space();if(text[at]===']'){at++;return;}for(;;){value(depth+1);space();const end=text[at++];if(end===']')return;if(end!==',')fail();}}
    if(c==='"'){string();return;}
    const token=/^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.slice(at));
    if(!token)fail();at+=token[0].length;
  };
  value(0);space();if(at!==text.length)fail();return JSON.parse(text);
}
function protectedBytes(file,max=MAX_JSON){
  absolute(file);assertNodeProtectedPath(path.dirname(file),true);assertNodeProtectedPath(file);
  return readBytes(file,max);
}
function jsonFile(file,max=MAX_JSON){return safeJson(protectedBytes(file,max));}
function protectedInput(file,max){
  absolute(file);assertNodeProtectedPath(path.dirname(file),true);assertNodeProtectedPath(file);
  const initial=ordinary(file);if(initial.size<1||initial.size>max)fail();
  const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)),before=fs.fstatSync(fd);
  if(!same(initial,before)){fs.closeSync(fd);fail();}
  return {file,fd,before,check(){assertNodeProtectedPath(file);if(!same(before,fs.fstatSync(fd))||!same(before,ordinary(file)))fail();},close(){fs.closeSync(fd);}};
}
function writeAll(fd,bytes){let at=0;while(at<bytes.length){const n=fs.writeSync(fd,bytes,at,bytes.length-at);if(!n)fail();at+=n;}}
function readAt(fd,offset,length){const bytes=Buffer.alloc(length);let at=0;while(at<length){const n=fs.readSync(fd,bytes,at,length-at,offset+at);if(!n)fail();at+=n;}return bytes;}
function deviceConfiguration(value){
  requireExact(value,['version','server_identity','root_public_hex','root_sha256','minimum_epoch','current_epoch','current_checkpoint_sha256',
    'current_file','current_lock','floor_file','floor_lock','signer_capsule','signer_unlock']);
  if(value.version!==2||!/^annex-server:[a-f0-9]{64}$/.test(value.server_identity)||!SHA.test(value.root_sha256)||
    !/^[a-f0-9]{5376}$/.test(value.root_public_hex)||!SHA.test(value.current_checkpoint_sha256)||
    sha(Buffer.concat([Buffer.from('annex-device-root-v2'),Buffer.from(value.root_public_hex,'hex')]))!==value.root_sha256)fail();
  integer(value.minimum_epoch);integer(value.current_epoch);if(value.current_epoch<value.minimum_epoch)fail();
}
function runtimeRecords(config,current,floor){
  deviceConfiguration(config);requireExact(current,['version','checkpoints']);
  requireExact(floor,['version','server_identity','root_sha256','trust_epoch','checkpoint_sha256']);
  if(current.version!==2||!Array.isArray(current.checkpoints)||!current.checkpoints.length||current.checkpoints.length>64)fail();
  const head=current.checkpoints.at(-1);
  if(floor.version!==2||floor.server_identity!==config.server_identity||floor.root_sha256!==config.root_sha256||
    floor.trust_epoch!==config.current_epoch||floor.checkpoint_sha256!==config.current_checkpoint_sha256||
    head.trust_epoch!==floor.trust_epoch||head.server_identity!==config.server_identity||
    head.not_before>now()||head.expires_at<=now())fail();
  return head;
}
function sealedIssuer(file,context){
  const raw=protectedBytes(file,1024*1024);
  try{if(raw.length!==168||!raw.subarray(0,8).equals(Buffer.from('ANXKEY3\0'))||raw.readUInt32BE(8)!==64||
    raw.subarray(56,88).toString('hex')!==sha(Buffer.from(JSON.stringify(context))))fail();}
  finally{raw.fill(0);}
}
function runtimeCapsuleContext(config,head){
  return ['annex-device-issuer-custody-v2',config.server_identity,config.root_sha256,
    head.tenant,head.audience,head.trust_epoch,head.issuer_key_id];
}
function publisherCapsuleContext(config,head){
  return ['annex-release-sealed-key-v1',config.root.repository,config.root.package_id,config.root.stream,
    head.root_epoch,head.root_sha256,'release-issuer',head.issuer_key_id,head.issuer_public_hex];
}
function releaseConfiguration(value){
  requireExact(value,['version','configuration_file','root','minimum_generation','minimum_epoch','minimum_release_sequence','store_file','store_lock']);
  const root=requireExact(value.root,['version','repository','package_id','stream','root_epoch','root_public_hex','root_sha256']);
  if(value.version!==1||root.version!==1||root.repository!=='seismicgear/annex'||root.package_id!=='com.annex.desktop'||
    !/^[a-f0-9]{5376}$/.test(root.root_public_hex)||sha(Buffer.from(root.root_public_hex,'hex'))!==root.root_sha256)fail();
  integer(root.root_epoch);integer(value.minimum_generation);integer(value.minimum_epoch);integer(value.minimum_release_sequence);
}
function publisherConfiguration(value){
  requireExact(value,['version','purpose','configuration','root_sha256','publisher_executable_sha256','issuer_capsule','issuer_unlock',
    'artifact_directory','native_directory','source_commit','source_tree','source_admission_sha256','release_version','release_sequence','not_before','expires_at']);
  if(value.version!==1||value.purpose!=='annex-desktop-release-publisher'||!SHA.test(value.root_sha256)||
    !SHA.test(value.publisher_executable_sha256)||!COMMIT.test(value.source_commit)||!COMMIT.test(value.source_tree)||
    !SHA.test(value.source_admission_sha256))fail();
  integer(value.release_sequence);currentTime(value.not_before,value.expires_at);
}
function relocations(kind,root){
  const local=role=>path.join(root,...role.split('/'));
  return kind==='runtime'
    ?{configuration:local('public/configuration.json'),current:local('current/chain.json'),currentLock:local('current/current.lock'),
      floor:local('floor/floor.json'),floorLock:local('floor/floor.lock'),capsule:local('capsule/issuer.bin'),unlock:local('unlock/issuer.bin'),
      routing:local('routing/seed.bin')}
    :{publisher:local('public/publisher.json'),configuration:local('public/configuration.json'),store:local('store/store.json'),
      storeLock:local('store/store.lock'),capsule:local('capsule/issuer.bin'),unlock:local('unlock/issuer.bin'),
      executable:local(process.platform==='win32'?'bin/publisher.exe':'bin/publisher')};
}
function devicePaths(config,paths){
  return {...config,current_file:paths.current,current_lock:paths.currentLock,floor_file:paths.floor,floor_lock:paths.floorLock,
    signer_capsule:paths.capsule,signer_unlock:paths.unlock};
}
const DEVICE_MARKERS={current:marker('current'),currentLock:marker('currentLock'),floor:marker('floor'),floorLock:marker('floorLock'),
  capsule:marker('capsule'),unlock:marker('unlock')};
function sourceMatches(scope,subject){
  if(scope.source_commit!==subject.admission.sourceCommit||scope.source_tree!==subject.admission.sourceTree||
    scope.source_admission_sha256!==subject.admission.manifestSha256)fail();
}
async function exportBundle(input){
  const request=jsonFile(input,65536);
  requireExact(request,['schema','kind','configuration','publisherExecutable','platform','architecture','sourceCommit','sourceTree',
    'sourceAdmissionSha256','notBefore','expiresAt','output']);
  if(request.schema!=='annex-ci-custody-export-v1'||!['runtime','publisher'].includes(request.kind)||
    !['linux','darwin','win32'].includes(request.platform)||!['x64','arm64'].includes(request.architecture))fail();
  currentTime(request.notBefore,request.expiresAt);
  const subject=await releaseSourceContext(),scope={source_commit:request.sourceCommit,source_tree:request.sourceTree,
    source_admission_sha256:request.sourceAdmissionSha256};
  sourceMatches(scope,subject);absolute(request.output);if(contained(subject.source,request.output))fail();
  assertNodeProtectedPath(path.dirname(request.output),true);
  const rows=[],held=[];
  const bytes=(role,value)=>{const raw=Buffer.from(JSON.stringify(value));rows.push({role,raw,bytes:raw.length,sha256:sha(raw)});};
  const file=(role,selected,max)=>{const entry=protectedInput(selected,max);held.push(entry);const measured=digestFile(selected,max);
    entry.check();rows.push({role,input:entry,bytes:measured.byteLength,sha256:measured.sha256});};
  let rootSha,expiresAt=request.expiresAt;
  try{
    if(request.kind==='runtime'){
      if(request.publisherExecutable!==null)fail();
      const raw=protectedInput(request.configuration,65536);held.push(raw);
      const config=jsonFile(request.configuration,65536),current=jsonFile(config.current_file),floor=jsonFile(config.floor_file);
      const head=runtimeRecords(config,current,floor);
      const selected=['current_file','current_lock','floor_file','floor_lock','signer_capsule','signer_unlock'].map(key=>absolute(config[key]));
      if(new Set(selected).size!==selected.length||path.dirname(config.floor_file)===path.dirname(config.current_file)||
        path.dirname(config.signer_unlock)===path.dirname(config.signer_capsule))fail();
      sealedIssuer(config.signer_capsule,runtimeCapsuleContext(config,head));expiresAt=Math.min(expiresAt,head.expires_at);rootSha=config.root_sha256;
      bytes('configuration',devicePaths(config,DEVICE_MARKERS));
      file('current',config.current_file,MAX_JSON);file('floor',config.floor_file,MAX_JSON);file('capsule',config.signer_capsule,1024*1024);
    }else{
      const original=protectedInput(request.configuration,65536);held.push(original);
      const publisher=jsonFile(request.configuration,65536);publisherConfiguration(publisher);sourceMatches(publisher,subject);
      const originalConfig=protectedInput(publisher.configuration,65536);held.push(originalConfig);
      const config=jsonFile(publisher.configuration,65536);releaseConfiguration(config);
      if(config.configuration_file!==publisher.configuration||config.root.root_sha256!==publisher.root_sha256||
        publisher.root_sha256!==process.env.ANNEX_RELEASE_ROOT_SHA256)fail();
      const state=jsonFile(config.store_file);
      if(state.version!==1||state.generation<config.minimum_generation||!Array.isArray(state.checkpoints)||!state.checkpoints.length)fail();
      const head=state.checkpoints.at(-1).body;
      if(head.operation==='revoke'||head.epoch<config.minimum_epoch||head.not_before>now()||head.expires_at<=now())fail();
      absolute(publisher.issuer_capsule);absolute(publisher.issuer_unlock);
      if(path.dirname(publisher.issuer_capsule)===path.dirname(publisher.issuer_unlock))fail();
      sealedIssuer(publisher.issuer_capsule,publisherCapsuleContext(config,head));
      rootSha=publisher.root_sha256;expiresAt=Math.min(expiresAt,publisher.expires_at,head.expires_at);
      nativeTarget(request.publisherExecutable,{platform:request.platform,architecture:request.architecture});
      if(digestFile(request.publisherExecutable,192*1024*1024).sha256!==publisher.publisher_executable_sha256)fail();
      bytes('publisher',{...publisher,configuration:marker('configuration'),issuer_capsule:marker('capsule'),issuer_unlock:marker('unlock'),
        artifact_directory:marker('artifacts'),native_directory:marker('native')});
      bytes('configuration',{...config,configuration_file:marker('configuration'),store_file:marker('store'),store_lock:marker('storeLock')});
      file('store',config.store_file,MAX_JSON);file('capsule',publisher.issuer_capsule,65536);
      file('executable',request.publisherExecutable,192*1024*1024);
    }
    currentTime(request.notBefore,expiresAt);
    const manifest={schema:'annex-ci-custody-bundle-v1',kind:request.kind,platform:request.platform,architecture:request.architecture,
      ...scope,not_before:request.notBefore,expires_at:expiresAt,root_sha256:rootSha,
      files:rows.map(({role,bytes,sha256})=>({role,bytes,sha256}))};
    const header=Buffer.from(JSON.stringify(manifest));if(header.length>MAX_HEADER||rows.reduce((n,r)=>n+r.bytes,12+header.length)>MAX_BUNDLE)fail();
    const fd=fs.openSync(request.output,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|(fs.constants.O_NOFOLLOW||0),0o600);
    let complete=false;
    try{
      const prefix=Buffer.alloc(12);MAGIC.copy(prefix);prefix.writeUInt32BE(header.length,8);writeAll(fd,prefix);writeAll(fd,header);
      const buffer=Buffer.alloc(65536);
      try{for(const row of rows){
        if(row.raw){writeAll(fd,row.raw);continue;}
        const hash=createHash('sha256');let offset=0;
        while(offset<row.bytes){const n=fs.readSync(row.input.fd,buffer,0,Math.min(buffer.length,row.bytes-offset),offset);
          if(!n)fail();offset+=n;hash.update(buffer.subarray(0,n));writeAll(fd,buffer.subarray(0,n));}
        if(hash.digest('hex')!==row.sha256)fail();row.input.check();
      }}finally{buffer.fill(0);}
      for(const entry of held)entry.check();await subject.check();fs.fsyncSync(fd);complete=true;
    }finally{fs.closeSync(fd);if(!complete)fs.unlinkSync(request.output);}
    const {protectCreatedSdkRuntimePath}=await import('../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs');
    protectCreatedSdkRuntimePath(request.output);syncDirectory(path.dirname(request.output));
    return {schema:'annex-ci-custody-exported-v1',kind:request.kind,...digestFile(request.output,MAX_BUNDLE),expiresAt};
  }finally{for(const entry of held.reverse())entry.close();for(const row of rows)row.raw?.fill(0);}
}
function parseHeader(input){
  const prefix=readAt(input.fd,0,12);if(!prefix.subarray(0,8).equals(MAGIC))fail();
  const length=prefix.readUInt32BE(8);if(length<1||length>MAX_HEADER)fail();
  const raw=readAt(input.fd,12,length),value=safeJson(raw);
  requireExact(value,['schema','kind','platform','architecture','source_commit','source_tree','source_admission_sha256',
    'not_before','expires_at','root_sha256','files']);
  if(JSON.stringify(value)!==raw.toString('utf8')||value.schema!=='annex-ci-custody-bundle-v1'||
    !['runtime','publisher'].includes(value.kind)||value.platform!==process.platform||value.architecture!==process.arch||
    !SHA.test(value.root_sha256)||!Array.isArray(value.files))fail();
  currentTime(value.not_before,value.expires_at);
  const required=value.kind==='runtime'?['configuration','current','floor','capsule']:['publisher','configuration','store','capsule','executable'];
  if(value.files.length!==required.length)fail();let offset=12+length;
  for(let index=0;index<required.length;index++){
    const row=value.files[index];requireExact(row,['role','bytes','sha256']);integer(row.bytes);
    if(row.role!==required[index]||!SHA.test(row.sha256)||row.bytes>(row.role==='executable'?192*1024*1024:MAX_JSON))fail();
    row.offset=offset;offset+=row.bytes;
  }
  if(offset!==input.before.size||offset>MAX_BUNDLE)fail();return value;
}
function onlyMarkers(config,keys){
  for(const [key,role]of Object.entries(keys))if(config[key]!==marker(role))fail();
}
function writeRole(input,row,target){
  const fd=fs.openSync(target,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|(fs.constants.O_NOFOLLOW||0),
    row.role==='executable'?0o700:0o600),hash=createHash('sha256'),buffer=Buffer.alloc(65536);
  try{let offset=0;while(offset<row.bytes){
    const n=fs.readSync(input.fd,buffer,0,Math.min(buffer.length,row.bytes-offset),row.offset+offset);if(!n)fail();
    offset+=n;hash.update(buffer.subarray(0,n));writeAll(fd,buffer.subarray(0,n));
  }if(hash.digest('hex')!==row.sha256)fail();fs.fsyncSync(fd);}
  finally{buffer.fill(0);fs.closeSync(fd);}
}
function appendEnvironment(values){
  const target=process.env.GITHUB_ENV;if(!target)return;
  absolute(target);const stat=ordinary(target);if(stat.size>1024*1024)fail();
  const fd=fs.openSync(target,fs.constants.O_WRONLY|fs.constants.O_APPEND|(fs.constants.O_NOFOLLOW||0));
  try{if(!same(stat,fs.fstatSync(fd)))fail();for(const [key,value]of Object.entries(values)){
    if(!/^[A-Z0-9_]+$/.test(key)||typeof value!=='string'||/[\0\r\n]/.test(value))fail();
    writeAll(fd,Buffer.from(key+'='+value+'\n'));
  }fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
export async function installCustody(kind,directory,secretText){
  if(!['runtime','publisher'].includes(kind))fail();absolute(directory);
  if(typeof secretText!=='string'||Buffer.byteLength(secretText)>4096)fail();
  const secrets=safeJson(Buffer.from(secretText));secretText='';
  requireExact(secrets,kind==='runtime'?['version','kind','deviceUnlockHex','routingSeedHex']:['version','kind','issuerUnlockHex']);
  if(secrets.version!==1||secrets.kind!==kind)fail();
  const keys=[];
  for(const name of kind==='runtime'?['deviceUnlockHex','routingSeedHex']:['issuerUnlockHex']){
    if(!SHA.test(secrets[name]))fail();keys.push(Buffer.from(secrets[name],'hex'));secrets[name]='';
  }
  const pin=process.env.ANNEX_CI_CUSTODY_SHA256,url=process.env.ANNEX_CI_CUSTODY_URL;
  if(!SHA.test(pin||'')||typeof url!=='string')fail();
  const subject=await releaseSourceContext();if(contained(subject.source,directory))fail();
  assertNodeProtectedPath(path.dirname(directory),true);createPrivateDirectory(directory);
  const bundle=path.join(directory,'approved-custody.bin');let input,complete=false;
  try{
    await downloadHybrid(url,{destination:bundle,expectedSha256:pin,maximumBytes:MAX_BUNDLE,timeoutMs:600000,maximumRedirects:3});
    input=protectedInput(bundle,MAX_BUNDLE);if(digestFile(bundle,MAX_BUNDLE).sha256!==pin)fail();
    const manifest=parseHeader(input);if(manifest.kind!==kind)fail();sourceMatches(manifest,subject);
    const paths=relocations(kind,directory);
    for(const name of ['public','current','floor','store','capsule','unlock','routing','bin'])createPrivateDirectory(path.join(directory,name));
    const records=new Map();
    for(const row of manifest.files){
      if(['configuration','publisher'].includes(row.role)){
        const raw=readAt(input.fd,row.offset,row.bytes);if(sha(raw)!==row.sha256)fail();records.set(row.role,safeJson(raw));raw.fill(0);
      }else{
        const target=row.role==='current'?paths.current:row.role==='floor'?paths.floor:row.role==='store'?paths.store:
          row.role==='capsule'?paths.capsule:paths.executable;
        writeRole(input,row,target);
      }
    }
    const {protectCreatedSdkRuntimePath}=await import('../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs');
    for(const file of [paths.current,paths.floor,paths.store,paths.capsule,paths.executable].filter(Boolean))if(fs.existsSync(file))protectCreatedSdkRuntimePath(file);
    if(kind==='runtime'){
      const config=records.get('configuration');
      onlyMarkers(config,{current_file:'current',current_lock:'currentLock',floor_file:'floor',floor_lock:'floorLock',signer_capsule:'capsule',signer_unlock:'unlock'});
      const head=runtimeRecords(config,jsonFile(paths.current),jsonFile(paths.floor));
      if(config.root_sha256!==manifest.root_sha256||manifest.expires_at>head.expires_at||
        'annex-server:'+sha(ed25519.getPublicKey(keys[1]))!==config.server_identity)fail();
      sealedIssuer(paths.capsule,runtimeCapsuleContext(config,head));
      createPrivateFile(paths.configuration,Buffer.from(JSON.stringify(devicePaths(config,paths))));
      createPrivateFile(paths.currentLock,Buffer.alloc(0));createPrivateFile(paths.floorLock,Buffer.alloc(0));
      createPrivateFile(paths.unlock,keys[0]);createPrivateFile(paths.routing,keys[1]);
    }else{
      const publisher=records.get('publisher'),config=records.get('configuration');
      publisherConfiguration(publisher);releaseConfiguration(config);sourceMatches(publisher,subject);
      onlyMarkers(publisher,{configuration:'configuration',issuer_capsule:'capsule',issuer_unlock:'unlock',artifact_directory:'artifacts',native_directory:'native'});
      onlyMarkers(config,{configuration_file:'configuration',store_file:'store',store_lock:'storeLock'});
      if(publisher.root_sha256!==manifest.root_sha256||config.root.root_sha256!==manifest.root_sha256||
        process.env.ANNEX_RELEASE_ROOT_SHA256!==manifest.root_sha256||publisher.expires_at<manifest.expires_at||
        digestFile(paths.executable,192*1024*1024).sha256!==publisher.publisher_executable_sha256)fail();
      const state=jsonFile(paths.store);
      if(state.version!==1||state.generation<config.minimum_generation||!Array.isArray(state.checkpoints)||!state.checkpoints.length)fail();
      const head=state.checkpoints.at(-1).body;
      if(head.operation==='revoke'||head.epoch<config.minimum_epoch||head.not_before>now()||head.expires_at<manifest.expires_at)fail();
      sealedIssuer(paths.capsule,publisherCapsuleContext(config,head));
      nativeTarget(paths.executable,{platform:process.platform,architecture:process.arch});
      const work=absolute(process.env.ANNEX_RELEASE_WORK_ROOT);assertNodeProtectedPath(work,true);
      if(contained(subject.source,work))fail();
      createPrivateFile(paths.configuration,Buffer.from(JSON.stringify({...config,configuration_file:paths.configuration,store_file:paths.store,store_lock:paths.storeLock})));
      createPrivateFile(paths.publisher,Buffer.from(JSON.stringify({...publisher,configuration:paths.configuration,issuer_capsule:paths.capsule,
        issuer_unlock:paths.unlock,artifact_directory:path.join(work,'release-assets'),native_directory:path.join(work,'native-release')})));
      createPrivateFile(paths.storeLock,Buffer.alloc(0));createPrivateFile(paths.unlock,keys[0]);
    }
    input.check();await subject.check();currentTime(manifest.not_before,manifest.expires_at);
    const installed={schema:'annex-ci-custody-installed-v1',kind,directory,bundleSha256:pin,sourceCommit:manifest.source_commit,
      sourceTree:manifest.source_tree,sourceAdmissionSha256:manifest.source_admission_sha256,notBefore:manifest.not_before,
      expiresAt:manifest.expires_at,rootSha256:manifest.root_sha256,paths,
      files:Object.values(paths).filter(file=>fs.existsSync(file)).map(file=>({path:file,sha256:digestFile(file,MAX_BUNDLE).sha256}))};
    const installation=path.join(directory,'installation.json');createPrivateFile(installation,Buffer.from(JSON.stringify(installed)));
    appendEnvironment(kind==='runtime'?{ANNEX_CI_RUNTIME_CONFIG:installation,ANNEX_DEVICE_AUTHORITY_CONFIG:paths.configuration}
      :{ANNEX_RELEASE_PUBLISHER:paths.executable,ANNEX_RELEASE_PUBLISHER_SHA256:digestFile(paths.executable,192*1024*1024).sha256,
        ANNEX_RELEASE_PUBLISHER_CONFIG:paths.publisher});
    complete=true;return {schema:'annex-ci-custody-installed-v1',kind,installation,bundleSha256:pin,expiresAt:manifest.expires_at};
  }finally{
    input?.close();for(const key of keys)key.fill(0);
    if(!complete)fs.rmSync(directory,{recursive:true,force:true});
  }
}
export function readRuntimeCustody(file=process.env.ANNEX_CI_RUNTIME_CONFIG){
  const record=jsonFile(file,65536);
  requireExact(record,['schema','kind','directory','bundleSha256','sourceCommit','sourceTree','sourceAdmissionSha256','notBefore','expiresAt','rootSha256','paths','files']);
  if(record.schema!=='annex-ci-custody-installed-v1'||record.kind!=='runtime'||!SHA.test(record.bundleSha256)||!Array.isArray(record.files))fail();
  currentTime(record.notBefore,record.expiresAt);
  const paths=relocations('runtime',absolute(record.directory));
  if(JSON.stringify(paths)!==JSON.stringify(record.paths)||record.files.length!==Object.keys(paths).length)fail();
  const retained=protectedInput(file,65536),entries=[];
  try{
    for(const [key,selected]of Object.entries(paths)){
      const item=record.files.find(row=>row.path===selected);
      if(!item||!SHA.test(item.sha256)||digestFile(selected,MAX_BUNDLE).sha256!==item.sha256)fail();
      // Empty stable lock files are admitted separately, then owned by the
      // native AtomicFile. They carry no signer/key state.
      if(!key.endsWith('Lock'))entries.push(protectedInput(selected,MAX_JSON));
      else{assertNodeProtectedPath(selected);if(ordinary(selected).size!==0)fail();}
    }
    return {record,paths,check(){
      currentTime(record.notBefore,record.expiresAt);retained.check();
      for(const entry of entries)entry.check();
      for(const item of record.files)if(digestFile(item.path,MAX_BUNDLE).sha256!==item.sha256)fail();
    },routingSeed(){return protectedBytes(paths.routing,32);},close(){for(const entry of entries.reverse())entry.close();retained.close();}};
  }catch(error){for(const entry of entries.reverse())entry.close();retained.close();throw error;}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let secret=suppliedUnlocks;suppliedUnlocks='';
  try{
    const [operation,...args]=process.argv.slice(2);let result;
    if(operation==='export'&&args.length===2&&args[0]==='--input')result=await exportBundle(args[1]);
    else if(operation==='install'&&args.length===4&&args[0]==='--kind'&&args[2]==='--directory')result=await installCustody(args[1],args[3],secret);
    else fail();
    secret='';process.stdout.write(JSON.stringify(result)+'\n');
  }catch{secret='';process.stderr.write('ANNEX_CI_CUSTODY_REFUSED\n');process.exitCode=1;}
}
