#!/usr/bin/env node
/** Preserve the existing production --check gate using independently selected
 * runtime custody. No routing key, issuer, root, or approval is generated. */
import fs from 'node:fs';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {readRuntimeCustody} from './release-custody.mjs';
import {releaseSourceContext} from './release-source-context.mjs';
import {createPrivateDirectory,createPrivateFile,ordinary,readBytes,contained,digestFile}
  from '../third_party/rtc/tools/release/files.mjs';
import {assertNodeProtectedPath} from '../third_party/rtc/tools/release/authority-sdk.mjs';
const fail=()=>{throw new Error('ANNEX_RELEASE_RUNTIME_CHECK_REFUSED');};
function environment(){
  const env={};
  for(const key of ['PATH','SystemRoot','WINDIR','HOME','USERPROFILE','TMPDIR','TEMP','TMP','DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG'])
    if(process.env[key])env[key]=process.env[key];
  return env;
}
function command(file,args,{cwd,env,maximum=4*1024*1024,timeout=300000,capture=false}={}){
  return new Promise((resolve,reject)=>{
    const child=spawn(file,args,{cwd,env:env||environment(),stdio:['ignore','pipe','pipe'],windowsHide:true,detached:process.platform!=='win32'});
    let length=0,settled=false;const chunks=[];
    const terminate=()=>{try{if(process.platform!=='win32'&&child.pid)process.kill(-child.pid,'SIGKILL');else child.kill('SIGKILL');}catch{}};
    const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);process.off('SIGINT',cancel);process.off('SIGTERM',cancel);
      for(const chunk of chunks)if(error)chunk.fill(0);error?reject(error):resolve(value);};
    const cancel=()=>{terminate();finish(new Error('ANNEX_RELEASE_RUNTIME_CHECK_REFUSED'));};
    const timer=setTimeout(cancel,timeout);process.once('SIGINT',cancel);process.once('SIGTERM',cancel);
    const receive=(bytes,stdout)=>{length+=bytes.length;if(length>maximum){cancel();return;}if(capture&&stdout)chunks.push(Buffer.from(bytes));};
    child.stdout.on('data',bytes=>receive(bytes,true));child.stderr.on('data',bytes=>receive(bytes,false));
    child.on('error',cancel);child.on('close',code=>{
      if(code!==0){finish(new Error('ANNEX_RELEASE_RUNTIME_CHECK_REFUSED'));return;}
      const value=capture?Buffer.concat(chunks).toString('utf8'):undefined;for(const chunk of chunks)chunk.fill(0);finish(null,value);
    });
  });
}
function copy(source,destination,maximum=4*1024*1024){const bytes=readBytes(source,maximum);try{createPrivateFile(destination,bytes);}finally{bytes.fill(0);}}
function containerConfiguration(custody,stage){
  for(const name of ['public','current','floor','capsule','unlock'])createPrivateDirectory(path.join(stage,name));
  const config=JSON.parse(readBytes(custody.paths.configuration,65536).toString('utf8'));
  const selected={current_file:'/custody/current/chain.json',current_lock:'/custody/current/current.lock',
    floor_file:'/custody/floor/floor.json',floor_lock:'/custody/floor/floor.lock',
    signer_capsule:'/custody/capsule/issuer.bin',signer_unlock:'/custody/unlock/issuer.bin'};
  createPrivateFile(path.join(stage,'public/configuration.json'),Buffer.from(JSON.stringify({...config,...selected})));
  copy(custody.paths.current,path.join(stage,'current/chain.json'));
  copy(custody.paths.floor,path.join(stage,'floor/floor.json'));
  copy(custody.paths.capsule,path.join(stage,'capsule/issuer.bin'));
  copy(custody.paths.unlock,path.join(stage,'unlock/issuer.bin'),32);
  createPrivateFile(path.join(stage,'current/current.lock'),Buffer.alloc(0));
  createPrivateFile(path.join(stage,'floor/floor.lock'),Buffer.alloc(0));custody.check();
}
async function main(){
  const args=process.argv.slice(2);
  if(args.length!==2||!['--binary','--image'].includes(args[0])||process.platform!=='linux')fail();
  const subject=await releaseSourceContext(),custody=readRuntimeCustody();
  let seed,stage,volume,container,childEnvironment;
  try{
    const record=custody.record;
    if(record.sourceCommit!==subject.admission.sourceCommit||record.sourceTree!==subject.admission.sourceTree||
      record.sourceAdmissionSha256!==subject.admission.manifestSha256)fail();
    const work=process.env.ANNEX_RELEASE_WORK_ROOT;
    if(!work||!path.isAbsolute(work)||contained(subject.source,work))fail();assertNodeProtectedPath(work,true);
    stage=path.join(work,'runtime-check-'+randomBytes(12).toString('hex'));createPrivateDirectory(stage);
    seed=custody.routingSeed();if(seed.length!==32)fail();
    const env=childEnvironment={...environment(),ANNEX_BUILD_PROFILE:'production',ANNEX_CORS_ORIGINS:'https://example.invalid',
      ANNEX_SIGNING_KEY:seed.toString('hex'),ANNEX_PORT:'0',ANNEX_DEVICE_AUTHORITY_CONFIG:custody.paths.configuration};
    custody.check();await subject.check();
    if(args[0]==='--binary'){
      const binary=args[1];if(!path.isAbsolute(binary)||contained(subject.source,binary)||!contained(work,binary))fail();
      const before=ordinary(binary),pin=digestFile(binary,512*1024*1024).sha256;
      env.ANNEX_DB_PATH=path.join(stage,'check.db');
      await command(binary,['--check'],{cwd:path.dirname(binary),env});
      const after=ordinary(binary);
      if(before.dev!==after.dev||before.ino!==after.ino||digestFile(binary,512*1024*1024).sha256!==pin)fail();
    }else{
      const image=args[1];if(!/^ghcr\.io\/seismicgear\/annex:[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(image))fail();
      const user=(await command('docker',['image','inspect','--format','{{.Config.User}}',image],{capture:true,maximum:4096,timeout:30000})).trim();
      if(!['annex','10001','10001:10001'].includes(user))fail();
      containerConfiguration(custody,stage);if(stage.includes(','))fail();
      volume='annex-ci-custody-'+randomBytes(12).toString('hex');container=volume+'-check';
      await command('docker',['volume','create',volume],{maximum:4096,timeout:30000});
      // This fixed, short import phase initializes only the new ephemeral volume.
      // The actual existing --check runs under the image's original UID 10001.
      const copyScript='set -eu; umask 077; chmod 700 /custody; cp -R /input/public /input/current /input/floor /input/capsule /input/unlock /custody/; chown -R 10001:10001 /custody';
      await command('docker',['run','--rm','--network','none','--user','0:0','--cap-drop','ALL','--cap-add','CHOWN',
        '--cap-add','DAC_OVERRIDE','--security-opt','no-new-privileges','--entrypoint','/bin/sh',
        '--mount','type=bind,src='+stage+',dst=/input,readonly','--mount','type=volume,src='+volume+',dst=/custody',
        image,'-c',copyScript],{timeout:30000});
      custody.check();
      env.ANNEX_DEVICE_AUTHORITY_CONFIG='/custody/public/configuration.json';env.ANNEX_DB_PATH='/tmp/check.db';
      const childArgs=['run','--rm','--name',container,'--network','none','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--entrypoint','/app/annex-server','--mount','type=volume,src='+volume+',dst=/custody'];
      for(const name of ['ANNEX_BUILD_PROFILE','ANNEX_CORS_ORIGINS','ANNEX_SIGNING_KEY','ANNEX_PORT','ANNEX_DEVICE_AUTHORITY_CONFIG','ANNEX_DB_PATH'])
        childArgs.push('--env',name);
      childArgs.push(image,'--check');await command('docker',childArgs,{env});
    }
    delete env.ANNEX_SIGNING_KEY;custody.check();await subject.check();
    process.stdout.write(JSON.stringify({schema:'annex-release-runtime-check-v1',kind:args[0].slice(2),
      sourceCommit:record.sourceCommit,sourceTree:record.sourceTree,sourceAdmissionSha256:record.sourceAdmissionSha256,
      custodyBundleSha256:record.bundleSha256,current:true})+'\n');
  }finally{
    if(childEnvironment)delete childEnvironment.ANNEX_SIGNING_KEY;
    seed?.fill(0);custody.close();
    if(container)await command('docker',['rm','--force',container],{timeout:30000,maximum:4096}).catch(()=>{});
    if(volume)await command('docker',['volume','rm','--force',volume],{timeout:30000,maximum:4096}).catch(()=>{});
    if(stage)fs.rmSync(stage,{recursive:true,force:true});
  }
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().catch(()=>{process.stderr.write('ANNEX_RELEASE_RUNTIME_CHECK_REFUSED\n');process.exitCode=1;});
}
