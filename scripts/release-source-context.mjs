import fs from 'node:fs/promises';
import {constants} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {admitBuildSource} from './native-build-environment.mjs';
import {assertPrivateSdkRuntimePath,protectCreatedSdkRuntimePath}
  from '../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
const harness=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const fail=()=>{throw new Error('ANNEX_RELEASE_SOURCE_REFUSED');};
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeMs===b.mtimeMs&&a.ctimeMs===b.ctimeMs;
async function held(file,maximum){
  if(!path.isAbsolute(file)||await fs.realpath(file)!==file)fail();
  for(let at=file;;at=path.dirname(at)){if((await fs.lstat(at)).isSymbolicLink())fail();if(path.dirname(at)===at)break;}
  const handle=await fs.open(file,constants.O_RDONLY|(constants.O_NOFOLLOW||0));
  try{
    const before=await handle.stat();
    if(!before.isFile()||before.nlink!==1||before.size>maximum||!same(before,await fs.lstat(file)))fail();
    return {handle,before,async check(){if(!same(before,await handle.stat())||!same(before,await fs.lstat(file)))fail();}};
  }catch(error){await handle.close();throw error;}
}
export async function releaseSourceContext(environment=process.env){
  let selected={...environment},record;
  const file=environment.ANNEX_RELEASE_SUBJECT_ENVIRONMENT_FILE;
  if(file){
    assertPrivateSdkRuntimePath(path.dirname(file),true);assertPrivateSdkRuntimePath(file);
    const input=await held(file,65536);
    try{
      const raw=await input.handle.readFile();await input.check();
      const value=JSON.parse(raw.toString('utf8'));
      const fields=['ANNEX_ADMITTED_SOURCE_ROOT','ANNEX_SOURCE_COMMIT','ANNEX_SOURCE_TREE',
        'KI_RTC_SOURCE_CUSTODY','KI_SDK_RUNTIME_MANIFEST_FILE','KI_SDK_RUNTIME_MANIFEST_SHA256'];
      for(const name of fields)if(typeof value[name]!=='string'||!value[name]||/[\0\r\n]/.test(value[name]))fail();
      for(const name of fields)selected[name]=value[name];
      record={file,sha256:digest(raw)};
    }finally{await input.handle.close();}
  }
  const source=selected.ANNEX_ADMITTED_SOURCE_ROOT||harness;
  if(!path.isAbsolute(source)||await fs.realpath(source)!==source)fail();
  const admission=await admitBuildSource(source,selected);
  if(admission.sourceCommit!==selected.ANNEX_SOURCE_COMMIT||admission.sourceTree!==selected.ANNEX_SOURCE_TREE)fail();
  const check=async()=>{
    if(record){
      assertPrivateSdkRuntimePath(record.file);
      const input=await held(record.file,65536);
      try{if(digest(await input.handle.readFile())!==record.sha256)fail();await input.check();}
      finally{await input.handle.close();}
    }
    const current=await admitBuildSource(source,selected);
    if(current.manifestSha256!==admission.manifestSha256||current.sourceCommit!==admission.sourceCommit
      ||current.sourceTree!==admission.sourceTree)fail();
    return current;
  };
  return Object.freeze({source,environment:selected,admission,check});
}
export async function copyReleaseSource(destination,environment=process.env){
  const context=await releaseSourceContext(environment);
  const relative=path.relative(context.source,destination);
  if(!path.isAbsolute(destination)||!relative||(!relative.startsWith('..'+path.sep)&&relative!=='..'&&!path.isAbsolute(relative)))fail();
  assertPrivateSdkRuntimePath(path.dirname(destination),true);
  await fs.mkdir(destination,{mode:0o700});protectCreatedSdkRuntimePath(destination,true);
  let count=0,total=0;
  const copy=async(from,to,depth)=>{
    if(depth>32)fail();
    for(const item of await fs.readdir(from,{withFileTypes:true})){
      if(item.name==='.git'||item.isSymbolicLink())fail();
      const input=path.join(from,item.name),output=path.join(to,item.name);
      if(item.isDirectory()){
        await fs.mkdir(output,{mode:0o700});protectCreatedSdkRuntimePath(output,true);await copy(input,output,depth+1);
      }else{
        if(!item.isFile()||++count>65536)fail();
        const opened=await held(input,2*1024**3);let target;
        try{
          total+=opened.before.size;if(total>8*1024**3)fail();
          target=await fs.open(output,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW||0),
            opened.before.mode&0o111?0o700:0o600);
          protectCreatedSdkRuntimePath(output);
          const buffer=Buffer.alloc(65536);let offset=0;
          try{while(offset<opened.before.size){
            const {bytesRead}=await opened.handle.read(buffer,0,Math.min(buffer.length,opened.before.size-offset),offset);
            if(!bytesRead)fail();offset+=bytesRead;let written=0;
            while(written<bytesRead){const result=await target.write(buffer,written,bytesRead-written);if(!result.bytesWritten)fail();written+=result.bytesWritten;}
          }}finally{buffer.fill(0);}
          await opened.check();await target.sync();
        }finally{await target?.close();await opened.handle.close();}
      }
    }
  };
  try{await copy(context.source,destination,0);await context.check();}
  catch(error){await fs.rm(destination,{recursive:true,force:true});throw error;}
  return {schema:'annex-release-source-copy-v1',source:context.source,copy:destination,
    sourceCommit:context.admission.sourceCommit,sourceTree:context.admission.sourceTree,
    sourceSha256:context.admission.manifestSha256,files:count,bytes:total};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    const args=process.argv.slice(2);
    if(args.length===2&&args[0]==='--copy')process.stdout.write(JSON.stringify(await copyReleaseSource(args[1]))+'\n');
    else if(!args.length)process.stdout.write(JSON.stringify((await releaseSourceContext()).admission)+'\n');
    else fail();
  }catch{process.stderr.write('ANNEX_RELEASE_SOURCE_REFUSED\n');process.exitCode=1;}
}
