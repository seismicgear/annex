import { createHash } from 'node:crypto';
import { readFileSync, lstatSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root=path.dirname(fileURLToPath(import.meta.url)),vendor=path.join(root,'vendor/constellation-sdk');
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const manifest=JSON.parse(readFileSync(path.join(root,'vendor/constellation-sdk-source.json'),'utf8'));
if(manifest.repository!=='seismicgear/constellation-sdk'||manifest.commit!=='3201539023e5976c462941af2086b2da8e8604a0'||manifest.tree!=='3a5bbd33d1278976133da43b3e8bdde97aa3acc5'||manifest.files.length!==27)throw new Error('RTC_SDK_SOURCE_PIN');
for(const file of manifest.files){const absolute=path.join(vendor,file.path),stat=lstatSync(absolute),bytes=readFileSync(absolute);
  if(!stat.isFile()||stat.isSymbolicLink()||realpathSync(absolute)!==absolute||stat.nlink!==1||bytes.length!==file.bytes||digest(bytes)!==file.sha256||
      createHash('sha1').update(Buffer.from(`blob ${bytes.length}\0`)).update(bytes).digest('hex')!==file.gitBlob)throw new Error('RTC_SDK_SOURCE_PIN');
}
for(const [script,args,cwd] of [
  [path.join(root,'node_modules/typescript/bin/tsc'),['-p',path.join(vendor,'packages/protocol/tsconfig.json')],root],
  [path.join(vendor,'scripts/copy-assets.mjs'),[],path.join(vendor,'packages/protocol')],
]){const result=spawnSync(process.execPath,[script,...args],{cwd,env:process.env,stdio:'inherit',timeout:180000});if(result.error||result.signal||result.status!==0)throw new Error('RTC_SDK_BUILD_FAILED');}
const files=[];
function walk(directory,prefix){for(const entry of readdirSync(directory,{withFileTypes:true})){const file=path.join(directory,entry.name),relative=prefix+entry.name;
  if(entry.isDirectory()&&!entry.isSymbolicLink())walk(file,relative+'/');else{if(!entry.isFile()||entry.isSymbolicLink())throw new Error('RTC_SDK_BUILD_FILE');const bytes=readFileSync(file);files.push({path:relative,sha256:digest(bytes),bytes:bytes.length});}}}
walk(path.join(vendor,'packages/protocol/dist'),'packages/protocol/dist/');files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
writeFileSync(path.join(root,'vendor/constellation-sdk-build.json'),JSON.stringify({schema:'ki.rtc.sdk-build.v1',commit:manifest.commit,
  sourceManifestSha256:digest(readFileSync(path.join(root,'vendor/constellation-sdk-source.json'))),lockSha256:digest(readFileSync(path.join(root,'package-lock.json'))),files},null,2)+'\n');
