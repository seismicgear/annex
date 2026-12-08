#!/usr/bin/env node
// Exact read-only GitHub release acquisition over the admitted hybrid socket.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hybridFetch, downloadHybrid } from './release-hybrid-http.mjs';
import { admitBuildSource } from './native-build-environment.mjs';
const source=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const refused=()=>{throw new Error('ANNEX_RELEASE_ACQUISITION_REFUSED');};
async function main(){
  await admitBuildSource(source);
  if(process.env.GITHUB_REPOSITORY!=='seismicgear/annex')refused();
  const token=process.env.GH_TOKEN;
  if(typeof token!=='string'||!token.length||token.length>4096||/[\r\n]/.test(token))refused();
  const [operation,first,...rest]=process.argv.slice(2);
  const headers={Accept:'application/vnd.github+json',Authorization:'Bearer '+token,
    'X-GitHub-Api-Version':'2022-11-28','User-Agent':'annex-release-acquisition'};
  if(operation==='json'&&rest.length===0){
    if(!/^repos\/seismicgear\/annex\/[A-Za-z0-9_./?=&%+-]{1,2048}$/.test(first)||first.includes('..'))refused();
    const response=await hybridFetch('https://api.github.com/'+first,
      {headers,redirect:'error',timeoutMs:30000,maxResponseBytes:16*1024*1024});
    if(!response.ok)refused();
    const value=await response.json();process.stdout.write(JSON.stringify(value)+'\n');return;
  }
  if(operation==='artifact'&&rest.length===3){
    const [destination,pin,bytesText]=rest,bytes=Number(bytesText);
    if(!/^[1-9][0-9]*$/.test(first)||!path.isAbsolute(destination)||!/^sha256:[a-f0-9]{64}$/.test(pin)
      ||!/^[1-9][0-9]*$/.test(bytesText)||!Number.isSafeInteger(bytes)||bytes>6*1024**3)refused();
    const response=await hybridFetch('https://api.github.com/repos/seismicgear/annex/actions/artifacts/'+first+'/zip',
      {headers,redirect:'manual',timeoutMs:30000,maxResponseBytes:65536});
    if(response.status!==302)refused();
    const target=new URL(response.headers.get('location'));
    if(target.protocol!=='https:'||target.username||target.password||target.hash)refused();
    await response.body?.cancel();
    const result=await downloadHybrid(target,{destination,expectedSha256:pin.slice(7),maximumBytes:bytes,
      timeoutMs:1200000,maximumRedirects:3});
    if(result.bytes!==bytes)refused();
    process.stdout.write(JSON.stringify({sha256:result.sha256,bytes:result.bytes})+'\n');return;
  }
  refused();
}
main().catch(()=>{process.stderr.write('ANNEX_RELEASE_ACQUISITION_REFUSED\n');process.exitCode=1;});
