#!/usr/bin/env node
// Pinned static signatures and controlled-authority TLS. AWS-LC owns relay TLS.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {appendFile,lstat,mkdir,mkdtemp,open,readFile,readdir,rename,rm,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';

const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
export const OPENSSL_SOURCE=Object.freeze({version:'3.5.10',bytes:53337293,
 sha256:'809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03',
 url:'https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz'});
const flags=Object.freeze(['no-shared','no-tests','no-apps','no-module','no-legacy','no-engine']);
const targetName=target=>target.replaceAll('-','_').toUpperCase();
const present=path=>lstat(path).catch(error=>{if(error.code==='ENOENT')return null;throw error;});

export function runtimeCryptoTarget({platform=process.platform,architecture=process.arch,target}={}){
 const native={linux:{x64:'x86_64-unknown-linux-gnu',arm64:'aarch64-unknown-linux-gnu'},
  darwin:{x64:'x86_64-apple-darwin',arm64:'aarch64-apple-darwin'},win32:{x64:'x86_64-pc-windows-msvc'}}[platform]?.[architecture];
 target||=native;
 const recipe={
  'x86_64-unknown-linux-gnu':{configure:'linux-x86_64',compiler:'cc',libraries:['libcrypto.a','libssl.a'],link:['-ldl','-pthread']},
  'aarch64-unknown-linux-gnu':{configure:'linux-aarch64',compiler:'cc',libraries:['libcrypto.a','libssl.a'],link:['-ldl','-pthread']},
  'x86_64-apple-darwin':{configure:'darwin64-x86_64-cc',compiler:'cc',libraries:['libcrypto.a','libssl.a'],link:[]},
  'aarch64-apple-darwin':{configure:'darwin64-arm64-cc',compiler:'cc',libraries:['libcrypto.a','libssl.a'],link:[]},
  'x86_64-pc-windows-msvc':{configure:'VC-WIN64A',compiler:'cl.exe',libraries:['libcrypto.lib','libssl.lib'],link:['ws2_32.lib','gdi32.lib','advapi32.lib','crypt32.lib','user32.lib'],msvc:true},
  'x86_64-pc-windows-gnu':{configure:'mingw64',compiler:'x86_64-w64-mingw32-gcc',libraries:['libcrypto.a','libssl.a'],link:['-lws2_32','-lgdi32','-ladvapi32','-lcrypt32','-luser32'],cross:true},
 }[target];
 if(!recipe||target!==native&&!(platform==='linux'&&architecture==='x64'&&recipe.cross))throw Error('The pinned signature provider does not support this build host/target combination.');
 return Object.freeze({...recipe,target,platform,architecture});
}

function run(program,args,{cwd,env,spawn=spawnSync,capture=false,timeout=120000}={}){
 const result=spawn(program,args,{cwd,env,encoding:'utf8',stdio:capture?'pipe':'inherit',timeout,maxBuffer:4*1024*1024});
 if(result.error)throw result.error;
 if(result.status!==0)throw Error('Pinned OpenSSL command failed: '+program+' ('+(result.status??result.signal)+')');
 return String(result.stdout||'');
}

async function ordinary(path,directory=false){
 const stat=await lstat(path);
 if(stat.isSymbolicLink()||!(directory?stat.isDirectory():stat.isFile()))throw Error('OpenSSL inputs must be ordinary '+(directory?'directories':'files')+': '+path);
 return stat;
}

async function directory(path){
 for(let current=resolve(path);;current=dirname(current)){
  const stat=await present(current);
  if(stat&&(stat.isSymbolicLink()||!stat.isDirectory()))throw Error('OpenSSL build paths must use real directories.');
  if(dirname(current)===current)break;
 }
 await mkdir(path,{recursive:true,mode:0o700});await ordinary(path,true);return path;
}

async function fileHash(path,limit){
 const stat=await ordinary(path);
 if(stat.size<1||stat.size>limit)throw Error('OpenSSL input exceeds its byte bound.');
 const hash=createHash('sha256');let bytes=0;
 for await(const chunk of createReadStream(path)){bytes+=chunk.length;if(bytes>limit)throw Error('OpenSSL input changed beyond its byte bound.');hash.update(chunk);}
 if(bytes!==stat.size)throw Error('OpenSSL input changed while it was read.');
 return {bytes,sha256:hash.digest('hex')};
}

export async function verifyOpenSslArchive(path){
 const actual=await fileHash(path,OPENSSL_SOURCE.bytes);
 if(actual.bytes!==OPENSSL_SOURCE.bytes||actual.sha256!==OPENSSL_SOURCE.sha256)throw Error('The OpenSSL source archive does not match the locked 3.5.10 bytes.');
 return actual;
}

async function sourceArchive({cache,environment,fetcher,offline}){
 const supplied=environment.FORGE_OPENSSL_SOURCE_ARCHIVE;
 if(supplied){const path=resolve(supplied);await verifyOpenSslArchive(path);return path;}
 const downloads=await directory(join(cache,'downloads')),path=join(downloads,'openssl-'+OPENSSL_SOURCE.version+'.tar.gz');
 if(await present(path)){await verifyOpenSslArchive(path);return path;}
 if(offline)throw Error('Offline OpenSSL provisioning requires the locked cached source archive.');
 const temporary=await mkdtemp(join(downloads,'.download-'));
 try{
  const output=join(temporary,'source.tar.gz'),controller=new AbortController(),timer=setTimeout(()=>controller.abort(),120000);timer.unref?.();
  try{
   const response=await fetcher(OPENSSL_SOURCE.url,{credentials:'omit',signal:controller.signal});
   if(!response.ok||!response.body)throw Error('The pinned OpenSSL source download was refused.');
   const length=response.headers?.get('content-length');
   if(length!==null&&length!==undefined&&Number(length)!==OPENSSL_SOURCE.bytes)throw Error('The OpenSSL source length differs from its pin.');
   const handle=await open(output,'wx',0o600);let bytes=0;const hash=createHash('sha256');
   try{
    for await(const value of response.body){const chunk=Buffer.from(value);bytes+=chunk.length;if(bytes>OPENSSL_SOURCE.bytes)throw Error('The OpenSSL source exceeds its byte bound.');hash.update(chunk);await handle.writeFile(chunk);}
    if(bytes!==OPENSSL_SOURCE.bytes||hash.digest('hex')!==OPENSSL_SOURCE.sha256)throw Error('The OpenSSL source does not match its pinned digest.');
    await handle.sync();
   }finally{await handle.close();}
   await rename(output,path);return path;
  }finally{clearTimeout(timer);controller.abort();}
 }finally{await rm(temporary,{recursive:true,force:true});}
}

// OpenSSL's MSVC build needs the installed developer environment. Only the
// compiler's four search paths are adopted; no credentials enter build receipts.
async function compilerEnvironment(recipe,environment,spawn){
 if(!recipe.msvc)return {...environment};
 const active=spawn('cl.exe',['/?'],{env:environment,stdio:'ignore',timeout:15000});
 if(!active.error&&active.status===0)return {...environment};
 const programFiles=environment['ProgramFiles(x86)'];
 if(!programFiles)throw Error('The existing Visual Studio toolchain could not be located.');
 const vswhere=join(programFiles,'Microsoft Visual Studio','Installer','vswhere.exe');await ordinary(vswhere);
 const installation=run(vswhere,['-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath'],{env:environment,spawn,capture:true}).trim();
 if(!isAbsolute(installation)||/[\r\n"%]/.test(installation))throw Error('The Visual Studio installation path is invalid.');
 const setup=join(installation,'VC','Auxiliary','Build','vcvarsall.bat');await ordinary(setup);
 const output=run(environment.ComSpec||'cmd.exe',['/d','/s','/c','"call "'+setup+'" x64 >nul && set"'],{env:environment,spawn,capture:true});
 const env={...environment};
 for(const line of output.split(/\r?\n/)){const index=line.indexOf('=');if(index<1)continue;const name=line.slice(0,index).toUpperCase();if(['PATH','INCLUDE','LIB','LIBPATH'].includes(name))env[name]=line.slice(index+1);}
 if(!env.INCLUDE||!env.LIB)throw Error('The existing Visual Studio developer environment is incomplete.');
 return env;
}

export async function runtimeCryptoSnapshot(prefix,recipe){
 await ordinary(prefix,true);await ordinary(join(prefix,'include'),true);await ordinary(join(prefix,'include','openssl'),true);await ordinary(join(prefix,'lib'),true);
 const versionFile=await ordinary(join(prefix,'include','openssl','opensslv.h'));
 if(versionFile.size>1024*1024)throw Error('OpenSSL version header exceeds its bound.');
 const version=await readFile(join(prefix,'include','openssl','opensslv.h'),'utf8');
 for(const [name,value]of [['MAJOR',3],['MINOR',5],['PATCH',10]])if(!new RegExp('^\\s*#\\s*define\\s+OPENSSL_VERSION_'+name+'\\s+'+value+'\\s*$','m').test(version))throw Error('The signature provider headers must be pinned OpenSSL 3.5.10.');
 const files={},names=(await readdir(join(prefix,'include','openssl'))).sort();
 if(names.length<10||names.length>512)throw Error('OpenSSL header closure is outside its bound.');
 let total=0;
 for(const name of names){if(!/^[A-Za-z0-9_.-]+\.h$/.test(name))throw Error('Unexpected OpenSSL installed header.');const entry=await fileHash(join(prefix,'include','openssl',name),1024*1024);total+=entry.bytes;if(total>16*1024*1024)throw Error('OpenSSL headers exceed their bound.');files['include/openssl/'+name]=entry;}
 for(const name of recipe.libraries)files['lib/'+name]=await fileHash(join(prefix,'lib',name),128*1024*1024);
 return {schemaVersion:1,version:OPENSSL_SOURCE.version,target:recipe.target,static:true,files};
}

const probeSource=`#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>
#if OPENSSL_VERSION_MAJOR != 3 || OPENSSL_VERSION_MINOR != 5 || OPENSSL_VERSION_PATCH != 10
#error The signature build requires pinned OpenSSL 3.5.10
#endif
int main(void) {
 if (OpenSSL_version_num() != OPENSSL_VERSION_NUMBER) return 10;
 const char *names[] = {"ED25519", "ML-DSA-87", "SLH-DSA-SHA2-256s"};
 for (unsigned int i=0; i<3; ++i) {
  EVP_SIGNATURE *signature = EVP_SIGNATURE_fetch(NULL, names[i], NULL);
  EVP_PKEY_CTX *key = EVP_PKEY_CTX_new_from_name(NULL, names[i], NULL);
  if (!signature || !key) return 20 + i;
  EVP_SIGNATURE_free(signature); EVP_PKEY_CTX_free(key);
 }
 SSL_CTX *tls = SSL_CTX_new(TLS_method());
 if (!tls || !SSL_CTX_set_min_proto_version(tls, TLS1_3_VERSION)
     || !SSL_CTX_set_max_proto_version(tls, TLS1_3_VERSION)
     || !SSL_CTX_set1_groups_list(tls, "SecP384r1MLKEM1024")) return 30;
 SSL_CTX_free(tls);
 return 0;
}
`;

async function probe(prefix,recipe,environment,{spawn,runTarget,cache}){
 const temporary=await mkdtemp(join(cache,'.provider-probe-'));
 try{
  const source=join(temporary,'provider.c'),binary=join(temporary,recipe.msvc||recipe.cross?'provider.exe':'provider');await writeFile(source,probeSource,{flag:'wx',mode:0o600});
  const args=recipe.msvc?['/nologo','/std:c11','/W4','/WX','/I'+join(prefix,'include'),source,join(prefix,'lib',recipe.libraries[1]),join(prefix,'lib',recipe.libraries[0]),...recipe.link,'/Fe:'+binary]:
   ['-Wall','-Wextra','-Werror','-I'+join(prefix,'include'),source,join(prefix,'lib',recipe.libraries[1]),join(prefix,'lib',recipe.libraries[0]),...recipe.link,'-o',binary];
  run(recipe.compiler,args,{cwd:temporary,env:environment,spawn,capture:true});
  if(recipe.cross){if(typeof runTarget!=='function')throw Error('The existing Windows execution probe is required for a cross-built signature provider.');await runTarget(binary);}
  else run(binary,[],{cwd:temporary,env:{...environment,OPENSSL_CONF:'',OPENSSL_MODULES:''},spawn,timeout:15000});
 }finally{await rm(temporary,{recursive:true,force:true});}
}

export async function prepareRuntimeCrypto({sourceRoot=root,buildRoot=sourceRoot,environment=process.env,platform=process.platform,architecture=process.arch,
 target=environment.FORGE_RUNTIME_TARGET,spawn=spawnSync,fetcher=fetch,runTarget,
 allowBootstrap=environment.FORGE_BOOTSTRAP_OPENSSL==='1',
 offline=environment.CARGO_NET_OFFLINE==='true'||environment.FORGE_OPENSSL_OFFLINE==='1'}={}){
 const recipe=runtimeCryptoTarget({platform,architecture,target}),cache=await directory(join(resolve(buildRoot),'.cache','forge-crypto'));
 let env=await compilerEnvironment(recipe,environment,spawn);
 const selected=name=>env[targetName(recipe.target)+'_'+name]??env[name];
 for(const name of Object.keys(env))if(/(?:^|_)OPENSSL_(?:LIB_DIR|INCLUDE_DIR|LIBS|DYNAMIC)$/.test(name))throw Error('OpenSSL link overrides must not replace the pinned provider.');
 for(const name of ['OPENSSL_STATIC','OPENSSL_NO_VENDOR'])if(selected(name)!==undefined&&selected(name)!=='1')throw Error('OpenSSL must use the static, non-vendored provider.');
 const supplied=selected('OPENSSL_DIR'),prefix=supplied?resolve(supplied):join(cache,'openssl-'+OPENSSL_SOURCE.version+'-'+recipe.target);
 if(supplied&&!isAbsolute(supplied))throw Error('OPENSSL_DIR must be an absolute reviewed prefix.');
 if(!await present(prefix)){
  if(supplied||!allowBootstrap)throw Error('The pinned static OpenSSL prefix is missing; prepare it explicitly before an offline build.');
  const lock=prefix+'.lock';await mkdir(lock,{mode:0o700});
  try{
   const archive=await sourceArchive({cache,environment:env,fetcher,offline}),stage=await mkdtemp(join(cache,'.openssl-build-'));
   try{
    const listed=run('tar',['-tzf',archive],{env,spawn,capture:true});
    if(!listed||listed.split(/\r?\n/).filter(Boolean).some(name=>!name.startsWith('openssl-'+OPENSSL_SOURCE.version+'/')||name.split('/').includes('..')||name.includes('\\')))throw Error('The pinned OpenSSL archive layout is invalid.');
    run('tar',['-xzf',archive,'-C',stage],{env,spawn});
    const source=join(stage,'openssl-'+OPENSSL_SOURCE.version),output=join(stage,'prefix');
    const options=[...flags,'--prefix='+output,'--libdir=lib'];
    if(recipe.msvc)options.push('no-asm');
    if(recipe.cross)options.push('--cross-compile-prefix=x86_64-w64-mingw32-');
    run('perl',['Configure',recipe.configure,...options],{cwd:source,env,spawn});
    const make=recipe.msvc?'nmake':'make';
    run(make,recipe.msvc?['/NOLOGO']:['-j2'],{cwd:source,env,spawn,timeout:1200000});
    run(make,recipe.msvc?['/NOLOGO','install_sw']:['install_sw'],{cwd:source,env,spawn,timeout:120000});
    const identity=await runtimeCryptoSnapshot(output,recipe);await probe(output,recipe,env,{spawn,runTarget,cache});
    await writeFile(join(output,'forge-source.json'),JSON.stringify({schemaVersion:1,source:OPENSSL_SOURCE,target:recipe.target,
     configure:[recipe.configure,...flags,...(recipe.msvc?['no-asm']:[]),...(recipe.cross?['--cross-compile-prefix=x86_64-w64-mingw32-']:[])],identity})+'\n',{flag:'wx',mode:0o600});
    await rename(output,prefix);
   }finally{await rm(stage,{recursive:true,force:true});}
  }finally{await rm(lock,{recursive:true,force:true});}
 }
 env={...env,OPENSSL_DIR:prefix,OPENSSL_STATIC:'1',OPENSSL_NO_VENDOR:'1',
  [targetName(recipe.target)+'_OPENSSL_DIR']:prefix,[targetName(recipe.target)+'_OPENSSL_STATIC']:'1',[targetName(recipe.target)+'_OPENSSL_NO_VENDOR']:'1'};
 const identity=await runtimeCryptoSnapshot(prefix,recipe);
 if(!supplied){
  const file=join(prefix,'forge-source.json'),stat=await ordinary(file);
  if(stat.size>512*1024)throw Error('OpenSSL source receipt exceeds its bound.');
  const receipt=JSON.parse(await readFile(file,'utf8'));
  const configure=[recipe.configure,...flags,...(recipe.msvc?['no-asm']:[]),...(recipe.cross?['--cross-compile-prefix=x86_64-w64-mingw32-']:[])];
  if(receipt.schemaVersion!==1||JSON.stringify(receipt.source)!==JSON.stringify(OPENSSL_SOURCE)||receipt.target!==recipe.target
   ||JSON.stringify(receipt.configure)!==JSON.stringify(configure)||JSON.stringify(receipt.identity)!==JSON.stringify(identity))throw Error('The cached OpenSSL build does not match its pinned source and static files.');
 }
 await probe(prefix,recipe,env,{spawn,runTarget,cache});
 if(JSON.stringify(await runtimeCryptoSnapshot(prefix,recipe))!==JSON.stringify(identity))throw Error('The compiled OpenSSL inputs changed during qualification.');
 return {env,prefix,recipe,identity};
}

async function cli(){
 const args=process.argv.slice(2),flags=new Set(args);
 if(flags.size!==args.length||args.some(arg=>!['--bootstrap','--offline','--json','--github-env'].includes(arg)))throw Error('Usage: prepare-runtime-crypto.mjs [--bootstrap] [--offline] [--json | --github-env]');
 if(flags.has('--json')&&flags.has('--github-env'))throw Error('Select one environment output format.');
 const result=await prepareRuntimeCrypto({allowBootstrap:flags.has('--bootstrap'),offline:flags.has('--offline')||process.env.CARGO_NET_OFFLINE==='true'});
 const values={OPENSSL_DIR:result.prefix,OPENSSL_STATIC:'1',OPENSSL_NO_VENDOR:'1'};
 if(result.recipe.msvc)for(const key of ['PATH','INCLUDE','LIB','LIBPATH'])if(result.env[key])values[key]=result.env[key];
 if(flags.has('--github-env')){
  const destination=process.env.GITHUB_ENV;if(!destination)throw Error('The existing job environment output is required.');
  if(Object.values(values).some(value=>/[\r\n]/.test(value)))throw Error('Compiler environment values must be single lines.');
  await appendFile(destination,Object.entries(values).map(([key,value])=>key+'='+value+'\n').join(''));
 }else if(flags.has('--json'))console.log(JSON.stringify(values));
 else console.log('Verified static OpenSSL '+OPENSSL_SOURCE.version+' for '+result.recipe.target+'.');
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)await cli();
