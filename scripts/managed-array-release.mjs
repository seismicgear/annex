// Called by the reviewed, pinned Array managed publisher. This module only
// builds product bytes; the website remains the registry and storage authority.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {prepareAnnexSource,workspaceVersion,dependencyLocks,sha256,allocatedIdentity} from './managed-array-source.mjs';

export const product='annex';
export async function baseVersion({productDir,sourceRevision}){
  return workspaceVersion(execFileSync('git',['show',sourceRevision+':Cargo.toml'],{cwd:productDir,encoding:'utf8'}));
}
const moduleAt=(root,name)=>import(pathToFileURL(path.join(root,name)).href);
const ordinary=async file=>{const s=await fs.lstat(file);if(!s.isFile()||s.isSymbolicLink())throw Error('A release input must be an ordinary file.');return s;};
const inside=(parent,child)=>{const rel=path.relative(parent,child);return rel===''||(!rel.startsWith('..')&&!path.isAbsolute(rel));};

// Match the pinned tool and blocking locked command in the existing Linux CI
// gate. Windows uses its installed native executable, never the Linux binary.
export const cargoDenyVersion='0.18.6';
export async function verifyDependencyGate({productDir,run,env,execute=execFileSync}){
  const options={cwd:productDir,env,windowsHide:true};
  const version=execute('cargo-deny',['--version'],{...options,encoding:'utf8'}).trim();
  if(version!=='cargo-deny '+cargoDenyVersion)throw Error('The existing release host requires cargo-deny '+cargoDenyVersion+'.');
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'annex-managed-dependency-gate-'));
  try{
    const metadata=path.join(directory,'metadata.json');
    const bytes=execute('cargo',['metadata','--locked','--all-features','--format-version','1'],{...options,maxBuffer:64*1024*1024});
    await fs.writeFile(metadata,bytes,{flag:'wx'});
    await run(process.execPath,['scripts/verify-dependency-backports.mjs','--metadata',metadata],options);
    await run(process.execPath,['scripts/verify-dependency-maintenance.mjs','--metadata',metadata],options);
    await run(process.execPath,['--test','scripts/tests/dependency-backports.test.mjs','scripts/tests/dependency-maintenance.test.mjs'],options);
    await run('cargo',['test','--locked','--manifest-path','scripts/dtls-regressions/Cargo.toml','--lib','supported_group_regression'],options);
    await run('cargo',['test','--locked','--release','--manifest-path','scripts/updater-archive-regressions/Cargo.toml'],options);
    await run('cargo-deny',['--all-features','--locked','check','--disable-fetch','--metadata-path',metadata],options);
  }finally{await fs.rm(directory,{recursive:true,force:true});}
}

export async function verifySourceGates({productDir,sourceRevision,run,env,execute=execFileSync}){
  const options={cwd:productDir,env};
  await verifyDependencyGate({productDir,run,env,execute});
  for(const prefix of ['client','zk','tools/tauri-cli'])await run('npm',['ci','--prefix',prefix,'--no-audit','--no-fund',...(prefix==='tools/tauri-cli'?['--ignore-scripts']:[])],options);
  await run(process.execPath,['scripts/verify-libclang.mjs'],options);
  await run('bash',['scripts/tests/version-sync.test.sh'],options);
  await run('bash',['scripts/verify-production-rejects-dev-fixtures.sh'],options);
  const tests=['managed-array-release','desktop-assets','desktop-download','pinned-git-source','desktop-release','windows-runtime','release-write-eligibility','release-draft-upload'];
  await run(process.execPath,['--test',...tests.map(name=>'scripts/tests/'+name+'.test.mjs')],options);
  await run('npm',['--prefix','client','test'],{cwd:productDir,env:{...env,VITEST_MAX_WORKERS:env?.VITEST_MAX_WORKERS||'4'}});
  const admittedRoot=env?.ANNEX_ADMITTED_SOURCE_ROOT?path.resolve(env.ANNEX_ADMITTED_SOURCE_ROOT):null;
  const cargoRoot=admittedRoot||productDir;
  let tempTarget=null;
  let targetDir=env?.CARGO_TARGET_DIR?path.resolve(env.CARGO_TARGET_DIR):null;
  if(!targetDir||inside(cargoRoot,targetDir)){
    tempTarget=await fs.mkdtemp(path.join(os.tmpdir(),'annex-verify-target-'));
    targetDir=tempTarget;
  }
  const cargoOptions={cwd:cargoRoot,env:{...env,CARGO_TARGET_DIR:targetDir}};
  try{
    // Warm non-WebRTC workspace crates in parallel, then serialize full workspace test compilation so build_gate-protected native crates run with the exact workspace-unified feature graph.
    await run('cargo',['build','--locked','--tests','--workspace','--exclude','annex-desktop','--exclude','annex-voice','--exclude','annex-server','--exclude','annex-federation'],cargoOptions);
    await run('cargo',['test','--locked','--workspace','--exclude','annex-desktop','--no-run','-j','1'],cargoOptions);
    await run('cargo',['test','--locked','--workspace','--exclude','annex-desktop'],cargoOptions);
    await run('cargo',['test','--locked','--manifest-path','scripts/array-update-regressions/Cargo.toml'],cargoOptions);
  }finally{
    if(tempTarget)await fs.rm(tempTarget,{recursive:true,force:true});
  }
  if(execute('git',['rev-parse','HEAD'],options).toString().trim()!==sourceRevision)throw Error('Annex source changed during verification.');
}

export async function verifyProduct({productDir,sourceRevision,arrayDir,run,env}){
  if(process.platform!=='win32'||process.arch!=='x64')throw Error('Managed Annex release packaging requires the existing Windows x64 build host.');
  const {testEnvironment}=await moduleAt(arrayDir,'scripts/managed-release.mjs');
  await verifySourceGates({productDir,sourceRevision,run,env:testEnvironment(env)});
}

export function managedTauriConfiguration({version}){
  return {version,bundle:{targets:['nsis'],createUpdaterArtifacts:false,windows:{signCommand:null,certificateThumbprint:null}},plugins:{updater:null}};
}

async function admittedSourceReceipt({productDir,admittedRoot,identity}){
  const lockHashes={};
  for(const name of dependencyLocks){
    const admittedHash=sha256(await fs.readFile(path.join(admittedRoot,name)));
    const productHash=sha256(await fs.readFile(path.join(productDir,name)));
    if(admittedHash!==productHash)throw Error('Admitted dependency lock does not match verified source: '+name+'.');
    lockHashes[name]=admittedHash;
  }
  return {
    ...identity,
    versionOverride:null,
    sourceFiles:{...lockHashes},
    packagedFiles:{...lockHashes},
    sourceDependencyLocks:{...lockHashes},
    packagedDependencyLocks:{...lockHashes},
  };
}

export async function buildProduct({productDir,sourceRevision,version,buildId,builtAt,out,policyFile,arrayDir,run,env}){
  if(process.platform!=='win32'||process.arch!=='x64')throw Error('Managed Annex release packaging requires the existing Windows x64 build host.');
  const [{testEnvironment},{createRunner,createPowerShell},{fileVersionScript},
    {sha256File},{artifactRecord,unsignedEvidence,writeReleaseArtifacts},{readPe}]=await Promise.all([
    moduleAt(arrayDir,'scripts/managed-release.mjs'),moduleAt(arrayDir,'scripts/signing/exec.mjs'),
    moduleAt(arrayDir,'scripts/signing/windows.mjs'),moduleAt(arrayDir,'scripts/signing/session.mjs'),
    moduleAt(arrayDir,'scripts/signing/release-metadata.mjs'),moduleAt(arrayDir,'scripts/signing/pe.mjs')]);
  const clean=testEnvironment(env),powershell=createPowerShell(createRunner({env:clean}));
  const policyBytes=await fs.readFile(policyFile);
  if(JSON.parse(policyBytes).trustMode!=='managed')throw Error('Managed Windows packaging requires the approved release metadata policy.');
  await fs.mkdir(out,{recursive:true});if((await fs.readdir(out)).length)throw Error('Choose a new empty managed Annex artifact directory.');
  const work=await fs.mkdtemp(path.join(os.tmpdir(),'annex-array-release-'));
  try{
    const admittedRoot=clean.ANNEX_ADMITTED_SOURCE_ROOT?path.resolve(clean.ANNEX_ADMITTED_SOURCE_ROOT):null;
    const useAdmitted=Boolean(admittedRoot&&workspaceVersion(await fs.readFile(path.join(admittedRoot,'Cargo.toml'),'utf8'))===version);
    const identity=allocatedIdentity({sourceRevision,version,buildId,builtAt});
    let source,receipt;
    if(useAdmitted){
      source=admittedRoot;
      receipt=await admittedSourceReceipt({productDir,admittedRoot,identity});
    }else{
      ({source,receipt}=await prepareAnnexSource({productDir,sourceRevision,version,buildId,builtAt,destination:path.join(work,'source'),run,env:clean}));
      // Reuse only dependencies installed by npm ci against the recorded source
      // locks. The version transformation does not change a dependency entry.
      for(const prefix of ['client','zk','tools/tauri-cli']){
        const lock=prefix+'/package-lock.json';
        if(sha256(await fs.readFile(path.join(productDir,lock)))!==receipt.sourceDependencyLocks[lock])throw Error('Verified dependency lock changed before packaging.');
        await fs.symlink(path.join(productDir,prefix,'node_modules'),path.join(source,prefix,'node_modules'),'junction');
      }
    }
    const targetDir=clean.CARGO_TARGET_DIR&&!inside(source,path.resolve(clean.CARGO_TARGET_DIR))
      ?path.resolve(clean.CARGO_TARGET_DIR):path.join(work,'target');
    const buildEnv={...clean,ANNEX_BUILD_PROFILE:'production',CMAKE_ARGS:'-DCMAKE_POLICY_VERSION_MINIMUM=3.5',
      CARGO_TARGET_DIR:targetDir,ANNEX_RELEASE_BUILD_ID:buildId,ANNEX_RELEASE_SOURCE_REVISION:sourceRevision};
    const options={cwd:source,env:buildEnv};
    await run(process.execPath,['scripts/verify-artifacts.js','--all'],{cwd:path.join(useAdmitted?productDir:source,'zk'),env:buildEnv});
    await run(process.execPath,['scripts/verify-ceremony.js'],{cwd:path.join(useAdmitted?productDir:source,'zk'),env:buildEnv});
    const assetsDir=useAdmitted?path.join(work,'desktop-assets'):null;
    const prepArgs=['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','scripts/prepare-desktop-assets.ps1','-WorkDir',path.join(work,'native-assets')];
    const verifyAssetArgs=['scripts/prepare-desktop-assets.mjs','--verify','--target','x86_64-pc-windows-msvc'];
    if(assetsDir){
      await fs.mkdir(assetsDir,{recursive:true});
      prepArgs.push('-AssetsDir',assetsDir);
      verifyAssetArgs.push('--assets-dir',assetsDir);
    }
    await run('powershell.exe',prepArgs,options);
    await run(process.execPath,verifyAssetArgs,options);
    await run('cargo',['metadata','--locked','--no-deps','--format-version','1'],options);
    await run('cargo',['build','--locked','--release','--target','x86_64-pc-windows-msvc','--workspace','--exclude','annex-desktop','--exclude','annex-voice','--exclude','annex-server','--exclude','annex-federation'],options);
    await run('cargo',['build','--locked','--release','--target','x86_64-pc-windows-msvc','-j','1','-p','annex-desktop'],options);
    const desktop=path.join(source,'crates/annex-desktop');
    const tauri=path.join(useAdmitted?productDir:source,'tools/tauri-cli/node_modules/@tauri-apps/cli/tauri.js');
    const sourceConfig=JSON.parse(await fs.readFile(path.join(desktop,'tauri.conf.json'),'utf8'));
    if(sourceConfig.build?.beforeBundleCommand)throw Error('A new beforeBundleCommand needs explicit credential-free staging before managed packaging.');
    const tauriConfig=managedTauriConfiguration({version});
    if(useAdmitted){
      const clientDist=path.join(work,'client-dist');
      await run('npm',['--prefix',path.join(productDir,'client'),'run','build','--','--outDir',clientDist],{cwd:productDir,env:buildEnv});
      const winResources=JSON.parse(await fs.readFile(path.join(desktop,'tauri.windows.conf.json'),'utf8')).bundle.resources;
      const resources={};
      for(const [item,destination] of Object.entries(winResources)){
        const asset=item.startsWith('../../assets/');
        const from=asset?path.join(assetsDir,item.slice('../../assets/'.length)):path.resolve(desktop,item);
        resources[from+(item.endsWith('/')?path.sep:'')]=destination;
      }
      tauriConfig.build={frontendDist:clientDist,beforeBuildCommand:null};
      tauriConfig.bundle={...tauriConfig.bundle,resources};
    }
    const configurationFile=path.join(work,'managed-tauri.json');
    await fs.writeFile(configurationFile,JSON.stringify(tauriConfig),{flag:'wx'});
    const common=['--target','x86_64-pc-windows-msvc','--config',configurationFile];
    await run(process.execPath,[tauri,'build','--no-bundle',...common,'--','--locked'],{cwd:desktop,env:buildEnv});
    await run(process.execPath,[tauri,'bundle',...common,'--bundles','nsis'],{cwd:desktop,env:buildEnv});
    const release=path.join(targetDir,'x86_64-pc-windows-msvc/release');
    await run(process.execPath,['scripts/windows-runtime.mjs','--directory',release],options);
    await run('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','scripts/verify-webview2-bundle.ps1','-BuildDir',release],options);
    const installers=(await fs.readdir(path.join(release,'bundle/nsis'))).filter(name=>name.endsWith('.exe'));
    if(installers.length!==1)throw Error('Expected exactly one real NSIS installer.');
    const installedExecutable=path.join(release,'annex-desktop.exe');await ordinary(installedExecutable);
    const actualVersion=(await powershell(fileVersionScript(installedExecutable))).stdout.trim();
    if(actualVersion!==version&&actualVersion!==version+'.0')throw Error('The actual native executable does not carry the allocated version.');
    const file=path.join(out,'Annex-'+version+'-win32-x64.exe');
    await fs.copyFile(path.join(release,'bundle/nsis',installers[0]),file,1);
    const [application,setup]=await Promise.all([readPe(installedExecutable),readPe(file)]);
    if(application?.machine!=='x64'||application.certificateTable||!setup||setup.certificateTable)
      throw Error('Managed Annex requires the actual unsigned Windows x64 application and unsigned NSIS Setup.');
    for(const lock of dependencyLocks)if(sha256(await fs.readFile(path.join(source,lock)))!==receipt.packagedDependencyLocks[lock])throw Error('Native build changed a dependency lock: '+lock+'.');
    const artifact=await artifactRecord({out,file,platform:'win32',arch:'x64',kind:'nsis',executable:'annex-desktop.exe',executableSha256:await sha256File(installedExecutable),codeSigning:unsignedEvidence('managed-release')});
    const document={schemaVersion:1,...receipt,mode:'unsigned-windows',releasePolicySha256:sha256(policyBytes),
      artifacts:[artifact],supplementary:[],nativeInstallAcceptance:'not-run',verification:{nativeVersion:actualVersion,applicationArchitecture:application.machine,installerArchitecture:setup.machine}};
    await writeReleaseArtifacts(out,document);return path.join(out,'release-artifacts.json');
  }finally{await fs.rm(work,{recursive:true,force:true});}
}
