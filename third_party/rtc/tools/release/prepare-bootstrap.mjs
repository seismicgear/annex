import { closeSync, constants, existsSync, fsyncSync, lstatSync, openSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalRecord } from './authority-sdk.mjs';
import { assertNodeProtectedPath } from './authority-sdk.mjs';
import { protectCreatedSdkRuntimePath } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { admitSourceRelease, sourceScope } from './source.mjs';
import { contained, createPrivateDirectory, createPrivateFile, digestFile, hashPattern, readCanonical, refuse, relativePath, syncDirectory, walkFiles } from './files.mjs';

const source=path.dirname(fileURLToPath(import.meta.url));
const files=['authority-sdk.mjs','authority-sdk-provider.mjs','bootstrap.cjs','bootstrap-main.mjs','build-inputs.mjs','build-verifier.mjs','cli.mjs','annex-source.mjs','mabos-source.mjs','custody.mjs','files.mjs','prepare-bootstrap.mjs','prepare.mjs','source.mjs','root-transition.mjs','package.json','package-lock.json'];
/** Produces a separately installed verifier closure. Its returned lock pin must be provisioned through owner custody. */
export function prepareIndependentBootstrap({directory}) {
  directory=path.resolve(directory);
  if(contained(source,directory)||contained(directory,source)||existsSync(directory))refuse('RTC_BOOTSTRAP_DESTINATION');
  createPrivateDirectory(directory);let count=0,total=0;
  const copy=(from,to,relative)=>{
    const resolved=realpathSync(from);if(!contained(source,resolved))refuse('RTC_BOOTSTRAP_DEPENDENCY_ESCAPE');
    const stat=lstatSync(resolved);
    if(stat.isDirectory()){
      createPrivateDirectory(to);
      for(const item of readdirSync(resolved,{withFileTypes:true})){if(item.name==='.bin')continue;copy(path.join(resolved,item.name),path.join(to,item.name),relative+'/'+item.name);}
    }else{
      if(!stat.isFile()||stat.nlink!==1||++count>65536||(total+=stat.size)>512*1024*1024)refuse('RTC_BOOTSTRAP_DEPENDENCY_SIZE');
      relativePath(relative);const fd=openSync(to,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),0o600);
      try{protectCreatedSdkRuntimePath(to);digestFile(resolved,1216*1024*1024,fd);fsyncSync(fd);}finally{closeSync(fd);}syncDirectory(path.dirname(to));
    }
  };
  try{
    for(const file of files)copy(path.join(source,file),path.join(directory,file),file);
    copy(path.join(source,'vendor'),path.join(directory,'vendor'),'vendor');
    copy(path.join(source,'node_modules'),path.join(directory,'node_modules'),'node_modules');
    const inventory=walkFiles(directory,65536).map(name=>{const file=path.join(directory,name),measured=digestFile(file,1216*1024*1024);return {path:name,sha256:measured.sha256,bytes:measured.byteLength,mode:0o600};});
    const bytes=Buffer.from(canonicalRecord({schema:'ki.rtc.source-bootstrap-lock.v1',version:1,files:inventory},16*1024*1024));
    createPrivateFile(path.join(directory,'bootstrap-lock.json'),bytes);
    return {schema:'ki.rtc.source-bootstrap-installation.v1',directory,bootstrapFile:path.join(directory,'bootstrap.cjs'),
      bootstrapSha256:digestFile(path.join(directory,'bootstrap.cjs')).sha256,bootstrapLockSha256:createHash('sha256').update(bytes).digest('hex'),files:inventory.length};
  }catch(error){rmSync(directory,{recursive:true,force:true});throw error;}
}

/** Provision an explicitly owner-selected verifier and public minimum heads. */
export function configureSourceBootstrap(input) {
  const configurationFile = path.resolve(input.configurationFile), bootstrapDirectory = path.resolve(input.bootstrapDirectory);
  const nodeExecutable = path.resolve(input.nodeExecutable), bootstrapFile = path.join(bootstrapDirectory, 'bootstrap.cjs');
  for (const directory of [path.dirname(configurationFile), bootstrapDirectory, path.dirname(nodeExecutable)]) assertNodeProtectedPath(directory, true);
  assertNodeProtectedPath(nodeExecutable); assertNodeProtectedPath(bootstrapFile);
  if (contained(bootstrapDirectory, configurationFile) || !Array.isArray(input.admissions) || !input.admissions.length || input.admissions.length > 4)
    refuse('RTC_BOOTSTRAP_CONFIGURATION');
  const nodeSha256 = digestFile(nodeExecutable, 768 * 1024 * 1024).sha256;
  const bootstrapSha256 = digestFile(bootstrapFile, 128 * 1024).sha256;
  const lock = readCanonical(path.join(bootstrapDirectory, 'bootstrap-lock.json'), 16 * 1024 * 1024, true);
  if (!hashPattern.test(input.nodeSha256) || nodeSha256 !== input.nodeSha256 || !hashPattern.test(input.bootstrapSha256) || bootstrapSha256 !== input.bootstrapSha256 ||
      !hashPattern.test(input.bootstrapLockSha256) || lock.sha256 !== input.bootstrapLockSha256 || lock.value.schema !== 'ki.rtc.source-bootstrap-lock.v1')
    refuse('RTC_BOOTSTRAP_INDEPENDENT_PIN');
  const admissions = [], seen = new Set();
  for (const entry of input.admissions) {
    const scope = sourceScope(entry.repository), releaseDirectory = path.resolve(entry.releaseDirectory), sourceDirectory = path.resolve(entry.sourceDirectory), authorityDirectory = path.resolve(entry.authorityDirectory);
    if (seen.has(sourceDirectory)) refuse('RTC_BOOTSTRAP_SOURCE_SCOPE'); seen.add(sourceDirectory);
    for (const directory of [releaseDirectory, sourceDirectory, authorityDirectory]) assertNodeProtectedPath(directory, true);
    for (const candidate of [sourceDirectory, releaseDirectory]) {
      for (const trusted of [bootstrapDirectory, authorityDirectory]) if (contained(candidate, trusted) || contained(trusted, candidate)) refuse('RTC_BOOTSTRAP_CUSTODY_SEPARATION');
      if ([configurationFile, nodeExecutable].some(file => contained(candidate, file))) refuse('RTC_BOOTSTRAP_CUSTODY_SEPARATION');
    }
    const approval = { manifestSha256: entry.manifestSha256, minimumReleaseSequence: entry.minimumReleaseSequence, minimumSecurityEpoch: entry.minimumSecurityEpoch };
    const admitted = admitSourceRelease({ directory: releaseDirectory, sourceDirectory, authorityDirectory,
      expected: { repository: scope.repository, packageVersion: entry.packageVersion }, approval });
    admissions.push({ repository: scope.repository, packageVersion: admitted.manifest.packageVersion, sourceDirectory, releaseDirectory, authorityDirectory, ...approval });
  }
  const configuration = { schema: 'ki.rtc.source-bootstrap.v1', nodeExecutable, nodeSha256, bootstrapFile, bootstrapSha256,
    bootstrapLockSha256: input.bootstrapLockSha256, admissions };
  createPrivateFile(configurationFile, Buffer.from(canonicalRecord(configuration, 65536)));
  return { configurationFile, configurationSha256: digestFile(configurationFile).sha256, admissions: admissions.length };
}
