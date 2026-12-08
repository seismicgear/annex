import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export async function boundedFile(file, maximum) {
  if (!path.isAbsolute(file)) throw new Error('ANNEX_PROVIDER_PATH');
  for (let at = path.dirname(file);; at = path.dirname(at)) {
    const info = await fs.lstat(at);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('ANNEX_PROVIDER_PATH');
    if (path.dirname(at) === at) break;
  }
  const held = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const before = await held.stat(), named = await fs.lstat(file);
    if (!before.isFile() || named.isSymbolicLink() || before.nlink !== 1 || before.size < 1 || before.size > maximum
      || before.ino !== named.ino || before.dev !== named.dev) throw new Error('ANNEX_PROVIDER_FILE');
    const bytes = await held.readFile(), after = await held.stat(), current = await fs.lstat(file);
    if (bytes.length !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs
      || before.ino !== current.ino || before.dev !== current.dev || current.isSymbolicLink()
      || before.size !== current.size || before.mtimeMs !== current.mtimeMs) throw new Error('ANNEX_PROVIDER_FILE_CHANGED');
    return bytes;
  } finally { await held.close(); }
}
export function command(executable, arguments_, options, {maximum=65536, timeout=30*60*1000}={}) {
  return new Promise((resolve,reject) => {
    const child=spawn(executable,arguments_,{...options,stdio:['ignore','pipe','inherit'],windowsHide:true});
    const chunks=[];let size=0,finished=false;
    const stop=error=>{if(finished)return;finished=true;clearTimeout(timer);child.kill();reject(error);};
    const timer=setTimeout(()=>stop(new Error('ANNEX_PROVIDER_COMMAND_DEADLINE')),timeout);
    child.on('error',()=>stop(new Error('ANNEX_PROVIDER_COMMAND_UNAVAILABLE')));
    child.stdout.on('data',bytes=>{size+=bytes.length;if(size>maximum)stop(new Error('ANNEX_PROVIDER_COMMAND_OUTPUT'));else chunks.push(bytes);});
    child.on('close',code=>{
      if(finished)return;
      if(code!==0)return stop(new Error('ANNEX_PROVIDER_COMMAND_FAILED'));
      finished=true;clearTimeout(timer);resolve(Buffer.concat(chunks).toString('utf8'));
    });
  });
}
export async function replaceOutput(staging, output) {
  const retired=output+'.previous-'+process.pid;
  let hadPrevious=false;
  try {
    const info=await fs.lstat(output);
    if(!info.isDirectory()||info.isSymbolicLink())throw new Error('ANNEX_PROVIDER_OUTPUT');
    await fs.rename(output,retired);hadPrevious=true;
  } catch(error){if(error.code!=='ENOENT')throw error;}
  try{await fs.rename(staging,output);}
  catch(error){if(hadPrevious)await fs.rename(retired,output);throw error;}
  if(hadPrevious)await fs.rm(retired,{recursive:true});
}
export async function sourceInventory(source, files) {
  const result={};
  for(const name of files)result[name]=sha256(await boundedFile(path.join(source,name),8*1024*1024));
  return result;
}
