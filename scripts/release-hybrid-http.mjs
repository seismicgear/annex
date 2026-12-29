/** Actual hybrid TLS for release tools and native protocol callers.
 * Runtime provenance is an independently selected SDK artifact. No global
 * fetch, implicit proxy, redirect, TLS provider mutation or plaintext fallback. */
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import tls from 'node:tls';
import net from 'node:net';
import { Duplex } from 'node:stream';
import { createHash, randomBytes, constants as cryptoConstants } from 'node:crypto';
import {
  admitSdkRuntimeArtifact, requireSdkRuntimeProvider, assertPrivateSdkRuntimePath,
  protectCreatedSdkRuntimePath,
} from '../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

// Combined authenticated Actions assemblies retain their original 6 GiB bound.
// Individual callers still select their smaller artifact/provider limits.
const MAX_DOWNLOAD = 8 * 1024 * 1024 * 1024;
const MAX_BODY = 52 * 1024 * 1024;
const HASH = /^[0-9a-f]{64}$/;
const fail = code => { throw Object.assign(new Error(code), { code }); };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const fileIdentity = s => [s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join(':');
const blockedEnvironment = /^(?:NODE_OPTIONS|NODE_PATH|NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS|OPENSSL_CONF|OPENSSL_CONF_INCLUDE|OPENSSL_MODULES|OPENSSL_ENGINES|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_.*)$/i;

function ordinaryPath(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || path.normalize(file) !== file || /[\0\r\n]/.test(file))
    fail('ANNEX_HYBRID_INPUT_PATH');
  for (let at = file;; at = path.dirname(at)) {
    const stat = fs.lstatSync(at);
    if (stat.isSymbolicLink() || (at === file ? !stat.isFile() : !stat.isDirectory())) fail('ANNEX_HYBRID_INPUT_PATH');
    if (path.dirname(at) === at) break;
  }
}
function held(file, maximum, expected) {
  ordinaryPath(file);
  if(process.platform==='win32'){assertPrivateSdkRuntimePath(path.dirname(file),true);assertPrivateSdkRuntimePath(file);}
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const stat = fs.fstatSync(fd, { bigint: true });
    if (!stat.isFile() || stat.nlink !== 1n || stat.size < 1n || stat.size > BigInt(maximum)
      || (process.platform !== 'win32' && (Number(stat.uid) !== process.getuid() || (Number(stat.mode) & 0o022))))
      fail('ANNEX_HYBRID_INPUT_CUSTODY');
    const fingerprint = fileIdentity(stat);
    const check = () => {
      const named = fs.lstatSync(file, { bigint: true });
      if (named.isSymbolicLink() || fileIdentity(named) !== fingerprint
        || fileIdentity(fs.fstatSync(fd, { bigint: true })) !== fingerprint) fail('ANNEX_HYBRID_INPUT_CHANGED');
    };
    const read = () => {
      check(); const bytes = Buffer.alloc(Number(stat.size)); let at = 0;
      while (at < bytes.length) { const n = fs.readSync(fd, bytes, at, bytes.length-at, at); if (!n) fail('ANNEX_HYBRID_INPUT_CHANGED'); at += n; }
      check(); return bytes;
    };
    if (expected !== undefined) {
      if (!HASH.test(expected)) fail('ANNEX_HYBRID_INPUT_PIN');
      const hash = createHash('sha256'), buffer = Buffer.alloc(1024 * 1024); let at = 0;
      try { while (at < Number(stat.size)) { const n = fs.readSync(fd,buffer,0,Math.min(buffer.length,Number(stat.size)-at),at);
        if (!n) fail('ANNEX_HYBRID_INPUT_CHANGED'); hash.update(buffer.subarray(0,n)); at += n; }
        if (hash.digest('hex') !== expected) fail('ANNEX_HYBRID_INPUT_PIN');
      } finally { buffer.fill(0); }
    }
    check(); return {fd,file,check,read,stat};
  } catch (error) { fs.closeSync(fd); throw error; }
}
let runtime;
export function assertHybridRuntime() {
  if (Object.entries(process.env).some(([name,value]) => value && blockedEnvironment.test(name))
    || process.execArgv.some(value => /^--openssl-/.test(value) || /^(?:--(?:import|require|loader|experimental-loader|use-openssl-ca|use-bundled-ca)|-r)(?:=|$)/.test(value)))
    fail('ANNEX_HYBRID_RUNTIME_INJECTION');
  requireSdkRuntimeProvider();
  if (!runtime) {
    const file = process.env.KI_SDK_RUNTIME_MANIFEST_FILE, expected = process.env.KI_SDK_RUNTIME_MANIFEST_SHA256;
    if (!file || !expected) fail('ANNEX_HYBRID_RUNTIME_PIN_REQUIRED');
    const admitted = admitSdkRuntimeArtifact({manifestFile:file,manifestSha256:expected,protectedInput:true});
    if (fs.realpathSync(process.execPath) !== admitted.executable
      || process.versions.node !== admitted.manifest.nodeVersion || process.versions.openssl !== admitted.manifest.opensslVersion)
      fail('ANNEX_HYBRID_RUNTIME_IDENTITY');
    const record = admitted.manifest.files.find(value => value.path === admitted.manifest.executable);
    const manifest = held(file,1024*1024,expected), executable = held(admitted.executable,768*1024*1024,record.sha256);
    runtime = {manifest,executable,expected};
  }
  runtime.manifest.check(); runtime.executable.check();
  if (sha(runtime.manifest.read()) !== runtime.expected) fail('ANNEX_HYBRID_RUNTIME_CHANGED');
  if (process.platform === 'linux') {
    const image = fs.statSync('/proc/self/exe', {bigint:true});
    if (image.dev !== runtime.executable.stat.dev || image.ino !== runtime.executable.stat.ino) fail('ANNEX_HYBRID_RUNTIME_IDENTITY');
  }
}
function endpoint(value) {
  const url = value instanceof URL ? new URL(value.href) : new URL(value);
  if (!['https:','wss:'].includes(url.protocol) || url.username || url.password || url.hash
    || Buffer.byteLength(url.href)>8192) fail('ANNEX_HYBRID_URL');
  return url;
}
let authorities;
function publicCa(url) {
  if (authorities === undefined) {
    authorities = new Map();
    const selected = process.env.ANNEX_NATIVE_TLS_CA_FILES;
    if (selected) {
      if (Buffer.byteLength(selected)>32768) fail('ANNEX_HYBRID_CA_SELECTION');
      const entries = JSON.parse(selected);
      if (!Array.isArray(entries) || entries.length>32) fail('ANNEX_HYBRID_CA_SELECTION');
      for (const entry of entries) {
        if (!entry || Object.keys(entry).sort().join(',') !== 'origin,path,sha256') fail('ANNEX_HYBRID_CA_SELECTION');
        const origin = endpoint(entry.origin);
        if (origin.protocol!=='https:' || origin.origin!==entry.origin || authorities.has(origin.origin)) fail('ANNEX_HYBRID_CA_SELECTION');
        const file = held(entry.path,1024*1024,entry.sha256);
        authorities.set(origin.origin,{file,expected:entry.sha256});
      }
    }
  }
  const origin = new URL(url); origin.protocol='https:';
  const entry = authorities.get(origin.origin);
  if (!entry) return {ca:undefined,check:()=>{}};
  const bytes = entry.file.read();
  if (sha(bytes)!==entry.expected) fail('ANNEX_HYBRID_CA_CHANGED');
  return {ca:bytes,check:()=>{entry.file.check();if(sha(entry.file.read())!==entry.expected)fail('ANNEX_HYBRID_CA_CHANGED');}};
}
function timing(options) {
  const timeout = options.timeoutMs ?? 30000;
  if (!Number.isSafeInteger(timeout)||timeout<1||timeout>30*60*1000) fail('ANNEX_HYBRID_DEADLINE');
  // The deadline bounds the network exchange. Admitting the pinned runtime
  // (owner-only path checks) happens first and is not part of that budget.
  let until;
  return () => {
    assertHybridRuntime();
    until ??= Date.now()+timeout;
    if (options.signal?.aborted) fail('ANNEX_HYBRID_CANCELLED');
    if (Date.now()>=until) fail('ANNEX_HYBRID_TIMEOUT');
    options.assertCurrent?.();
  };
}
function negotiated(socket) {
  const group = socket.getEphemeralKeyInfo(), cipher = socket.getCipher();
  if (!socket.authorized || socket.authorizationError || socket.getProtocol()!=='TLSv1.3' || socket.isSessionReused()
    || !group || !['X25519MLKEM768','SecP384r1MLKEM1024'].includes(group.name)
    || !['TLS_AES_256_GCM_SHA384','TLS_CHACHA20_POLY1305_SHA256'].includes(cipher?.standardName)
    || socket.alpnProtocol && socket.alpnProtocol!=='http/1.1') fail('ANNEX_HYBRID_NEGOTIATION');
}
class AdmittedSocket extends Duplex {
  #socket; #check;
  constructor(socket,check) {
    super({allowHalfOpen:false}); this.#socket=socket; this.#check=check; this.encrypted=true;
    this.#socket.on('data',chunk=>{
      try { this.assertCurrent(); if(!this.push(chunk))this.#socket.pause(); }
      catch(error){this.destroy(error);}
    });
    this.#socket.on('end',()=>{try{this.assertCurrent();this.push(null);}catch(error){this.destroy(error);}});
    this.#socket.on('error',error=>this.destroy(error));
    this.#socket.on('close',()=>{if(!this.destroyed)this.destroy();});
    this.on('error',()=>{}); // The next owner may attach after this asynchronous handoff.
    this.#socket.pause();
  }
  assertCurrent(){this.#check();negotiated(this.#socket);}
  _read(){try{this.assertCurrent();this.#socket.resume();}catch(error){this.destroy(error);}}
  _write(chunk,encoding,done){try{this.assertCurrent();this.#socket.write(chunk,encoding,error=>{
    try{if(error)throw error;this.assertCurrent();done();}catch(failure){done(failure);}
  });}catch(error){done(error);}}
  _writev(chunks,done){
    let at=0;const next=error=>{if(error||at===chunks.length){done(error);return;}
      const value=chunks[at++];this._write(value.chunk,value.encoding,next);};next();
  }
  _final(done){try{this.assertCurrent();this.#socket.end(done);}catch(error){done(error);}}
  _destroy(error,done){this.#socket.destroy();done(error);}
  setTimeout(timeout,callback){this.#socket.setTimeout(timeout,callback);return this;}
  setNoDelay(value){this.#socket.setNoDelay(value);return this;}
  setKeepAlive(value,delay){this.#socket.setKeepAlive(value,delay);return this;}
}
/** Returns only an admitted application stream; credentials are sent later. */
export async function connectHybridTls(value, options={}) {
  const url=endpoint(value), current=timing(options), ca=publicCa(url);
  current();ca.check();
  const host=url.hostname.replace(/^\[|\]$/g,'');
  return await new Promise((resolve,reject)=>{
    let settled=false;
    const socket=tls.connect({host,port:Number(url.port||443),servername:net.isIP(host)?undefined:host,
      minVersion:'TLSv1.3',maxVersion:'TLSv1.3',ecdhCurve:'X25519MLKEM768:SecP384r1MLKEM1024',
      ciphers:'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
      ALPNProtocols:['http/1.1'],rejectUnauthorized:true,checkServerIdentity:tls.checkServerIdentity,
      secureOptions:cryptoConstants.SSL_OP_NO_TICKET,ca:ca.ca});
    const timer=setTimeout(()=>finish(Object.assign(new Error('ANNEX_HYBRID_TIMEOUT'),{code:'ANNEX_HYBRID_TIMEOUT'})),options.timeoutMs??30000);
    const abort=()=>finish(Object.assign(new Error('ANNEX_HYBRID_CANCELLED'),{code:'ANNEX_HYBRID_CANCELLED'}));
    const finish=error=>{if(settled)return;settled=true;clearTimeout(timer);options.signal?.removeEventListener('abort',abort);
      socket.destroy();reject(error);};
    options.signal?.addEventListener('abort',abort,{once:true});
    socket.once('error',finish);
    socket.once('secureConnect',()=>{
      try{
        current();ca.check();negotiated(socket);socket.disableRenegotiation();
        const error=tls.checkServerIdentity(host,socket.getPeerCertificate());if(error)throw error;
        const stream=new AdmittedSocket(socket,()=>{current();ca.check();});
        const stop=()=>stream.destroy(Object.assign(new Error('ANNEX_HYBRID_CANCELLED'),{code:'ANNEX_HYBRID_CANCELLED'}));
        options.signal?.addEventListener('abort',stop,{once:true});
        stream.once('close',()=>options.signal?.removeEventListener('abort',stop));
        stream.assertCurrent();settled=true;clearTimeout(timer);options.signal?.removeEventListener('abort',abort);socket.removeListener('error',finish);resolve(stream);
      }catch(error){finish(error);}
    });
  });
}
function limit(value, fallback, maximum) {
  value ??= fallback;if(!Number.isSafeInteger(value)||value<1||value>maximum)fail('ANNEX_HYBRID_SIZE');return value;
}
async function outgoingBody(url,options,headers) {
  if(options.body===undefined||options.body===null)return undefined;
  const maximum=limit(options.maxRequestBytes,MAX_BODY,MAX_BODY);
  let body;
  if(typeof options.body==='string')body=Buffer.from(options.body);
  else if(options.body instanceof Uint8Array)body=Buffer.from(options.body);
  else if(options.body instanceof FormData){
    const prepared=new Request(url,{method:options.method??'POST',body:options.body});
    headers.set('content-type',prepared.headers.get('content-type'));
    const chunks=[];let total=0;for await(const chunk of prepared.body){total+=chunk.length;if(total>maximum)fail('ANNEX_HYBRID_REQUEST_SIZE');chunks.push(Buffer.from(chunk));}
    body=Buffer.concat(chunks,total);
  }else fail('ANNEX_HYBRID_REQUEST_BODY');
  if(body.length>maximum)fail('ANNEX_HYBRID_REQUEST_SIZE');return body;
}
/** Fetch-shaped, bounded streaming response from one already-admitted socket. */
export async function hybridFetch(value,options={}) {
  const url=endpoint(value);if(url.protocol!=='https:')fail('ANNEX_HYBRID_HTTP_URL');
  if(options.redirect && options.redirect!=='error' && options.redirect!=='manual')fail('ANNEX_HYBRID_REDIRECT');
  const headers=new Headers(options.headers), maximum=limit(options.maxResponseBytes,8*1024*1024,MAX_DOWNLOAD);
  for(const name of ['host','connection','proxy-authorization','transfer-encoding','upgrade','expect'])
    if(headers.has(name))fail('ANNEX_HYBRID_HEADER');
  headers.set('accept-encoding','identity');headers.set('connection','close');
  const body=await outgoingBody(url,options,headers);
  if(body)headers.set('content-length',String(body.length));
  else if(headers.has('content-length'))fail('ANNEX_HYBRID_HEADER');
  const socket=await connectHybridTls(url,options);
  const agent=new http.Agent({keepAlive:false,maxSockets:1});let assigned=false;
  agent.createConnection=(_selection,done)=>{
    if(assigned){done(new Error('ANNEX_HYBRID_CONNECTION_REUSE'));return;}
    assigned=true;try{socket.assertCurrent();done(null,socket);}catch(error){done(error);}
  };
  return await new Promise((resolve,reject)=>{
    let headersReceived=false,total=0,finished=false;
    const request=http.request({protocol:'http:',hostname:url.hostname,port:Number(url.port||443),
      method:options.method??'GET',path:url.pathname+url.search,headers:{...Object.fromEntries(headers),host:url.host},
      agent,maxHeaderSize:32768},response=>{
        headersReceived=true;
        try{
          socket.assertCurrent();
          if(response.statusCode>=300&&response.statusCode<400&&options.redirect!=='manual')fail('ANNEX_HYBRID_REDIRECT');
          if(response.headers['content-encoding']&&response.headers['content-encoding']!=='identity')fail('ANNEX_HYBRID_CONTENT_ENCODING');
          const declared=response.headers['content-length'];
          if(declared!==undefined&&(!/^(0|[1-9][0-9]*)$/.test(declared)||Number(declared)>maximum))fail('ANNEX_HYBRID_RESPONSE_SIZE');
          const resultHeaders=new Headers();
          for(let at=0;at<response.rawHeaders.length;at+=2)resultHeaders.append(response.rawHeaders[at],response.rawHeaders[at+1]);
          const stream=new ReadableStream({
            start(controller){
              response.on('data',chunk=>{try{socket.assertCurrent();total+=chunk.length;if(total>maximum)fail('ANNEX_HYBRID_RESPONSE_SIZE');
                controller.enqueue(new Uint8Array(chunk));if(controller.desiredSize<=0)response.pause();
              }catch(error){controller.error(error);cleanup(error);}});
              response.on('end',()=>{try{socket.assertCurrent();
                if(declared!==undefined&&total!==Number(declared))fail('ANNEX_HYBRID_RESPONSE_TRUNCATED');
                controller.close();cleanup();
              }catch(error){controller.error(error);cleanup(error);}});
              response.on('error',error=>{controller.error(error);cleanup(error);});
            },
            pull(){try{socket.assertCurrent();response.resume();}catch(error){cleanup(error);}},
            cancel(){cleanup();}
          });
          const empty=[204,205,304].includes(response.statusCode)||options.method==='HEAD';
          if(empty){response.resume();resolve(new Response(null,{status:response.statusCode,headers:resultHeaders}));}
          else resolve(new Response(stream,{status:response.statusCode,headers:resultHeaders}));
        }catch(error){cleanup(error);reject(error);}
      });
    const timer=setTimeout(()=>cleanup(Object.assign(new Error('ANNEX_HYBRID_TIMEOUT'),{code:'ANNEX_HYBRID_TIMEOUT'})),options.timeoutMs??30000);
    const aborted=()=>cleanup(new Error('ANNEX_HYBRID_CANCELLED'));
    const cleanup=error=>{
      if(finished)return;finished=true;clearTimeout(timer);options.signal?.removeEventListener('abort',aborted);
      if(error)request.destroy(error);else request.destroy();
      agent.destroy();socket.destroy();body?.fill(0);
      if(error&&!headersReceived)reject(error);
    };
    options.signal?.addEventListener('abort',aborted,{once:true});
    request.on('error',error=>{cleanup(error);if(!headersReceived)reject(error);});
    try{socket.assertCurrent();if(body)request.end(body);else request.end();}catch(error){cleanup(error);reject(error);}
  });
}
function syncDirectory(directory){if(process.platform==='win32')return;
  const fd=fs.openSync(directory,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
/** Public pinned archives are streamed without buffering the complete object. */
export async function downloadHybrid(value,{destination,expectedSha256,maximumBytes,timeoutMs=600000,signal,assertCurrent,maximumRedirects=0,accept='application/octet-stream'}={}) {
  const maximum=limit(maximumBytes,128*1024*1024,MAX_DOWNLOAD);
  if(!Number.isSafeInteger(maximumRedirects)||maximumRedirects<0||maximumRedirects>3||
    !['application/octet-stream','*/*'].includes(accept))fail('ANNEX_HYBRID_DOWNLOAD_INPUT');
  if(!HASH.test(expectedSha256)||typeof destination!=='string'||!path.isAbsolute(destination)
    ||path.normalize(destination)!==destination)fail('ANNEX_HYBRID_DOWNLOAD_INPUT');
  assertPrivateSdkRuntimePath(path.dirname(destination),true);
  const temporary=path.join(path.dirname(destination),'.annex-download-'+randomBytes(16).toString('hex'));
  let fd=fs.openSync(temporary,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|(fs.constants.O_NOFOLLOW||0),0o600);
  let accepted=false,total=0;
  try{
    protectCreatedSdkRuntimePath(temporary);
    const current=timing({timeoutMs,signal,assertCurrent});
    assertHybridRuntime();
    const until=Date.now()+timeoutMs;
    let target=endpoint(value),response,redirects=0;
    if(target.protocol!=='https:')fail('ANNEX_HYBRID_HTTP_URL');
    const visited=new Set();
    for(;;){
      current();
      if(visited.has(target.href))fail('ANNEX_HYBRID_REDIRECT');
      visited.add(target.href);
      response=await hybridFetch(target,{maxResponseBytes:maximum,timeoutMs:Math.max(1,until-Date.now()),
        signal,assertCurrent,headers:{accept},redirect:maximumRedirects?'manual':'error'});
      if(response.status<300||response.status>=400)break;
      const location=response.headers.get('location');
      await response.body?.cancel();
      if(++redirects>maximumRedirects||!location)fail('ANNEX_HYBRID_REDIRECT');
      target=endpoint(new URL(location,target));
      if(target.protocol!=='https:')fail('ANNEX_HYBRID_REDIRECT');
      // Each hop gets only the fixed public Accept header. Credentials and
      // response cookies are never forwarded to the newly admitted socket.
    }
    if(response.status!==200||!response.body){await response.body?.cancel();
      // Same transient statuses the previous fetch-based downloader retried.
      throw Object.assign(new Error('ANNEX_HYBRID_DOWNLOAD_STATUS'),{code:'ANNEX_HYBRID_DOWNLOAD_STATUS',status:response.status,
        retryable:[408,425,429].includes(response.status)||response.status>=500});}
    const hash=createHash('sha256');
    for await(const bytes of response.body){
      current();total+=bytes.length;if(total>maximum)fail('ANNEX_HYBRID_DOWNLOAD_SIZE');hash.update(bytes);
      let at=0;while(at<bytes.length){current();const n=fs.writeSync(fd,bytes,at,bytes.length-at);if(!n)fail('ANNEX_HYBRID_DOWNLOAD_WRITE');at+=n;}
    }
    current();const actual=hash.digest('hex');if(total<1||actual!==expectedSha256)fail('ANNEX_HYBRID_DOWNLOAD_PIN');
    fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;current();
    try{fs.linkSync(temporary,destination);}catch(error){
      if(error.code!=='EEXIST')throw error;
      const existing=held(destination,maximum,expectedSha256);
      try{if(existing.stat.size!==BigInt(total))fail('ANNEX_HYBRID_DOWNLOAD_CHANGED');existing.check();}
      finally{fs.closeSync(existing.fd);}
    }
    syncDirectory(path.dirname(destination));accepted=true;return Object.freeze({sha256:actual,bytes:total});
  }finally{
    if(fd!==undefined)fs.closeSync(fd);
    fs.rmSync(temporary,{force:true});
    if(accepted)syncDirectory(path.dirname(destination));
  }
}

/** Stream one already measured release file. The descriptor and admitted
 * socket remain current through every actual read/write and final reply. */
export async function uploadHybrid(value,{file,expectedSha256,expectedBytes,...options}) {
  const url=endpoint(value);
  if(url.protocol!=='https:'||!HASH.test(expectedSha256)||!Number.isSafeInteger(expectedBytes)
    ||expectedBytes<1||expectedBytes>2*1024**3||options.body!==undefined)fail('ANNEX_HYBRID_UPLOAD_INPUT');
  const input=held(file,2*1024**3,expectedSha256);
  let socket,agent,request,timer,aborted;
  try{
    if(Number(input.stat.size)!==expectedBytes)fail('ANNEX_HYBRID_UPLOAD_SIZE');
    const headers=new Headers(options.headers);
    for(const name of ['host','connection','proxy-authorization','transfer-encoding','upgrade','expect'])
      if(headers.has(name))fail('ANNEX_HYBRID_HEADER');
    if(headers.has('content-length')&&headers.get('content-length')!==String(expectedBytes))fail('ANNEX_HYBRID_UPLOAD_SIZE');
    headers.set('content-length',String(expectedBytes));headers.set('accept-encoding','identity');headers.set('connection','close');
    socket=await connectHybridTls(url,options);input.check();
    agent=new http.Agent({keepAlive:false,maxSockets:1});let assigned=false;
    agent.createConnection=(_selection,done)=>{
      if(assigned){done(new Error('ANNEX_HYBRID_CONNECTION_REUSE'));return;}
      assigned=true;try{input.check();socket.assertCurrent();done(null,socket);}catch(error){done(error);}
    };
    return await new Promise((resolve,reject)=>{
      let completed=false,bodyComplete=false,reply;
      const finish=error=>{
        if(completed)return;
        if(!error&&(!bodyComplete||!reply))return;
        completed=true;
        if(error){request?.destroy(error);reject(error);}else resolve(reply);
      };
      request=http.request({protocol:'http:',hostname:url.hostname,port:Number(url.port||443),
        method:options.method??'POST',path:url.pathname+url.search,
        headers:{...Object.fromEntries(headers),host:url.host},agent,maxHeaderSize:32768},response=>{
        const chunks=[];let count=0;
        try{
          input.check();socket.assertCurrent();
          if(response.statusCode>=300&&response.statusCode<400)fail('ANNEX_HYBRID_REDIRECT');
          if(response.headers['content-encoding']&&response.headers['content-encoding']!=='identity')fail('ANNEX_HYBRID_CONTENT_ENCODING');
          const length=response.headers['content-length'];
          if(length!==undefined&&(!/^(0|[1-9][0-9]*)$/.test(length)||Number(length)>8*1024*1024))fail('ANNEX_HYBRID_RESPONSE_SIZE');
          response.on('data',bytes=>{try{
            input.check();socket.assertCurrent();count+=bytes.length;
            if(count>8*1024*1024)fail('ANNEX_HYBRID_RESPONSE_SIZE');chunks.push(Buffer.from(bytes));
          }catch(error){finish(error);}});
          response.once('error',finish);
          response.once('end',()=>{try{
            input.check();socket.assertCurrent();
            if(length!==undefined&&count!==Number(length))fail('ANNEX_HYBRID_RESPONSE_TRUNCATED');
            const resultHeaders=new Headers();
            for(let at=0;at<response.rawHeaders.length;at+=2)resultHeaders.append(response.rawHeaders[at],response.rawHeaders[at+1]);
            reply=new Response([204,205,304].includes(response.statusCode)?null:Buffer.concat(chunks,count),
              {status:response.statusCode,headers:resultHeaders});finish();
          }catch(error){finish(error);}});
        }catch(error){finish(error);}
      });
      request.once('error',finish);
      timer=setTimeout(()=>finish(new Error('ANNEX_HYBRID_TIMEOUT')),options.timeoutMs??900000);
      aborted=()=>finish(new Error('ANNEX_HYBRID_CANCELLED'));
      options.signal?.addEventListener('abort',aborted,{once:true});
      if(options.signal?.aborted){aborted();return;}
      void(async()=>{
        const buffer=Buffer.alloc(65536);let offset=0;const digest=createHash('sha256');
        try{
          while(offset<expectedBytes){
            if(completed)throw new Error('ANNEX_HYBRID_CANCELLED');
            input.check();socket.assertCurrent();
            const count=fs.readSync(input.fd,buffer,0,Math.min(buffer.length,expectedBytes-offset),offset);
            if(!count)fail('ANNEX_HYBRID_UPLOAD_CHANGED');
            const chunk=Buffer.from(buffer.subarray(0,count));digest.update(chunk);offset+=count;
            input.check();socket.assertCurrent();
            await new Promise((done,failed)=>request.write(chunk,error=>{chunk.fill(0);error?failed(error):done();}));
          }
          input.check();socket.assertCurrent();
          if(digest.digest('hex')!==expectedSha256)fail('ANNEX_HYBRID_UPLOAD_CHANGED');
          request.end();bodyComplete=true;finish();
        }catch(error){finish(error);}
        finally{buffer.fill(0);}
      })();
    });
  }finally{
    clearTimeout(timer);if(aborted)options.signal?.removeEventListener('abort',aborted);
    request?.destroy();agent?.destroy();socket?.destroy();fs.closeSync(input.fd);
  }
}
