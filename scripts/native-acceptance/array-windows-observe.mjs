// Observe the installed packaged Array application without injecting identity or credentials.
import assert from 'node:assert/strict';
import {readFile, readdir, writeFile, stat} from 'node:fs/promises';
import path from 'node:path';

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const request = JSON.parse(await readFile(process.env.ARRAY_ACCEPTANCE_REQUEST, 'utf8'));
const output = process.env.ARRAY_ACCEPTANCE_OUTPUT;
const captureRoot = process.env.ARRAY_CAPTURE_ROOT;
const endpoint = process.env.ARRAY_NATIVE_CDP;
assert.match(endpoint || '', /^http:\/\/127\.0\.0\.1:\d+$/);
assert.equal(request.backendOrigin, 'https://store.kuykendall.industries');
let socket, nextId = 0;
const pending = new Map();
function rpc(method, params = {}) {
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('Native observation timed out: ' + method)); }, 10_000);
    pending.set(id, {resolve: value => {clearTimeout(timer); resolve(value);},
      reject: error => {clearTimeout(timer); reject(error);}});
    socket.send(JSON.stringify({id, method, params}));
  });
}
async function findCapture() {
  for (const entry of await readdir(captureRoot, {withFileTypes: true})) {
    if (!entry.isDirectory() || !/^array-capture-[A-Za-z0-9-]+$/.test(entry.name)) continue;
    const filename = path.join(captureRoot, entry.name, 'capture.json');
    try {
      assert.ok((await stat(filename)).size < 2 * 1024 ** 2, 'Capture exceeded observation bound');
      return JSON.parse(await readFile(filename, 'utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
    }
  }
  return null;
}
try {
  let target;
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(endpoint + '/json/list', {signal: AbortSignal.timeout(1000)});
      assert.ok(response.ok);
      const pages = (await response.json()).filter(row => row.type === 'page' && row.url.startsWith('array://app/'));
      if (pages.length === 1) {target = pages[0]; break;}
    } catch {}
    await pause(500);
  }
  assert.ok(target, 'Installed Array renderer did not become ready');
  assert.ok(new URL(target.webSocketDebuggerUrl).hostname === '127.0.0.1'
    || new URL(target.webSocketDebuggerUrl).hostname === 'localhost', 'Unexpected inspection destination');
  socket = new WebSocket(target.webSocketDebuggerUrl);
  socket.addEventListener('message', ({data}) => {
    const message = JSON.parse(data), waiter = pending.get(message.id);
    if (!waiter) return;
    pending.delete(message.id);
    if (message.error) waiter.reject(new Error('Native observation rejected: ' + message.error.code));
    else waiter.resolve(message.result);
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Native inspection connection timed out')), 10_000);
    socket.addEventListener('open', () => {clearTimeout(timer); resolve();}, {once: true});
    socket.addEventListener('error', () => {clearTimeout(timer); reject(new Error('Native inspection connection failed'));}, {once: true});
  });
  let observed;
  while (Date.now() < deadline) {
    const result = await rpc('Runtime.evaluate', {awaitPromise: true, returnByValue: true,
      expression: "(async () => { const s = await window.array.call('snapshot'); const grid = document.querySelector('#grid[role=grid]'); const box = grid?.getBoundingClientRect(); return {version:s.version,platform:s.platform,arch:s.arch,connection:s.connection,signInAvailable:s.storeCapabilities?.signIn===true,title:document.title,url:location.href,gridVisible:!!box&&box.width>0&&box.height>0,visibleTiles:document.querySelectorAll('#grid .tile').length}; })()"});
    if (!result.exceptionDetails) observed = result.result?.value;
    if (observed?.version === request.version && observed.connection === 'online'
        && observed.signInAvailable && observed.gridVisible) break;
    await pause(500);
  }
  assert.equal(observed?.version, request.version, 'Installed app version mismatch');
  assert.equal(observed.platform, 'win32');
  assert.equal(observed.arch, 'x64');
  assert.equal(observed.title, 'Array');
  assert.ok(observed.url.startsWith('array://app/'));
  assert.equal(observed.gridVisible, true, 'Packaged product grid must render');
  assert.equal(observed.connection, 'online', 'Installed process must reach the intended backend');
  assert.equal(observed.signInAvailable, true, 'Fresh install must discover sign-in');

  let capture;
  while (Date.now() < deadline && !(capture = await findCapture())) await pause(500);
  assert.ok(capture, 'Packaged native capture was not written');
  assert.equal(capture.packaged, true);
  assert.equal(capture.version, request.version);
  assert.equal(capture.secureCredentialStorage, true, 'Native credential storage must be available');
  assert.equal(capture.rendererSecurity?.sandbox, true);
  assert.equal(capture.rendererSecurity?.contextIsolation, true);
  assert.equal(capture.rendererSecurity?.nodeIntegration, false);
  assert.equal(capture.backend?.origin, request.backendOrigin, 'Installed backend origin mismatch');

  const configResponse = await fetch(request.backendOrigin + '/v1/native-auth-config',
    {redirect: 'error', signal: AbortSignal.timeout(15_000)});
  assert.equal(configResponse.status, 200, 'Public native bootstrap must succeed without credentials');
  const config = await configResponse.json();
  assert.equal(config.schemaVersion, 1);
  assert.equal(config.storeOrigin, request.backendOrigin);
  assert.equal(config.auth?.available, true);
  assert.equal(config.auth.issuer, request.backendOrigin);
  for (const name of ['clientId', 'scope', 'audience']) assert.ok(typeof config.auth[name] === 'string' && config.auth[name].trim());
  for (const name of ['authorizationEndpoint', 'tokenEndpoint', ...(config.auth.revocationEndpoint ? ['revocationEndpoint'] : [])]) {
    const url = new URL(config.auth[name]);
    assert.equal(url.protocol, 'https:'); assert.equal(url.origin, request.backendOrigin);
    assert.equal(url.username, ''); assert.equal(url.password, ''); assert.equal(url.hash, '');
  }
  const screenshot = await rpc('Page.captureScreenshot', {format: 'png'});
  await writeFile(path.join(output, 'array-native-window.png'), Buffer.from(screenshot.data, 'base64'));
  const receipt = {schemaVersion: 1, observedAt: new Date().toISOString(), requestId: request.id, version: request.version,
    sourceCommit: request.sourceCommit, installedNativeRenderer: true,
    snapshot: observed, nativeCapture: {packaged: capture.packaged, version: capture.version,
      secureCredentialStorage: capture.secureCredentialStorage,
      rendererSecurity: {sandbox: capture.rendererSecurity.sandbox,
        contextIsolation: capture.rendererSecurity.contextIsolation, nodeIntegration: capture.rendererSecurity.nodeIntegration},
      backend: {origin: capture.backend.origin, connection: capture.backend.connection,
        nativeBootstrap: capture.backend.nativeBootstrap, signInAvailable: capture.backend.signInAvailable}},
    nativeAuthBootstrap: {origin: request.backendOrigin, status: configResponse.status,
      schemaVersion: config.schemaVersion, signInAvailable: config.auth.available,
      sameOriginOidcEndpoints: true}, accountCredentialsInjected: false,
    authenticatedCatalogAccessTested: false, managedUpdaterExercised: false,
    osProtectionsDisabled: false};
  await writeFile(path.join(output, 'array-native-ui.json'), JSON.stringify(receipt, null, 2) + '\n');
  console.log('Installed Array rendered and reached its canonical native sign-in bootstrap.');
} catch (error) {
  if (socket?.readyState === WebSocket.OPEN) {
    try {
      const screenshot = await rpc('Page.captureScreenshot', {format: 'png'});
      await writeFile(path.join(output, 'array-native-failure.png'), Buffer.from(screenshot.data, 'base64'));
    } catch {}
  }
  await writeFile(path.join(output, 'array-native-failure.json'), JSON.stringify({error: error.message}, null, 2) + '\n');
  throw error;
} finally {
  socket?.close();
  for (const waiter of pending.values()) waiter.reject(new Error('Native observation ended'));
  pending.clear();
}
