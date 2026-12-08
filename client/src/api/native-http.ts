import { invoke } from '@tauri-apps/api/core';
import { getCredentialContext, isCredentialContextCurrent, subscribeCredentialContext } from './core';

const CHUNK = 64 * 1024;
const MAX_REQUEST = 50 * 1024 * 1024;
const MAX_RESPONSE = 64 * 1024 * 1024;
export function nativeHttpAvailable(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}
function encoded(bytes: Uint8Array): string {
  let value = '';
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value);
}
function decoded(value: string): Uint8Array<ArrayBuffer> {
  if (value.length > Math.ceil(CHUNK / 3) * 4) throw new Error('The native response exceeded its chunk bound');
  const text = atob(value);
  if (text.length > CHUNK || btoa(text) !== value) throw new Error('The native response encoding is invalid');
  return Uint8Array.from(text, character => character.charCodeAt(0));
}

/** Native request, proxy and socket polls retain one cancellation/deadline
 * guard. Only the actual admitted TLS socket carries headers or body bytes. */
export async function nativeHttpFetch(url: string, init?: RequestInit): Promise<Response> {
  if (!nativeHttpAvailable()) throw new Error('This request requires the native hybrid TLS transport');
  if (init?.credentials === 'include') throw new Error('The native transport requires explicit Annex credentials');
  const target = new URL(url, window.location.href);
  if (target.protocol !== 'https:' || target.username || target.password || target.hash)
    throw new Error('The native transport requires an exact HTTPS endpoint');
  const request = new Request(target.href, { ...init, credentials: 'omit', redirect: 'manual' });
  const context = getCredentialContext();
  const credentialed = [...request.headers.keys()].some(name => ['authorization', 'cookie'].includes(name)
    || name.startsWith('x-annex-')) || target.searchParams.has('t');
  if (credentialed) {
    const owner = new URL(context.baseUrl || window.location.origin), prefix = owner.pathname.replace(/\/+$/, '');
    if (target.origin !== owner.origin || !(target.pathname === prefix || target.pathname.startsWith(`${prefix}/`)))
      throw new Error('The request credentials belong to another server');
  }
  const timeoutMs = (request.method === 'POST' && /\/(upload|encrypted-upload|image)$/.test(target.pathname)
    || request.method === 'GET' && target.pathname.startsWith('/uploads/')) ? 240_000 : 120_000;
  const controller = new AbortController();
  let requestId: string | undefined, finished = false, responseController: ReadableStreamDefaultController<Uint8Array<ArrayBuffer>> | undefined;
  const reader = request.body?.getReader();
  const check = () => {
    controller.signal.throwIfAborted(); request.signal.throwIfAborted();
    if (!isCredentialContextCurrent(context)) throw new Error('The native request authority was retired');
  };
  const cleanup = () => {
    if (finished) return; finished = true;
    clearTimeout(timer); unsubscribe(); request.signal.removeEventListener('abort', abort);
    void reader?.cancel().catch(() => {});
    if (requestId) void invoke('native_http_cancel', { requestId }).catch(() => {});
  };
  const fail = (reason: unknown) => {
    if (!controller.signal.aborted) controller.abort(reason);
    try { responseController?.error(reason); } catch { /* The stream may already be closed. */ }
    cleanup();
  };
  const abort = () => fail(request.signal.reason ?? new DOMException('Request cancelled', 'AbortError'));
  const unsubscribe = subscribeCredentialContext(() => fail(new Error('The request context was retired')));
  const timer = setTimeout(() => fail(new Error('The native HTTP request timed out')), timeoutMs);
  request.signal.addEventListener('abort', abort, { once: true });
  try {
    check();
    requestId = await invoke<string>('native_http_open', { request: {
      url: target.href, method: request.method, headers: [...request.headers], timeoutMs, hasBody: !!request.body,
    } });
    // If context retirement raced the open reply, close that exact new native
    // capability before any further IPC/body effect.
    if (finished) { await invoke('native_http_cancel', { requestId }); check(); }
    check();
    const upload = async () => {
      let total = 0;
      while (reader) {
        const next = await reader.read(); check();
        if (next.done) break;
        total += next.value.byteLength;
        if (total > MAX_REQUEST) throw new Error('The native request body exceeds its limit');
        for (let offset = 0; offset < next.value.length; offset += CHUNK) {
          check();
          await invoke('native_http_write', { requestId, data: encoded(next.value.subarray(offset, offset + CHUNK)) });
          check();
        }
      }
      check(); await invoke('native_http_finish', { requestId }); check();
    };
    void upload().catch(fail);
    const head = await invoke<{ status: number; headers: [string, string][] }>('native_http_headers', { requestId });
    check();
    if (!Number.isInteger(head.status) || head.status < 200 || head.status > 599
      || !Array.isArray(head.headers) || head.headers.length > 128) throw new Error('The native response header is invalid');
    if (head.status >= 300 && head.status < 400 && head.status !== 304 && init?.redirect !== 'manual')
      throw new Error('The server redirected outside the admitted request');
    let total = 0;
    const body = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(value) { responseController = value; },
      async pull(value) {
        try {
          check();
          const chunk = await invoke<{ data: string; done: boolean }>('native_http_read', { requestId });
          check();
          if (typeof chunk.data !== 'string' || typeof chunk.done !== 'boolean' || chunk.done && chunk.data)
            throw new Error('The native response chunk is invalid');
          if (chunk.done) { value.close(); cleanup(); return; }
          const bytes = decoded(chunk.data); total += bytes.length;
          if (total > MAX_RESPONSE) throw new Error('The native response exceeds its limit');
          value.enqueue(bytes);
        } catch (error) { fail(error); }
      },
      cancel(reason) { fail(reason ?? new DOMException('Response cancelled', 'AbortError')); },
    }, { highWaterMark: 1 });
    if (request.method === 'HEAD' || [204, 205, 304].includes(head.status)) {
      await body.cancel();
      return new Response(null, { status: head.status, headers: head.headers });
    }
    return new Response(body, { status: head.status, headers: head.headers });
  } catch (error) { fail(error); throw error; }
}
