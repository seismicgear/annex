//! The build imports these public pins from independently admitted source.
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';

export async function providerWasm(url: string, expectedSha256: string, maximum: number): Promise<Uint8Array> {
  if (!/^[a-f0-9]{64}$/.test(expectedSha256)) throw new Error('Native provider artifact pin is missing');
  const selected = new URL(url, import.meta.url);
  if (selected.origin !== globalThis.location.origin) throw new Error('Native provider origin differs');
  const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), 30_000);
  try {
    const response = await fetch(selected, { credentials: 'omit', redirect: 'error', signal: controller.signal });
    if (!response.ok || !response.body) throw new Error('Native provider artifact is unavailable');
    const declared = Number(response.headers.get('content-length'));
    if (declared > maximum) throw new Error('Native provider artifact bound');
    const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let length = 0;
    try {
      for (;;) { const part = await reader.read(); if (part.done) break; length += part.value.length;
        if (length > maximum) { await reader.cancel(); throw new Error('Native provider artifact bound'); }
        chunks.push(part.value);
      }
    } finally { reader.releaseLock(); }
    const bytes = new Uint8Array(length); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    if (!length || bytesToHex(sha256(bytes)) !== expectedSha256) throw new Error('Native provider artifact digest differs');
    return bytes;
  } finally { clearTimeout(timer); }
}
export async function providerModule(source: string, expectedSha256: string): Promise<Record<string, unknown>> {
  const bytes = new TextEncoder().encode(source);
  if (!/^[a-f0-9]{64}$/.test(expectedSha256) || bytes.length > 16 * 1024 * 1024 || bytesToHex(sha256(bytes)) !== expectedSha256) {
    throw new Error('Native provider module digest differs');
  }
  const objectUrl = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }));
  try { return await import(/* @vite-ignore */ objectUrl) as Record<string, unknown>; }
  finally { URL.revokeObjectURL(objectUrl); }
}
