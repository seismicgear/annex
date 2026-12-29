// Vitest-only stand-in for the desktop hybrid TLS provider.
// Unit tests stub globalThis.fetch to model server responses. In the desktop app
// those HTTPS requests travel through the admitted native provider, not browser
// fetch. This shim reports the native provider as available and hands the exact
// URL and init to the stubbed fetch, so tests observe the same requests.
// Production builds never load this file; only vitest.config.ts aliases to it.
export function nativeHttpAvailable(): boolean {
  return true;
}

export function nativeHttpFetch(url: string, init?: RequestInit): Promise<Response> {
  const target = new URL(url, 'https://localhost');
  if (target.protocol !== 'https:' || target.username || target.password || target.hash)
    return Promise.reject(new Error('The native transport requires an exact HTTPS endpoint'));
  if (init?.credentials === 'include')
    return Promise.reject(new Error('The native transport requires explicit Annex credentials'));
  return Promise.resolve().then(() => fetch(url, init));
}
