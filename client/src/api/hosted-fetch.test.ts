import { afterEach, describe, expect, it, vi } from 'vitest';
import { transportFetch } from './hosted-fetch';
import { hostedRoute } from '../lib/host-tunnel';
afterEach(() => vi.unstubAllGlobals());
describe('content-blind public host transport boundary', () => {
  it('puts only the host identity on the public socket URL, for every application path', () => {
    const base = 'https://www.monolithannex.com/host/' + 'a'.repeat(64) + '/pq/' + 'b'.repeat(64) + '/' + '0'.repeat(15) + '1/' + 'c'.repeat(64) + '/authority/' + 'd'.repeat(64) + '/' + '0'.repeat(15) + '1';
    for (const path of ['/api/channels/one/upload?key=one%2Ftwo', '/api/public/server/summary', '/uploads/private.png', '/ws?token=secret']) {
      expect(hostedRoute(base + path)).toMatchObject({
        socket: 'wss://www.monolithannex.com/host/' + 'a'.repeat(64) + '/__tunnel', host: 'a'.repeat(64), path,
      });
    }
  });
  it('preserves fetch for relative and independent server requests', async () => {
    const response = new Response('ok'); const fetchMock = vi.fn(async () => response);
    vi.stubGlobal('fetch', fetchMock);
    for (const url of ['/api/upload', 'https://other.example/api/upload', 'http://127.0.0.1:3000/api/upload']) {
      const init = { method: 'POST', body: new FormData() };
      expect(await transportFetch(url, init)).toBe(response);
      expect(fetchMock).toHaveBeenLastCalledWith(url, init);
    }
    // A recognized host path without both authority pins is an upgrade error, never a plaintext fetch.
    await expect(Promise.resolve().then(() => transportFetch('https://monolithannex.com/host/short/api/upload', { method: 'POST' }))).rejects.toThrow(/authority pins/);
  });
  it('does not treat unrelated origins or credential-bearing URLs as the public router', () => {
    const path = '/host/' + 'a'.repeat(64) + '/pq/' + 'b'.repeat(64) + '/' + '0'.repeat(15) + '1/' + 'c'.repeat(64) + '/authority/' + 'd'.repeat(64) + '/' + '0'.repeat(15) + '1' + '/api/write';
    for (const origin of ['https://evilmonolithannex.com', 'https://monolithannex.com.evil.example', 'http://monolithannex.com', 'https://user:password@monolithannex.com', 'https://monolithannex.com:444']) {
      if (['http://monolithannex.com', 'https://user:password@monolithannex.com', 'https://monolithannex.com:444'].includes(origin)) expect(() => hostedRoute(origin + path)).toThrow('both independent authority pins');
      else expect(hostedRoute(origin + path)).toBeNull();
    }
  });
});
