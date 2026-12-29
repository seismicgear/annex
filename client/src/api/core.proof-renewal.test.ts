import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
const renewal = vi.hoisted(() => vi.fn());
vi.mock('@/lib/renew-membership', () => ({ renewMembershipAssertion: renewal }));
// This suite tests credential/proof ownership above the transport boundary.
// The encrypted transport is independently exercised with real sockets.
vi.mock('./hosted-fetch', () => ({ transportFetch: (url: string, init?: RequestInit) => fetch(url, init) }));
const OLD_PROOF = "{\"version\":3,\"protocolVersion\":\"v2\",\"root_hex\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"commitment_hex\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"topic\":\"annex-auth\",\"publicSignals\":[\"7719472615821079694904732333912527190217998977709370935963838933860875309329\",\"15438945231642159389809464667825054380435997955418741871927677867721750618658\",\"0\",\"0\",\"0\"],\"proof\":{\"protocol\":\"annex-membership-stark-v3\",\"suite\":\"plonky3-0.8.0-hiding-fri-goldilocks5-sha512\",\"circuit\":\"membership_v2\",\"program_sha256\":\"b7514580fbc516bda9ad88c50d4155e7468ce1a8ac1771a250764ba0dd3128ea\",\"proof\":\"AAAA\"},\"assertionRef\":\"pq3:cb6630453a2fdc5041655ae75493ef116358f24fd46f539c161cf6e799c64691\"}";
const OLD_REF = "pq3:cb6630453a2fdc5041655ae75493ef116358f24fd46f539c161cf6e799c64691";
const FRESH_PROOF = "{\"version\":3,\"protocolVersion\":\"v2\",\"root_hex\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"commitment_hex\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"topic\":\"annex-auth-renewed\",\"publicSignals\":[\"7719472615821079694904732333912527190217998977709370935963838933860875309329\",\"15438945231642159389809464667825054380435997955418741871927677867721750618658\",\"0\",\"0\",\"0\"],\"proof\":{\"protocol\":\"annex-membership-stark-v3\",\"suite\":\"plonky3-0.8.0-hiding-fri-goldilocks5-sha512\",\"circuit\":\"membership_v2\",\"program_sha256\":\"b7514580fbc516bda9ad88c50d4155e7468ce1a8ac1771a250764ba0dd3128ea\",\"proof\":\"AAAA\"},\"assertionRef\":\"pq3:9951d4d85f923b69c728ae3db0998965b3e31e4f9b91d874d84105b0e3d2c001\"}";
const FRESH_REF = "pq3:9951d4d85f923b69c728ae3db0998965b3e31e4f9b91d874d84105b0e3d2c001";
const json = (status: number, value: unknown) => new Response(JSON.stringify(value), { status });
beforeEach(() => { vi.resetModules(); renewal.mockReset(); vi.stubGlobal('fetch', vi.fn()); });
afterEach(() => vi.unstubAllGlobals());
async function setup(baseUrl = 'https://same.example') {
  const core = await import('./core');
  // Allow the independently warmed attachment grant to finish before counting.
  vi.mocked(fetch).mockResolvedValue(json(200, { token: 'upload', expiresInSecs: 300 }));
  core.setApiBaseUrl(baseUrl); core.setSessionToken('session-epoch-1', 'owner'); core.setZkProofPayload(OLD_PROOF);
  await vi.waitFor(() => expect(fetch).toHaveBeenCalled());
  await Promise.resolve(); vi.mocked(fetch).mockClear();
  return core;
}
describe('exact retired-root assertion recovery', () => {
  it('keeps proof renewal inside the selected hosted server path', async () => {
    const own = 'https://www.monolithannex.com/host/' + 'a'.repeat(64);
    const other = 'https://www.monolithannex.com/host/' + 'b'.repeat(64);
    const core = await setup(own);
    vi.mocked(fetch).mockImplementation(async () => json(403, { error: 'zk_root_retired' }));
    await core.fetchAuthenticated(other + '/api/read', { headers: core.authHeaders('owner') });
    expect(renewal).not.toHaveBeenCalled();
    renewal.mockImplementation(async () => { core.setZkProofPayload(FRESH_PROOF); });
    await core.fetchAuthenticated(own + '/api/read', { headers: core.authHeaders('owner') });
    expect(renewal).toHaveBeenCalledTimes(1);
    expect(vi.mocked(fetch).mock.calls.filter(([url]) => String(url).startsWith(other))).toHaveLength(1);
  });
  it('single-flights parallel refusals, preserves session and retries each identical write once with the new proof', async () => {
    const core = await setup();
    const calls: { url: string; method?: string; body?: BodyInit | null; token: string | null; proof: string | null }[] = [];
    vi.mocked(fetch).mockImplementation(async (url, init) => {
      const headers = new Headers(init?.headers);
      calls.push({ url: String(url), method: init?.method, body: init?.body, token: headers.get('Authorization'), proof: headers.get('x-annex-zk-proof') });
      return headers.get('x-annex-zk-proof') === OLD_REF ? json(403, { error: 'zk_root_retired' }) : json(200, { ok: true });
    });
    let finish!: () => void;
    renewal.mockImplementation(() => new Promise<void>(resolve => { finish = () => { core.setZkProofPayload(FRESH_PROOF); resolve(); }; }));
    const body = JSON.stringify({ content: 'exact-ciphertext', attachment_ids: ['same-id'] });
    const first = core.request('/write', { method: 'POST', body, headers: core.authHeaders('owner') });
    const second = core.request('/write', { method: 'POST', body, headers: core.authHeaders('owner') });
    await vi.waitFor(() => expect(renewal).toHaveBeenCalledTimes(1)); finish();
    await expect(Promise.all([first, second])).resolves.toEqual([{ ok: true }, { ok: true }]);
    expect(calls).toHaveLength(4);
    expect(calls.every(call => call.url === 'https://same.example/write' && call.method === 'POST' && call.body === body && call.token === 'Bearer session-epoch-1')).toBe(true);
    expect(calls.filter(call => call.proof === FRESH_REF)).toHaveLength(2);
    expect(core.getSessionToken()).toBe('session-epoch-1');
  });

  it.each([{ error: 'forbidden' }, { code: 'zk_root_retired' }, { error: 'ZK proof root is not currently acceptable' }])('does not re-prove generic/malformed refusals %#', async body => {
    const core = await setup(); vi.mocked(fetch).mockResolvedValue(json(403, body));
    await expect(core.request('/read', { headers: core.authHeaders('owner') })).rejects.toMatchObject({ status: 403 });
    expect(renewal).not.toHaveBeenCalled(); expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('stops after the second refusal and does not loop through crypto work', async () => {
    const core = await setup(); vi.mocked(fetch).mockImplementation(async () => json(403, { error: 'zk_root_retired' }));
    renewal.mockImplementation(async () => { core.setZkProofPayload(FRESH_PROOF); });
    await expect(core.request('/read', { headers: core.authHeaders('owner') })).rejects.toMatchObject({ status: 403 });
    expect(renewal).toHaveBeenCalledTimes(1); expect(fetch).toHaveBeenCalledTimes(2);
  });

  it.each(['logout', 'epoch', 'server'] as const)('does not retry after %s changes while proving', async kind => {
    const core = await setup(); vi.mocked(fetch).mockImplementation(async () => json(403, { error: 'zk_root_retired' }));
    renewal.mockImplementation(async () => {
      if (kind === 'logout') core.setSessionToken(null, null);
      else if (kind === 'epoch') core.setSessionToken('session-epoch-2', 'owner');
      else core.setApiBaseUrl('https://other.example');
    });
    await expect(core.request('/read', { headers: core.authHeaders('owner') })).rejects.toThrow('context');
    expect(vi.mocked(fetch).mock.calls.filter(([url]) => String(url).endsWith('/read'))).toHaveLength(1);
  });

  it('does not regenerate for a remote origin or a request carrying someone else’s credentials', async () => {
    const core = await setup(); vi.mocked(fetch).mockImplementation(async () => json(403, { error: 'zk_root_retired' }));
    await core.fetchAuthenticated('https://other.example/read', { headers: core.authHeaders('owner') });
    await core.fetchAuthenticated('https://same.example/read', { headers: { Authorization: 'Bearer other', 'x-annex-zk-proof': OLD_REF } });
    expect(renewal).not.toHaveBeenCalled(); expect(fetch).toHaveBeenCalledTimes(2);
  });
});
