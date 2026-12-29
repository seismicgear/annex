import { beforeEach, describe, expect, it, vi } from 'vitest';
const mocked = vi.hoisted(() => ({
  serial: 1, token: 'same-session', proof: '', phase: 'ready', session: 'connected',
  identity: { id: 'identity', sk: '01', roleCode: 1, nodeId: 7, commitmentHex: '0000000000000000000000000000000000000000000000000000000000000002', pseudonymId: 'owner', serverSlug: 'server', leafIndex: 0, zkProofPayload: '' },
  path: vi.fn(), prove: vi.fn(), save: vi.fn(), ownership: vi.fn(), install: vi.fn(), set: vi.fn(), busy: vi.fn(),
}));
vi.mock('@/api/core', () => ({ request: async (_path: string, init: { body: string }) => { const input = JSON.parse(init.body); const { membershipAssertionReference } = await import('./proof-assertion'); return { version: 3, assertionRef: await membershipAssertionReference(input), expiresAt: Math.floor(Date.now() / 1000) + 60 }; }, getCredentialContext: () => ({ serial: mocked.serial, baseUrl: '', pseudonymId: 'owner' }), getSessionToken: () => mocked.token,
  getZkProofPayload: () => mocked.proof, isCredentialContextCurrent: (context: { serial: number }) => context.serial === mocked.serial,
  setZkProofPayload: mocked.install, StaleCredentialContextError: class extends Error {},
}));
vi.mock('@/api/identity', () => ({ getMerklePath: mocked.path }));
vi.mock('@/stores/identity', () => ({ useIdentityStore: { getState: () => ({ identity: mocked.identity, phase: mocked.phase }), setState: mocked.set } }));
vi.mock('@/stores/channels', () => ({ useChannelsStore: { getState: () => ({ wsSessionState: mocked.session }) } }));
vi.mock('./db', () => ({ saveIdentity: mocked.save }));
vi.mock('./session-ownership', () => ({ assertSessionOwnership: mocked.ownership }));
vi.mock('./zk', () => ({ generateMembershipProofV2: mocked.prove, isProofGenerationInFlight: mocked.busy }));
import { renewMembershipAssertion } from './renew-membership';
beforeEach(() => {
  vi.clearAllMocks(); mocked.serial = 1; mocked.token = 'same-session'; mocked.phase = 'ready'; mocked.session = 'connected';
  mocked.proof = "{\"version\":3,\"protocolVersion\":\"v2\",\"root_hex\":\"0000000000000000000000000000000000000000000000000000000000000001\",\"commitment_hex\":\"0000000000000000000000000000000000000000000000000000000000000002\",\"topic\":\"annex:server:server:v2\",\"publicSignals\":[\"1\",\"2\",\"3\",\"4\",\"5\"],\"proof\":{\"protocol\":\"annex-membership-stark-v3\",\"suite\":\"plonky3-0.8.0-hiding-fri-goldilocks5-sha512\",\"circuit\":\"membership_v2\",\"program_sha256\":\"b7514580fbc516bda9ad88c50d4155e7468ce1a8ac1771a250764ba0dd3128ea\",\"proof\":\"AAAA\"},\"assertionRef\":\"pq3:dfcf035b8bedfccc597b06d04138ee3d06f3254611a273de64baacca8cb66493\"}";
  mocked.path.mockResolvedValue({ rootHex: '0000000000000000000000000000000000000000000000000000000000000006', leafIndex: 0, pathElements: ['07'], pathIndexBits: [0] });
  mocked.prove.mockResolvedValue({ proof: { protocol: 'annex-membership-stark-v3', suite: 'plonky3-0.8.0-hiding-fri-goldilocks5-sha512', circuit: 'membership_v2', program_sha256: 'b7514580fbc516bda9ad88c50d4155e7468ce1a8ac1771a250764ba0dd3128ea', proof: 'AAAA' }, publicSignals: ['6', '2', '3', '4', '5'] });
  mocked.save.mockResolvedValue(undefined); mocked.busy.mockReturnValue(false); mocked.ownership.mockImplementation(() => {});
});
describe('assertion-only renewal', () => {
  it('re-proves the current Merkle path with the spent challenge and preserves all identity/topic/nullifier bindings', async () => {
    await renewMembershipAssertion();
    expect(mocked.prove).toHaveBeenCalledWith({ sk: 1n, roleCode: 1, nodeId: 7, leafIndex: 0, pathElements: ['07'], pathIndexBits: [0] }, 'annex:server:server:v2', '5'.padStart(64, '0'));
    expect(JSON.parse(mocked.install.mock.calls[0][0])).toMatchObject({ root_hex: '0000000000000000000000000000000000000000000000000000000000000006', commitment_hex: '0000000000000000000000000000000000000000000000000000000000000002', publicSignals: ['6', '2', '3', '4', '5'] });
    expect(mocked.token).toBe('same-session'); expect(mocked.set.mock.calls[0][0]).not.toHaveProperty('phase');
  });
  it.each([['6', '9', '3', '4', '5'], ['6', '2', '8', '4', '5'], ['6', '2', '3', '9', '5'], ['6', '2', '3', '4', '9']])('rejects changed proof identity binding %j', async (...signals) => {
    mocked.prove.mockResolvedValue({ proof: {}, publicSignals: signals });
    await expect(renewMembershipAssertion()).rejects.toThrow('identity binding');
    expect(mocked.install).not.toHaveBeenCalled(); expect(mocked.save).not.toHaveBeenCalled();
  });
  it.each(['context', 'token', 'revoked', 'logout', 'takeover'] as const)('does not publish a late proof after %s', async reason => {
    mocked.prove.mockImplementation(async () => {
      if (reason === 'context') mocked.serial++;
      if (reason === 'token') mocked.token = 'new-epoch';
      if (reason === 'revoked') mocked.session = 'revoked';
      if (reason === 'logout') mocked.phase = 'keys_ready';
      if (reason === 'takeover') mocked.ownership.mockImplementation(() => { throw new Error('Taken over'); });
      return { proof: {}, publicSignals: ['6', '2', '3', '4', '5'] };
    });
    await expect(renewMembershipAssertion()).rejects.toThrow();
    expect(mocked.install).not.toHaveBeenCalled(); expect(mocked.set).not.toHaveBeenCalled(); expect(mocked.save).not.toHaveBeenCalled();
  });
});
