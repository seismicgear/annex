import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getServerSummary, register, setApiBaseUrl, verifyMembership, joinVoice, leaveVoice, getVoiceStatus, setSessionToken, setZkProofPayload, joinChannel } from '@/lib/api';
import { extractErrorMessage } from '@/api/core';

function okJsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
}

describe('request header behavior', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setApiBaseUrl('');
    global.fetch = vi.fn();
  });

  it('does not send JSON Content-Type by default for GET /api/public/server/summary', async () => {
    vi.mocked(global.fetch).mockResolvedValue(
      okJsonResponse({
        slug: 'default',
        label: 'Default',
        members_by_type: {},
        total_active_members: 0,
        channel_count: 0,
        federation_peer_count: 0,
        active_agent_count: 0,
      }),
    );

    await getServerSummary();

    expect(global.fetch).toHaveBeenCalledWith(
      '/api/public/server/summary',
      expect.objectContaining({
        headers: expect.any(Headers),
      }),
    );

    const [, init] = vi.mocked(global.fetch).mock.calls[0];
    const headers = init?.headers as Headers;
    expect(headers.has('Content-Type')).toBe(false);
  });

  it('sends JSON Content-Type for POST register and verifyMembership', async () => {
    vi.mocked(global.fetch)
      .mockResolvedValueOnce(
        okJsonResponse({
          identityId: 1,
          leafIndex: 0,
          rootHex: '0xabc',
          pathElements: ['0x1'],
          pathIndexBits: [0],
        }),
      )
      .mockResolvedValueOnce(
        okJsonResponse({
          ok: true,
          pseudonymId: 'pseudo-123',
          assertionRef: 'pq3:3c3d81cc0c2dcf15a163f73bec40b528699ba1080b748a860c1e3caf8bcbb56d',
        }),
      );

    await register('0xdeadbeef', 2, 99);
    await verifyMembership('1111111111111111111111111111111111111111111111111111111111111111', '2222222222222222222222222222222222222222222222222222222222222222', 'annex:test:v1', { protocol: 'annex-membership-stark-v3', suite: 'plonky3-0.8.0-hiding-fri-goldilocks5-sha512', circuit: 'membership_v2', program_sha256: 'b7514580fbc516bda9ad88c50d4155e7468ce1a8ac1771a250764ba0dd3128ea', proof: 'AAAA' }, [BigInt('0x1111111111111111111111111111111111111111111111111111111111111111').toString(), BigInt('0x2222222222222222222222222222222222222222222222222222222222222222').toString(), '0', '0', '0'], { nullifierHex: '33'.repeat(32), topicHashHex: '44'.repeat(32), challengeHex: '55'.repeat(32) });

    const registerInit = vi.mocked(global.fetch).mock.calls[0][1];
    const verifyInit = vi.mocked(global.fetch).mock.calls[1][1];

    const registerHeaders = registerInit?.headers as Headers;
    const verifyHeaders = verifyInit?.headers as Headers;

    expect(registerHeaders.get('Content-Type')).toBe('application/json');
    expect(verifyHeaders.get('Content-Type')).toBe('application/json');
  });
});

describe('x-annex-zk-proof header (server contract)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setApiBaseUrl('');
    global.fetch = vi.fn();
  });

  afterEach(() => {
    setSessionToken(null, null);
    setZkProofPayload(null);
    setApiBaseUrl('');
  });

  it('joinChannel sends a base64-encoded full ZkProofPayload the server can decode', async () => {
    setSessionToken('sess-token', 'pseudo-1');
    // Shape MUST match the server's ZkProofPayload (proof + root_hex +
    // commitment_hex required). This is what verify_zk_membership_header
    // base64-decodes and deserializes.
    const payload = "{\"version\":3,\"protocolVersion\":\"v2\",\"root_hex\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"commitment_hex\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"topic\":\"annex-auth\",\"publicSignals\":[\"7719472615821079694904732333912527190217998977709370935963838933860875309329\",\"15438945231642159389809464667825054380435997955418741871927677867721750618658\",\"0\",\"0\",\"0\"],\"proof\":{\"protocol\":\"annex-membership-stark-v3\",\"suite\":\"plonky3-0.8.0-hiding-fri-goldilocks5-sha512\",\"circuit\":\"membership_v2\",\"program_sha256\":\"b7514580fbc516bda9ad88c50d4155e7468ce1a8ac1771a250764ba0dd3128ea\",\"proof\":\"AAAA\"},\"assertionRef\":\"pq3:cb6630453a2fdc5041655ae75493ef116358f24fd46f539c161cf6e799c64691\"}";
    setZkProofPayload(payload);

    vi.mocked(global.fetch).mockResolvedValue(okJsonResponse({ status: 'joined' }));
    await joinChannel('pseudo-1', 'chan-1');

    // Select the call by URL, not by index. `setSessionToken` now warms the
    // attachment grant, so `/api/uploads/grant` can be the first fetch — and an
    // index-based lookup silently asserted against the wrong request rather
    // than failing in a way that named the cause.
    const joinCall = vi
      .mocked(global.fetch)
      .mock.calls.find((c) => String(c[0]).includes('/join'));
    expect(joinCall, 'joinChannel should have issued a request').toBeTruthy();
    const init = joinCall![1];
    const headers = init?.headers as Headers;
    const headerVal = headers.get('x-annex-zk-proof');
    expect(headerVal).toBeTruthy();
    // Current contract: the header carries only the pq3 assertion reference, never the proof payload.
    expect(headerVal).toBe("pq3:cb6630453a2fdc5041655ae75493ef116358f24fd46f539c161cf6e799c64691");
  });
});

describe('voice endpoints use _apiBaseUrl', () => {
  const REMOTE_URL = 'https://remote.annex.example';

  beforeEach(() => {
    vi.clearAllMocks();
    setApiBaseUrl(REMOTE_URL);
    setSessionToken(null, null);
    global.fetch = vi.fn();
  });

  afterEach(() => {
    setApiBaseUrl('');
  });

  it('joinVoice targets the remote host', async () => {
    vi.mocked(global.fetch).mockResolvedValue(
      okJsonResponse({ token: 'tok', url: 'wss://lk', ice_servers: [] }),
    );

    await joinVoice('pseudo-1', 'chan-1');

    const url = vi.mocked(global.fetch).mock.calls[0][0] as string;
    expect(url).toBe(`${REMOTE_URL}/api/channels/chan-1/voice/join`);
  });

  it('leaveVoice targets the remote host', async () => {
    vi.mocked(global.fetch).mockResolvedValue(
      okJsonResponse({}),
    );

    await leaveVoice('pseudo-1', 'chan-1');

    const url = vi.mocked(global.fetch).mock.calls[0][0] as string;
    expect(url).toBe(`${REMOTE_URL}/api/channels/chan-1/voice/leave`);
  });

  it('getVoiceStatus targets the remote host', async () => {
    vi.mocked(global.fetch).mockResolvedValue(
      okJsonResponse({ participants: 2, active: true }),
    );

    await getVoiceStatus('pseudo-1', 'chan-1');

    const url = vi.mocked(global.fetch).mock.calls[0][0] as string;
    expect(url).toBe(`${REMOTE_URL}/api/channels/chan-1/voice/status`);
  });
});

describe('extractErrorMessage', () => {
  it('unwraps the {"error": ...} shape most handlers return', () => {
    expect(
      extractErrorMessage(409, '{"error":"nullifier already exists for topic \'annex:server:x:v2\'"}'),
    ).toBe("nullifier already exists for topic 'annex:server:x:v2'");
  });

  it('prefers "message" over the machine-readable "error" code', () => {
    // The voice-join handler returns both: `error` is a code
    // (`voice_disabled`), `message` is the sentence meant for a person.
    expect(
      extractErrorMessage(403, '{"error":"voice_disabled","message":"Voice is disabled on this server."}'),
    ).toBe('Voice is disabled on this server.');
  });

  it('falls back to status wording when the body is empty', () => {
    // Every route in api_channels.rs returns a bare status with no body,
    // which previously surfaced to users as an empty error message.
    expect(extractErrorMessage(403, '')).toBe('You do not have permission to do that.');
    expect(extractErrorMessage(404, '   ')).toBe('That item no longer exists.');
  });

  it('passes plain-text bodies through unchanged', () => {
    expect(extractErrorMessage(500, 'internal server error')).toBe('internal server error');
  });

  it('describes unmapped statuses rather than returning nothing', () => {
    expect(extractErrorMessage(418, '')).toBe('Request failed (HTTP 418).');
  });
});
