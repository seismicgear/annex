import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes } from '@noble/hashes/utils.js';
import { setApiBaseUrl } from './core';
import { getPublicAgents, getPublicEvents } from './rtx';
import {
  deviceAuthorityCheckpointBytes,
  deviceAuthorityCheckpointDigest,
  installDeviceAuthorityResolver,
  installDeviceAuthorityRootSource,
  type DeviceAuthorityCheckpoint,
  type OwnerDeviceRoot,
} from '@/lib/device-authority';

const SERVER_IDENTITY = `annex-server:${'a'.repeat(64)}`;
const SOURCE_SERVER = 'https://annex.example';
const TENANT = 'test-tenant';
const PURPOSE = 'annex-observe' as const;
const encoder = new TextEncoder();

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

function signDual(edSecret: Uint8Array, mlSecret: Uint8Array, input: Uint8Array): string {
  return bytesToHex(concatBytes(ed25519.sign(input, edSecret), ml_dsa87.sign(input, mlSecret)));
}

function signTriple(
  edSecret: Uint8Array,
  mlSecret: Uint8Array,
  slhSecret: Uint8Array,
  input: Uint8Array,
): string {
  return bytesToHex(concatBytes(
    ed25519.sign(input, edSecret),
    ml_dsa87.sign(input, mlSecret),
    slh_dsa_sha2_256s.sign(input, slhSecret),
  ));
}

// Disposable test-only authority (generated in memory, never shipped).
let issuerEdSecret: Uint8Array;
let issuerMlSecret: Uint8Array;
let issuerKeyId: string;
let checkpointSha256: string;
let ownerRoot: OwnerDeviceRoot;
let authorityEvidence: unknown;

function signNativeToken(payload: Uint8Array): string {
  const payloadSha512 = bytesToHex(sha512(payload));
  const input = encoder.encode(JSON.stringify([
    'annex-native-authority-v3', 3, 'ed25519+ml-dsa87', SERVER_IDENTITY, TENANT,
    PURPOSE, PURPOSE, 1, issuerKeyId, checkpointSha256, payloadSha512, payload.byteLength,
  ]));
  const signature_hex = signDual(issuerEdSecret, issuerMlSecret, input);
  return JSON.stringify({
    version: 3, suite: 'ed25519+ml-dsa87', issuer: SERVER_IDENTITY, tenant: TENANT,
    audience: PURPOSE, purpose: PURPOSE, trust_epoch: 1, key_id: issuerKeyId,
    checkpoint_sha256: checkpointSha256, payload_sha512: payloadSha512,
    payload_bytes: payload.byteLength, signature_hex,
  });
}

function buildSignedEvent(seq: number, domain: string, prevHash: string) {
  const server_id = 1;
  const event_type = 'TEST_EVENT';
  const entity_type = 'agent';
  const entity_id = `entity-${seq}`;
  const payload_json = '{}';
  const occurred_at = '2026-12-28 12:00:00';
  const event_hash = bytesToHex(sha256(encoder.encode([
    server_id, seq, domain, event_type, entity_type, entity_id, payload_json, occurred_at, prevHash,
  ].join('\n'))));
  const eventInput = [
    'annex-public-event-v3', 3, server_id, seq, domain, event_type,
    entity_type, entity_id, payload_json, occurred_at, prevHash, event_hash,
  ];
  const event_signature = signNativeToken(encoder.encode(JSON.stringify(eventInput)));
  return {
    id: seq, server_id, domain, event_type, entity_type, entity_id, seq,
    payload_json, occurred_at, prev_hash: prevHash, event_hash, event_signature,
  };
}

function buildSignedPage(urlStr: string, countEvents: number) {
  const url = new URL(urlStr);
  const domain = url.searchParams.get('domain') || null;
  const since = url.searchParams.get('since') || null;
  const limit = Number(url.searchParams.get('limit') ?? '100');
  const nonce = url.searchParams.get('nonce') ?? '';
  const scope = ['events', domain, null, null, null, since, limit, nonce];
  const now = Math.floor(Date.now() / 1000);
  const issued_at = now - 1;
  const expires_at = now + 20;
  const events = [];
  let prev = 'GENESIS';
  for (let i = 1; i <= countEvents; i++) {
    const ev = buildSignedEvent(i, domain ?? 'AGENT', prev);
    prev = ev.event_hash;
    events.push(ev);
  }
  const history_start_seq = countEvents > 0 ? 1 : null;
  const next_from_seq = null;
  const rows = events.map(event => [
    event.id,
    ['annex-public-event-v3', 3, event.server_id, event.seq, event.domain, event.event_type,
      event.entity_type, event.entity_id, event.payload_json, event.occurred_at, event.prev_hash, event.event_hash],
    event.event_signature,
  ]);
  const payload = encoder.encode(JSON.stringify([
    'annex-public-event-page-v3', 3, SERVER_IDENTITY, scope,
    issued_at, expires_at, history_start_seq, next_from_seq, rows,
  ]));
  const attestation = signNativeToken(payload);
  return {
    version: 3, server_identity: SERVER_IDENTITY, scope, issued_at, expires_at,
    history_start_seq, next_from_seq, attestation, events, count: events.length,
  };
}

beforeAll(() => {
  // jsdom does not implement Web Locks; provide an in-process LockManager for authority leases.
  if (!globalThis.navigator.locks) {
    Object.defineProperty(globalThis.navigator, 'locks', {
      configurable: true,
      value: {
        request: async (_name: string, optsOrCb: unknown, maybeCb?: unknown) => {
          const cb = (typeof optsOrCb === 'function' ? optsOrCb : maybeCb) as (lock: { name: string }) => Promise<unknown>;
          return cb({ name: _name });
        },
      },
    });
  }
  const rootEdSecret = new Uint8Array(32).fill(11);
  const rootEdPub = ed25519.getPublicKey(rootEdSecret);
  const rootMl = ml_dsa87.keygen(new Uint8Array(32).fill(12));
  const rootSlh = slh_dsa_sha2_256s.keygen(new Uint8Array(96).fill(13));
  const rootPub = concatBytes(rootEdPub, rootMl.publicKey, rootSlh.publicKey);
  const rootPublicHex = bytesToHex(rootPub);
  const rootSha256 = bytesToHex(sha256(concatBytes(encoder.encode('annex-device-root-v2'), rootPub)));

  issuerEdSecret = new Uint8Array(32).fill(21);
  const issuerEdPub = ed25519.getPublicKey(issuerEdSecret);
  const issuerMl = ml_dsa87.keygen(new Uint8Array(32).fill(22));
  issuerMlSecret = issuerMl.secretKey;
  const issuerPub = concatBytes(issuerEdPub, issuerMl.publicKey);
  const issuerPublicHex = bytesToHex(issuerPub);
  issuerKeyId = bytesToHex(sha256(issuerPub));

  const now = Math.floor(Date.now() / 1000);
  const checkpoint: DeviceAuthorityCheckpoint = {
    version: 2, suite: 'ed25519+ml-dsa87+slh-dsa-sha2-256s', purpose: 'annex-device-issuer',
    server_identity: SERVER_IDENTITY, tenant: TENANT, audience: SERVER_IDENTITY,
    trust_epoch: 1, previous_sha256: null, not_before: now - 60, expires_at: now + 3600,
    operation: 'issue', issuer_public_hex: issuerPublicHex, issuer_key_id: issuerKeyId,
    authorized_purposes: [PURPOSE], accepted_epochs: [1], revoked_certificates: [],
    next_root_public_hex: null, signature_hex: '', next_root_signature_hex: null,
  };
  checkpoint.signature_hex = signTriple(rootEdSecret, rootMl.secretKey, rootSlh.secretKey, deviceAuthorityCheckpointBytes(checkpoint));
  checkpointSha256 = deviceAuthorityCheckpointDigest(checkpoint);

  ownerRoot = {
    version: 2, server_identity: SERVER_IDENTITY, source_server: SOURCE_SERVER,
    root_public_hex: rootPublicHex, root_sha256: rootSha256,
    minimum_epoch: 1, current_epoch: 1, current_checkpoint_sha256: checkpointSha256, generation: 1,
  };
  authorityEvidence = {
    version: 2, server_identity: SERVER_IDENTITY, root_public_hex: rootPublicHex,
    authority: { version: 2, checkpoints: [checkpoint] },
  };
}, 30000);

describe('public observability endpoints', () => {
  beforeEach(() => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    setApiBaseUrl(SOURCE_SERVER);
    installDeviceAuthorityRootSource(async id => (id === SERVER_IDENTITY ? ownerRoot : null));
    installDeviceAuthorityResolver(async () => authorityEvidence);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns the verified events array from a signed v3 public event page', async () => {
    global.fetch = vi.fn(async (url: string | URL | Request) =>
      jsonResponse(buildSignedPage(String(url), 2)),
    ) as unknown as typeof fetch;

    await expect(getPublicEvents()).resolves.toHaveLength(2);
  });

  it.each([
    ['a missing field', { count: 0 }],
    ['a null body', null],
    ['a string body', 'not json at all'],
    ['a wrongly-typed field', { events: 'nope' }],
    ['an unsigned bare array', [{ id: 1 }]],
  ])('fails closed rather than accepting %s on public events', async (_label, body) => {
    global.fetch = vi.fn(async () => jsonResponse(body)) as unknown as typeof fetch;

    await expect(getPublicEvents()).rejects.toThrow();
  });

  it('applies envelope tolerance to the agents endpoint', async () => {
    global.fetch = vi.fn(async () => jsonResponse({})) as unknown as typeof fetch;

    await expect(getPublicAgents()).resolves.toEqual({ agents: [] });
  });

  it('passes the domain, limit, and fresh nonce filters through as query parameters', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (url) =>
      jsonResponse(buildSignedPage(String(url), 0)),
    );
    global.fetch = fetchMock;

    await expect(getPublicEvents('MODERATION', undefined, 25)).resolves.toEqual([]);

    const url = String(fetchMock.mock.calls[0][0]);
    expect(url).toContain('domain=MODERATION');
    expect(url).toContain('limit=25');
    expect(url).toMatch(/nonce=[0-9a-f]{64}/);
  });

  it('maps the actual public agent contract to the detail view without losing negotiated capabilities', async () => {
    global.fetch = vi.fn(async () => jsonResponse({ agents: [{
      pseudonym_id: 'registered-agent', alignment_status: 'ALIGNED', transfer_scope: 'REFLECTION_SUMMARIES_ONLY',
      reputation_score: 0.95, capability_contract: {
        offered_capabilities: ['text', 'voice'], required_capabilities: ['channel_access'],
      },
    }] })) as unknown as typeof fetch;
    await expect(getPublicAgents()).resolves.toEqual({ agents: [{
      pseudonym_id: 'registered-agent', alignment_status: 'ALIGNED', transfer_scope: 'REFLECTION_SUMMARIES_ONLY',
      reputation_score: 0.95, capabilities: ['text', 'voice'], active: true,
    }] });
  });

  it('reports incomplete agent records instead of inventing a reputation or capability list', async () => {
    global.fetch = vi.fn(async () => jsonResponse({ agents: [{ pseudonym_id: 'incomplete' }] })) as unknown as typeof fetch;
    await expect(getPublicAgents()).rejects.toThrow('incomplete agent details');
  });
});
