/** Independently rooted, request-bound public-event pages. */
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import type { PublicEvent } from '@/types';
import { currentDeviceAuthority, deviceAuthorityCheckpointDigest, strictHex, verifyDual } from './device-authority';
import { verifyNativeAuthorityToken } from './native-authority-token';

const encoder = new TextEncoder();
const PURPOSE = 'annex-observe' as const;
const DOMAINS = ['IDENTITY', 'PRESENCE', 'FEDERATION', 'AGENT', 'MODERATION'];
const eventFields = ['id', 'server_id', 'domain', 'event_type', 'entity_type', 'entity_id', 'seq',
  'payload_json', 'occurred_at', 'prev_hash', 'event_hash', 'event_signature'];
const tokenFields = ['version', 'suite', 'issuer', 'tenant', 'audience', 'purpose', 'trust_epoch',
  'key_id', 'checkpoint_sha256', 'payload_sha512', 'payload_bytes', 'signature_hex'];
function record(value: unknown, fields: string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== fields.length
    || fields.some(key => !Object.hasOwn(value, key))) throw new Error('The public-event format is invalid');
  return value as Record<string, unknown>;
}
function integer(value: unknown, minimum = 1): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum) throw new Error('Invalid public-event integer');
  return value;
}
function text(value: unknown, maximum: number, nonempty = true): string {
  if (typeof value !== 'string' || nonempty && !value.length || encoder.encode(value).length > maximum
    || new TextDecoder('utf-8', { fatal: true }).decode(encoder.encode(value)) !== value) {
    throw new Error('Invalid public-event text');
  }
  return value;
}
function sequence(value: unknown): number | null { return value === null ? null : integer(value); }
function canonical(value: unknown): Uint8Array { return encoder.encode(JSON.stringify(value)); }
function eventInput(event: PublicEvent): unknown[] {
  return ['annex-public-event-v3', 3, event.server_id, event.seq, event.domain, event.event_type,
    event.entity_type, event.entity_id, event.payload_json, event.occurred_at, event.prev_hash, event.event_hash];
}
function parseEvent(value: unknown): PublicEvent {
  const row = record(value, eventFields);
  integer(row.id); integer(row.server_id); integer(row.seq);
  text(row.domain, 32); text(row.event_type, 128); text(row.entity_type, 128);
  text(row.entity_id, 4096, false); text(row.payload_json, 1024 * 1024, false); text(row.occurred_at, 64);
  text(row.event_signature, 16 * 1024);
  if (!DOMAINS.includes(row.domain as string)) throw new Error('Invalid public-event domain');
  if (row.prev_hash !== 'GENESIS') strictHex(row.prev_hash, 32);
  strictHex(row.event_hash, 32);
  const event = row as unknown as PublicEvent;
  const hash = bytesToHex(sha256(encoder.encode([event.server_id, event.seq, event.domain, event.event_type,
    event.entity_type, event.entity_id, event.payload_json, event.occurred_at, event.prev_hash].join('\n'))));
  if (hash !== event.event_hash) throw new Error('The event differs from its retained chain digest');
  return event;
}

export interface PublicEventPage {
  events: PublicEvent[];
  historyStartSeq: number | null;
  nextFromSeq: number | null;
}

/** The caller supplies the exact requested scope, including its fresh nonce.
 * Historical row keys are used only after current authority admits this exact
 * page. They cannot authorize a page, a new event, or any other live operation.
 */
export async function verifyPublicEventPage(value: unknown, expected: {
  scope: readonly unknown[]; sourceOrigin: string; current: () => void;
  kind?: 'events' | 'chain'; previousHash?: string; signal?: AbortSignal;
}): Promise<PublicEventPage> {
  expected.current(); expected.signal?.throwIfAborted();
  const kind = expected.kind ?? 'events';
  const fields = ['version', 'server_identity', 'scope', 'issued_at', 'expires_at', 'history_start_seq',
    'next_from_seq', 'attestation', kind === 'chain' ? 'rows' : 'events', 'count'];
  if (kind === 'chain') fields.push('signing_domain');
  const page = record(value, fields);
  if (page.version !== 3 || typeof page.server_identity !== 'string'
    || !/^annex-server:[0-9a-f]{64}$/.test(page.server_identity)
    || !Array.isArray(page.scope) || JSON.stringify(page.scope) !== JSON.stringify(expected.scope)
    || kind === 'chain' && page.signing_domain !== 'annex-public-event-v3') throw new Error('The event page belongs to another request');
  const issued = integer(page.issued_at, 0), expires = integer(page.expires_at);
  const now = Math.floor(Date.now() / 1000);
  if (issued > now + 5 || expires <= now || expires <= issued || expires - issued > 30) {
    throw new Error('The public-event page has expired');
  }
  const start = sequence(page.history_start_seq), next = sequence(page.next_from_seq);
  const rawRows = page[kind === 'chain' ? 'rows' : 'events'];
  if (!Array.isArray(rawRows) || rawRows.length > 1000 || integer(page.count, 0) !== rawRows.length) {
    throw new Error('The public-event page exceeds its row bound');
  }
  const events = rawRows.map(parseEvent);
  if (events.some((event, index) => start === null || event.seq < start
    || index > 0 && (event.seq <= events[index - 1].seq || event.server_id !== events[0].server_id))) {
    throw new Error('The public-event page has an invalid sequence');
  }
  if (kind === 'chain') {
    for (let index = 0; index < events.length; index++) {
      const previous = index ? events[index - 1].event_hash : expected.previousHash;
      if (previous !== undefined && events[index].prev_hash !== previous
        || index > 0 && events[index].seq !== events[index - 1].seq + 1) throw new Error('The event chain has a missing predecessor');
    }
    if (next !== null && (!events.length || next !== events.at(-1)!.seq + 1)) throw new Error('Invalid event-chain continuation');
  } else if (next !== null) throw new Error('Unexpected event-page continuation');
  let authority = await currentDeviceAuthority(page.server_identity);
  expected.current(); expected.signal?.throwIfAborted();
  if (authority.source_server !== expected.sourceOrigin) throw new Error('The pinned event issuer belongs to another server');
  const rows = events.map(event => [event.id, eventInput(event), event.event_signature]);
  const payload = canonical(['annex-public-event-page-v3', 3, page.server_identity, page.scope,
    issued, expires, start, next, rows]);
  if (payload.byteLength > 16 * 1024 * 1024 + 64 * 1024) throw new Error('The event page exceeds its byte bound');
  const lease = await verifyNativeAuthorityToken(page.attestation, payload, { identity: page.server_identity, purpose: PURPOSE });
  try {
    authority = await currentDeviceAuthority(page.server_identity);
    expected.current(); expected.signal?.throwIfAborted(); lease.assertCurrent();
    if (authority.source_server !== expected.sourceOrigin) throw new Error('The event authority source changed');
    const head = authority.authority.checkpoints.at(-1)!;
    for (let index = 0; index < events.length; index++) {
      const event = events[index], bytes = canonical(eventInput(event));
      const token = record(JSON.parse(event.event_signature), tokenFields);
      integer(token.trust_epoch); integer(token.payload_bytes, 0);
      const checkpoint = authority.authority.checkpoints.find(value => value.trust_epoch === token.trust_epoch);
      if (!checkpoint || token.version !== 3 || token.suite !== 'ed25519+ml-dsa87'
        || token.issuer !== page.server_identity || token.tenant !== head.tenant
        || token.audience !== PURPOSE || token.purpose !== PURPOSE
        || token.key_id !== checkpoint.issuer_key_id || token.checkpoint_sha256 !== deviceAuthorityCheckpointDigest(checkpoint)
        || !checkpoint.authorized_purposes.includes(PURPOSE)
        || token.payload_bytes !== bytes.byteLength || token.payload_sha512 !== bytesToHex(sha512(bytes))
        || head.revoked_certificates.includes(bytesToHex(sha256(canonical(['annex-public-event-authority-id-v3',
          bytesToHex(canonical(['annex-native-authority-v3', 3, token.suite, token.issuer, token.tenant,
            token.audience, token.purpose, token.trust_epoch, token.key_id, token.checkpoint_sha256, token.payload_sha512, token.payload_bytes])), token.signature_hex]))))) {
        throw new Error('The retained event has an invalid issuer or payload binding');
      }
      const input = canonical(['annex-native-authority-v3', 3, token.suite, token.issuer, token.tenant,
        token.audience, token.purpose, token.trust_epoch, token.key_id, token.checkpoint_sha256, token.payload_sha512, token.payload_bytes]);
      if (!verifyDual(strictHex(checkpoint.issuer_public_hex, 2624), input, strictHex(token.signature_hex, 4691))) {
        throw new Error('Both event signatures are required');
      }
      if ((index + 1) % 16 === 0) await new Promise<void>(resolve => setTimeout(resolve, 0));
      expected.current(); expected.signal?.throwIfAborted(); lease.assertCurrent();
    }
    if (expires <= Math.floor(Date.now() / 1000)) throw new Error('The event page expired while being read');
    return { events, historyStartSeq: start, nextFromSeq: next };
  } finally { lease.close(); payload.fill(0); }
}
