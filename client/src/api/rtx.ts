/**
 * Public observability endpoints surfacing the RTX agent ecosystem:
 * agent listings and the public event log.
 */

import type { AgentInfo, PublicEvent } from '@/types';
import { request, getCredentialContext, isCredentialContextCurrent, StaleCredentialContextError } from './core';
import { bytesToHex } from '@noble/hashes/utils.js';
import { verifyPublicEventPage } from '@/lib/public-event-authority';

/**
 * Pull a list out of a wrapper object without trusting its shape.
 *
 * These endpoints return `{ items: [...] }` envelopes, and the client used to
 * index straight into them. When a response did not carry the expected field —
 * a proxy returning its own JSON, a version skew, a federated server with a
 * different envelope — the caller got `undefined` and the panel crashed on
 * `.length` or `.map`, taking the whole view down with an uncaught TypeError.
 *
 * The WebSocket layer already refuses to fail closed on unrecognised frames
 * (see invariant I-WS-1); this brings the HTTP layer in line. A malformed
 * response degrades to "nothing to show" rather than a blank screen.
 */
function listFrom<T>(resp: unknown, key: string): T[] {
  if (resp && typeof resp === 'object') {
    const value = (resp as Record<string, unknown>)[key];
    if (Array.isArray(value)) return value as T[];
  }
  // A bare array is also accepted: harmless to support, and it is the shape a
  // hand-rolled proxy or fixture is most likely to return.
  if (Array.isArray(resp)) return resp as T[];
  console.warn(`[api] expected an array at "${key}" in the response; got`, resp);
  return [];
}

export async function getPublicAgents(): Promise<{ agents: AgentInfo[] }> {
  const resp = await request<unknown>('/api/public/agents');
  const agents = listFrom<Record<string, unknown>>(resp, 'agents').map((entry): AgentInfo => {
    const contract = entry?.capability_contract;
    // Public observations expose the negotiated contract. Older endpoints
    // may already flatten its offered capabilities; preserve that shape too.
    const capabilities = contract && typeof contract === 'object'
      ? (contract as Record<string, unknown>).offered_capabilities : entry?.capabilities;
    if (!entry || typeof entry.pseudonym_id !== 'string'
      || typeof entry.alignment_status !== 'string' || typeof entry.transfer_scope !== 'string'
      || typeof entry.reputation_score !== 'number' || !Number.isFinite(entry.reputation_score)
      || !Array.isArray(capabilities) || !capabilities.every(value => typeof value === 'string')) {
      throw new Error('The server returned incomplete agent details. Try refreshing the member list.');
    }
    return {
      pseudonym_id: entry.pseudonym_id,
      alignment_status: entry.alignment_status as AgentInfo['alignment_status'],
      transfer_scope: entry.transfer_scope as AgentInfo['transfer_scope'],
      reputation_score: entry.reputation_score,
      capabilities,
      active: true,
    };
  });
  return { agents };
}

export async function getPublicEvents(
  domain?: string,
  since?: number,
  limit?: number,
  signal?: AbortSignal,
): Promise<PublicEvent[]> {
  const context = getCredentialContext();
  const current = () => {
    signal?.throwIfAborted();
    if (!isCredentialContextCurrent(context)) throw new StaleCredentialContextError('Public event read');
  };
  current();
  const sourceOrigin = new URL(context.baseUrl || globalThis.location.origin).origin;
  const count = Math.min(1000, Math.max(1, Math.trunc(limit ?? 100)));
  if (!Number.isFinite(count)) throw new Error('Invalid event limit');
  const sinceValue = since === undefined ? null : new Date(since).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '');
  const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  const params = new URLSearchParams({ limit: String(count), nonce });
  if (domain) params.set('domain', domain);
  if (sinceValue !== null) params.set('since', sinceValue);
  const response = await request<unknown>('/api/public/events?' + params, { signal, cache: 'no-store' },
    30_000, 17 * 1024 * 1024);
  current();
  const page = await verifyPublicEventPage(response, {
    scope: ['events', domain || null, null, null, null, sinceValue, count, nonce],
    sourceOrigin, current, signal,
  });
  current();
  return page.events;
}
