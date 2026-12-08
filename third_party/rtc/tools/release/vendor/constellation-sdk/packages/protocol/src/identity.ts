import { canonical, sha256 } from './canonical.js';
import { reject } from './errors.js';
import type { WireSourceIdentity } from './wire.js';

/**
 * Identity boundaries are distinct: a publisher (who asserts), a customer
 * organization and workspace (who owns access), a source (one publication stream),
 * a partition (an independently versioned slice) and visibility/policy. None of
 * these is derived from another, and matching names or bytes never merges them.
 */
export interface SourceIdentityInput {
  /** Stable source URI, e.g. `urn:kpp:example:public`. */
  sourceId: string;
  /** Publisher URI, e.g. `https://example.com/#organization`. */
  publisherId: string;
  /** Scope (workspace) identifier the source belongs to. */
  scopeId: string;
  partition: string;
  visibility: 'public' | 'restricted';
  policyRevision: string;
}

const URN_SEGMENT = /^[a-z0-9][a-z0-9._-]{0,62}$/;

/** `urn:kpp:<publisher-slug>:<partition-slug>`; slugs are lowercase and stable. */
export function sourceUrn(publisherSlug: string, partitionSlug: string): string {
  if (!URN_SEGMENT.test(publisherSlug) || !URN_SEGMENT.test(partitionSlug)) reject('KPP_IDENTITY_INVALID', 400);
  return `urn:kpp:${publisherSlug}:${partitionSlug}`;
}

/** Normalize an https origin (scheme + lowercase host + non-default port). */
export function httpsOrigin(value: string): string {
  let url: URL;
  try { url = new URL(value); } catch { return reject('KPP_ORIGIN_INVALID', 400); }
  if (url.protocol !== 'https:' || url.username || url.password) reject('KPP_ORIGIN_INVALID', 400);
  return url.origin;
}

export function sourceIdentity(input: SourceIdentityInput): WireSourceIdentity {
  for (const key of ['sourceId', 'publisherId', 'scopeId', 'partition', 'policyRevision'] as const) {
    if (typeof input[key] !== 'string' || !input[key].length) reject('KPP_IDENTITY_INVALID', 400);
  }
  for (const key of ['sourceId', 'publisherId'] as const) {
    try { new URL(input[key]); } catch { reject('KPP_IDENTITY_INVALID', 400); }
  }
  if (input.visibility !== 'public' && input.visibility !== 'restricted') reject('KPP_IDENTITY_INVALID', 400);
  return {
    sourceId: input.sourceId, scopeId: input.scopeId, partition: input.partition,
    publisherId: input.publisherId, visibility: input.visibility, policyRevision: input.policyRevision,
  };
}

/**
 * A stable assertion URI inside one source. The key is the publisher's own stable
 * local identifier; the same key in a different source yields a different id.
 */
export function assertionUri(sourceId: string, kind: 'node' | 'edge', localKey: string): string {
  if (!localKey) reject('KPP_IDENTITY_INVALID', 400);
  return `urn:kpp:assertion:${sha256(canonical([sourceId, kind, localKey]))}`;
}

/** A stable entity URI owned by one source (never merged with another source's entity). */
export function entityUri(sourceId: string, localKey: string): string {
  if (!localKey) reject('KPP_IDENTITY_INVALID', 400);
  return `urn:kpp:entity:${sha256(canonical([sourceId, localKey]))}`;
}
