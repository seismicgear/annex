import { Ajv2020 } from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import schema from './schema/kpp-v1.schema.json' with { type: 'json' };
import { canonical, sha256 } from './canonical.js';
import { KppError, reject } from './errors.js';
import type {
  WireChangePage, WireContentRecord, WireEdgeAssertion, WireManifest, WireNodeAssertion, WireSourceIdentity,
} from './wire.js';

export type Assertion = WireNodeAssertion | WireEdgeAssertion;
export type PublicationRecord = Assertion | WireContentRecord;
export type WireDefinition =
  | 'SourceIdentity' | 'Artifact' | 'Boundary' | 'Locator' | 'EvidenceRef' | 'Lineage' | 'NodeAssertion'
  | 'EdgeAssertion' | 'ContentRecord' | 'Discovery' | 'Manifest' | 'ChangeEvent' | 'ChangePage' | 'Publication'
  | 'SourceHealth' | 'Error' | 'Notification';

export const KPP_SCHEMA_ID: string = schema.$id;
const ajv = new Ajv2020({ allErrors: false, strict: false, validateFormats: true });
(addFormats as unknown as (instance: Ajv2020) => void)(ajv);
ajv.addSchema(schema);

/** Validate one wire object against its pinned KPP 1.0 definition. */
export function validateWire<T>(definition: WireDefinition, value: unknown): T {
  if (value && typeof value === 'object' && 'protocolVersion' in value && (value as { protocolVersion: unknown }).protocolVersion !== '1.0') reject('KPP_UNSUPPORTED_VERSION');
  const validator = ajv.getSchema(`${schema.$id}#/$defs/${definition}`);
  if (!validator || !validator(value)) reject('KPP_SCHEMA_INVALID', 422, validator?.errors?.length ? { schemaPath: validator.errors[0]?.schemaPath, instancePath: validator.errors[0]?.instancePath } : undefined);
  return value as T;
}

/** Strict UTF-8 JSON: a byte-order mark, invalid UTF-8 or invalid JSON is rejected. */
export function parseJson(bytes: Uint8Array): unknown {
  try {
    if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) reject('KPP_BOM_REJECTED');
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch (error) {
    if (error instanceof KppError) throw error;
    return reject('KPP_INVALID_JSON');
  }
}

export function assertIdentity(record: { sourceId: string; scopeId: string; partition: string }, expected: { sourceId: string; scopeId: string; partition: string }): void {
  if (record.sourceId !== expected.sourceId || record.scopeId !== expected.scopeId || record.partition !== expected.partition) reject('KPP_SCOPE_MISMATCH');
}

export function assertIntegrity(bytes: Uint8Array | undefined, descriptor: { sha256: string; byteLength: number; role?: string; url?: string }): asserts bytes is Uint8Array {
  if (!bytes || bytes.length !== descriptor.byteLength || sha256(bytes) !== descriptor.sha256) {
    throw new KppError('KPP_HASH_MISMATCH', 422, {
      artifact: descriptor.role ?? 'content', artifactUrlHash: descriptor.url ? sha256(descriptor.url) : null,
      expectedSha256: descriptor.sha256, observedSha256: bytes ? sha256(bytes) : null,
      expectedBytes: descriptor.byteLength, observedBytes: bytes?.length ?? null,
    });
  }
}

/** Parse an LF-framed JSON-lines artifact and validate every record against `definition`. */
export function parseJsonLines<T extends PublicationRecord>(bytes: Uint8Array, definition: 'NodeAssertion' | 'EdgeAssertion' | 'ContentRecord'): T[] {
  if (!bytes.length) return [];
  if (bytes[bytes.length - 1] !== 10 || bytes.includes(13)) reject('KPP_JSONL_FRAMING');
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, -1)); } catch { return reject('KPP_INVALID_UTF8'); }
  return text.split('\n').map((line) => {
    if (!line.length) reject('KPP_JSONL_FRAMING');
    return validateWire<T>(definition, parseJson(Buffer.from(line)));
  });
}

export interface Snapshot {
  manifest: WireManifest;
  manifestBytes: Uint8Array;
  manifestSha: string;
  nodes: WireNodeAssertion[];
  edges: WireEdgeAssertion[];
  resources: WireContentRecord[];
  blobs: Map<string, { bytes: Uint8Array; mediaType: string }>;
}

/**
 * Validate a complete candidate publication exactly as the Constellation collector
 * does before adoption: manifest identity, every artifact's bytes and hash, record
 * framing and counts, resource/assertion uniqueness, dangling edges and resolvable
 * evidence (including UTF-8 byte-range locators). `fetched` maps artifact and
 * content URLs to their exact bytes.
 */
export function validateSnapshot(manifestBytes: Uint8Array, fetched: ReadonlyMap<string, Uint8Array>, expected: WireSourceIdentity, approvedContexts: readonly string[] = []): Snapshot {
  const m = validateWire<WireManifest>('Manifest', parseJson(manifestBytes));
  assertIdentity(m, expected);
  if (m.publisherId !== expected.publisherId || m.visibility !== expected.visibility) reject('KPP_SCOPE_MISMATCH');
  const seenUrls = new Set<string>(), roles = new Set<string>(), rows: PublicationRecord[] = [];
  const blobs = new Map<string, { bytes: Uint8Array; mediaType: string }>();
  const retain = (bytes: Uint8Array, mediaType: string) => { blobs.set(sha256(bytes), { bytes, mediaType }); };
  retain(manifestBytes, 'application/json');
  for (const a of m.artifacts) {
    if (seenUrls.has(a.url)) reject('KPP_DUPLICATE_ARTIFACT');
    seenUrls.add(a.url); roles.add(a.role);
    const bytes = fetched.get(a.url); assertIntegrity(bytes, a); retain(bytes, a.mediaType);
    if (['nodes', 'edges', 'content_index'].includes(a.role)) {
      if (a.mediaType.split(';')[0]!.trim() !== 'application/x-ndjson') reject('KPP_MEDIA_TYPE_MISMATCH');
      const parsed = parseJsonLines(bytes, a.role === 'nodes' ? 'NodeAssertion' : a.role === 'edges' ? 'EdgeAssertion' : 'ContentRecord');
      if (a.recordCount !== parsed.length) reject('KPP_COUNT_MISMATCH');
      rows.push(...parsed);
    } else {
      if (a.mediaType.split(';')[0]!.trim() !== 'application/json' || a.recordCount !== null) reject('KPP_MEDIA_TYPE_MISMATCH');
      const extra = parseJson(bytes);
      // Context bytes are archived, never remotely expanded or treated as executable instructions.
      if (a.role === 'context') {
        if (!approvedContexts.includes(a.sha256)) reject('KPP_UNSUPPORTED_CONTEXT');
        if (!extra || typeof extra !== 'object' || !('@context' in extra)) reject('KPP_CONTEXT_INVALID');
      }
    }
  }
  if (!['nodes', 'edges', 'content_index'].every((role) => roles.has(role))) reject('KPP_ARTIFACT_MISSING');
  const nodes = rows.filter((r): r is WireNodeAssertion => r.kind === 'node');
  const edges = rows.filter((r): r is WireEdgeAssertion => r.kind === 'edge');
  const resources = rows.filter((r): r is WireContentRecord => r.kind === 'content');
  if (nodes.length !== m.counts.nodes || edges.length !== m.counts.edges || resources.length !== m.counts.contentRecords) reject('KPP_COUNT_MISMATCH');
  if (!rows.length && !m.emptyReason) reject('KPP_EMPTY_REASON_REQUIRED');
  const assertions = new Set<string>(), resourceIds = new Map<string, WireContentRecord>();
  for (const r of rows) {
    assertIdentity(r, m);
    if (r.kind === 'content') {
      if (resourceIds.has(r.resourceId) || r.visibility !== m.visibility || (m.visibility === 'public' && r.representation === 'authorized_private_source')) reject('KPP_RESOURCE_CONFLICT');
      resourceIds.set(r.resourceId, r);
      const bytes = fetched.get(r.url); assertIntegrity(bytes, r); retain(bytes, r.mediaType);
    } else {
      if (assertions.has(r.assertionId)) reject('KPP_ASSERTION_CONFLICT');
      assertions.add(r.assertionId);
    }
  }
  const entities = new Set(nodes.map((n) => n.entityId));
  for (const edge of edges) if (!entities.has(edge.subjectId) || (!entities.has(edge.objectId) && !edge.externalObject)) reject('KPP_DANGLING_EDGE');
  for (const a of [...nodes, ...edges]) {
    if (!a.evidence.length) reject('KPP_EVIDENCE_REQUIRED');
    for (const e of a.evidence) {
      assertIdentity(e, m);
      const resource = resourceIds.get(e.resourceId);
      if (!resource || resource.resourceRevision !== e.resourceRevision || resource.sha256 !== e.sha256) reject('KPP_EVIDENCE_UNRESOLVED');
      if (e.locator.kind === 'utf8_byte_range') {
        if (e.locator.end <= e.locator.start || e.locator.end > resource.byteLength) reject('KPP_LOCATOR_INVALID');
        try { new TextDecoder('utf-8', { fatal: true }).decode(fetched.get(resource.url)!.subarray(e.locator.start, e.locator.end)); } catch { reject('KPP_LOCATOR_INVALID'); }
      }
    }
  }
  return { manifest: m, manifestBytes, manifestSha: sha256(manifestBytes), nodes, edges, resources, blobs };
}

/** Validate an entire committed change batch against the baseline and the complete target snapshot. */
export function validateChanges(pages: readonly WireChangePage[], baseline: Snapshot, target: Snapshot): void {
  if (!pages.length || target.manifest.boundary.kind !== 'committed_changes' || baseline.manifest.boundary.kind !== 'committed_changes') reject('KPP_BATCH_INCOMPLETE');
  const first = pages[0]!, eventIds = new Set<string>(), cursors = new Set<string>(), assertions = new Set<string>();
  const current = new Map<string, Assertion>([...baseline.nodes, ...baseline.edges].map((r) => [r.assertionId, r]));
  for (let i = 0; i < pages.length; i++) {
    const p = validateWire<WireChangePage>('ChangePage', pages[i]); assertIdentity(p, target.manifest);
    if (p.targetManifestUrl !== first.targetManifestUrl || p.hasMore !== (i < pages.length - 1) || (p.hasMore ? p.nextCursor === null : p.nextCursor !== null)) reject('KPP_BATCH_INCOMPLETE');
    if (p.fragmentIndex !== i || p.fragmentCount !== pages.length || p.publicationId !== first.publicationId || p.fromCursor !== baseline.manifest.boundary.cursor || p.throughCursor !== target.manifest.boundary.cursor || p.targetManifestSha256 !== target.manifestSha || p.contentRevision !== target.manifest.contentRevision || p.totalEvents !== first.totalEvents || p.completePublication !== (i === pages.length - 1)) reject('KPP_BATCH_INCOMPLETE');
    for (const e of p.events) {
      if (eventIds.has(e.eventId) || cursors.has(e.cursor)) reject('KPP_EVENT_CONFLICT');
      eventIds.add(e.eventId); cursors.add(e.cursor);
      if (e.operation === 'policy_changed') continue;
      if (!e.assertionId) reject('KPP_EVENT_CONFLICT');
      if (assertions.has(e.assertionId)) reject('KPP_EVENT_CONFLICT'); assertions.add(e.assertionId);
      const old = current.get(e.assertionId);
      if ((old?.recordRevision ?? null) !== (e.previousRecordRevision ?? null)) reject('KPP_CHANGE_BASELINE_MISMATCH');
      if (e.operation === 'withdraw' || e.operation === 'retract') { if (!old) reject('KPP_CHANGE_BASELINE_MISMATCH'); current.delete(e.assertionId); }
      else {
        if (!e.record || e.record.assertionId !== e.assertionId || e.record.recordRevision !== e.resultingRecordRevision) reject('KPP_CHANGE_RECORD_MISSING');
        assertIdentity(e.record, target.manifest); current.set(e.assertionId, e.record);
      }
    }
  }
  if (eventIds.size !== first.totalEvents) reject('KPP_COUNT_MISMATCH');
  const expected = new Map([...target.nodes, ...target.edges].map((r) => [r.assertionId, r]));
  if (current.size !== expected.size || [...current].some(([id, r]) => canonical(r) !== canonical(expected.get(id)))) reject('KPP_CHANGE_TARGET_MISMATCH');
}
