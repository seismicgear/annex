/**
 * Validation failure for a KPP publication. Codes and the public message are the
 * same as the Constellation collector's DomainError codes, so a publisher can
 * reproduce exactly the rejection the service would return.
 */
export class KppError extends Error {
  readonly code: string;
  readonly status: number;
  readonly details: Readonly<Record<string, unknown>> | undefined;

  constructor(code: string, status = 422, details?: Record<string, unknown>, message = PUBLICATION_REJECTED) {
    super(message);
    this.name = 'KppError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

export const PUBLICATION_REJECTED = 'The knowledge publication could not be accepted.';

export function reject(code: string, status = 422, details?: Record<string, unknown>): never {
  throw new KppError(code, status, details);
}

/** Every validation code produced by this package and by the collector's identical checks. */
export const KPP_VALIDATION_CODES = [
  'KPP_UNSUPPORTED_VERSION', 'KPP_SCHEMA_INVALID', 'KPP_BOM_REJECTED', 'KPP_INVALID_JSON', 'KPP_INVALID_UTF8',
  'KPP_JSONL_FRAMING', 'KPP_SCOPE_MISMATCH', 'KPP_HASH_MISMATCH', 'KPP_DUPLICATE_ARTIFACT', 'KPP_MEDIA_TYPE_MISMATCH',
  'KPP_COUNT_MISMATCH', 'KPP_UNSUPPORTED_CONTEXT', 'KPP_CONTEXT_INVALID', 'KPP_ARTIFACT_MISSING', 'KPP_EMPTY_REASON_REQUIRED',
  'KPP_RESOURCE_CONFLICT', 'KPP_ASSERTION_CONFLICT', 'KPP_DANGLING_EDGE', 'KPP_EVIDENCE_REQUIRED', 'KPP_EVIDENCE_UNRESOLVED',
  'KPP_LOCATOR_INVALID', 'KPP_BATCH_INCOMPLETE', 'KPP_EVENT_CONFLICT', 'KPP_CHANGE_BASELINE_MISMATCH',
  'KPP_CHANGE_RECORD_MISSING', 'KPP_CHANGE_TARGET_MISMATCH',
] as const;
export type KppValidationCode = (typeof KPP_VALIDATION_CODES)[number];

/** Wire-level `kpp.error` codes a publisher may return (schema enum). */
export const KPP_WIRE_ERROR_CODES = [
  'SOURCE_UNAVAILABLE', 'READ_REVOKED', 'REVISION_CONFLICT', 'INCOMPLETE_SNAPSHOT', 'HASH_MISMATCH', 'SCOPE_MISMATCH',
  'UNSUPPORTED_VERSION', 'CURSOR_EXPIRED', 'POLICY_CHANGED', 'LEASE_LOST', 'PUBLICATION_UNCONFIRMED', 'HISTORY_GAP',
] as const;
