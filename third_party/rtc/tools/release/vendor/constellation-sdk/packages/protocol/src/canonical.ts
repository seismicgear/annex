import { createHash } from 'node:crypto';

/** Lowercase hexadecimal SHA-256 of exact bytes (strings are hashed as UTF-8). */
export const sha256 = (bytes: Uint8Array | string): string => createHash('sha256').update(bytes).digest('hex');

/**
 * Deterministic JSON with object keys sorted by UTF-16 code unit order. This is the
 * collector's comparison form for assertions; it is not a transport encoding.
 */
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.entries(value)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`)
      .join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/** Exact UTF-8 bytes of a JSON-lines artifact: one compact record per line, LF-terminated, no CR. */
export function jsonLines(records: readonly unknown[]): Buffer {
  if (!records.length) return Buffer.alloc(0);
  return Buffer.from(`${records.map((r) => JSON.stringify(r)).join('\n')}\n`, 'utf8');
}
