/**
 * Independent version identities. A package release, the HTTP API contract, the
 * publication protocol, the HTML extractor and an interpretation of retained bytes
 * change on separate schedules; none of them implies another.
 */
export const KPP_PROTOCOL_VERSION = '1.0' as const;

/** SHA-256 of the exact pinned kpp-v1.schema.json bytes shipped in this package. */
export const KPP_SCHEMA_SHA256 = '6d2643b240003c0fc69a7fad961df05b99e115500b19fab91dc227d34746e532' as const;

/** Source of the pinned schema: repository, path and last-changing commit. */
export const KPP_SCHEMA_PROVENANCE = {
  repository: 'https://github.com/seismicgear/kuykendall-industries-docs',
  path: 'server/src/knowledge/kpp-v1.schema.json',
  commit: 'a50033405c07e5fe2e88b68f83d469c0d6b48cdd',
} as const;

export const PROTOCOL_PACKAGE_VERSION = '0.2.0' as const;
