# @kuykendall/constellation-protocol

Knowledge Publication Protocol (KPP) 1.0 for Constellation: wire types, the pinned JSON Schema (`schema/kpp-v1.schema.json`, SHA-256 `6d2643b2…`), canonical hashing, identity helpers and the collector's exact acceptance validation.

```js
import { validateSnapshot, validateChanges, KPP_SCHEMA_SHA256 } from '@kuykendall/constellation-protocol';
const snapshot = validateSnapshot(manifestBytes, fetchedBytesByUrl, expectedIdentity); // throws KppError with the collector's code
```

`validateSnapshot` checks manifest identity, every artifact's bytes and hash, JSON-lines framing and counts, resource and assertion uniqueness, dangling edges and that every evidence reference resolves (UTF-8 byte ranges must fall on character boundaries). `validateChanges` checks that a committed change batch reproduces the complete target snapshot.

Versions are independent: `KPP_PROTOCOL_VERSION` (`1.0`) is the wire contract, the package version is the library release.

License: proprietary (UNLICENSED). © Kuykendall Industries, LLC.
