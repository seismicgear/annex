/** Worker-owned resumable migration. Each step replaces at most one body or attachment. */
import { openDB, type IDBPDatabase } from 'idb';
import { E2E_CUSTODY_VERSION, E2E_CUSTODY_STORES } from './e2e-custody-schema';
import { generateChannelKey, toHex, utf8 } from './e2e';
import { encryptAttachment, encryptMessageV2, decryptMessageV2, parseMessageV2 } from './e2e-v2';
import { privateMessage, parsePrivateMessage, parsePrivateAttachment, openPrivateAttachment, type PrivateAttachment } from './encrypted-attachments';
import { LegacyMigrationKeys, initialLegacyCursor, parseLegacyKeyCursor, legacyKeysExhausted,
  parseLegacyPrivateMessage, openLegacyAttachment, type LegacyKeyCursor } from './content-migration-legacy';
import { MIGRATION_PURPOSE, canonical, digest, same, object, exact, text, hash, counter, parseCursor,
  parseMigrationItem, migrationHeaders, migrationInput, finishInput, itemTuple, parseMigrationPage, verifyMigrationReceipt,
  type MigrationCursor, type MigrationItem, type MigrationKind, type VerifiedMigrationReceipt } from './content-migration-protocol';
import type { WorkerMigrationApi, MigrationScope } from './e2e-api-v2';
import type { E2eApiV2 } from './e2e-v2-protocol';
import type { E2eChannelManagerV2 } from './e2e-manager-v2';

export interface MigrationProgress {
  phase: 'ready' | 'migrating' | 'finalizing' | 'complete'; completed: number;
  inventoryPending?: boolean; cleanupPending?: boolean;
}
interface Pending {
  item: MigrationItem; semanticSha256: string; next: MigrationCursor | null; advances: boolean;
  ciphertext?: Uint8Array; descriptorEnvelope?: string; sourceOrigin?: { identity: string; server: string };
}
interface Journal {
  version: 3; purpose: typeof MIGRATION_PURPOSE; baseUrl: string; cursor: MigrationCursor | null;
  completed: number; phase: MigrationProgress['phase']; keys: LegacyKeyCursor; pending: Pending | null;
}
interface Environment {
  baseUrl: string; assertCurrent(): void;
  request(path: string, options?: RequestInit): Promise<unknown>;
  binary(path: string, method: 'GET' | 'PUT', body?: Uint8Array): Promise<unknown>;
}
const journalStore = 'content_migration_journal_v3';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function stableAttachment(value: PrivateAttachment) {
  const a = parsePrivateAttachment(value);
  return { id: a.id, url: a.url, name: a.name, contentType: a.contentType, category: a.category,
    bytes: a.bytes, plaintextSha256: a.plaintextSha256, channelId: a.channelId };
}
function bodySemantics(body: string): string {
  const value = parseLegacyPrivateMessage(body);
  return digest(canonical(value.version === null ? { kind: 'text', text: value.text }
    : { kind: 'private-message', text: value.text, attachments: value.attachments.map(stableAttachment) }));
}
function progress(journal: Journal, extra: Partial<MigrationProgress> = {}): MigrationProgress {
  return { phase: journal.phase, completed: journal.completed, ...extra };
}
export class ContentMigrationActor {
  constructor(private readonly pseudonym: string, private readonly api: E2eApiV2 & WorkerMigrationApi,
    private readonly manager: E2eChannelManagerV2, private readonly environment: Environment) {}
  private check = () => { this.environment.assertCurrent(); this.api.assertCurrent(); };
  private path(channel: string): string { return '/api/channels/' + encodeURIComponent(channel) + '/pq-content-migration'; }
  private query(scope: MigrationScope, more: Record<string, string> = {}): string {
    return new URLSearchParams({ purpose: MIGRATION_PURPOSE, device_id: scope.certificate.device_id, ...more }).toString();
  }
  private key(scope: MigrationScope, channel: string): IDBValidKey {
    return [scope.state.authority_identity, this.pseudonym, channel];
  }
  private async scope(channel: string): Promise<MigrationScope> {
    this.check(); const scope = await this.api.migrationScope(channel, MIGRATION_PURPOSE); this.check(); return scope;
  }
  private async read(db: IDBPDatabase, scope: MigrationScope, channel: string): Promise<Journal> {
    const raw = await db.get(journalStore, this.key(scope, channel)); this.check();
    if (raw === undefined) return { version: 3, purpose: MIGRATION_PURPOSE, baseUrl: this.environment.baseUrl,
      cursor: null, completed: 0, phase: 'ready', keys: initialLegacyCursor(), pending: null };
    const value = object(raw); exact(value, ['version', 'purpose', 'baseUrl', 'cursor', 'completed', 'phase', 'keys', 'pending']);
    if (value.version !== 3 || value.purpose !== MIGRATION_PURPOSE || value.baseUrl !== this.environment.baseUrl
      || !['ready', 'migrating', 'finalizing', 'complete'].includes(String(value.phase))) throw new Error('Retained migration journal has another scope');
    let pending: Pending | null = null;
    if (value.pending !== null) {
      const record = object(value.pending), item = parseMigrationItem(record.item);
      if (Object.keys(record).some(key => !['item', 'semanticSha256', 'next', 'advances', 'ciphertext', 'descriptorEnvelope', 'sourceOrigin'].includes(key))
        || typeof record.advances !== 'boolean') throw new Error('Retained migration replacement is malformed');
      pending = { item, semanticSha256: hash(record.semanticSha256), next: parseCursor(record.next), advances: record.advances };
      if (item.object_kind === 'attachment') {
        if (!uuid.test(item.object_id) || record.advances || !(record.ciphertext instanceof Uint8Array)
          || record.ciphertext.length < 28 || record.ciphertext.length > 50 * 1024 * 1024 + 28
          || digest(record.ciphertext) !== item.target_sha256) throw new Error('Retained attachment replacement is malformed');
        const origin = object(record.sourceOrigin); exact(origin, ['identity', 'server']);
        const identity = text(origin.identity, 77), server = text(origin.server, 2048);
        if (!/^annex-server:[0-9a-f]{64}$/.test(identity)) throw new Error('Retained attachment origin is invalid');
        const parsed = new URL(server);
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== server) throw new Error('Retained attachment origin is invalid');
        const descriptorEnvelope = text(record.descriptorEnvelope, 128 * 1024), envelope = parseMessageV2(descriptorEnvelope);
        if (envelope.epoch !== item.target_epoch || envelope.keyId !== item.target_key_id) throw new Error('Retained descriptor epoch changed');
        pending = { ...pending, ciphertext: record.ciphertext, descriptorEnvelope, sourceOrigin: { identity, server } };
      } else {
        const envelope = parseMessageV2(item.target_body);
        if (!record.advances || record.ciphertext !== undefined || record.descriptorEnvelope !== undefined || record.sourceOrigin !== undefined
          || envelope.epoch !== item.target_epoch || envelope.keyId !== item.target_key_id
          || digest(utf8.encode(item.target_body)) !== item.target_sha256) throw new Error('Retained body replacement is malformed');
      }
    }
    return { version: 3, purpose: MIGRATION_PURPOSE, baseUrl: this.environment.baseUrl, cursor: parseCursor(value.cursor),
      completed: counter(value.completed), phase: value.phase as Journal['phase'], keys: parseLegacyKeyCursor(value.keys), pending };
  }
  private async save(db: IDBPDatabase, scope: MigrationScope, channel: string, journal: Journal): Promise<void> {
    this.check();
    const tx = db.transaction(journalStore, 'readwrite');
    try { await tx.store.put(journal, this.key(scope, channel)); this.check(); await tx.done; this.check(); }
    catch (error) { try { tx.abort(); } catch { /* already settled */ } await tx.done.catch(() => {}); throw error; }
  }
  async step(channel: string, purpose: typeof MIGRATION_PURPOSE): Promise<MigrationProgress> {
    if (purpose !== MIGRATION_PURPOSE || !channel || channel.length > 256 || !navigator.locks) throw new Error('Explicit migration custody and the browser lock service are required');
    this.check();
    const name = 'annex-content-migration-v3:' + JSON.stringify([this.environment.baseUrl, this.pseudonym, channel]);
    return navigator.locks.request(name, { mode: 'exclusive', ifAvailable: true }, async lock => {
      if (!lock) throw new Error('Another window is migrating this channel');
      const scope = await this.scope(channel);
      const db = await openDB('annex-e2e', E2E_CUSTODY_VERSION, { upgrade(database) {
        for (const store of E2E_CUSTODY_STORES) if (!database.objectStoreNames.contains(store)) database.createObjectStore(store);
      }, blocking(_current, _next, event) { (event.target as IDBDatabase).close(); } });
      let journal: Journal | undefined, legacy: LegacyMigrationKeys | undefined;
      try {
        this.check(); journal = await this.read(db, scope, channel);
        if (journal.pending) return await this.settle(db, scope, channel, journal);
        if (journal.phase === 'finalizing' || journal.phase === 'complete') return await this.finish(db, scope, channel, journal);
        const cursor = journal.cursor;
        const value = await this.environment.request(this.path(channel) + '?' + this.query(scope, {
          limit: '1', ...(cursor ? { after_kind: cursor.object_kind, after_id: cursor.object_id } : {}),
        })); this.check();
        const page = parseMigrationPage(value, scope, channel);
        if (page.items.length > 1) throw new Error('Migration authority exceeded the requested one-object page');
        if (!page.items.length) {
          if (page.next_cursor !== null && same(page.next_cursor, cursor)) throw new Error('Migration cursor did not advance');
          journal.cursor = page.next_cursor; journal.phase = page.next_cursor === null ? 'finalizing' : 'migrating';
          await this.save(db, scope, channel, journal); return progress(journal);
        }
        const source = page.items[0];
        legacy = new LegacyMigrationKeys(this.pseudonym, channel, scope, this.environment.request, this.check, purpose);
        await legacy.load(db); this.check();
        let plaintext = legacy.decrypt(source.body);
        if (plaintext === null && !legacyKeysExhausted(journal.keys)) {
          journal.keys = await legacy.fetchPage(journal.keys);
          await this.save(db, scope, channel, journal); plaintext = legacy.decrypt(source.body);
        }
        if (plaintext === null) {
          if (!legacyKeysExhausted(journal.keys)) return progress(journal);
          journal.keys = initialLegacyCursor(); await this.save(db, scope, channel, journal);
          throw new Error('The retained content needs its original device or encrypted key backup before this migration can resume');
        }
        const key = await this.manager.resolveMigrationKey(channel, purpose); this.check();
        const privateBody = parseLegacyPrivateMessage(plaintext), migrated: PrivateAttachment[] = [];
        for (const original of privateBody.attachments) {
          const fresh = await this.scope(channel), receipt = await this.receipt(fresh, channel, 'attachment', original.id, original.ciphertextSha256);
          if (receipt) { migrated.push(await this.recoverAttachment(channel, original, receipt, fresh)); continue; }
          const encoded = await this.environment.binary(this.path(channel) + '/attachments/' + original.id + '?' + this.query(fresh, {
            source_sha256: original.ciphertextSha256,
          }), 'GET'); this.check();
          if (!(encoded instanceof Uint8Array)) throw new Error('Retained attachment response is malformed');
          let clear: Uint8Array | undefined, restored: Uint8Array | undefined, ciphertext: Uint8Array | undefined;
          const fileKey = generateChannelKey();
          try {
            clear = openLegacyAttachment(encoded, original, channel, privateBody.version!);
            ciphertext = encryptAttachment(clear, fileKey, key, original.id);
            const descriptor = parsePrivateAttachment({ ...original, fileKeyHex: toHex(fileKey), ciphertextSha256: digest(ciphertext),
              epoch: key.epoch, keyId: key.keyId, authorityNamespace: key.authorityServer });
            restored = openPrivateAttachment(ciphertext, descriptor, channel);
            if (restored.length !== clear.length || !restored.every((byte, index) => byte === clear![index])) throw new Error('Migrated attachment did not restore its exact plaintext');
            const privateDescriptor = privateMessage('', [descriptor]);
            const envelope = encryptMessageV2(privateDescriptor, key.cek, key);
            if (decryptMessageV2(envelope, key.cek, key) !== privateDescriptor) throw new Error('Migrated attachment descriptor did not restore');
            journal.pending = { item: { object_kind: 'attachment', object_id: original.id, source_sha256: original.ciphertextSha256,
              target_sha256: descriptor.ciphertextSha256, target_body: envelope, target_epoch: key.epoch, target_key_id: key.keyId },
              semanticSha256: digest(canonical(stableAttachment(original))), advances: false, next: journal.cursor,
              ciphertext, descriptorEnvelope: envelope, sourceOrigin: { identity: original.originIdentity, server: original.originatingServer } };
            journal.phase = 'migrating';
            await this.save(db, fresh, channel, journal);
            return await this.settle(db, fresh, channel, journal);
          } finally { encoded.fill(0); clear?.fill(0); restored?.fill(0); fileKey.fill(0); ciphertext?.fill(0); }
        }
        const targetPlaintext = privateBody.version === null ? plaintext : privateMessage(privateBody.text, migrated);
        const target = encryptMessageV2(targetPlaintext, key.cek, key);
        if (decryptMessageV2(target, key.cek, key) !== targetPlaintext) throw new Error('Migrated message did not restore its exact plaintext');
        journal.pending = { item: { object_kind: source.object_kind, object_id: source.object_id, source_sha256: source.source_sha256,
          target_sha256: digest(utf8.encode(target)), target_body: target, target_epoch: key.epoch, target_key_id: key.keyId },
          semanticSha256: bodySemantics(plaintext), advances: true, next: page.next_cursor };
        journal.phase = 'migrating'; await this.save(db, scope, channel, journal);
        return await this.settle(db, scope, channel, journal);
      } finally { legacy?.close(); journal?.pending?.ciphertext?.fill(0); db.close(); }
    });
  }
  private async receipt(scope: MigrationScope, channel: string, kind: MigrationKind, id: string, source: string): Promise<VerifiedMigrationReceipt | null> {
    const value = await this.environment.request(this.path(channel) + '/receipt?' + this.query(scope, {
      object_kind: kind, object_id: id, source_sha256: source,
    })); this.check();
    if (value === null) return null;
    const receipt = await verifyMigrationReceipt(value, scope, channel, kind, id, source); this.check(); return receipt;
  }
  private async descriptor(channel: string, receipt: MigrationItem): Promise<PrivateAttachment> {
    let stage: unknown;
    try { stage = JSON.parse(receipt.target_body); } catch { throw new Error('Committed attachment stage is malformed'); }
    if (!Array.isArray(stage) || stage.length !== 8 || stage[0] !== 'annex-attachment-migration-stage-v3'
      || stage[2] !== receipt.object_id || stage[3] !== receipt.source_sha256 || stage[4] !== receipt.target_sha256
      || stage[5] !== receipt.target_epoch || stage[6] !== receipt.target_key_id) throw new Error('Committed attachment stage has another scope');
    hash(stage[1]); text(stage[7], 128 * 1024);
    const parsed = parseMessageV2(stage[7]);
    if (parsed.epoch !== receipt.target_epoch || parsed.keyId !== receipt.target_key_id) throw new Error('Committed attachment descriptor has another key epoch');
    const clear = await this.manager.decrypt(channel, stage[7]); this.check();
    const body = parsePrivateMessage(clear);
    if (!body || body.text !== '' || body.attachments.length !== 1) throw new Error('Committed attachment descriptor is malformed');
    const descriptor = body.attachments[0];
    if (descriptor.id !== receipt.object_id || descriptor.channelId !== channel || descriptor.ciphertextSha256 !== receipt.target_sha256
      || descriptor.epoch !== receipt.target_epoch || descriptor.keyId !== receipt.target_key_id) throw new Error('Committed attachment descriptor bindings differ');
    return descriptor;
  }
  private bindAttachmentOrigin(scope: MigrationScope, receipt: VerifiedMigrationReceipt, descriptor: PrivateAttachment,
    original: { identity: string; server: string }): void {
    const provenance = object(receipt.provenance), fresh = object(provenance.new_descriptor);
    if (provenance.attachment_id !== descriptor.id || provenance.source_sha256 !== receipt.source_sha256
      || provenance.origin_identity !== original.identity || provenance.originating_server !== original.server
      || provenance.ciphertext_bytes !== descriptor.bytes + 28 || provenance.category !== descriptor.category
      || fresh.attachment_id !== descriptor.id || fresh.origin_identity !== scope.state.authority_identity
      || fresh.origin_identity !== descriptor.originIdentity || fresh.originating_server !== descriptor.originatingServer
      || fresh.size_bytes !== descriptor.bytes + 28 || fresh.ciphertext_sha256 !== descriptor.ciphertextSha256
      || fresh.epoch !== descriptor.epoch || fresh.key_id !== descriptor.keyId || fresh.category !== descriptor.category
      || fresh.plaintext !== undefined && fresh.plaintext !== null) throw new Error('Attachment custody receipt does not authorize its replacement origin');
    hash(provenance.target_storage_sha256);
  }
  private async recoverAttachment(channel: string, original: PrivateAttachment, receipt: VerifiedMigrationReceipt,
    scope: MigrationScope): Promise<PrivateAttachment> {
    const descriptor = await this.descriptor(channel, receipt);
    if (!same(stableAttachment(original), stableAttachment(descriptor))) throw new Error('Committed attachment changed its original plaintext metadata');
    this.bindAttachmentOrigin(scope, receipt, descriptor, { identity: original.originIdentity, server: original.originatingServer });
    return descriptor;
  }
  private async settle(db: IDBPDatabase, _scope: MigrationScope, channel: string, journal: Journal): Promise<MigrationProgress> {
    const pending = journal.pending!; let scope = await this.scope(channel);
    let receipt = await this.receipt(scope, channel, pending.item.object_kind, pending.item.object_id, pending.item.source_sha256);
    if (!receipt) {
      if (pending.ciphertext) {
        const stage = object(await this.environment.binary(this.path(channel) + '/attachments/' + pending.item.object_id + '?' + this.query(scope, {
          source_sha256: pending.item.source_sha256, target_sha256: pending.item.target_sha256,
          target_epoch: String(pending.item.target_epoch), target_key_id: pending.item.target_key_id,
        }), 'PUT', pending.ciphertext)); this.check();
        if (stage.version !== 3 || stage.attachment_id !== pending.item.object_id || stage.source_sha256 !== pending.item.source_sha256
          || stage.target_sha256 !== pending.item.target_sha256 || stage.ciphertext_bytes !== pending.ciphertext.length
          || stage.next_offset !== pending.ciphertext.length || stage.complete !== true || typeof stage.reserved !== 'boolean'
          || stage.target_epoch !== pending.item.target_epoch || stage.target_key_id !== pending.item.target_key_id
          || stage.origin_identity !== scope.state.authority_identity || stage.original_origin_identity !== pending.sourceOrigin!.identity
          || stage.original_originating_server !== pending.sourceOrigin!.server) throw new Error('Migration attachment stage has another context');
        const stageId = hash(stage.stage_id);
        const clear = await this.manager.decrypt(channel, pending.descriptorEnvelope!); this.check();
        const privateBody = parsePrivateMessage(clear);
        if (!privateBody || privateBody.text !== '' || privateBody.attachments.length !== 1) throw new Error('Retained attachment descriptor is malformed');
        const descriptor = parsePrivateAttachment({ ...privateBody.attachments[0],
          originIdentity: stage.origin_identity, originatingServer: text(stage.originating_server, 2048) });
        const envelope = await this.manager.rebindMigrationEnvelope(channel, pending.descriptorEnvelope!,
          privateMessage('', [descriptor]), MIGRATION_PURPOSE); this.check();
        pending.descriptorEnvelope = envelope;
        pending.item.target_body = JSON.stringify(['annex-attachment-migration-stage-v3', stageId, pending.item.object_id,
          pending.item.source_sha256, pending.item.target_sha256, pending.item.target_epoch, pending.item.target_key_id, envelope]);
        // Ciphertext remains in the durable journal until an independently current receipt is recovered.
        await this.save(db, scope, channel, journal);
      }
      scope = await this.scope(channel);
      const request = { ...migrationHeaders(scope), items: [pending.item],
        ...await this.api.signMigration(scope, migrationInput(scope, channel, [pending.item])) }; this.check();
      const body = JSON.stringify(request);
      if (utf8.encode(body).length > 2 * 1024 * 1024) throw new Error('Migration replacement exceeds its bounded request');
      const committed = object(await this.environment.request(this.path(channel), { method: 'POST', body })); this.check();
      if (committed.version !== 3 || committed.purpose !== MIGRATION_PURPOSE || committed.authority_identity !== scope.state.authority_identity
        || committed.channel_id !== channel || !same(committed.committed, [itemTuple(pending.item)])) throw new Error('Migration commit response differs from its exact authorized replacement');
      scope = await this.scope(channel);
      receipt = await this.receipt(scope, channel, pending.item.object_kind, pending.item.object_id, pending.item.source_sha256);
      if (!receipt) throw new Error('Migration commit receipt has not become available; resume to recover it');
    }
    let semantic: string;
    if (pending.item.object_kind === 'attachment') {
      const descriptor = await this.descriptor(channel, receipt);
      this.bindAttachmentOrigin(scope, receipt, descriptor, pending.sourceOrigin!);
      semantic = digest(canonical(stableAttachment(descriptor)));
    } else {
      const clear = await this.manager.decrypt(channel, receipt.target_body); this.check(); semantic = bodySemantics(clear);
    }
    if (semantic !== pending.semanticSha256) throw new Error('Committed migration replacement changed the original plaintext');
    this.check();
    if (pending.advances) { journal.cursor = pending.next; journal.phase = pending.next === null ? 'finalizing' : 'migrating'; }
    else journal.phase = 'migrating';
    journal.completed = counter(journal.completed + 1);
    pending.ciphertext?.fill(0); journal.pending = null;
    await this.save(db, scope, channel, journal); return progress(journal);
  }
  private async finish(db: IDBPDatabase, scope: MigrationScope, channel: string, journal: Journal): Promise<MigrationProgress> {
    const value = object(await this.environment.request(this.path(channel) + '/finish?' + this.query(scope))); this.check();
    const h = migrationHeaders(scope);
    if (value.version !== 3 || value.purpose !== MIGRATION_PURPOSE || value.authority_identity !== scope.state.authority_identity
      || value.channel_id !== channel || value.manifest_seq !== h.manifest_seq || value.manifest_hash !== h.manifest_hash
      || value.trust_epoch !== h.trust_epoch || typeof value.inventory_pending !== 'boolean'
      || typeof value.cleanup_pending !== 'boolean' || typeof value.complete !== 'boolean') throw new Error('Migration inventory scope changed');
    const remaining = counter(value.remaining), capsules = counter(value.remaining_capsules); hash(value.inventory_sha256);
    journal.phase = 'finalizing';
    if (value.inventory_pending) {
      await this.save(db, scope, channel, journal); return progress(journal, { inventoryPending: true, cleanupPending: value.cleanup_pending });
    }
    if (remaining) {
      journal.phase = 'migrating'; journal.cursor = null;
      await this.save(db, scope, channel, journal); return progress(journal);
    }
    if (value.complete) {
      if (capsules || value.cleanup_pending) throw new Error('Migration inventory completion is inconsistent');
      journal.phase = 'complete'; await this.save(db, scope, channel, journal); return progress(journal);
    }
    if (capsules) {
      const key = await this.manager.resolveMigrationKey(channel, MIGRATION_PURPOSE); this.check();
      scope = await this.scope(channel);
      if (scope.lineage.final.head?.seq !== h.manifest_seq || scope.lineage.final.head.hash !== h.manifest_hash) {
        await this.save(db, scope, channel, journal); return progress(journal);
      }
      const request = { ...migrationHeaders(scope), inventory_sha256: value.inventory_sha256, target_epoch: key.epoch, target_key_id: key.keyId,
        ...await this.api.signMigration(scope, finishInput(scope, channel, value.inventory_sha256 as string, key.epoch, key.keyId)) }; this.check();
      const response = object(await this.environment.request(this.path(channel) + '/finish', { method: 'POST', body: JSON.stringify(request) })); this.check();
      if (response.refresh_required !== undefined && response.refresh_required !== true) throw new Error('Invalid migration inventory refresh response');
      // A separate fresh census observes retirement and storage cleanup before reporting completion.
    }
    await this.save(db, scope, channel, journal); return progress(journal, { cleanupPending: value.cleanup_pending });
  }
}
