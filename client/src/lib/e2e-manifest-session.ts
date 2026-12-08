/** Verifies paged lineage before any recipient directory or plaintext policy is usable. */
import { E2eError } from './e2e';
import { verifyManifestHeadWitness, ManifestHeadExpiredError, type VerifiedManifestHead } from './manifest-head';
import type { DeviceCertificate } from './device-certificate';
import { applyManifestEvent, bindManifestHead, assertManifestCurrent, requireManifestMigrationPin, checkManifestPin, emptyManifest, manifestProjection, signManifestEvent,
  type JoinPolicy, type ManifestOperation, type ManifestPage, type ManifestPin, type ManifestProjection,
  type SignedManifestEvent, type VerifiedManifest } from './e2e-manifest';

export interface ManifestHistory { final: VerifiedManifest; history: Map<number, VerifiedManifest>; trusted: boolean; migrationPin?: ManifestPin }
export interface ManifestTrustPrompt { authorityIdentity: string; channelId: string; genesisHash: string;
  migration?: { previousPin: ManifestPin; legacyHeadHash: string; archivedRecordsSha256: string } }
export class E2eTrustRequiredError extends E2eError {
  constructor(readonly prompt: ManifestTrustPrompt) { super('Verify this channel’s encryption before sending or receiving new keys.'); }
}
export class E2eRecoveryRequiredError extends E2eError {
  constructor() { super('This identity has a new encryption device. Recover channel access to replace its previously admitted devices.'); }
}
export interface ManifestTransport {
  assertCurrent(): void;
  read(channelId: string, after: number): Promise<ManifestPage>;
  write(channelId: string, event: SignedManifestEvent): Promise<{ event: SignedManifestEvent; manifest: ManifestProjection }>;
  signer(): Promise<{ certificate: DeviceCertificate; secret: Uint8Array; mlDsaSecret: Uint8Array }>;
  pin(authorityIdentity: string, channelId: string): Promise<ManifestPin | null>;
  retain(history: ManifestHistory, firstUse: boolean): Promise<void>;
  retainMigration(history: ManifestHistory, previousPin: ManifestPin): Promise<void>;
}

export class ChannelManifestSession {
  constructor(private readonly pseudonym: string, private readonly transport: ManifestTransport) {}

  async inspect(channelId: string, authorityIdentity: string): Promise<ManifestHistory> {
    this.transport.assertCurrent();
    let state = emptyManifest(authorityIdentity, channelId);
    const history = new Map<number, VerifiedManifest>([[0, state]]);
    let after = 0, retained = false;
    const scope: { witness: VerifiedManifestHead | null; advertised: { head: number; hash: string; genesis: string | null } | null } = { witness: null, advertised: null };
    const admitHead = async (page: ManifestPage) => {
      if (page.authority_identity !== authorityIdentity || page.channel_id !== channelId) throw new E2eError('Manifest authority or channel changed');
      if (scope.advertised && (page.head_seq !== scope.advertised.head || page.head_hash !== scope.advertised.hash || page.genesis_hash !== scope.advertised.genesis)) {
        throw Object.assign(new E2eError('Channel membership changed while its history was loading. Retry.'), { status: 409 });
      }
      scope.advertised ??= { head: page.head_seq, hash: page.head_hash, genesis: page.genesis_hash };
      if (scope.advertised.head === 0) {
        if (page.head_witness !== null || page.events.length || page.next_after_seq !== null) throw new E2eError('Invalid empty channel history');
        return;
      }
      const next = await verifyManifestHeadWitness(page.head_witness, { authorityIdentity, channelId,
        seq: scope.advertised.head, hash: scope.advertised.hash, genesis: scope.advertised.genesis });
      this.transport.assertCurrent(); scope.witness?.close(); scope.witness = next;
    };
    const renew = async () => {
      if (!scope.advertised?.head) throw new E2eError('A current manifest witness is required');
      const page = await this.transport.read(channelId, scope.advertised.head);
      this.transport.assertCurrent(); await admitHead(page);
    };
    try {
      for (let pageNumber = 0; pageNumber < 1000; pageNumber++) {
        const page = await this.transport.read(channelId, after);
        this.transport.assertCurrent(); await admitHead(page);
        for (const event of page.events) {
          if (!scope.witness) throw new E2eError('Signed history requires a current independent witness');
          try { scope.witness.assertCurrent(); }
          catch (error) { if (!(error instanceof ManifestHeadExpiredError)) throw error; await renew(); }
          try { state = await applyManifestEvent(state, event, scope.witness!); }
          catch (error) {
            if (!(error instanceof ManifestHeadExpiredError)) throw error;
            await renew();
            // Mathematical proof results remain cached; admission is checked again under the renewed current head.
            state = await applyManifestEvent(state, event, scope.witness!);
          }
          this.transport.assertCurrent(); history.set(event.seq, state);
        }
        if (page.next_after_seq === null) {
          if ((state.head?.seq ?? 0) !== scope.advertised!.head || (state.head?.hash ?? '') !== scope.advertised!.hash
            || (state.head?.genesisHash ?? null) !== scope.advertised!.genesis) throw new E2eError('Manifest history is incomplete');
          if (state.head) {
            if (!scope.witness) throw new E2eError('Manifest authority witness is missing');
            bindManifestHead(history, state, scope.witness);
          }
          const pin = await this.transport.pin(authorityIdentity, channelId);
          this.transport.assertCurrent();
          const migrationPin = pin && state.migration && state.head?.genesisHash !== pin.genesisHash ? pin : undefined;
          if (migrationPin) requireManifestMigrationPin(migrationPin, state); else checkManifestPin(pin, history, state);
          const result: ManifestHistory = { final: state, history, trusted: pin !== null && !migrationPin,
            ...(migrationPin ? { migrationPin } : {}) };
          if (pin && !migrationPin) await this.transport.retain(result, false);
          this.transport.assertCurrent();
          if (state.head) assertManifestCurrent(state, true);
          retained = true; return result;
        }
        if (!page.events.length || page.next_after_seq <= after || page.next_after_seq !== state.head?.seq) throw new E2eError('Invalid manifest page cursor');
        after = page.next_after_seq;
      }
      throw new E2eError('Channel membership history exceeds the synchronization limit');
    } finally { if (!retained) scope.witness?.close(); }
  }

  requireTrusted(value: ManifestHistory): void {
    if (!value.final.head) throw new E2eError('A channel moderator must initialize verified encryption before new keys can be shared.');
    assertManifestCurrent(value.final, true);
    if (!value.trusted) throw new E2eTrustRequiredError({ authorityIdentity: value.final.authorityIdentity,
      channelId: value.final.channelId, genesisHash: value.final.head.genesisHash,
      ...(value.migrationPin && value.final.migration ? { migration: { previousPin: value.migrationPin,
        legacyHeadHash: value.final.migration.legacy_head_hash, archivedRecordsSha256: value.final.migration.legacy_records_sha256 } } : {}) });
  }

  async trust(channelId: string, authority: string, expectedGenesis: string): Promise<ManifestHistory> {
    const value = await this.inspect(channelId, authority);
    if (value.final.head?.genesisHash !== expectedGenesis) throw new E2eError('The channel changed while its fingerprint was being verified.');
    if (value.migrationPin) throw new E2eError('Confirm the archived and new channel fingerprints through the explicit migration action');
    await this.transport.retain(value, true);
    this.transport.assertCurrent();
    return { ...value, trusted: true };
  }

  async trustMigration(channelId: string, authority: string, previousPin: ManifestPin, expectedGenesis: string): Promise<ManifestHistory> {
    const value = await this.inspect(channelId, authority);
    if (!value.migrationPin || value.final.head?.genesisHash !== expectedGenesis
      || JSON.stringify(value.migrationPin) !== JSON.stringify(previousPin)) throw new E2eError('The channel migration or its saved fingerprint changed');
    requireManifestMigrationPin(previousPin, value.final);
    await this.transport.retainMigration(value, previousPin);
    this.transport.assertCurrent(); assertManifestCurrent(value.final, true);
    return { final: value.final, history: value.history, trusted: true };
  }

  async apply(value: ManifestHistory, operation: ManifestOperation, trustOwnGenesis = false): Promise<ManifestHistory> {
    if (operation.kind !== 'genesis') this.requireTrusted(value);
    else if (!trustOwnGenesis || value.final.head) throw new E2eError('Only an explicitly created channel genesis can establish first trust.');
    const signing = await this.transport.signer();
    let event: SignedManifestEvent;
    try {
      this.transport.assertCurrent();
      event = signManifestEvent({ authority_identity: value.final.authorityIdentity, channel_id: value.final.channelId,
        seq: (value.final.head?.seq ?? 0) + 1, previous_hash: value.final.head?.hash ?? '', operation }, signing.certificate, signing.secret, signing.mlDsaSecret);
    } finally { signing.secret.fill(0); signing.mlDsaSecret.fill(0); }
    const proposed = await applyManifestEvent(value.final, event);
    this.transport.assertCurrent();
    const response = await this.transport.write(value.final.channelId, event);
    this.transport.assertCurrent();
    if (response.event.event_hash !== event.event_hash || JSON.stringify(response.manifest) !== JSON.stringify(manifestProjection(proposed))) {
      throw new E2eError('The authority did not confirm the signed membership change');
    }
    const confirmed = await this.inspect(value.final.channelId, value.final.authorityIdentity);
    if (confirmed.history.get(event.seq)?.head?.hash !== event.event_hash) throw new E2eError('Current authority did not retain the signed membership change');
    await this.transport.retain(confirmed, trustOwnGenesis);
    this.transport.assertCurrent(); assertManifestCurrent(confirmed.final, true);
    return { ...confirmed, trusted: true };
  }

  async ensureAdmitted(value: ManifestHistory): Promise<ManifestHistory> {
    this.requireTrusted(value);
    const signing = await this.transport.signer();
    signing.secret.fill(0); signing.mlDsaSecret.fill(0);
    this.transport.assertCurrent();
    const { certificate } = signing;
    const member = value.final.members.get(this.pseudonym);
    if (member?.devices.has(certificate.device_id)) return value;
    if (member) throw new E2eRecoveryRequiredError();
    if (value.final.joinPolicy !== 'eligible_self_join') throw new E2eError('A channel moderator must admit this identity before it can receive encryption keys.');
    return this.apply(value, { kind: 'join', certificate });
  }

  async enable(value: ManifestHistory, joinPolicy: JoinPolicy): Promise<ManifestHistory> {
    if (value.final.head) return this.apply(value, { kind: 'set_encryption', enabled: true });
    const signer = await this.transport.signer();
    signer.secret.fill(0); signer.mlDsaSecret.fill(0);
    this.transport.assertCurrent();
    return this.apply(value, { kind: 'genesis', certificate: signer.certificate, join_policy: joinPolicy, history_policy: 'all_members' }, true);
  }

  async recover(value: ManifestHistory): Promise<ManifestHistory> {
    this.requireTrusted(value);
    const signer = await this.transport.signer();
    signer.secret.fill(0); signer.mlDsaSecret.fill(0);
    this.transport.assertCurrent();
    return this.apply(value, { kind: 'recover_device', certificate: signer.certificate });
  }
}
