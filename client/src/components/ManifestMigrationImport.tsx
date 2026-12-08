import { useEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { parseManifestOperation, type ManifestMigrationOperation } from '@/lib/e2e-manifest';
import { getE2eControls } from '@/lib/e2e-store';

export function ManifestMigrationImport({ channelId, pseudonym, onClose, onMigrated }: {
  channelId: string; pseudonym: string; onClose(): void; onMigrated(): Promise<void>;
}) {
  const [operation, setOperation] = useState<ManifestMigrationOperation | null>(null);
  const [busy, setBusy] = useState(false), [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState<string | null>(null), [applied, setApplied] = useState(false);
  const alive = useRef(true), selection = useRef(0);
  useEffect(() => { alive.current = true; return () => { alive.current = false; selection.current++; }; }, []);
  const select = async (file?: File) => {
    const version = ++selection.current;
    setOperation(null); setConfirmed(false); setError(null); setApplied(false);
    if (!file) return;
    try {
      if (!file.size || file.size > 16 * 1024 * 1024 - 64 * 1024) throw new Error('The approved migration file exceeds its limit.');
      const raw = await file.text();
      if (!alive.current || version !== selection.current) return;
      const approval: unknown = JSON.parse(raw);
      if (!approval || typeof approval !== 'object' || Array.isArray(approval)
        || Object.keys(approval).length !== 5 || Object.keys(approval).some(key => !['version', 'purpose', 'authority_identity', 'channel_id', 'operation'].includes(key))) {
        throw new Error('Select the exact owner-approved migration artifact.');
      }
      const envelope = approval as { version: unknown; purpose: unknown; authority_identity: unknown; channel_id: unknown; operation: unknown };
      if (envelope.version !== 3 || envelope.purpose !== 'post-quantum-migration' || envelope.channel_id !== channelId
        || typeof envelope.authority_identity !== 'string' || !/^annex-server:[0-9a-f]{64}$/.test(envelope.authority_identity)) {
        throw new Error('The approved migration belongs to another channel.');
      }
      const value = parseManifestOperation(envelope.operation);
      if (value.kind !== 'migrate_manifest') throw new Error('Select the owner-approved channel migration file.');
      setOperation(value);
    } catch (reason) {
      if (alive.current && version === selection.current) setError(reason instanceof Error ? reason.message : 'The migration file could not be read.');
    }
  };
  const migrate = async () => {
    if (!operation || !confirmed || busy) return;
    setBusy(true); setError(null);
    try {
      await getE2eControls(pseudonym).migrateManifest(channelId, operation);
      if (!alive.current) return;
      setApplied(true);
      await onMigrated();
    } catch (reason) {
      if (alive.current) setError(reason instanceof Error ? reason.message : 'The migration was not confirmed.');
    } finally { if (alive.current) setBusy(false); }
  };
  return <Modal label="Migrate encryption history" onClose={() => { if (!busy) onClose(); }}>
    <h2>Migrate encryption history</h2>
    <p>Select the channel migration approved by the independently installed owner authority. The existing history is archived with its original bytes. This action creates the approved membership snapshot for hybrid encryption; retained message and attachment migration continues separately.</p>
    <label>Approved migration file <input type="file" accept=".json,application/json" disabled={busy || applied}
      onChange={event => { void select(event.target.files?.[0]); }} /></label>
    {operation && <section aria-label="Approved channel history">
      <dl className="encryption-fingerprints">
        <dt>Channel</dt><dd><code>{channelId}</code></dd>
        <dt>Original fingerprint</dt><dd><code>{operation.legacy_genesis_hash}</code></dd>
        <dt>Archived head</dt><dd><code>{operation.legacy_head_hash}</code></dd>
        <dt>Archived history digest</dt><dd><code>{operation.legacy_records_sha256}</code></dd>
        <dt>Retained identities</dt><dd>{operation.members.length}</dd>
        <dt>Certified devices</dt><dd>{operation.members.reduce((count, member) => count + member.certificates.length, 0)}</dd>
      </dl>
      <label><input type="checkbox" checked={confirmed} disabled={busy || applied}
        onChange={event => setConfirmed(event.target.checked)} /> I confirm the approved channel history and membership snapshot.</label>
    </section>}
    {applied && <p role="status">The authority accepted the migration. Confirm the new channel fingerprint before sharing keys.</p>}
    {error && <p role="alert">{error}</p>}
    <div className="dialog-actions">
      <button disabled={busy} onClick={onClose}>{applied ? 'Done' : 'Cancel'}</button>
      <button disabled={busy || !operation || !confirmed || applied} onClick={() => void migrate()}>
        {busy ? 'Migrating…' : 'Apply approved migration'}
      </button>
    </div>
  </Modal>;
}
