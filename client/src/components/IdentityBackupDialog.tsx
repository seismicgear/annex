import { useEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { createIdentityRecoveryBackup, type IdentityRecoveryArtifacts } from '@/lib/identity-recovery';
import { exportIdentityJson, isTauri } from '@/lib/tauri';

export function IdentityBackupDialog({ identityId, onClose }: { identityId: string; onClose(): void }) {
  const [artifacts, setArtifacts] = useState<IdentityRecoveryArtifacts | null>(null);
  const [savedKey, setSavedKey] = useState(false), [savedArchive, setSavedArchive] = useState(false);
  const [separate, setSeparate] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => { controller.current?.abort(); }, []);
  const generate = async () => {
    setBusy(true); setError(null); controller.current?.abort();
    const pending = new AbortController(); controller.current = pending;
    try { const result = await createIdentityRecoveryBackup(identityId, pending.signal); if (!pending.signal.aborted) setArtifacts(result); }
    catch (reason) { if (!pending.signal.aborted) setError(reason instanceof Error ? reason.message : 'The backup could not be created'); }
    finally { if (!pending.signal.aborted) setBusy(false); }
  };
  const save = async (kind: 'recoveryKey' | 'archive') => {
    if (!artifacts) return;
    setBusy(true); setError(null);
    try {
      const value = artifacts[kind];
      if (isTauri()) {
        if (!(await exportIdentityJson(value))) return;
      } else {
        const url = URL.createObjectURL(new Blob([value], { type: 'application/json' }));
        try {
          const link = document.createElement('a'); link.href = url;
          link.download = `annex-${kind === 'archive' ? 'backup' : 'recovery-key'}-${artifacts.archiveId}.json`;
          link.click();
        } finally { setTimeout(() => URL.revokeObjectURL(url), 1000); }
      }
      if (kind === 'recoveryKey') setSavedKey(true); else setSavedArchive(true);
    } catch { setError('The selected artifact could not be saved. Your local identity and keys remain available.'); }
    finally { setBusy(false); }
  };
  return <Modal label="Encrypted identity backup" onClose={() => { controller.current?.abort(); onClose(); }}>
    <h2>Encrypted identity backup</h2>
    <p>This archive includes your identity and its saved channel encryption keys. Its separate recovery key is required to restore it.</p>
    {!artifacts ? <button type="button" disabled={busy} onClick={() => void generate()}>{busy ? 'Creating encrypted backup…' : 'Create encrypted backup'}</button> : <>
      <p>{artifacts.records} encryption custody records are included.</p>
      <button type="button" disabled={busy} onClick={() => void save('recoveryKey')}>{savedKey ? 'Save recovery key again' : 'Save separate recovery key'}</button>
      {savedKey && <label><input type="checkbox" checked={separate} onChange={event => setSeparate(event.target.checked)} />
        I have moved the recovery key to a separate location from the backup archive.</label>}
      <button type="button" disabled={busy || !savedKey || !separate} onClick={() => void save('archive')}>{savedArchive ? 'Save encrypted archive again' : 'Save encrypted archive'}</button>
      {savedArchive && <p role="status">Both recovery artifacts have been offered for saving. Keep the recovery key separate from the encrypted archive.</p>}
    </>}
    {error && <p role="alert">{error}</p>}
    <div className="dialog-actions"><button type="button" onClick={() => { controller.current?.abort(); onClose(); }}>Close</button></div>
  </Modal>;
}
