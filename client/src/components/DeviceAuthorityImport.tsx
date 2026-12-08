import { useEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { installOwnerDeviceRoot, parseOwnerDeviceRoot, refreshDeviceAuthority, type OwnerDeviceRoot } from '@/lib/device-authority';
import { clearE2eManagers } from '@/lib/e2e-store';
import { getCredentialContext, isCredentialContextCurrent } from '@/api/core';

export function DeviceAuthorityImport({ onClose, onImported }: { onClose(): void; onImported?(): Promise<void> }) {
  const [candidate, setCandidate] = useState<OwnerDeviceRoot | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const alive = useRef(true), selection = useRef(0);
  useEffect(() => { alive.current = true; return () => { alive.current = false; selection.current++; }; }, []);
  const select = async (file: File | undefined) => {
    const version = ++selection.current;
    setCandidate(null); setConfirmed(false); setSaved(false); setError(null);
    if (!file) return;
    try {
      if (file.size < 1 || file.size > 32 * 1024) throw new Error('The owner authority file must be at most 32 KB.');
      const text = await file.text();
      if (!alive.current || selection.current !== version) return;
      setCandidate(parseOwnerDeviceRoot(JSON.parse(text)));
    } catch (reason) {
      if (alive.current && selection.current === version) setError(reason instanceof Error ? reason.message : 'The authority file could not be read.');
    }
  };
  const install = async () => {
    if (!candidate || !confirmed || busy) return;
    const context = getCredentialContext(), selected = candidate;
    setBusy(true); setError(null);
    try {
      if (!isCredentialContextCurrent(context)) throw new Error('The active identity changed.');
      await installOwnerDeviceRoot(selected);
      clearE2eManagers();
      if (alive.current) setSaved(true);
      if (!isCredentialContextCurrent(context)) return;
      await refreshDeviceAuthority(selected.server_identity);
      if (isCredentialContextCurrent(context)) await onImported?.();
    } catch (reason) {
      if (alive.current) setError(reason instanceof Error ? reason.message : 'The owner authority could not be installed.');
    } finally { if (alive.current) setBusy(false); }
  };
  return <Modal label="Encryption authority" onClose={() => { if (!busy) onClose(); }}>
    <h2>Encryption authority</h2>
    <p>Import the authority file supplied by the server owner through an independent trusted channel. This file establishes which owner may issue encryption devices and authorize recovery.</p>
    <label>Owner authority file <input type="file" accept=".json,application/json" disabled={busy}
      onChange={event => { void select(event.target.files?.[0]); }} /></label>
    {candidate && <section aria-label="Selected owner authority">
      <dl className="encryption-fingerprints">
        <dt>Server</dt><dd><code>{candidate.server_identity}</code></dd>
        <dt>Server address</dt><dd>{candidate.source_server}</dd>
        <dt>Owner fingerprint</dt><dd><code>{candidate.root_sha256}</code></dd>
        <dt>Current authority epoch</dt><dd>{candidate.current_epoch}</dd>
        <dt>Current checkpoint</dt><dd><code>{candidate.current_checkpoint_sha256}</code></dd>
      </dl>
      <label><input type="checkbox" checked={confirmed} disabled={busy || saved}
        onChange={event => setConfirmed(event.target.checked)} /> I verified this owner fingerprint and checkpoint through the independent trusted channel.</label>
    </section>}
    {saved && <p role="status">The owner authority is saved on this device.</p>}
    {error && <p role="alert">{error}</p>}
    <div className="dialog-actions">
      <button type="button" disabled={busy} onClick={onClose}>{saved ? 'Done' : 'Cancel'}</button>
      <button type="button" disabled={busy || !candidate || !confirmed || saved} onClick={() => void install()}>
        {busy ? 'Installing…' : 'Install owner authority'}
      </button>
    </div>
  </Modal>;
}
