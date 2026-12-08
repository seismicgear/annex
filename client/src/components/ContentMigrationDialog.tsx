import { useEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { E2eWorkerActor } from '@/lib/e2e-worker-client';
import type { MigrationProgress } from '@/lib/content-migration';

export function ContentMigrationDialog({ channelId, pseudonym, onClose, onMigrated }: {
  channelId: string; pseudonym: string; onClose(): void; onMigrated(): Promise<void>;
}) {
  const actor = useRef<E2eWorkerActor | null>(null);
  const generation = useRef(0);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<MigrationProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => () => { generation.current++; actor.current?.forget(); actor.current = null; }, []);
  const pause = () => {
    generation.current++; actor.current?.forget(); actor.current = null; setBusy(false);
  };
  const run = async () => {
    if (busy) return;
    const selected = ++generation.current;
    setBusy(true); setError(null);
    let worker: E2eWorkerActor | null = null;
    try {
      worker = new E2eWorkerActor(pseudonym, undefined, 'post-quantum-migration'); actor.current = worker;
      for (let step = 0; step < 16; step++) {
        const next = await worker.migrateContentStep(channelId);
        if (selected !== generation.current) return;
        setProgress(next);
        if (next.phase === 'complete') { await onMigrated(); break; }
      }
    } catch (reason) {
      if (selected === generation.current) setError(reason instanceof Error ? reason.message : 'Retained content could not be migrated.');
    } finally {
      worker?.forget();
      if (actor.current === worker) actor.current = null;
      if (selected === generation.current) setBusy(false);
    }
  };
  return <Modal label="Migrate retained content" onClose={() => { pause(); onClose(); }}>
    <h2>Migrate retained content</h2>
    <p>Replace retained message and attachment encryption using this channel’s current authorized devices.
      Your original device or an imported encrypted key backup is required to open older content.</p>
    <p>Progress is saved after each replacement. You can pause, close this window, and resume from the saved journal.</p>
    {progress && <p role="status" aria-live="polite">
      {progress.phase === 'complete'
        ? 'The channel authority reports that retained content, old key capsules, and storage cleanup are complete.'
        : progress.inventoryPending ? 'Reading the remaining retained-content inventory.'
          : progress.phase === 'finalizing' ? 'Finishing retained key capsules and storage cleanup.'
            : 'Retained objects migrated: ' + progress.completed + '.'}
    </p>}
    {error && <p role="alert">{error}</p>}
    <div className="dialog-actions">
      <button type="button" onClick={() => { pause(); onClose(); }}>Close</button>
      {busy ? <button type="button" onClick={pause}>Pause</button>
        : <button type="button" onClick={() => void run()}>
          {progress?.phase === 'complete' ? 'Refresh migration status' : progress ? 'Resume migration' : 'Start or resume migration'}
        </button>}
    </div>
  </Modal>;
}
