/**
 * Identity setup component — Screen 1 of the startup flow.
 *
 * Displayed when no identity keys exist locally. Generates ZK keys
 * OFFLINE — makes ZERO network requests. The user creates or imports
 * identity keys here; server interaction happens on the next screen.
 */

import { useState, useRef, type FormEvent } from 'react';
import { useIdentityStore, type IdentityPhase } from '@/stores/identity';
import { ArrayWalletRestore } from '@/components/ArrayWalletRestore';
import { DeviceLinkDialog } from '@/components/DeviceLinkDialog';
import { SocialRecoveryDialog } from '@/components/SocialRecoveryDialog';
import { restoreIdentityRecoveryBackup } from '@/lib/identity-recovery';
import { isRecoveryEnvelope, RECOVERY_MAX_WIRE } from '@/lib/recovery-envelope';
import { resetE2eDbHandle } from '@/lib/e2e-store';

const PHASE_LABELS: Partial<Record<IdentityPhase, string>> = {
  uninitialized: 'Ready to create identity',
  generating: 'Generating cryptographic keys...',
  keys_ready: 'Keys ready',
  error: 'Error',
};

export function IdentitySetup() {
  const {
    phase,
    error,
    storedIdentities,
    generateLocalKeys,
    selectIdentity,
    importBackup,
  } = useIdentityStore();

  const fileInputRef = useRef<HTMLInputElement>(null);
  const recoveryInputRef = useRef<HTMLInputElement>(null);
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [recoveryName, setRecoveryName] = useState<string | null>(null);
  const [legacyMigration, setLegacyMigration] = useState(false);
  const isWorking = phase === 'generating' || importBusy;
  const [showDeviceLink, setShowDeviceLink] = useState(false);
  const [showRecovery, setShowRecovery] = useState(false);
  /**
   * The chosen file's name.
   *
   * The native input used to be visible and provided this itself. Hiding it
   * behind a styled button — which is what the other two file inputs in this
   * app already do — means the app has to say which file is selected, or the
   * user is asked to press Import with nothing telling them what they picked.
   */
  const [backupName, setBackupName] = useState<string | null>(null);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    await generateLocalKeys(1); // roleCode 1 = Human
  };

  const handleImport = async () => {
    const file = fileInputRef.current?.files?.[0];
    if (!file) return;
    setImportBusy(true); setImportError(null);
    try {
      if (file.size > RECOVERY_MAX_WIRE) throw new Error('The backup exceeds its size limit');
      const text = await file.text();
      if (isRecoveryEnvelope(text)) {
        const recovery = recoveryInputRef.current?.files?.[0];
        if (!recovery || recovery.size > 4096) throw new Error('Choose the matching separate recovery-key file');
        await resetE2eDbHandle();
        const restored = await restoreIdentityRecoveryBackup(text, await recovery.text());
        await selectIdentity(restored.identityId);
      } else {
        if (!legacyMigration) throw new Error('Plain legacy backups require the explicit legacy migration option');
        await importBackup(text, 'legacy-migration');
      }
      if (fileInputRef.current) fileInputRef.current.value = '';
      if (recoveryInputRef.current) recoveryInputRef.current.value = '';
      setBackupName(null); setRecoveryName(null); setLegacyMigration(false);
    } catch (reason) { setImportError(reason instanceof Error ? reason.message : 'The backup could not be restored'); }
    finally { setImportBusy(false); }
  };

  // Show identities that have keys (regardless of registration status).
  const existingIdentities = storedIdentities.filter((i) => i.sk);

  return (
    <div className="identity-setup">
      <h2>Create Your Identity</h2>

      {/* Status */}
      <div className={`phase-status phase-${phase}`}>
        {PHASE_LABELS[phase] ?? ''}
      </div>
      {error && <div className="error-message" role="alert">{error}</div>}
      {importError && <div className="error-message" role="alert">{importError}</div>}
      {importBusy && <p role="status">Restoring encrypted identity and channel custody…</p>}

      {/* Create new identity */}
      {!isWorking && (
        <form onSubmit={handleCreate} className="create-form">
          <p className="identity-description">
            Generate a new cryptographic identity. Your keys are created
            and stored locally on this device.
          </p>
          <button type="submit" disabled={isWorking}>
            Create New Identity
          </button>
        </form>
      )}

      {/* Device linking — transfer identity from another device */}
      {!isWorking && (
        <div className="setup-divider">
          {/* Purely decorative: it separates two alternatives that already
              read as alternatives. Announcing "or" on its own is noise. */}
          <span aria-hidden="true">or</span>
        </div>
      )}
      {!isWorking && (
        <button
          className="device-link-setup-btn"
          onClick={() => setShowDeviceLink(true)}
        >
          Link from Another Device
        </button>
      )}

      {/* Select existing identity */}
      {!isWorking && (
        <button className="device-link-setup-btn" onClick={() => setShowRecovery(true)}>
          Recover Identity
        </button>
      )}
      {existingIdentities.length > 0 && !isWorking && (
        <div className="existing-identities">
          <h3>Existing Identities</h3>
          {existingIdentities.map((id) => (
            <button
              key={id.id}
              onClick={() => selectIdentity(id.id)}
              className="identity-option"
            >
              <span className="pseudonym">
                {id.pseudonymId
                  ? `${id.pseudonymId.slice(0, 16)}...`
                  : `${id.commitmentHex.slice(0, 16)}...`}
              </span>
            </button>
          ))}
        </div>
      )}

      <ArrayWalletRestore />

      {/* Import backup */}
      {!isWorking && (
        <div className="import-section">
          <h3 id="import-backup-heading">Import Backup</h3>
          <p className="identity-description">
            Restore your identity and saved channel keys using the encrypted archive and its separate recovery key.
          </p>
          {/*
            Hidden and driven by the button below, matching the server-image
            picker in AdminPanel and the attachment picker in MessageInput.
            This one was left raw, so the very first screen of the app showed
            the browser's default grey "Choose File" control against a dark
            theme — the only unstyled control in the product, on the screen
            that makes the first impression.
          */}
          <input
            type="file"
            ref={fileInputRef}
            accept=".json"
            aria-label="Choose an Annex backup file"
            style={{ display: 'none' }}
            onChange={(e) => setBackupName(e.target.files?.[0]?.name ?? null)}
          />
          <input type="file" ref={recoveryInputRef} accept=".json" aria-label="Choose the separate Annex recovery key"
            style={{ display: 'none' }} onChange={event => setRecoveryName(event.target.files?.[0]?.name ?? null)} />
          <div className="import-actions">
            <button
              type="button"
              className="secondary-btn"
              onClick={() => fileInputRef.current?.click()}
            >
              Choose backup file
            </button>
            <button type="button" className="secondary-btn" onClick={() => recoveryInputRef.current?.click()}>Choose recovery key</button>
            {/*
              Disabled until there is something to import. It used to `return`
              silently when no file was chosen, so pressing it did nothing and
              said nothing.
            */}
            <button
              type="button"
              className="primary-btn"
              onClick={handleImport}
              disabled={!backupName}
            >
              Import
            </button>
          </div>
          <p className="identity-description import-filename">
            {backupName ?? 'No file chosen.'}
          </p>
          <p className="identity-description import-filename">{recoveryName ?? 'No recovery key chosen.'}</p>
          <label><input type="checkbox" checked={legacyMigration} onChange={event => setLegacyMigration(event.target.checked)} />
            Migrate an older unencrypted identity file. It will need a new encrypted backup after import.</label>
        </div>
      )}

      {showDeviceLink && (
        <DeviceLinkDialog onClose={() => setShowDeviceLink(false)} />
      )}
      {showRecovery && (
        <SocialRecoveryDialog initialMode="recover" onClose={() => setShowRecovery(false)} />
      )}
    </div>
  );
}

