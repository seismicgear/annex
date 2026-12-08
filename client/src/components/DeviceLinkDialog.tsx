/**
 * Device linking dialog — transfers an identity between devices.
 * to another device, or accepts a scanned payload to import.
 *
 * Two modes:
 * - "share": Shows QR + pairing code for the target device to scan
 * - "receive": Accepts pasted QR data + pairing code to import identity
 */

import { useState, useCallback, useEffect, useRef } from 'react';
import { useIdentityStore } from '@/stores/identity';
import {
  generatePairingCode,
  encryptIdentity,
  decryptIdentity,
  encodePayload,
  decodePayload,
  generateQrSvg,
} from '@/lib/device-link';
import * as db from '@/lib/db';
import * as zk from '@/lib/zk';
import { Modal } from '@/components/Modal';
import { useDialogTitleId } from '@/lib/use-dialog-title-id';

interface Props {
  onClose: () => void;
}

type Mode = 'choose' | 'share' | 'receive';

export function DeviceLinkDialog({ onClose }: Props) {
  const titleId = useDialogTitleId();
  const identity = useIdentityStore((s) => s.identity);
  const loadIdentities = useIdentityStore((s) => s.loadIdentities);

  const [mode, setMode] = useState<Mode>('choose');
  const [pairingCode, setPairingCode] = useState('');
  const [qrSvg, setQrSvg] = useState('');
  const qrContainer = useRef<HTMLDivElement>(null);
  /** The same encrypted payload is available by QR or selectable text. */
  const [transferCode, setTransferCode] = useState('');
  const [copied, setCopied] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);

  // Receive mode state
  const [inputPayload, setInputPayload] = useState('');
  const [inputCode, setInputCode] = useState('');
  const [importing, setImporting] = useState(false);

  // Render the modules at the actual available width; CSS scaling of a
  // desktop-sized SVG makes narrow-screen QR patterns uneven and unscannable.
  useEffect(() => {
    const container = qrContainer.current;
    if (mode !== 'share' || !transferCode || !container || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(([entry]) => {
      const size = Math.min(384, Math.floor(entry.contentRect.width));
      if (size <= 0) return;
      try { setQrSvg(generateQrSvg(transferCode, size)); }
      catch (cause) { setError(cause instanceof Error ? cause.message : 'Copy the transfer code instead.'); }
    });
    observer.observe(container);
    return () => observer.disconnect();
  }, [mode, transferCode]);

  const handleShare = useCallback(async () => {
    if (!identity) return;
    setGenerating(true);
    setError(null);
    try {
      const code = generatePairingCode();
      const payload = await encryptIdentity(identity, code);
      const encoded = encodePayload(payload);
      setPairingCode(code);
      setTransferCode(encoded);
      setCopied(false);
      setQrSvg('');
      try {
        setQrSvg(generateQrSvg(encoded));
      } catch (qrError) {
        // Large identities can exceed QR capacity; the encrypted text still
        // works and must remain available rather than aborting the transfer.
        setError(qrError instanceof Error ? qrError.message : 'QR generation failed. Copy the transfer code instead.');
      }
      setMode('share');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to generate link');
    } finally {
      setGenerating(false);
    }
  }, [identity]);

  const handleImport = useCallback(async () => {
    setImporting(true);
    setError(null);
    try {
      const payload = decodePayload(inputPayload.trim());
      const imported = await decryptIdentity(payload, inputCode);

      // The same check social recovery does before it claims to have
      // recovered anything: derive the commitment from the key that arrived
      // and compare it to the one that came with it. Decryption proves the
      // bytes are intact; only this proves they are an identity that still
      // works. Without it the dialog reported success over anything that
      // parsed, and the user found out later and elsewhere.
      await zk.initPoseidon();
      const recomputed = await zk.computeCommitment(
        BigInt('0x' + imported.sk),
        imported.roleCode,
        imported.nodeId,
      );
      if (recomputed.toLowerCase() !== imported.commitmentHex.toLowerCase()) {
        setError(
          'This transfer did not carry a working identity — its key does not match its ' +
            'commitment. Generate a fresh transfer code on the other device and try again.',
        );
        return;
      }

      // Generate a new local ID to avoid collisions
      imported.id = crypto.randomUUID();
      await db.saveIdentity(imported);
      await loadIdentities();
      setSuccess(true);
    } catch (e) {
      setError(
        e instanceof Error
          ? e.message.includes('decrypt')
            ? 'Wrong pairing code or corrupted data'
            : e.message
          : 'Import failed',
      );
    } finally {
      setImporting(false);
    }
  }, [inputPayload, inputCode, loadIdentities]);

  return (
    <Modal onClose={onClose} className="device-link-dialog" titleId={titleId} focusKey={mode}>
      <h2 id={titleId}>Device Linking</h2>
      {error && <div className="error-message" role="alert">{error}</div>}

      {mode === 'choose' && (
        <div className="device-link-choose">
          <p className="device-link-description">
            Transfer your identity to another device securely. No seed phrases, no manual exports.
          </p>
          <button
            className="device-link-option"
            onClick={handleShare}
            disabled={!identity || generating}
          >
            <span className="device-link-option-icon">&#x1F4F1;</span>
            <span className="device-link-option-text">
              <strong>Link a New Device</strong>
              <span>Show a transfer code to copy to your other device</span>
            </span>
          </button>
          <button
            className="device-link-option"
            onClick={() => { setMode('receive'); setError(null); setSuccess(false); }}
          >
            <span className="device-link-option-icon">&#x1F4F7;</span>
            <span className="device-link-option-text">
              <strong>Receive from Another Device</strong>
              <span>Paste a transfer code from your other device</span>
            </span>
          </button>
          <div className="dialog-actions">
            <button onClick={onClose}>Cancel</button>
          </div>
        </div>
      )}

      {mode === 'share' && (
        <div className="device-link-share">
          <p className="device-link-description">
            Scan the QR code or copy the transfer code into the "Receive" screen
            on your other device, then enter the pairing code to complete the transfer.
          </p>
          {qrSvg && <div
            ref={qrContainer}
            className="qr-container"
            role="img"
            aria-label="Encrypted identity transfer QR code"
            dangerouslySetInnerHTML={{ __html: qrSvg }}
          />}
          <label className="transfer-code-label" htmlFor="transfer-code">
            Transfer code
          </label>
          <textarea
            id="transfer-code"
            className="transfer-code-value"
            value={transferCode}
            readOnly
            rows={3}
            onFocus={(e) => e.currentTarget.select()}
          />
          <button
            type="button"
            className="secondary-btn"
            onClick={async () => {
              try {
                if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
                await navigator.clipboard.writeText(transferCode);
                setCopied(true);
              } catch {
                setCopied(false);
                setError('Could not copy automatically. Select the transfer code and copy it manually.');
              }
            }}
          >
            {copied ? 'Copied!' : 'Copy transfer code'}
          </button>
          <div className="pairing-code-display">
            <span className="pairing-code-label">Pairing Code</span>
            <span className="pairing-code-value">{pairingCode}</span>
          </div>
          <p className="pairing-code-hint">
            Enter this code on your other device to complete the transfer.
          </p>
          <div className="dialog-actions">
            <button onClick={() => { setMode('choose'); setError(null); }}>Back</button>
            <button onClick={onClose}>Done</button>
          </div>
        </div>
      )}

      {mode === 'receive' && !success && (
        <div className="device-link-receive">
          <p className="device-link-description">
            Paste the scanned QR data or transfer code from your other device and enter the pairing code.
          </p>
          <label>
            Transfer code
            <textarea
              value={inputPayload}
              onChange={(e) => setInputPayload(e.target.value)}
              placeholder='Paste the encoded data here...'
              rows={4}
              disabled={importing}
            />
          </label>
          <label>
            Pairing Code
            <input
              type="text"
              value={inputCode}
              onChange={(e) => setInputCode(e.target.value)}
              placeholder="Paste the 43-character pairing code"
              maxLength={43}
              pattern="[A-Za-z0-9_-]{43}"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              disabled={importing}
            />
          </label>
          <div className="dialog-actions">
            <button onClick={() => { setMode('choose'); setError(null); }} disabled={importing}>
              Back
            </button>
            <button
              className="primary-btn"
              onClick={handleImport}
              disabled={importing || !inputPayload || !/^[A-Za-z0-9_-]{43}$/.test(inputCode)}
            >
              {importing ? 'Decrypting...' : 'Import Identity'}
            </button>
          </div>
        </div>
      )}

      {mode === 'receive' && success && (
        <div className="device-link-success" role="status">
          <div className="success-message">Identity imported successfully!</div>
          <p>Your identity has been securely transferred to this device.</p>
          <div className="dialog-actions">
            <button className="primary-btn" onClick={onClose}>
              Continue
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}
