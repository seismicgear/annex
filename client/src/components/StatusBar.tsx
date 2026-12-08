/**
 * Status bar — shows current identity, persona, connection status, and controls.
 *
 * When a voice call is active, a persistent "Voice Connected" strip appears
 * above the main status row — similar to Discord's bottom-left voice panel.
 *
 * Provides quick access to: device linking, identity settings,
 * social recovery setup, identity export, audio settings, and logout.
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import { useIdentityStore } from '@/stores/identity';
import { useChannelsStore } from '@/stores/channels';
import { useVoiceStore } from '@/stores/voice';
import { DeviceLinkDialog } from '@/components/DeviceLinkDialog';
import { DeviceAuthorityImport } from '@/components/DeviceAuthorityImport';
import { IdentitySettings } from '@/components/IdentitySettings';
import { SocialRecoveryDialog } from '@/components/SocialRecoveryDialog';
import { AudioSettings } from '@/components/AudioSettings';
import { getPersonasForIdentity } from '@/lib/personas';
import { exportIdentityJson, isTauri, saveArrayIdentityBackup } from '@/lib/tauri';
import { portableArrayIdentity, arrayWalletMessage } from '@/lib/array-wallet';
import { useArrayWallet } from '@/lib/use-array-wallet';
import type { Persona } from '@/types';
import { TAKEOVER_MESSAGE } from '@/lib/session-ownership';
import { DesktopUpdates } from '@/components/DesktopUpdates';

export function StatusBar() {
  const [showUpdates, setShowUpdates] = useState(false);
  const identity = useIdentityStore((s) => s.identity);
  const logout = useIdentityStore((s) => s.logout);
  const exportCurrent = useIdentityStore((s) => s.exportCurrent);
  const wsConnected = useChannelsStore((s) => s.wsConnected);
  const wsAuthRefreshing = useChannelsStore((s) => s.wsAuthRefreshing);
  const wsSessionState = useChannelsStore((s) => s.wsSessionState);
  const reconnectHere = useChannelsStore((s) => s.reconnectHere);
  const channels = useChannelsStore((s) => s.channels);

  const {
    voiceToken,
    connectedChannelId,
    connectionState,
    deafened,
    micMuted,
    leaveCall,
    toggleDeafen,
    toggleMicMuted,
    micToggleError,
    clearMicToggleError,
    outputDeviceError,
    setOutputDeviceError,
    lastFailedChannelId,
    connectionError,
    dismissConnectionError,
  } = useVoiceStore();

  const [showDeviceLink, setShowDeviceLink] = useState(false);
  const [showEncryptionAuthority, setShowEncryptionAuthority] = useState(false);
  const [showIdentity, setShowIdentity] = useState(false);
  const [showRecovery, setShowRecovery] = useState(false);
  const [showAudioSettings, setShowAudioSettings] = useState(false);
  const [activePersona, setActivePersona] = useState<Persona | null>(null);
  const [exportStatus, setExportStatus] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const [offerFileExport, setOfferFileExport] = useState(false);
  const wallet = useArrayWallet();
  const activeIdentity = useRef(identity?.id);
  activeIdentity.current = identity?.id;

  useEffect(() => { setExportStatus(null); setOfferFileExport(false); }, [identity?.id]);

  // Load active persona for display
  useEffect(() => {
    if (!identity) return;
    // The read is local and fast, but it is keyed on the identity — and this
    // app is built on keeping identities apart. A late resolve after a switch
    // would show one identity's persona name and colour while another is
    // active, which is the one mistake it must not make.
    let cancelled = false;
    getPersonasForIdentity(identity.id).then((list) => {
      if (!cancelled) setActivePersona(list[0] ?? null);
    });
    return () => {
      cancelled = true;
    };
  }, [identity, showIdentity]);

  const handleExport = async (fileOnly = false) => {
    const identityId = identity?.id;
    const updateStatus = (next: { kind: 'success' | 'error'; text: string }) => {
      if (activeIdentity.current === identityId) setExportStatus(next);
    };
    setExportBusy(true);
    setExportStatus(null);
    setOfferFileExport(false);
    try {
      const json = exportCurrent();
      if (!json) {
        updateStatus({ kind: 'error', text: 'No identity is available to export.' });
        return;
      }

      if (isTauri()) {
        if (!fileOnly) {
          const status = await wallet.refresh();
          if (status.managedBy === 'array') {
            if (!status.paired || !status.available) throw new Error(status.message ?? 'Array is unavailable. Reopen Annex from Array, or export a backup file.');
            const receipt = await saveArrayIdentityBackup(portableArrayIdentity(JSON.parse(json)));
            if (receipt.managedBy !== 'array' || !receipt.credentialId || !receipt.savedAt) throw new Error('Invalid Array save receipt');
            updateStatus({ kind: 'success', text: 'Identity backup saved in Array.' });
            return;
          }
        }
        const savedPath = await exportIdentityJson(json);
        if (!savedPath) {
          updateStatus({ kind: 'error', text: 'Export canceled.' });
          return;
        }

        updateStatus({ kind: 'success', text: `Identity exported to ${savedPath}` });
        return;
      }

      const blob = new Blob([json], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `annex-identity-${identity?.pseudonymId?.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      updateStatus({ kind: 'success', text: 'Identity backup downloaded.' });
    } catch (err) {
      const canExportFile = isTauri() && !fileOnly;
      if (activeIdentity.current === identityId) setOfferFileExport(canExportFile);
      updateStatus({
        kind: 'error',
        text: arrayWalletMessage(err, canExportFile ? 'The identity backup was not saved. Retry Array or export a backup file.' : 'Could not export the identity backup. Try again.'),
      });
    } finally {
      setExportBusy(false);
    }
  };

  const pseudonymId = identity?.pseudonymId ?? null;

  const handleDisconnect = useCallback(async () => {
    if (pseudonymId) {
      await leaveCall(pseudonymId);
    }
  }, [pseudonymId, leaveCall]);

  useEffect(() => {
    if (!exportStatus || exportStatus.kind === 'error') return;
    const timeout = window.setTimeout(() => setExportStatus(null), 3000);
    return () => window.clearTimeout(timeout);
  }, [exportStatus]);

  if (!identity) return null;

  // Only show voice strip when actually connected or connecting — not when
  // a stale token remains after a failed/disconnected session.
  const inCall = !!(voiceToken && connectedChannelId && (connectionState === 'connected' || connectionState === 'connecting' || connectionState === 'reconnecting'));
  const connectedChannel = channels.find((c) => c.channel_id === connectedChannelId);
  const channelLabel = connectedChannel?.name ?? connectedChannelId?.slice(0, 12) ?? '';

  const displayName = activePersona?.displayName
    ?? (identity.pseudonymId ? identity.pseudonymId.slice(0, 16) + '...' : 'No pseudonym');

  return (
    <>
      {wsSessionState === 'taken_over' && (
        <section className="session-takeover-notice" role="status" aria-label="Session active elsewhere">
          <span>{TAKEOVER_MESSAGE}</span>
          <button type="button" onClick={reconnectHere}>Reconnect here</button>
        </section>
      )}
      {wsAuthRefreshing && (
        <section className="voice-status-strip" aria-label="Voice call status">
          <div className="voice-status-info">
            <span className="voice-status-dot" />
            <div className="voice-status-text">
              <span className="voice-status-label">Reconnecting</span>
              <span className="voice-status-channel">Refreshing session authentication…</span>
            </div>
          </div>
        </section>
      )}

      {/* ── Persistent voice status strip (Discord-style) ── */}
      {inCall && (
        <section className="voice-status-strip" aria-label="Voice call status">
          <div className="voice-status-info">
            <span className="voice-status-dot" />
            <div className="voice-status-text">
              <span className="voice-status-label">{connectionState === 'reconnecting' ? 'Reconnecting voice...' : connectionState === 'connecting' ? 'Joining voice...' : 'Voice Connected'}</span>
              <span className="voice-status-channel">{channelLabel}</span>
            </div>
          </div>
          {micToggleError && (
            <div className="voice-status-error" role="alert">
              <span>{micToggleError}</span>
              <button onClick={clearMicToggleError} className="media-error-dismiss" aria-label="Dismiss">&times;</button>
            </div>
          )}
          {outputDeviceError && (
            <div className="voice-status-error" role="alert">
              <span>{outputDeviceError}</span>
              <button onClick={() => setOutputDeviceError(null)} className="media-error-dismiss" aria-label="Dismiss output device error">&times;</button>
            </div>
          )}
          <div className="voice-status-controls">
            <button
              className={`voice-status-btn ${micMuted ? 'muted' : ''}`}
              onClick={toggleMicMuted}
              title={micMuted ? 'Unmute microphone' : 'Mute microphone'}
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
                {micMuted ? (
                  <>
                    <path d="M8 11a3 3 0 003-3V4a3 3 0 10-6 0v4a3 3 0 003 3zm5-3a5 5 0 01-4.5 4.975V15h-1v-2.025A5 5 0 013 8h1a4 4 0 108 0h1z" opacity="0.3"/>
                    <line x1="2" y1="2" x2="14" y2="14" stroke="currentColor" strokeWidth="1.5"/>
                  </>
                ) : (
                  <path d="M8 11a3 3 0 003-3V4a3 3 0 10-6 0v4a3 3 0 003 3zm5-3a5 5 0 01-4.5 4.975V15h-1v-2.025A5 5 0 013 8h1a4 4 0 108 0h1z"/>
                )}
              </svg>
            </button>
            <button
              className={`voice-status-btn ${deafened ? 'muted' : ''}`}
              onClick={toggleDeafen}
              title={deafened ? 'Undeafen — resume hearing others' : 'Deafen — mute all incoming audio'}
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
                {deafened ? (
                  <>
                    <path d="M8 1C4.5 1 2 3.5 2 6v4a2 2 0 002 2h1V7H4V6c0-2.2 1.8-4 4-4s4 1.8 4 4v1h-1v5h1a2 2 0 002-2V6c0-2.5-2.5-5-6-5z" opacity="0.3"/>
                    <line x1="2" y1="2" x2="14" y2="14" stroke="currentColor" strokeWidth="1.5"/>
                  </>
                ) : (
                  <path d="M8 1C4.5 1 2 3.5 2 6v4a2 2 0 002 2h1V7H4V6c0-2.2 1.8-4 4-4s4 1.8 4 4v1h-1v5h1a2 2 0 002-2V6c0-2.5-2.5-5-6-5z"/>
                )}
              </svg>
            </button>
            <button
              className="voice-status-btn disconnect"
              onClick={handleDisconnect}
              title="Disconnect from voice channel"
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
                <path d="M3.654 1.328a.678.678 0 00-1.015-.063L1.605 2.3c-.483.484-.661 1.169-.45 1.77a17.568 17.568 0 004.168 6.608 17.569 17.569 0 006.608 4.168c.601.211 1.286.033 1.77-.45l1.034-1.034a.678.678 0 00-.063-1.015l-2.307-1.794a.678.678 0 00-.58-.122l-2.19.547a1.745 1.745 0 01-1.657-.459L5.482 8.062a1.745 1.745 0 01-.46-1.657l.548-2.19a.678.678 0 00-.122-.58L3.654 1.328z"/>
              </svg>
            </button>
          </div>
        </section>
      )}

      {/* ── Persistent voice-disconnected strip ── */}
      {!inCall && connectionError && lastFailedChannelId && (
        <section className="voice-status-strip voice-status-disconnected" aria-label="Voice status">
          <div className="voice-status-info">
            <span className="voice-status-dot disconnected" />
            <div className="voice-status-text">
              <span className="voice-status-label">Voice Disconnected</span>
              <span className="voice-status-channel">
                {channels.find((c) => c.channel_id === lastFailedChannelId)?.name ?? lastFailedChannelId.slice(0, 12)}
              </span>
            </div>
          </div>
          <button
            className="voice-status-btn disconnect"
            onClick={dismissConnectionError}
            title="Dismiss"
          >
            &times;
          </button>
        </section>
      )}

      {/* ── Main status bar ── */}
      <footer className="status-bar">
        <div className="identity-info">
          <span className={`ws-indicator ${wsConnected ? 'connected' : 'disconnected'}`}
                title={wsConnected ? 'Connected to server' : 'Disconnected from server'} />
          {activePersona && (
            <span
              className="persona-indicator"
              style={{ background: activePersona.accentColor }}
              title={`Persona: ${activePersona.displayName}`}
            >
              {activePersona.displayName.charAt(0).toUpperCase()}
            </span>
          )}
          <span className="pseudonym">{displayName}</span>
          {identity.serverSlug && (
            <span className="server-slug">{identity.serverSlug}</span>
          )}
        </div>
        <div className="status-actions">
          {isTauri() && <button onClick={() => setShowUpdates(true)}>Updates</button>}
          <button
            onClick={() => setShowAudioSettings(true)}
            title="Audio & Video Settings — change your microphone, speakers, camera, and volume levels"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M8 4.754a3.246 3.246 0 1 0 0 6.492 3.246 3.246 0 0 0 0-6.492zM5.754 8a2.246 2.246 0 1 1 4.492 0 2.246 2.246 0 0 1-4.492 0z"/>
              <path d="M9.796 1.343c-.527-1.79-3.065-1.79-3.592 0l-.094.319a.873.873 0 0 1-1.255.52l-.292-.16c-1.64-.892-3.433.902-2.54 2.541l.159.292a.873.873 0 0 1-.52 1.255l-.319.094c-1.79.527-1.79 3.065 0 3.592l.319.094a.873.873 0 0 1 .52 1.255l-.16.292c-.892 1.64.901 3.434 2.541 2.54l.292-.159a.873.873 0 0 1 1.255.52l.094.319c.527 1.79 3.065 1.79 3.592 0l.094-.319a.873.873 0 0 1 1.255-.52l.292.16c1.64.893 3.434-.902 2.54-2.541l-.159-.292a.873.873 0 0 1 .52-1.255l.319-.094c1.79-.527 1.79-3.065 0-3.592l-.319-.094a.873.873 0 0 1-.52-1.255l.16-.292c.893-1.64-.902-3.433-2.541-2.54l-.292.159a.873.873 0 0 1-1.255-.52l-.094-.319zm-2.633.283c.246-.835 1.428-.835 1.674 0l.094.319a1.873 1.873 0 0 0 2.693 1.115l.291-.16c.764-.415 1.6.42 1.184 1.185l-.159.292a1.873 1.873 0 0 0 1.116 2.692l.318.094c.835.246.835 1.428 0 1.674l-.319.094a1.873 1.873 0 0 0-1.115 2.693l.16.291c.415.764-.421 1.6-1.185 1.184l-.291-.159a1.873 1.873 0 0 0-2.693 1.116l-.094.318c-.246.835-1.428.835-1.674 0l-.094-.319a1.873 1.873 0 0 0-2.692-1.115l-.292.16c-.764.415-1.6-.421-1.184-1.185l.159-.291A1.873 1.873 0 0 0 1.945 8.93l-.319-.094c-.835-.246-.835-1.428 0-1.674l.319-.094A1.873 1.873 0 0 0 3.06 4.377l-.16-.292c-.415-.764.42-1.6 1.185-1.184l.292.159a1.873 1.873 0 0 0 2.692-1.116l.094-.318z"/>
            </svg>
          </button>
          <button onClick={() => setShowDeviceLink(true)} title="Link another device — transfer your identity to a second device via QR code">
            Link
          </button>
          <button onClick={() => setShowRecovery(true)} title="Social recovery — split your secret key among trusted peers so you can recover if you lose access">
            Recovery
          </button>
          {wallet.status?.managedBy === 'array' && <span className="array-wallet-badge" title="Manage the credential wallet in Array Settings">Managed by Array</span>}
          <button disabled={exportBusy} onClick={() => void handleExport()} title={wallet.status?.managedBy === 'array' ? 'Back up your identity to the Array credential wallet' : 'Export identity backup — download a JSON file of your cryptographic identity for safekeeping'}>
            {exportBusy ? 'Saving…' : 'Export'}
          </button>
          {exportStatus && (
            <span className={exportStatus.kind === 'success' ? 'success-message' : 'error-message'} role={exportStatus.kind === 'success' ? 'status' : 'alert'}>
              {exportStatus.text}
            </span>
          )}
          {offerFileExport && <>
            <button disabled={exportBusy} onClick={() => void handleExport()}>Retry Array backup</button>
            <button disabled={exportBusy} onClick={() => void handleExport(true)}>Export backup file instead</button>
          </>}
          <button onClick={() => setShowIdentity(true)} title="Identity — manage your persona, color, username, and visibility">
            Identity
          </button>
          <button onClick={() => setShowEncryptionAuthority(true)}>Encryption authority</button>
          <button onClick={logout} title="Switch identity — log out and choose or create a different identity">
            Logout
          </button>
        </div>
      </footer>

      {showDeviceLink && (
        <DeviceLinkDialog onClose={() => setShowDeviceLink(false)} />
      )}
      {showUpdates && <DesktopUpdates onClose={() => setShowUpdates(false)} />}
      {showEncryptionAuthority && <DeviceAuthorityImport onClose={() => setShowEncryptionAuthority(false)} />}
      {showIdentity && (
        <IdentitySettings onClose={() => setShowIdentity(false)} />
      )}
      {showRecovery && (
        <SocialRecoveryDialog onClose={() => setShowRecovery(false)} />
      )}
      {showAudioSettings && (
        <AudioSettings onClose={() => setShowAudioSettings(false)} />
      )}
    </>
  );
}

