/**
 * Startup mode selector â€” shown on every deployment type (Tauri, web, Docker).
 *
 * Lets the user choose between:
 *   - Tauri: "Host a Server" (embedded Axum) or "Connect to a Server"
 *   - Web/Docker: "Use this server" (current origin) or "Connect to another server"
 *
 * The choice is persisted (Tauri: disk via IPC, Web: localStorage) so
 * subsequent visits can be pre-filled with suggestions. Logout clears
 * the preference.
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import {
  isTauri,
  startEmbeddedServer,
  saveStartupMode,
  getWebRtcConfig,
  startLocalWebRtc,
  clearWebRtcEnv,
  getStartupMode,
  clearStartupMode,
  acquirePublicEndpoint,
  getPublicEndpoint,
  getHostIdentityContext,
  checkWebRtcReachable,
  desktopCorsGuidance,
} from '@/lib/tauri';
import { setApiBaseUrl, fetchWithTimeout, setPublicUrl, setWebrtcPublicUrl, createInvite } from '@/lib/api';
import { clearWebStartupMode, loadWebStartupMode, saveWebStartupMode } from '@/lib/startup-prefs';
import { describeServerUrlError, normalizeServerUrl } from '@/lib/url';
import { useServersStore } from '@/stores/servers';
import { useIdentityStore } from '@/stores/identity';
import { useVoiceStore } from '@/stores/voice';
import { IdentitySetup } from '@/components/IdentitySetup';
import { parseInviteLink } from '@/lib/invite';
import type { InvitePayload, SavedServer } from '@/types';
import { OwnerLinkDialog, hostedRoute } from '@/components/ServerHub';
import { parseHostOwnerLink } from '@/lib/host-authority';
import { listServers } from '@/lib/servers';


/** Describes which optional subsystems failed during host startup. */
export interface DegradedStartupInfo {
  voiceFailed: boolean;
  publicEndpointFailed: boolean;
  /** True when invitation setup did not provide a voice signaling address. */
  webrtcRouteUnavailable: boolean;
  voiceError?: string;
  publicEndpointError?: string;
}

interface Props {
  onReady: (degraded?: DegradedStartupInfo) => void;
  onJoinInvite?: (invite: InvitePayload) => Promise<void>;
}

type Phase =
  | 'loading'
  | 'choose'
  | 'starting_voice'
  | 'starting_server'
  | 'preparing_identity'
  | 'acquiring_endpoint'
  | 'connecting'
  | 'error';

export function StartupModeSelector({ onReady, onJoinInvite }: Props) {
  const [phase, setPhase] = useState<Phase>('loading');
  const [remoteUrl, setRemoteUrl] = useState('');
  const [error, setError] = useState('');
  const [showIdentityTools, setShowIdentityTools] = useState(false);
  const [ownerRecovery, setOwnerRecovery] = useState<{ server?: SavedServer; nextUrl: string } | null>(null);
  const [openingOwner, setOpeningOwner] = useState(false);
  const inTauri = isTauri();
  const readyCallback = useRef(onReady);
  const inviteCallback = useRef(onJoinInvite);
  const hostInFlight = useRef(false);
  useEffect(() => { readyCallback.current = onReady; }, [onReady]);
  useEffect(() => { inviteCallback.current = onJoinInvite; }, [onJoinInvite]);
  // StartupGate's elapsed timer changes its inline callback every second.
  // That must not reload preferences, reset the chooser, or restart Host.
  const completeStartup = useCallback((degraded?: DegradedStartupInfo) => {
    readyCallback.current(degraded);
  }, []);

  // â”€â”€ Tauri host mode â”€â”€
  const applyHost = useCallback(
    async (skipSave: boolean) => {
      if (!inTauri || hostInFlight.current) return;
      hostInFlight.current = true;
      setError('');
      const degraded: DegradedStartupInfo = { voiceFailed: false, publicEndpointFailed: false, webrtcRouteUnavailable: false };
      try {
        // Clear any stale voice-disabled state from a previous failed attempt
        // so a successful startup does not inherit old failure flags.
        useVoiceStore.getState().setVoiceSessionDisabled(false);

        // Auto-configure voice: start a local WebRTC server if not already configured.
        // If configured but unreachable, fall back to starting a local instance.
        // Must happen BEFORE startEmbeddedServer so env vars are picked up.
        setPhase('starting_voice');
        try {
          const lkConfig = await getWebRtcConfig();
          if (!lkConfig.configured) {
            await startLocalWebRtc();
          } else {
            // Verify the configured endpoint is actually reachable
            const reachCheck = await checkWebRtcReachable(lkConfig.url);
            if (!reachCheck.reachable) {
              console.warn('Configured WebRTC unreachable, starting local fallback:', reachCheck.error);
              await startLocalWebRtc();
            }
          }
        } catch (voiceErr) {
          degraded.voiceFailed = true;
          degraded.voiceError = voiceErr instanceof Error ? voiceErr.message : String(voiceErr);
          console.warn('Auto-configure voice failed (voice may be unavailable):', voiceErr);
          // Clear WebRTC env vars so the embedded server does not pick up
          // the dev fallback URL when WebRTC actually failed to start.
          try { await clearWebRtcEnv(); } catch { /* best effort */ }
          // Propagate disabled state to the voice store so VoicePanel knows
          // not to offer Join/Create Call with stale fallback config.
          useVoiceStore.getState().setVoiceSessionDisabled(
            true,
            `Voice unavailable: ${degraded.voiceError}`,
          );
        }

        setPhase('starting_server');
        const url = await startEmbeddedServer();
        setApiBaseUrl(url);
        setPhase('preparing_identity');
        const hostIdentity = await getHostIdentityContext();
        await useIdentityStore.getState().prepareHostIdentity(
          hostIdentity.server_slug, hostIdentity.founder_pseudonym_id,
        );
        // Refresh the founder's session before protected startup operations.
        // Cached proof readiness does not mean its bearer token survived a
        // long shutdown. Returning members re-prove their existing commitment;
        // they do not re-register or pass through new-member admission.
        await useIdentityStore.getState().registerWithServer(hostIdentity.server_slug);
        if (useIdentityStore.getState().phase !== 'ready') {
          throw new Error(useIdentityStore.getState().error ?? 'Could not sign in to your hosted server. Please retry.');
        }

        // Acquire a public endpoint via the Annex router so the server is
        // reachable from the internet. The returned URL is used as the
        // server's public URL for invite links.
        setPhase('acquiring_endpoint');
        const publicUrl = await acquirePublicEndpoint();
        const founder = useIdentityStore.getState().identity?.pseudonymId;
        if (!founder) throw new Error('The host founder is not signed in. Please retry.');
        await setPublicUrl(founder, publicUrl);
        const epInfo = await getPublicEndpoint();
        if (epInfo?.public_webrtc_url) {
          await setWebrtcPublicUrl(founder, epInfo.public_webrtc_url);
        } else {
          degraded.webrtcRouteUnavailable = true;
        }
        // Finish the ordinary authenticated invite action before reporting
        // Host ready. A public-access error remains a retryable setup error.
        await createInvite(founder);

        if (!skipSave) {
          await saveStartupMode({ startup_mode: { mode: 'host' } });
        }
        completeStartup(degraded.voiceFailed || degraded.publicEndpointFailed || degraded.webrtcRouteUnavailable ? degraded : undefined);
      } catch (e) {
        if (inTauri) {
          await clearStartupMode().catch(() => {});
        } else {
          clearWebStartupMode();
        }
        setError(e instanceof Error ? e.message : String(e));
        setPhase('error');
      } finally {
        hostInFlight.current = false;
      }
    },
    [completeStartup, inTauri],
  );

  // â”€â”€ Connect to a remote server (shared by Tauri + web) â”€â”€
  const applyRemote = useCallback(
    async (url: string, skipSave: boolean) => {
      setError('');
      let normalized: string;
      try {
        const invite = parseInviteLink(url);
        if (invite) {
          if (!inviteCallback.current) throw new Error('Invite joining is unavailable. Reopen Annex and try again.');
          setPhase('connecting');
          await inviteCallback.current(invite);
          return;
        }
        normalized = normalizeServerUrl(url);
        if (hostedRoute(normalized)) {
          const owner = parseHostOwnerLink(normalized);
          const saved = (await listServers()).find(value => {
            const route = hostedRoute(value.baseUrl);
            return route?.origin === owner.origin && route.hostId === owner.hostId;
          });
          if (saved && saved.baseUrl !== owner.url) {
            throw new Error('This host has a saved owner link. Import its updated checkpoint or root transition before connecting.');
          }
          normalized = owner.url;
        }
      } catch (err) {
        // The other two failure branches below both echo the address and say
        // what to do; this is the one a new user hits most, from a typo or a
        // pasted path. `describeServerUrlError` keeps its wording in step with
        // the same question asked by `ServerHub`'s Join-a-Server dialog.
        setError(err instanceof Error && /invite|owner|authority/i.test(err.message) ? err.message : describeServerUrlError(url, err));
        setPhase('choose');
        return;
      }

      setPhase('connecting');

      try {
        // A fresh direct peer may need the full 25-second introduction budget
        // before its first application request can begin.
        const resp = await fetchWithTimeout(`${normalized}/api/public/server/summary`, undefined, 45_000);
        if (!resp.ok) throw new Error(`Server responded with ${resp.status}`);
      } catch (err) {
        // Distinguish CORS / network / timeout errors for better diagnostics
        const isTimeout = err instanceof Error && /timed out/i.test(err.message);
        const isCorsLikely = err instanceof TypeError && /failed to fetch/i.test(err.message);
        if (isTimeout) {
          setError(`Server at ${normalized} did not respond in time. Check the URL and verify the server is running.`);
        } else if (inTauri && isCorsLikely) {
          setError(desktopCorsGuidance());
        } else {
          setError(`Could not reach server at ${normalized}. Check the URL and try again.`);
        }
        setPhase('choose');
        return;
      }

      setApiBaseUrl(normalized);
      if (!skipSave) {
        if (inTauri) {
          await saveStartupMode({
            startup_mode: { mode: 'client', server_url: normalized },
          });
        } else {
          saveWebStartupMode({ mode: 'remote', server_url: normalized });
        }
      }

      // Clear any stale voice-disabled state from a previous host-mode failure
      // so connecting to a remote server does not inherit the disabled flag.
      useVoiceStore.getState().setVoiceSessionDisabled(false);

      // Resolve server-to-identity: if we have a saved server for this URL
      // with a registered identity, select that identity before proceeding.
      if (!useIdentityStore.getState().identity?.sk) {
        completeStartup();
        return;
      }
      const existing = useServersStore.getState().findServerByBaseUrl(normalized);
      if (existing?.identityId) {
        await useIdentityStore.getState().selectIdentity(existing.identityId);
        completeStartup();
      } else {
        // No existing identity for this server â€” route through remote
        // registration so App.tsx Gate 3 creates a proper identity/server pair.
        const server = await useServersStore.getState().beginRemoteRegistration(normalized);
        if (!server) {
          setError(
            useServersStore.getState().registrationError ??
              'Failed to begin registration with the remote server.',
          );
          setPhase('choose');
          return;
        }
        completeStartup();
      }
    },
    [completeStartup, inTauri],
  );

  // â”€â”€ Use this server (web/Docker â€” current origin) â”€â”€
  const applyLocal = useCallback(
    async (skipSave: boolean) => {
      // Empty base URL = relative paths = current origin
      setApiBaseUrl('');
      // Normally a no-op here â€” the client already points at the current
      // origin â€” but stated rather than assumed, so the invariant "a change of
      // target is followed by a re-assertion" holds at every call site rather
      // than at the ones someone checked.
      await useIdentityStore.getState().reassertCredentials();
      // Clear any stale voice-disabled state from a previous startup failure.
      useVoiceStore.getState().setVoiceSessionDisabled(false);
      if (!skipSave) {
        saveWebStartupMode({ mode: 'local' });
      }
      completeStartup();
    },
    [completeStartup],
  );

  // On mount, load saved preference. For returning Tauri host users,
  // auto-resume (skip the selector entirely). For Tauri client and
  // web/Docker modes, pre-fill form state for manual selection.
  useEffect(() => {
    let cancelled = false;

    (async () => {
      try {
        // A server hop can leave the original startup preference behind.
        // Resume the server belonging to the most recently used registered
        // identity instead of re-registering that identity at the page origin.
        const identity = useIdentityStore.getState().identity;
        const selected = useServersStore.getState().servers?.find(server =>
          identity?.pseudonymId && server.identityId === identity.id);
        if (inTauri) {
          const prefs = await getStartupMode();
          if (cancelled) return;
          if (!prefs) {
            setPhase('choose');
            return;
          }
          // Auto-resume: apply saved mode without re-saving (skipSave=true)
          if (prefs.startup_mode.mode === 'host') {
            void applyHost(true);
            return;
          }
          if (prefs.startup_mode.mode === 'client' && prefs.startup_mode.server_url) {
            if (selected?.baseUrl) {
              setRemoteUrl(selected.baseUrl);
              await applyRemote(selected.baseUrl, true);
              return;
            }
            // Pre-fill the URL as a suggestion â€” let the user decide to connect.
            // Auto-resuming a remote server that may be unreachable gives poor UX
            // (brief "Connecting..." flash then an error with no pre-filled URL).
            setRemoteUrl(prefs.startup_mode.server_url);
            setPhase('choose');
            return;
          }
          setPhase('choose');
        } else {
          const prefs = loadWebStartupMode();
          if (cancelled) return;
          if (!prefs) {
            setPhase('choose');
            return;
          }
          if (selected?.baseUrl && selected.baseUrl.replace(/\/+$/, '') !== window.location.origin) {
            setRemoteUrl(selected.baseUrl);
            await applyRemote(selected.baseUrl, true);
            return;
          }
          // Auto-resume "use this server". The objection to auto-resuming a
          // remote URL â€” a "Connecting..." flash followed by an error if the
          // host is unreachable â€” does not apply here: `local` means the
          // current origin, which is by definition reachable because it just
          // served this page. Without this, a returning web user was asked to
          // re-pick a server they were already registered with on every single
          // page load, and answering that prompt drove a redundant
          // re-registration.
          if (prefs.mode === 'local') {
            applyLocal(true);
            return;
          }
          // Remote stays pre-fill-only, so an unreachable saved host does not
          // strand the user on an error screen with an empty URL field.
          if (prefs.mode === 'remote' && prefs.server_url) {
            setRemoteUrl(prefs.server_url);
          }
          setPhase('choose');
        }
      } catch {
        if (!cancelled) setPhase('choose');
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [inTauri, applyHost, applyRemote, applyLocal]);

  const handleReset = async () => {
    if (inTauri) {
      await clearStartupMode().catch(() => {});
    } else {
      clearWebStartupMode();
    }
    // Clear stale voice-disabled state so returning to the chooser
    // does not preserve a previous host-start failure.
    useVoiceStore.getState().setVoiceSessionDisabled(false);
    setPhase('choose');
    setError('');
  };

  const openOwnerRecovery = async () => {
    setOpeningOwner(true); setError('');
    try {
      const owner = parseHostOwnerLink(normalizeServerUrl(remoteUrl.trim()));
      await useServersStore.getState().loadServers();
      const server = useServersStore.getState().servers.find(value => {
        const route = hostedRoute(value.baseUrl);
        return route?.origin === owner.origin && route.hostId === owner.hostId;
      });
      setOwnerRecovery({ server, nextUrl: owner.url });
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Enter the current owner link');
    } finally { setOpeningOwner(false); }
  };

  const handleClientSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    applyRemote(remoteUrl, false);
  };

  // â”€â”€ Render phases â”€â”€

  if (phase === 'loading') {
    return (
      <div className="startup-mode-selector">
        {/* Every other phase of this screen renders the `h1`; this one used to
            drop it, so while startup preferences were being read the page had
            no level-one heading at all. axe's `page-has-heading-one` would
            have caught it, but no audit surface reached this phase. */}
        <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
        <div className="startup-loading">Loading...</div>
      </div>
    );
  }

  if (phase === 'starting_voice') {
    return (
      <div className="startup-mode-selector">
        <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
        <div className="startup-loading">Setting up voice...</div>
        <p className="tunnel-hint">
          Configuring the voice service included with Annex.
        </p>
      </div>
    );
  }

  if (phase === 'starting_server') {
    return (
      <div className="startup-mode-selector">
        <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
        <div className="startup-loading">Starting server...</div>
      </div>
    );
  }

  if (phase === 'preparing_identity') {
    return (
      <div className="startup-mode-selector">
        <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
        <div className="startup-loading" role="status">Preparing your host identity...</div>
      </div>
    );
  }

  if (phase === 'acquiring_endpoint') {
    return (
      <div className="startup-mode-selector">
        <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
        <div className="startup-loading">Setting up public access...</div>
        <p className="endpoint-hint">
          Creating an invitation address so others can connect directly
          to your server.
        </p>
      </div>
    );
  }

  if (phase === 'connecting') {
    return (
      <div className="startup-mode-selector">
        <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
        <div className="startup-loading">Connecting to server...</div>
      </div>
    );
  }

  if (phase === 'error') {
    // The same screen `StartupGate` renders for a failed bootstrap, and it
    // used to drop three things that one has: the label saying WHAT failed
    // (a bare exception string on an otherwise empty page tells a user
    // nothing), the primary-button styling every other action on this
    // screen has, and an honest name for the button â€” `handleReset` clears
    // the saved startup mode and returns to the chooser, which is not what
    // "Try Again" leads anyone to expect.
    return (
      <div className="startup-mode-selector">
        <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
        <div className="error-message" role="alert">Startup failed: {error}</div>
        <p className="startup-description">
          The way you chose to run Annex could not start. Going back to the
          chooser lets you pick a different one â€” connecting to an existing
          server does not depend on anything on this machine.
        </p>
        <div className="startup-error-actions">
          {inTauri && error.toLowerCase().includes('already has a founder') && (
            <button
              className="primary-btn"
              onClick={() => {
                setShowIdentityTools(true);
                void handleReset();
              }}
            >
              Restore founder identity
            </button>
          )}
          <button
            className={inTauri && error.toLowerCase().includes('already has a founder') ? 'secondary-btn' : 'primary-btn'}
            onClick={handleReset}
          >
            Back to setup options
          </button>
        </div>
      </div>
    );
  }

  // phase === 'choose'
  return (
    <div className="startup-mode-selector">
      <h1 className="annex-brand"><img src="/annex-transparent.png" width={32} height={32} alt="" />Annex</h1>
      <p className="startup-description">
        Choose how to use Annex. Remembered values are shown as suggestions.
      </p>

      <div className="startup-options">
        {inTauri ? (
          /* Tauri: Host a Server */
          <div className="startup-option">
            <h2>Host a Server</h2>
            <p>
              Run your own Annex server on this device. Annex creates an
              invitation address, introduces peers, and connects them
              directly. Messages, files, voice, and video stay between
              the connected participants and their servers.
            </p>
            <button className="primary-btn" onClick={() => applyHost(false)}>
              Start Hosting
            </button>
          </div>
        ) : (
          /* Web/Docker: Use this server */
          <div className="startup-option">
            <h2>Use This Server</h2>
            <p>
              Connect to the Annex server at the current address.
            </p>
            <button className="primary-btn" onClick={() => applyLocal(false)}>
              Continue
            </button>
          </div>
        )}

        <div className="startup-divider">
          <span>or</span>
        </div>

        <div className="startup-option">
          <h2>Connect to {inTauri ? 'a' : 'Another'} Server</h2>
          <p>Paste an invite link or enter a server address to join.</p>
          <form onSubmit={handleClientSubmit}>
            <input
              type="text"
              value={remoteUrl}
              maxLength={8192}
              disabled={openingOwner}
              onChange={(e) => setRemoteUrl(e.target.value)}
              placeholder="annex.example.com"
            />
            {hostedRoute(remoteUrl.trim()) && (
              <button type="button" className="secondary-btn" disabled={openingOwner}
                onClick={() => { void openOwnerRecovery(); }}>
                {openingOwner ? 'Opening owner link...' : 'Import owner checkpoint or root transition'}
              </button>
            )}
            {error && <div className="form-error" role="alert">{error}</div>}
            <button
              type="submit"
              className="primary-btn"
              disabled={openingOwner || !remoteUrl.trim()}
            >
              Connect
            </button>
          </form>
        </div>
      </div>
      {ownerRecovery && (
        <OwnerLinkDialog server={ownerRecovery.server} initialNextUrl={ownerRecovery.nextUrl}
          onClose={() => setOwnerRecovery(null)} finishLabel="Back to setup"
          onImport={async approved => {
            if (ownerRecovery.server) {
              await useServersStore.getState().adoptHostOwnerLink(
                ownerRecovery.server.id, ownerRecovery.server.baseUrl, approved,
              );
            }
            setRemoteUrl(approved); setError('');
          }} />
      )}
      {inTauri && <>
        <button className="secondary-btn" onClick={() => setShowIdentityTools(value => !value)}>
          {showIdentityTools ? 'Close identity options' : 'Restore an existing identity'}
        </button>
        {showIdentityTools && <IdentitySetup />}
      </>}
    </div>
  );
}
