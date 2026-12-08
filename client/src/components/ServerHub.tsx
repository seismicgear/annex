import { HostedImage } from './HostedAsset';
/**
 * Server Hub — the client-side node hub sidebar.
 *
 * Renders the user's local database of established Merkle tree insertions
 * as a vertical icon list (like Discord's server bar). Each icon represents
 * an established cryptographic identity on a remote server node.
 *
 * Click-to-connect: immediate UI transition with async crypto handshake.
 * Federation hopping: "+" to discover and join new servers.
 */

import { useState, useCallback } from 'react';
import { useServersStore } from '@/stores/servers';
import { resolveUrl } from '@/lib/api';
import { describeServerUrlError, normalizeServerUrl } from '@/lib/url';
import { useIdentityStore } from '@/stores/identity';
import type { InvitePayload, SavedServer } from '@/types';
import { parseInviteLink } from '@/lib/invite';
import { Modal } from '@/components/Modal';
import { useDialogTitleId } from '@/lib/use-dialog-title-id';
import { parseHostOwnerLink, installHostOwnerLink, importHostRootTransition, type HostOwnerLink } from '@/lib/host-authority';
import { validateSavedHostOwnerLink } from '@/lib/saved-host-owner';
import { getServer as getSavedServer, listServers } from '@/lib/servers';
import { CHECKPOINT_BYTES, TRANSITION_BYTES } from '@/lib/host-checkpoint';

export function hostedRoute(value: string): { origin: string; hostId: string } | null {
  try {
    const url = new URL(value);
    const match = /^\/host\/([0-9a-f]{64})(?:\/|$)/.exec(url.pathname);
    return url.protocol === 'https:' && !url.username && !url.password
      && ['monolithannex.com', 'www.monolithannex.com'].includes(url.hostname) && match
      ? { origin: url.origin, hostId: match[1] } : null;
  } catch { return null; }
}
async function requireNewHostLink(owner: HostOwnerLink): Promise<void> {
  const servers = await listServers();
  const saved = servers.find(value => {
    const prior = hostedRoute(value.baseUrl);
    return prior?.hostId === owner.hostId && prior.origin === owner.origin;
  });
  if (saved && saved.baseUrl !== owner.url) {
    throw new Error('This host is already saved. Use its Owner link action to import the updated checkpoint or root transition.');
  }
}
async function authorityFile(file: File | null, size: number, label: string): Promise<Uint8Array> {
  if (!file || file.size !== size) throw new Error(label + ' has the wrong file size');
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.byteLength !== size) throw new Error(label + ' changed while it was being read');
  return bytes;
}

interface AddServerDialogProps {
  onClose: () => void;
  onAdd: (baseUrl: string) => Promise<void>;
}

function AddServerDialog({ onClose, onAdd }: AddServerDialogProps) {
  const titleId = useDialogTitleId();
  const [url, setUrl] = useState('');
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState('');
  const [ownerCheckpoint, setOwnerCheckpoint] = useState<File | null>(null);
  const [recoverOwner, setRecoverOwner] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = url.trim();
    if (!trimmed) return;

    // Normalize and validate URL. The wording lives in `describeServerUrlError`
    // because `StartupModeSelector` asks the same question on first run and
    // both dialogs had the same gap: a bare "Invalid URL format." that named
    // nothing the user typed.
    let baseUrl: string;
    try {
      baseUrl = parseInviteLink(trimmed) ? trimmed : normalizeServerUrl(trimmed);
    } catch (err) {
      setError(err instanceof Error && /invite/i.test(err.message) ? err.message : describeServerUrlError(trimmed, err));
      return;
    }

    setAdding(true);
    setError('');
    try {
      if (hostedRoute(baseUrl)) {
        const owner = parseHostOwnerLink(baseUrl);
        baseUrl = owner.url;
        await requireNewHostLink(owner);
        if (ownerCheckpoint) {
          const bytes = await authorityFile(ownerCheckpoint, CHECKPOINT_BYTES, 'Owner checkpoint');
          try {
            await requireNewHostLink(owner);
            await installHostOwnerLink({ url: owner.url, checkpoint: bytes });
          }
          finally { bytes.fill(0); }
        }
      }
      await onAdd(baseUrl);
      onClose();
    } catch (err) {
      // `onAdd` throws the reason the registration actually failed, which is
      // not always reachability — a local identity clone can fail with the
      // network perfectly fine. Overwriting it with "Could not reach server"
      // put the guess back that the layer below had just stopped making.
      setError(
        err instanceof Error && err.message
          ? err.message
          : `Could not reach server at ${baseUrl}. Check the URL and try again.`,
      );
    } finally {
      setAdding(false);
    }
  };

  if (recoverOwner) {
    return <OwnerLinkDialog initialNextUrl={url.trim()} onClose={() => setRecoverOwner(false)}
      onImport={async approved => { setUrl(approved); setOwnerCheckpoint(null); setError(''); }}
      finishLabel="Back to join" />;
  }

  return (
    <Modal onClose={() => { if (!adding) onClose(); }} className="add-server-dialog" titleId={titleId}>
      <h2 id={titleId}>Join a Server</h2>
      <p className="dialog-description">
        Paste an invite link, a server address, or the current owner link.
      </p>
      <form onSubmit={handleSubmit}>
        <label>
          Server address or invite link
          <input
            type="text"
            value={url}
            disabled={adding}
            maxLength={8192}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="annex.example.com"
            autoFocus
          />
        </label>
        {hostedRoute(url.trim()) && (
          <>
            <label>
              Owner checkpoint file (optional)
              <input type="file" disabled={adding} onChange={event => setOwnerCheckpoint(event.target.files?.[0] ?? null)} />
            </label>
            <button type="button" disabled={adding} onClick={() => {
              try { parseHostOwnerLink(url.trim()); setError(''); setRecoverOwner(true); }
              catch (failure) { setError(failure instanceof Error ? failure.message : 'Enter the current owner link'); }
            }}>Import a root transition</button>
          </>
        )}
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="dialog-actions">
          <button type="button" onClick={onClose} disabled={adding}>Cancel</button>
          <button type="submit" className="primary-btn" disabled={adding || !url.trim()}>
            {adding ? 'Connecting...' : 'Join Server'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function OwnerLinkDialog({ server, initialNextUrl = '', onClose, onImport, onConnect, finishLabel = 'Close' }: {
  server?: SavedServer;
  initialNextUrl?: string;
  onClose: () => void;
  onImport: (url: string) => Promise<void>;
  onConnect?: () => Promise<void>;
  finishLabel?: string;
}) {
  const titleId = useDialogTitleId();
  // A saved v3 invitation is the independent previous-root anchor. Editing
  // the form must never replace it with a self-asserted new-root invitation.
  const savedPinned = Boolean(server && new URL(server.baseUrl).pathname.includes('/pq/'));
  const [previousUrl, setPreviousUrl] = useState(savedPinned ? server!.baseUrl : '');
  const [nextUrl, setNextUrl] = useState(initialNextUrl);
  const [nextCheckpoint, setNextCheckpoint] = useState<File | null>(null);
  const [previousCheckpoint, setPreviousCheckpoint] = useState<File | null>(null);
  const [transition, setTransition] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [applied, setApplied] = useState(false);
  const [restored, setRestored] = useState(false);
  const [error, setError] = useState('');
  const previousAnchor = savedPinned ? server!.baseUrl : previousUrl.trim();
  let rootChanges = false;
  try { rootChanges = parseHostOwnerLink(previousAnchor).trust.rootSha256
    !== parseHostOwnerLink(nextUrl.trim()).trust.rootSha256; } catch { /* Submission parses every required pin. */ }

  const admitInputs = async () => {
    const next = parseHostOwnerLink(nextUrl.trim());
    const previous = previousAnchor ? parseHostOwnerLink(previousAnchor) : undefined;
    if (!server && !previous) throw new Error('Enter the previously trusted owner link');
    if (server) {
      // Check the persisted connection before changing the separate authority
      // floor. The store repeats these checks when it adopts the approved link.
      const saved = await getSavedServer(server.id);
      if (!saved || saved.baseUrl !== server.baseUrl && saved.baseUrl !== next.url) {
        throw new Error('This saved host changed. Reopen its Owner link action.');
      }
      validateSavedHostOwnerLink(server.baseUrl, next.url);
      if (previous) validateSavedHostOwnerLink(server.baseUrl, previous.url);
    } else {
      await requireNewHostLink(next);
    }
    if (previous) validateSavedHostOwnerLink(previous.url, next.url);
    return { next, previous };
  };

  const restorePrevious = async () => {
    setBusy(true); setError(''); setRestored(false);
    let bytes: Uint8Array | undefined;
    try {
      const { previous } = await admitInputs();
      if (!previous) throw new Error('Enter the previously trusted owner link');
      bytes = await authorityFile(previousCheckpoint, CHECKPOINT_BYTES, 'Previous checkpoint');
      await admitInputs();
      await installHostOwnerLink({ url: previous.url, checkpoint: bytes });
      setRestored(true);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'The previous owner pin could not be restored');
    } finally { bytes?.fill(0); setBusy(false); }
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault(); setBusy(true); setError('');
    let nextBytes: Uint8Array | undefined, previousBytes: Uint8Array | undefined, transitionBytes: Uint8Array | undefined;
    try {
      const { next, previous } = await admitInputs();
      const changesRoot = previous !== undefined && previous.trust.rootSha256 !== next.trust.rootSha256;
      nextBytes = await authorityFile(nextCheckpoint, CHECKPOINT_BYTES, 'New checkpoint');
      if (changesRoot) {
        previousBytes = await authorityFile(previousCheckpoint, CHECKPOINT_BYTES, 'Previous checkpoint');
        transitionBytes = await authorityFile(transition, TRANSITION_BYTES, 'Root transition');
      }
      await admitInputs();
      let approved: string;
      if (changesRoot) {
        if (!previous || !previousBytes || !transitionBytes) throw new Error('The signed root transition is incomplete');
        approved = await importHostRootTransition({ previousUrl: previous.url, nextUrl: next.url,
          previousCheckpoint: previousBytes, nextCheckpoint: nextBytes, transition: transitionBytes });
      } else {
        approved = (await installHostOwnerLink({ url: next.url, checkpoint: nextBytes })).url;
      }
      await onImport(approved);
      setApplied(true);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'The owner link could not be imported');
    } finally { nextBytes?.fill(0); previousBytes?.fill(0); transitionBytes?.fill(0); setBusy(false); }
  };
  const connect = async () => {
    if (!onConnect) return;
    setBusy(true); setError('');
    try { await onConnect(); onClose(); }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'The updated host could not be reached'); }
    finally { setBusy(false); }
  };
  const name = server?.label ?? 'this host';
  return (
    <Modal onClose={() => { if (!busy) onClose(); }} className="add-server-dialog" titleId={titleId}>
      <h2 id={titleId}>{applied ? 'Owner link updated' : 'Update owner link'}</h2>
      <p className="dialog-description">{applied
        ? 'The approved owner link is saved for ' + name + '.'
        : 'Import the owner’s updated link and signed checkpoint for ' + name + '.'}</p>
      {applied ? (
        <>
          {error && <p className="form-error" role="alert">{error}</p>}
          <div className="dialog-actions">
            <button type="button" disabled={busy} onClick={onClose}>{finishLabel}</button>
            {onConnect && (
              <button type="button" className="primary-btn" disabled={busy} onClick={() => { void connect(); }}>
                {busy ? 'Connecting...' : 'Connect'}
              </button>
            )}
          </div>
        </>
      ) : (
        <form onSubmit={submit}>
          <label>
            Previous owner link{server && !savedPinned ? ' (if retained)' : ''}
            <input type="text" value={previousAnchor} disabled={busy} readOnly={savedPinned}
              required={!server || savedPinned} maxLength={8192}
              onChange={event => { setPreviousUrl(event.target.value); setRestored(false); }} />
          </label>
          <label>
            New owner link
            <input type="text" value={nextUrl} disabled={busy} maxLength={8192} required autoFocus
              onChange={event => { setNextUrl(event.target.value); setRestored(false); }} />
          </label>
          <label>
            New checkpoint file
            <input type="file" disabled={busy} required onChange={event => setNextCheckpoint(event.target.files?.[0] ?? null)} />
          </label>
          {rootChanges && (
            <>
              <label>
                Previous checkpoint file
                <input type="file" disabled={busy} required onChange={event => {
                  setPreviousCheckpoint(event.target.files?.[0] ?? null); setRestored(false);
                }} />
              </label>
              <label>
                Signed root transition file
                <input type="file" disabled={busy} required onChange={event => setTransition(event.target.files?.[0] ?? null)} />
              </label>
              <button type="button" disabled={busy || !previousCheckpoint} onClick={() => { void restorePrevious(); }}>
                Restore previous pin
              </button>
              {restored && <p role="status">The previous checkpoint is retained. The signed root transition can now be imported.</p>}
            </>
          )}
          {error && <p className="form-error" role="alert">{error}</p>}
          <div className="dialog-actions">
            <button type="button" disabled={busy} onClick={onClose}>Cancel</button>
            <button type="submit" className="primary-btn" disabled={busy || !nextUrl.trim() || !nextCheckpoint}>
              {busy ? 'Importing...' : 'Import owner link'}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}


function ServerIcon({ server, isActive, imageUrl, onClick, onRetry, onRemove, onUpdateOwnerLink, actionPending }: {
  server: SavedServer;
  isActive: boolean;
  imageUrl?: string | null;
  onClick: () => void;
  onRetry?: () => void;
  onRemove?: () => void;
  onUpdateOwnerLink?: () => void;
  actionPending: boolean;
}) {
  const initial = server.label.charAt(0).toUpperCase();
  const memberCount = server.cachedSummary?.total_active_members;
  const isPending = !server.identityId;
  const phase = useIdentityStore((s) => s.phase);
  // A placeholder is "failed" when registration is no longer in progress
  const isFailed = isPending && phase !== 'keys_ready' && phase !== 'registering' && phase !== 'proving' && phase !== 'verifying';

  return (
    <div className="server-hub-item-wrapper">
      <div className={`server-hub-pill ${isActive ? 'active' : ''}`} />
      <button
        className={`server-hub-icon ${isActive ? 'active' : ''} ${imageUrl ? 'has-image' : ''} ${isPending ? 'pending' : ''} ${isFailed ? 'failed' : ''}`}
        style={{
          '--server-accent': server.accentColor,
          ...(isPending && !isFailed ? { opacity: 0.5 } : {}),
          ...(isFailed ? { opacity: 0.6 } : {}),
        } as React.CSSProperties}
        onClick={isFailed ? onRetry : onClick}
        disabled={(isPending && !isFailed) || actionPending}
        aria-label={isFailed ? `Retry registration for ${server.label}` : server.label}
        title={isFailed
          ? `${server.label} — registration failed (click to retry)`
          : isPending
            ? `${server.label} — registration pending`
            : `${server.label}${server.slug ? ` (${server.slug})` : ''}${memberCount ? ` — ${memberCount} online` : ''}`}
      >
        {imageUrl ? (
          <HostedImage src={resolveUrl(imageUrl)} alt={server.label} className="server-hub-image" />
        ) : (
          <span className="server-hub-initial">{isFailed ? '!' : initial}</span>
        )}
      </button>
      {onUpdateOwnerLink && (
        <div className="server-hub-failed-actions">
          <button className="server-hub-retry-btn" onClick={onUpdateOwnerLink}
            title={'Update owner link for ' + server.label} aria-label={'Update owner link for ' + server.label}
            disabled={actionPending || isPending && !isFailed}>Owner link</button>
        </div>
      )}
      {isFailed && (
        <div className="server-hub-failed-actions">
          {onRetry && (
            <button className="server-hub-retry-btn" onClick={onRetry} title="Retry registration" aria-label="Retry registration" disabled={actionPending}>
              Retry
            </button>
          )}
          {onRemove && (
            <button className="server-hub-remove-btn" onClick={onRemove} title="Remove server" aria-label="Remove server" disabled={actionPending}>
              &times;
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export function ServerHub({ onJoinInvite }: { onJoinInvite?: (invite: InvitePayload) => Promise<void> } = {}) {
  const servers = useServersStore((s) => s.servers);
  const activeServerId = useServersStore((s) => s.activeServerId);
  const switching = useServersStore((s) => s.switching);
  const switchServer = useServersStore((s) => s.switchServer);
  const switchError = useServersStore((s) => s.switchError);
  const clearSwitchError = useServersStore((s) => s.clearSwitchError);
  const beginRemoteRegistration = useServersStore((s) => s.beginRemoteRegistration);
  const removeServer = useServersStore((s) => s.removeServer);
  const serverImageUrl = useServersStore((s) => s.serverImageUrl);
  const [showAddDialog, setShowAddDialog] = useState(false);
  const [actionPending, setActionPending] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [ownerServer, setOwnerServer] = useState<SavedServer | null>(null);

  const handleSwitch = useCallback(async (serverId: string) => {
    try {
      await switchServer(serverId);
    } catch {
      // Error is captured in switchError state — no need to re-throw
    }
  }, [switchServer]);

  const handleAdd = useCallback(async (baseUrl: string) => {
    const invite = parseInviteLink(baseUrl);
    if (invite) {
      if (!onJoinInvite) throw new Error('Invite joining is unavailable. Reopen Annex and try again.');
      await onJoinInvite(invite);
      return;
    }
    const route = hostedRoute(baseUrl);
    if (route) {
      const owner = parseHostOwnerLink(baseUrl);
      const saved = useServersStore.getState().servers.find(value => {
        const prior = hostedRoute(value.baseUrl);
        return prior?.hostId === owner.hostId && prior.origin === owner.origin;
      });
      if (saved && saved.baseUrl !== owner.url) {
        throw new Error('This host is already saved. Use its Owner link action to import the updated checkpoint or root transition.');
      }
      baseUrl = owner.url;
    }
    const server = await beginRemoteRegistration(baseUrl);
    if (!server) {
      throw new Error(
        useServersStore.getState().registrationError ?? 'Failed to add server',
      );
    }
  }, [beginRemoteRegistration, onJoinInvite]);

  const handleRetry = useCallback(async (server: SavedServer) => {
    setActionPending(true);
    setActionError(null);
    try {
      await removeServer(server.id);
      const newServer = await beginRemoteRegistration(server.baseUrl);
      if (!newServer) {
        throw new Error(useServersStore.getState().registrationError ?? 'Failed to retry registration');
      }
    } catch (err) {
      setActionError(`Could not retry ${server.label}: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setActionPending(false);
    }
  }, [beginRemoteRegistration, removeServer]);

  const handleRemove = useCallback(async (serverId: string) => {
    setActionPending(true);
    setActionError(null);
    try {
      await removeServer(serverId);
    } catch (err) {
      setActionError(`Could not remove server: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setActionPending(false);
    }
  }, [removeServer]);

  if (servers.length === 0 && !actionError) return null;

  return (
    <>
      {actionError && (
        <div className="server-switch-error" role="alert">
          <span>{actionError}</span>
          <button type="button" onClick={() => setActionError(null)} aria-label="Dismiss">&times;</button>
        </div>
      )}
      {/* Not inside the rail. It used to be: a `role="alert"` wrapping the
          single character "!", with the real message in a `title`. That
          announced "!" to a screen reader, was invisible to touch (a title
          has no tap), had no CSS rule of its own so it rendered unstyled,
          and never said the thing that matters most — that the switch rolled
          back and you are still where you started. The rail is 72px with
          `overflow-x: hidden`, so prose cannot live in it; this sits above
          the app instead, where a sentence fits. */}
      {switchError && (
        <div className="server-switch-error" role="alert">
          <span aria-hidden="true">&#9888;&#65039;</span>
          <span>
            Couldn&apos;t switch servers: {switchError}. You&apos;re still on the
            server you started from.
          </span>
          <button
            type="button"
            className="server-switch-error-dismiss"
            onClick={clearSwitchError}
            aria-label="Dismiss"
          >
            &times;
          </button>
        </div>
      )}
      <nav className={`server-hub ${switching ? 'switching' : ''}`} aria-label="Your servers">
        <div className="server-hub-list">
          {servers.map((server) => (
            <ServerIcon
              key={server.id}
              server={server}
              isActive={server.id === activeServerId}
              imageUrl={server.id === activeServerId ? serverImageUrl : null}
              onClick={() => handleSwitch(server.id)}
              onRetry={() => handleRetry(server)}
              onRemove={() => handleRemove(server.id)}
              onUpdateOwnerLink={hostedRoute(server.baseUrl) ? () => setOwnerServer(server) : undefined}
              actionPending={actionPending}
            />
          ))}
        </div>

        <div className="server-hub-separator" />

        <button
          className="server-hub-icon add-server-btn"
          onClick={() => setShowAddDialog(true)}
          title="Join a server"
        >
          <svg width="20" height="20" viewBox="0 0 20 20" fill="currentColor">
            <path d="M10 3a1 1 0 011 1v5h5a1 1 0 110 2h-5v5a1 1 0 11-2 0v-5H4a1 1 0 110-2h5V4a1 1 0 011-1z" />
          </svg>
        </button>
      </nav>

      {ownerServer && (
        <OwnerLinkDialog server={ownerServer} onClose={() => setOwnerServer(null)}
          onImport={url => useServersStore.getState().adoptHostOwnerLink(ownerServer.id, ownerServer.baseUrl, url)}
          onConnect={() => switchServer(ownerServer.id)} />
      )}

      {showAddDialog && (
        <AddServerDialog
          onClose={() => setShowAddDialog(false)}
          onAdd={handleAdd}
        />
      )}
    </>
  );
}
