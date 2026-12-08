/**
 * Servers store — manages the client-side node hub.
 *
 * The server list is a rendering of the user's local database of established
 * Merkle tree insertions. Switching servers triggers an immediate UI transition
 * while the cryptographic handshake runs in the background.
 */

import { create } from 'zustand';
import type { SavedServer, ServerSummary } from '@/types';
import * as serversDb from '@/lib/servers';
import * as api from '@/lib/api';
import { useIdentityStore } from './identity';
import { useChannelsStore } from './channels';
import { useVoiceStore } from './voice';
import { useUsernameStore } from './usernames';
import { clearPreviewCache } from '@/lib/link-preview';
import { validateSavedHostOwnerLink } from '@/lib/saved-host-owner';

const ownerLinkUpdates = new Map<string, AbortController>();
let ownerLinkRevision = 0;

interface ServersState {
  /** All saved server connections. */
  servers: SavedServer[];
  /** Currently active server ID (null = current origin). */
  activeServerId: string | null;
  /** Whether a server switch is in progress. */
  switching: boolean;
  /** Image URL for the active server (not persisted). */
  serverImageUrl: string | null;
  /** Server ID of the placeholder currently being registered (for App.tsx to track). */
  pendingRegistrationServerId: string | null;
  /** Error from the last failed server switch, if any. */
  switchError: string | null;
  /** Monotonic counter for switch attempts; used to ignore stale async writes. */
  switchEpoch: number;

  /** Load saved servers from IndexedDB. */
  loadServers: () => Promise<void>;
  /** Switch to a different server context. Immediate UI + async crypto. */
  switchServer: (serverId: string) => Promise<void>;
  /** Register the current server as a saved server for an identity. */
  saveCurrentServer: (identityId: string, slug: string, label: string, baseUrl?: string) => Promise<void>;
  /** Add a remote server via federation hopping. Returns the new server ID. */
  addRemoteServer: (baseUrl: string) => Promise<SavedServer | null>;
  /** Remove a saved server. */
  removeServer: (serverId: string) => Promise<void>;
  /** Save an explicitly imported host owner link without replacing the identity. */
  adoptHostOwnerLink: (serverId: string, previousUrl: string, nextUrl: string) => Promise<void>;
  /** Dismiss the last switch failure. */
  clearSwitchError: () => void;
  /**
   * Why the last `beginRemoteRegistration` returned null.
   *
   * It returns `null` for two unrelated failures — the server could not be
   * reached, or a local identity record could not be created for it — and
   * all five callers rendered their own variant of "could not reach the
   * server". For the second case that is simply wrong: nothing was
   * unreachable, and the user is sent to check a network that is fine.
   * `addRemoteServer` also swallowed the underlying error in a bare catch,
   * so even the reachable case had no reason to give.
   */
  registrationError: string | null;
  /** Update persona mapping for a server. */
  setServerPersona: (serverId: string, personaId: string | null, accentColor?: string) => Promise<void>;
  /** Get the active server entry. */
  getActiveServer: () => SavedServer | null;
  /** Set the active server's image URL (called after upload or fetch). */
  setServerImageUrl: (url: string | null) => void;
  /** Fetch and cache the active server's image URL. */
  fetchServerImage: (guard?: { epoch: number; serverId: string }) => Promise<void>;
  /** Find a saved server by its base URL. */
  findServerByBaseUrl: (baseUrl: string) => SavedServer | undefined;
  /** Fulfill a placeholder entry with the real identityId and make it active. */
  fulfillPlaceholder: (serverId: string, identityId: string, label?: string) => Promise<void>;
  /**
   * Begin remote registration: clone identity, add placeholder server,
   * set API target, and trigger the registration state machine.
   * Shared by ServerHub, FederationPanel, and protocol invite paths.
   */
  beginRemoteRegistration: (baseUrl: string) => Promise<SavedServer | null>;
  /**
   * Clean up a failed remote registration: remove the placeholder server
   * entry and clear pendingRegistrationServerId so the hub does not strand
   * a disabled icon.
   */
  cleanupFailedRegistration: (serverId?: string) => Promise<void>;
}

export const useServersStore = create<ServersState>((set, get, store) => ({
  servers: [],
  activeServerId: null,
  switching: false,
  serverImageUrl: null,
  pendingRegistrationServerId: null,
  switchError: null,
  registrationError: null,
  clearSwitchError: () => set({ switchError: null }),
  switchEpoch: 0,

  loadServers: async () => {
    const revision = ownerLinkRevision;
    const servers = await serversDb.listServers();
    if (revision === ownerLinkRevision) set({ servers });
  },

  switchServer: async (serverId: string) => {
    const { servers, activeServerId } = get();
    const server = servers.find((s) => s.id === serverId);
    if (!server) return;

    // Guard: don't switch to a server that hasn't been registered yet
    if (!server.identityId) return;

    // The hub can restore a cached active ID before startup has restored the
    // matching API origin and identity. Only a complete current context makes
    // a same-server selection redundant; otherwise restore it normally.
    const currentIdentity = useIdentityStore.getState();
    if (serverId === activeServerId
      && api.getApiBaseUrl().replace(/\/+$/, '') === server.baseUrl.replace(/\/+$/, '')
      && currentIdentity.identity?.id === server.identityId
      && currentIdentity.phase === 'ready'
      && api.getSessionToken() !== null
      && api.getSessionToken() === currentIdentity.identity?.sessionToken) return;

    // Capture prior state for rollback on failure
    const prevServerId = activeServerId;
    const prevApiBaseUrl = api.getApiBaseUrl();
    const prevIdentity = useIdentityStore.getState().identity;
    const epoch = get().switchEpoch + 1;
    const targetServerId = serverId;
    let enteredContext = false;
    // Reserve the generation before leaveCall's first await. A slower old
    // switch cannot claim a newer generation after another selection finishes.
    set({ switchEpoch: epoch });
    const assertSwitchCurrent = () => {
      const state = get();
      const selected = state.servers.find(value => value.id === targetServerId);
      if (state.switchEpoch !== epoch
        || state.activeServerId !== (enteredContext ? targetServerId : prevServerId)
        || !selected || selected.baseUrl !== server.baseUrl || selected.identityId !== server.identityId
        || ownerLinkUpdates.has(targetServerId)) {
        throw new Error('A newer server connection replaced this request');
      }
    };

    const channelsStore = useChannelsStore.getState();
    try {
      assertSwitchCurrent();
      // Leave or forcibly clear any active voice session BEFORE changing
      // activeServerId. This prevents the old in-call room from being rendered
      // under the new server's state.
      const voiceStore = useVoiceStore.getState();
      if (voiceStore.connectedChannelId || voiceStore.voiceToken) {
        if (prevIdentity?.pseudonymId) {
          // Best-effort: try to leave gracefully on the old server
          await voiceStore.leaveCall(prevIdentity.pseudonymId).catch(() => {});
          assertSwitchCurrent();
        }
        // Force-reset regardless of leaveCall result
        voiceStore.forceReset();
      }

      // Clear all per-server transient state before switching so the UI
      // never shows stale channels/messages from the previous server.
      channelsStore.resetServerState();

      // Clear per-server caches so stale data from the previous server
      // is never displayed under the new server's context.
      useUsernameStore.getState().clear();
      clearPreviewCache();

      // Immediate: update active server for instant UI transition.
      // Clear serverImageUrl so stale imagery from the previous server is never shown.
      // Clear permissions immediately so the UI does not reuse stale capability flags.
      useIdentityStore.setState({ permissions: null, permissionsStatus: 'idle', permissionsPseudonymId: null });
      assertSwitchCurrent();
      enteredContext = true;
      set({ activeServerId: serverId, switching: true, serverImageUrl: null, switchError: null, switchEpoch: epoch });
      assertSwitchCurrent();
      // Set API base URL for cross-server requests
      api.setApiBaseUrl(server.baseUrl);

      // Switch identity context (also clears permissions in selectIdentity)
      const identityStore = useIdentityStore.getState();
      await identityStore.selectIdentity(server.identityId, assertSwitchCurrent);
      assertSwitchCurrent();

      const identity = useIdentityStore.getState().identity;
      if (identity?.id !== server.identityId || !identity.pseudonymId) {
        throw new Error('Identity selection failed — no matching pseudonym available.');
      }

      // Reconnect WebSocket to the target server with the session token
      // for authenticated connections (matches the startup path in App.tsx).
      const sessionToken = identity.sessionToken ?? null;
      channelsStore.connectWs(identity.pseudonymId, server.baseUrl, sessionToken);

      // Load channels and permissions for the new server
      await channelsStore.loadChannels(identity.pseudonymId);
      assertSwitchCurrent();
      await identityStore.loadPermissions();
      assertSwitchCurrent();

      // Update last connected timestamp
      const connectedAt = new Date().toISOString();
      await serversDb.recordConnection(server.id, server.baseUrl, connectedAt);
      assertSwitchCurrent();
      set(state => ({ servers: state.servers.map(value => value.id === server.id
        ? { ...value, lastConnectedAt: connectedAt } : value) }));

      // Refresh cached summary and server image in background
      api.getServerSummary()
        .then((summary) => {
          const state = get();
          if (state.switchEpoch !== epoch || state.activeServerId !== targetServerId) return;
          return serversDb.updateCachedSummary(targetServerId, summary, server.baseUrl);
        })
        .catch(() => { /* stale summary retained */ });
      await get().fetchServerImage({ epoch, serverId: targetServerId });

      if (get().switchEpoch === epoch && get().activeServerId === targetServerId) {
        set({ switching: false });
      }
    } catch (err) {
      // Only the switch that still owns the app context may roll back.
      //
      // Every mutation on the success path above is guarded by
      // `switchEpoch === epoch`; the rollback was not. So a switch that
      // failed slowly could land after the user had already started another
      // one, and unconditionally repoint the API base URL, the identity and
      // the WebSocket at ITS previous server — undoing a newer switch that
      // had already succeeded. The user ends up on a server they did not
      // choose, with `activeServerId` set to a third one, and the only
      // visible symptom is that the wrong channels are listed.
      //
      // A superseded switch has nothing to restore: whatever it would put
      // back has already been replaced by the switch that overtook it. It
      // reports its failure to the caller and touches no shared state.
      try { assertSwitchCurrent(); } catch { throw err; }
      const assertPreviousSavedLink = () => {
        if (prevServerId) {
          const previous = get().servers.find(value => value.id === prevServerId);
          if (!previous || previous.baseUrl !== prevApiBaseUrl || ownerLinkUpdates.has(prevServerId)) {
            throw new Error('The previous saved server connection changed');
          }
        }
      };
      assertPreviousSavedLink();
      // Rollback retains the same generation through identity selection.
      api.setApiBaseUrl(prevApiBaseUrl);
      const assertRollbackCurrent = () => {
        assertSwitchCurrent();
        assertPreviousSavedLink();
        if (api.getApiBaseUrl() !== prevApiBaseUrl) {
          throw new Error('A newer credential context replaced this rollback');
        }
      };
      if (prevIdentity?.id) {
        await useIdentityStore.getState().selectIdentity(prevIdentity.id, assertRollbackCurrent).catch(() => {});
      }
      assertRollbackCurrent();
      // Reconnect only the exact previous identity while this rollback still owns the context.
      const restoredIdentity = useIdentityStore.getState().identity;
      if (restoredIdentity?.id === prevIdentity?.id && restoredIdentity?.pseudonymId) {
        channelsStore.connectWs(restoredIdentity.pseudonymId, prevApiBaseUrl || undefined, restoredIdentity.sessionToken ?? null);
        channelsStore.loadChannels(restoredIdentity.pseudonymId).catch(() => {});
        useIdentityStore.getState().loadPermissions().catch(() => {});
      }

      assertRollbackCurrent();
      const errorMessage = err instanceof Error ? err.message : 'Server switch failed';
      set((state) => ({
        activeServerId: prevServerId,
        switching: false,
        switchError: errorMessage,
        switchEpoch: state.switchEpoch + 1,
      }));
      throw err;
    }
  },

  saveCurrentServer: async (identityId: string, slug: string, label: string, baseUrl?: string) => {
    const effectiveBaseUrl = baseUrl ?? '';

    // Check if already saved by identity
    const existingByIdentity = await serversDb.getServerByIdentityId(identityId);
    if (existingByIdentity) {
      set((state) => ({ activeServerId: existingByIdentity.id, servers: state.servers }));
      return;
    }

    // Look for a placeholder entry created by addRemoteServer() for this
    // same remote server (matching baseUrl or slug with empty identityId).
    // Update it in-place instead of creating a duplicate.
    let server: import('@/types').SavedServer | null = null;
    if (effectiveBaseUrl) {
      const { servers } = get();
      const placeholder = servers.find(
        (s) => s.identityId === '' && (s.baseUrl === effectiveBaseUrl || s.slug === slug),
      );
      if (placeholder) {
        placeholder.identityId = identityId;
        placeholder.label = label;
        placeholder.baseUrl = effectiveBaseUrl;
        placeholder.lastConnectedAt = new Date().toISOString();
        server = placeholder;
      }
    }

    if (!server) {
      server = serversDb.createServerEntry(effectiveBaseUrl, slug, label, identityId);
    }

    // Try to fetch and cache the server summary
    try {
      const summary = await api.getServerSummary();
      server.cachedSummary = summary;
      server.label = summary.label || label;
    } catch {
      // Non-fatal: server summary unavailable; label falls back to slug
    }

    await serversDb.saveServer(server);
    const servers = await serversDb.listServers();
    set({ servers, activeServerId: server.id });
  },

  addRemoteServer: async (baseUrl: string) => {
    // Check if we already have this server
    const { servers } = get();
    const existing = servers.find((s) => s.baseUrl.replace(/\/+$/, '') === baseUrl.replace(/\/+$/, ''));
    if (existing) return existing;

    try {
      // Fetch the remote server's public summary
      const summary: ServerSummary = await api.getRemoteServerSummary(baseUrl);

      // Create a placeholder server entry (identity will be created during switch)
      const server = serversDb.createServerEntry(
        baseUrl,
        summary.slug,
        summary.label,
        '', // identityId will be set after registration
      );
      server.cachedSummary = summary;

      await serversDb.saveServer(server);
      const allServers = await serversDb.listServers();
      set({ servers: allServers });

      return server;
    } catch (err) {
      set({
        registrationError:
          `Could not reach ${baseUrl}, or it did not answer as an Annex server` +
          (err instanceof Error && err.message ? `: ${err.message}` : '.'),
      });
      return null;
    }
  },

  removeServer: async (serverId: string) => {
    const { activeServerId } = get();
    await serversDb.removeServer(serverId);
    const servers = await serversDb.listServers();

    if (activeServerId === serverId) {
      const fallback = servers[0] ?? null;
      if (fallback) {
        // Update the server list but let switchServer handle activeServerId.
        // Setting activeServerId here would cause switchServer to short-circuit
        // (same-server guard) and skip the full reconnect path.
        set({ servers });
        await get().switchServer(fallback.id);
      } else {
        // No servers left — reset to current origin
        set({ servers, activeServerId: null });
        api.setApiBaseUrl('');
      }
    } else {
      set({ servers });
    }
  },

  adoptHostOwnerLink: async (serverId: string, previousUrl: string, nextUrl: string) => {
    const next = validateSavedHostOwnerLink(previousUrl, nextUrl);
    const server = get().servers.find(value => value.id === serverId);
    if (!server || server.baseUrl !== previousUrl && server.baseUrl !== next.url) {
      throw new Error('This server connection changed before the owner link could be saved');
    }
    const operation = new AbortController();
    ownerLinkUpdates.get(serverId)?.abort();
    ownerLinkUpdates.set(serverId, operation);
    ownerLinkRevision++;
    // Retire current callbacks before persistence. Authority import has already
    // retired the previous checkpoint; failure must never reinstall that root.
    if (get().activeServerId === serverId) {
      useVoiceStore.getState().forceReset();
      useChannelsStore.getState().resetServerState();
      useUsernameStore.getState().clear();
      clearPreviewCache();
      set(state => ({ switchEpoch: state.switchEpoch + 1, switching: false, serverImageUrl: null, switchError: null }));
      api.setApiBaseUrl(next.url);
      useIdentityStore.setState({ permissions: null, permissionsStatus: 'idle', permissionsPseudonymId: null });
    }
    const epoch = get().switchEpoch;
    const activeServerId = get().activeServerId;
    const owns = (state: ServersState) => {
      const selected = state.servers.find(value => value.id === serverId);
      return !operation.signal.aborted && ownerLinkUpdates.get(serverId) === operation
        && state.switchEpoch === epoch && state.activeServerId === activeServerId
        && selected !== undefined && selected.identityId === server.identityId
        && (selected.baseUrl === server.baseUrl || selected.baseUrl === next.url);
    };
    const unsubscribe = store.subscribe(state => { if (!owns(state)) operation.abort(); });
    try {
      if (!owns(get())) throw new Error('A newer server connection replaced this owner-link import');
      const saved = await serversDb.replaceOwnerLink(serverId, previousUrl, next.url, operation.signal);
      if (!owns(get())) throw new Error('A newer server connection replaced this owner-link import');
      ownerLinkRevision++;
      // Merge only the adopted address. A pending save must not restore an
      // older persona, summary, timestamp, identity, or another server's URL.
      set(state => owns(state) ? {
        servers: state.servers.map(value => value.id === serverId ? { ...value, baseUrl: saved.baseUrl } : value),
      } : state);
    } finally {
      unsubscribe();
      ownerLinkRevision++;
      if (ownerLinkUpdates.get(serverId) === operation) ownerLinkUpdates.delete(serverId);
    }
    // Reconnection stays explicit in the existing server switch flow.
  },

  setServerPersona: async (serverId: string, personaId: string | null, accentColor?: string) => {
    const { servers } = get();
    const updatedServers = servers.map((s) =>
      s.id === serverId
        ? { ...s, personaId, ...(accentColor ? { accentColor } : {}) }
        : s,
    );
    const updated = updatedServers.find((s) => s.id === serverId);
    if (updated) await serversDb.saveServer(updated);
    set(state => ({ servers: state.servers.map(value => value.id === serverId
      ? { ...value, personaId, ...(accentColor ? { accentColor } : {}) } : value) }));
  },

  getActiveServer: () => {
    const { servers, activeServerId } = get();
    return servers.find((s) => s.id === activeServerId) ?? null;
  },

  setServerImageUrl: (url: string | null) => {
    set({ serverImageUrl: url });
  },

  fetchServerImage: async (guard?: { epoch: number; serverId: string }) => {
    const shouldApply = () => {
      if (!guard) return true;
      const state = get();
      return state.switchEpoch === guard.epoch && state.activeServerId === guard.serverId;
    };
    try {
      const resp = await api.getServerImage();
      if (!shouldApply()) return;
      set({ serverImageUrl: resp.image_url ? api.resolveUrl(resp.image_url) : null });
    } catch {
      // Fetch failed — clear any stale image from the previous server
      if (!shouldApply()) return;
      set({ serverImageUrl: null });
    }
  },

  findServerByBaseUrl: (baseUrl: string) => {
    const { servers } = get();
    return servers.find((s) => s.baseUrl === baseUrl);
  },

  fulfillPlaceholder: async (serverId: string, identityId: string, label?: string) => {
    const { servers } = get();
    const server = servers.find((s) => s.id === serverId);
    if (!server) return;

    server.identityId = identityId;
    server.lastConnectedAt = new Date().toISOString();
    if (label) server.label = label;

    // Try to refresh cached summary
    try {
      const summary = await api.getServerSummary();
      server.cachedSummary = summary;
      server.label = summary.label || server.label;
    } catch {
      // Non-fatal
    }

    await serversDb.saveServer(server);
    const allServers = await serversDb.listServers();
    set({ servers: allServers, activeServerId: serverId, pendingRegistrationServerId: null });
  },

  beginRemoteRegistration: async (baseUrl: string) => {
    const identityStore = useIdentityStore.getState();
    set({ registrationError: null });

    // 1. Add remote server placeholder (or return existing)
    const server = await get().addRemoteServer(baseUrl);
    // `addRemoteServer` has already recorded why.
    if (!server) return null;

    // If the server already has an identity, just switch to it
    if (server.identityId) {
      await get().switchServer(server.id);
      return server;
    }

    // 2. Clone or derive a new identity record for this server
    const clonedId = await identityStore.cloneForServer();
    if (!clonedId) {
      // Nothing was unreachable — this is local, and saying otherwise sends
      // the user to debug a network that is working.
      set({
        registrationError:
          'Could not create a local identity for this server. Your existing identity is unchanged.',
      });
      return null;
    }

    // 3. Point the client at the target server FIRST.
    //
    // `setApiBaseUrl` ends the credential context — it has to, because the
    // token and proof held for the previous server mean nothing here. Doing it
    // after `selectIdentity` would throw away the credentials that call had
    // just established.
    api.setApiBaseUrl(baseUrl);

    // 4. Select the new identity so registration uses it (not the current one)
    await identityStore.selectIdentity(clonedId);

    // 5. Record which placeholder is being fulfilled
    set({ pendingRegistrationServerId: server.id });

    // 6. Reset identity phase to 'keys_ready' so the auto-register effect fires
    useIdentityStore.setState({
      phase: 'keys_ready',
      proofInFlight: false,
      provingStatus: 'idle',
      error: null,
      errorDetails: null,
    });

    return server;
  },

  cleanupFailedRegistration: async (serverId?: string) => {
    const targetId = serverId ?? get().pendingRegistrationServerId;
    if (!targetId) {
      // Just clear the tracking state even if no server to remove
      set({ pendingRegistrationServerId: null });
      return;
    }

    // Remove the placeholder entry from IndexedDB and in-memory state
    await serversDb.removeServer(targetId).catch(() => {});
    const servers = await serversDb.listServers();
    set({ servers, pendingRegistrationServerId: null });
  },
}));
