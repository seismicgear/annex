/**
 * Channel store — manages channel list, active channel, and messages.
 */

import { create } from 'zustand';
import type { Channel, Message, WsReceiveFrame } from '@/types';
import * as api from '@/lib/api';
import { AnnexWebSocket, type WsSessionState } from '@/lib/ws';
import { TAKEOVER_MESSAGE } from '@/lib/session-ownership';
import { useVoiceStore } from '@/stores/voice';
import { useIdentityStore } from '@/stores/identity';
import {
  decryptForDisplay,
  encryptForWire,
  encryptEditForWire,
  ensureChannelReady,
  getChannelKeyError,
  getChannelKeyState,
  isChannelE2e,
  isChannelE2eUnknown,
  markChannelE2eUnknown,
  recordChannelKeyFailure,
  isE2eBody,
  markChannelE2e,
  resetE2eChannels,
  setE2eIdentity,
  type ChannelKeyState,
} from '@/lib/message-crypto';
import { clearE2eManagers } from '@/lib/e2e-store';
import { receiveAttachmentTransfer } from '@/lib/attachment-transfers';
import { abortStagedUpload } from '@/api/encrypted-uploads';
import { PRIVATE_MESSAGE_PREFIX } from '@/lib/encrypted-attachments';

/** Number of messages per pagination page. */
const PAGE_SIZE = 50;

/** Maximum messages to keep in the rendered window to prevent unbounded memory growth. */
const MAX_MESSAGE_WINDOW = 200;

/** Typing indicator timeout in milliseconds. */
const TYPING_TIMEOUT_MS = 5_000;

/** Minimum interval between sending typing frames (debounce). */
const TYPING_DEBOUNCE_MS = 3_000;

/** A message that has been sent to the server but not yet acknowledged. */
export interface PendingSend {
  /** Bound channel, retained even when the user switches the visible timeline. */
  channelId?: string;
  /** Client-generated request ID sent in the WS frame. */
  clientRequestId: string;
  /** The message content (for restoring the composer on failure). */
  content: string;
  /** Timestamp when the send was initiated. */
  sentAt: number;
}

/** Typing state for a channel. */
interface TypingUser {
  pseudonymId: string;
  /** Timestamp when the typing indicator was last received. */
  lastTypedAt: number;
}

interface ChannelsState {
  /** All available channels. */
  channels: Channel[];
  /** Currently selected channel ID. */
  activeChannelId: string | null;
  /** Whether the active channel is end-to-end encrypted (reactive for UI). */
  activeChannelE2e: boolean;
  /** Re-attempt resolving the active channel's key, and reload if it lands. */
  retryChannelKey: (pseudonymId: string) => Promise<void>;
  refreshChannelEncryption: (pseudonymId: string, channelId: string) => Promise<void>;
  refreshMigratedContent: (pseudonymId: string, channelId: string) => Promise<void>;
  disableChannelE2e: (pseudonymId: string) => Promise<void>;
  /**
   * Whether this client can actually read the active E2E channel. `pending`
   * means the channel is keyed but we have not been admitted yet; `failed`
   * means resolving the key went wrong. Both used to be invisible, so a
   * channel full of "🔒 encrypted message (no key)" carried no explanation.
   */
  activeChannelKeyState: ChannelKeyState;
  /** Why the key could not be resolved, for `activeChannelKeyState === 'failed'`. */
  activeChannelKeyError: string | null;
  /** Set of channel IDs the user is currently a member of. */
  joinedChannelIds: Set<string>;
  /** Messages for the active channel (newest last). */
  messages: Message[];
  /** Whether the WebSocket is connected. */
  wsConnected: boolean;
  /** Loading state for channel list. */
  loading: boolean;
  /** Error message from loading channels. */
  error: string | null;
  /** Error message from send/edit/delete operations (shown inline near composer). */
  composerError: string | null;
  /** True while intentionally reconnecting WS to apply a refreshed auth token. */
  wsAuthRefreshing: boolean;
  wsSessionState: WsSessionState;
  reconnectHere: () => void;
  /** Whether channel history is currently loading. */
  historyLoading: boolean;
  /** Error message from loading channel history (distinct from channel list error). */
  historyError: string | null;
  /** Whether older messages are currently being fetched. */
  loadingOlder: boolean;
  /** Whether there are more older messages to load. */
  hasMoreMessages: boolean;
  /**
   * Set when a scrollback page failed to load, so the UI can offer a retry.
   *
   * Kept separate from `hasMoreMessages` on purpose. A failed page used to
   * set `hasMoreMessages: false` to stop the scroll handler retrying in a
   * loop — which worked, and which also told the user they had reached the
   * beginning of the channel. One dropped request ended the history of that
   * channel for the rest of the session, and looked exactly like a short
   * channel.
   */
  olderError: string | null;
  /** Set when an edit could not be sent, so the user is not shown a false save. */
  messageActionError: string | null;
  /**
   * Edits and deletes that have left the device and not yet been answered,
   * keyed by the `clientRequestId` sent with them.
   *
   * Sends have had this correlation from the start; edits and deletes did
   * not, so a server that refused one came back with an error frame the
   * client could not attribute to anything. It showed a generic composer
   * error and left the optimistic edit on screen looking saved — the exact
   * failure `editMessage`'s own comment says was fixed for the socket-down
   * case, still open for the far commoner one. The 60-second edit window
   * closing is a rejection an ordinary user hits by being slow.
   */
  pendingMessageOps: Map<string, { messageId: string; revert: (reason: string) => void }>;
  /** The WebSocket instance (internal). */
  ws: AnnexWebSocket | null;
  /** Messages awaiting server acknowledgement, keyed by clientRequestId. */
  pendingSends: Map<string, PendingSend>;
  /** Users currently typing in the active channel. */
  typingUsers: TypingUser[];
  /** Unread message count per channel. */
  unreadCounts: Record<string, number>;
  /** Last read message ID per channel. */
  lastReadMessageIds: Record<string, string>;
  /** Message being replied to (shown in composer). */
  replyToMessage: Message | null;
  /** Last typing-frame send timestamp per channel. */
  typingSentAtByChannel: Record<string, number>;

  /** Load channel list from server. */
  loadChannels: (pseudonymId: string) => Promise<void>;
  /** Select a channel and load its history. */
  selectChannel: (pseudonymId: string, channelId: string) => Promise<void>;
  /** Turn on end-to-end encryption for the active channel (moderators only). */
  enableChannelE2e: (pseudonymId: string) => Promise<void>;
  /** Connect WebSocket for real-time messages. Optional baseUrl for cross-server. */
  connectWs: (pseudonymId: string, baseUrl?: string, sessionToken?: string | null) => void;
  /** Send a message to the active channel. Returns the client request ID if queued, or null on failure. */
  sendMessage: (content: string, pseudonymId: string, replyTo?: string | null, attachmentIds?: string[]) => string | null;
  /** Resolve a pending send (called when server echo or error arrives). */
  resolvePendingSend: (clientRequestId: string) => PendingSend | undefined;
  /** Get the pending send for a given request ID. */
  getPendingSend: (clientRequestId: string) => PendingSend | undefined;
  /** Edit a message in the active channel. */
  editMessage: (messageId: string, content: string, attachmentIds?: string[]) => void;
  /** Dismiss the "edit not saved" notice. */
  clearMessageActionError: () => void;
  /** Retry a scrollback page that failed, clearing the error first. */
  retryOlderMessages: (pseudonymId: string) => Promise<void>;
  /** Delete a message in the active channel. */
  deleteMessage: (messageId: string) => void;
  /** Load older messages (pagination). */
  loadOlderMessages: (pseudonymId: string) => Promise<void>;
  /** Create a new channel. */
  createChannel: (pseudonymId: string, name: string, channelType: string, topic?: string, federated?: boolean) => Promise<void>;
  /** Join a channel. */
  joinChannel: (pseudonymId: string, channelId: string) => Promise<void>;
  /** Leave a channel. */
  leaveChannel: (pseudonymId: string, channelId: string) => Promise<void>;
  /** Clear the composer error (on successful send, channel switch, or dismissal). */
  clearComposerError: () => void;
  /** Drop any pending edit/delete for this message — the server answered. */
  resolveMessageOp: (messageId?: string) => void;
  /** Disconnect WebSocket. */
  disconnectWs: () => void;
  /** Update the active WebSocket's session token (for reconnect freshness). */
  updateWsSessionToken: (token: string | null) => void;
  /** Reset all per-server transient state to initial values. */
  resetServerState: () => void;
  /** Send a typing indicator for the active channel (debounced). */
  sendTyping: () => void;
  /** Mark a channel as read (updates lastReadMessageIds). */
  markChannelRead: (channelId: string, lastMessageId?: string) => void;
  /** Retry a failed optimistic message. */
  retryMessage: (clientRequestId: string, pseudonymId: string) => void;
  /** Dismiss a failed optimistic message. */
  dismissFailedMessage: (clientRequestId: string) => void;
  /** Set the message to reply to. */
  setReplyTo: (message: Message | null) => void;
}

/** Typing cleanup interval handle. */
let typingCleanupInterval: ReturnType<typeof setInterval> | null = null;

// Serialize actual server mutations, not merely their UI responses. A late
// selection-driven join must finish before a subsequent explicit leave is sent.
let serverGeneration = 0;
let selectionGeneration = 0;
let channelListGeneration = 0;
let membershipGeneration = 0;
const membershipIntents = new Map<string, number>();
const desiredMembership = new Map<string, boolean>();
const serverRemovedMembership = new Set<string>();
const membershipOperations = new Map<string, Promise<void>>();
const keyRefreshes = new Map<string, { pending: Promise<void>; repeat: boolean }>();
const keyChecks = new Map<string, number>();

function queueMembership(channelId: string, generation: number, action: () => Promise<void>): Promise<void> {
  const previous = membershipOperations.get(channelId) ?? Promise.resolve();
  const operation = previous.catch(() => {}).then(async () => {
    if (serverGeneration === generation) await action();
  });
  membershipOperations.set(channelId, operation);
  const release = () => {
    if (membershipOperations.get(channelId) === operation) membershipOperations.delete(channelId);
  };
  void operation.then(release, release);
  return operation;
}

function invalidateChannelRequests(): void {
  serverGeneration++;
  selectionGeneration++;
  channelListGeneration++;
  membershipGeneration++;
  membershipIntents.clear();
  desiredMembership.clear();
  serverRemovedMembership.clear();
  membershipOperations.clear();
  keyRefreshes.clear();
  keyChecks.clear();
}

export const useChannelsStore = create<ChannelsState>((set, get) => ({
  channels: [],
  activeChannelId: null,
  activeChannelE2e: false,
  activeChannelKeyState: 'ready' as ChannelKeyState,
  activeChannelKeyError: null,
  joinedChannelIds: new Set<string>(),
  messages: [],
  wsConnected: false,
  loading: false,
  error: null,
  composerError: null,
  wsAuthRefreshing: false,
  wsSessionState: 'disconnected',
  historyLoading: false,
  historyError: null,
  loadingOlder: false,
  hasMoreMessages: true,
  olderError: null,
  messageActionError: null,
  pendingMessageOps: new Map(),
  ws: null,
  pendingSends: new Map<string, PendingSend>(),
  typingUsers: [],
  unreadCounts: {},
  lastReadMessageIds: {},
  replyToMessage: null,
  typingSentAtByChannel: {},

  loadChannels: async (pseudonymId: string) => {
    const generation = serverGeneration;
    const request = ++channelListGeneration;
    const isCurrent = () => generation === serverGeneration && request === channelListGeneration;
    let membership = membershipGeneration;
    set({ loading: true, error: null });
    try {
      await Promise.allSettled([...membershipOperations.values()]);
      if (!isCurrent()) return;
      membership = membershipGeneration;
      const channels = await api.listChannels(pseudonymId);
      if (!isCurrent() || membership !== membershipGeneration) return;
      // Build joined set from is_member flag if available
      const joined = new Set<string>();
      for (const ch of channels) {
        if (ch.is_member) joined.add(ch.channel_id);
      }
      set({ channels, joinedChannelIds: joined });
      const { ws } = get();
      if (ws?.connected) {
        for (const channelId of joined) ws.subscribe(channelId);
      }
    } catch (err) {
      if (isCurrent() && membership === membershipGeneration) set({ channels: [], error: err instanceof Error ? err.message : String(err) });
    } finally {
      if (isCurrent()) set({ loading: false });
    }
  },

  selectChannel: async (pseudonymId: string, channelId: string) => {
    const requestedChannelId = channelId;
    const generation = serverGeneration;
    const selection = ++selectionGeneration;
    const isCurrent = () => generation === serverGeneration && selection === selectionGeneration && get().activeChannelId === requestedChannelId;
    const check = (keyChecks.get(channelId) ?? 0) + 1;
    keyChecks.set(channelId, check);
    const policyCurrent = () => isCurrent() && keyChecks.get(channelId) === check;
    const { ws } = get();
    // Note: we intentionally do NOT unsubscribe from the previous channel.
    // Staying subscribed to all joined channels lets us receive messages
    // for non-active channels and increment unread counts accurately.

    // Selection is not evidence that the channel permits plaintext. Block
    // writes until its signed policy has actually been read and verified.
    markChannelE2eUnknown(channelId);
    set({ activeChannelId: channelId, activeChannelE2e: false, activeChannelKeyState: 'pending', activeChannelKeyError: null, messages: [], loadingOlder: false, hasMoreMessages: true, olderError: null, messageActionError: null, pendingMessageOps: new Map(), historyLoading: true, historyError: null, composerError: null, typingUsers: [], replyToMessage: null });

    // Auto-join the channel (idempotent — no-op if already a member).
    // Must be a member before fetching messages or joining voice.
    try {
      if (!get().joinedChannelIds.has(channelId) || membershipOperations.has(channelId)) {
        await get().joinChannel(pseudonymId, channelId);
      }
    } catch {
      // May fail for capability restrictions; still try to load messages
      // in case the user is already a member from a previous session.
    }
    if (!isCurrent()) return;

    // Determine whether this channel is end-to-end encrypted and, if so, warm
    // the channel key (publish our device key + resolve/provision the CEK)
    // before any send/receive. Unknown status blocks sending.
    try {
      const e2e = await api.getChannelE2e(pseudonymId, channelId);
      if (!isCurrent()) return;
      if (policyCurrent()) {
      markChannelE2e(channelId, e2e);
      if (get().activeChannelId === channelId) set({ activeChannelE2e: e2e, activeChannelKeyState: e2e ? 'pending' : 'ready' });
      if (e2e) {
        await ensureChannelReady(channelId);
        if (!isCurrent()) return;
        if (policyCurrent()) {
          set({
            activeChannelKeyState: getChannelKeyState(channelId),
            activeChannelKeyError: getChannelKeyError(channelId),
          });
        }
      }
      }
    } catch (err) {
      if (!isCurrent()) return;
      if (policyCurrent()) {
      // Unknown, NOT plaintext. This used to record `false`, which is the
      // same value a genuinely unencrypted channel has, so the send path
      // took its plaintext branch and put unencrypted content on the wire
      // for the rest of the session — in a channel the user had turned
      // encryption on for. A failed check is not evidence of anything.
      console.warn('[channels] could not determine channel encryption:', err);
      markChannelE2eUnknown(channelId);
      recordChannelKeyFailure(channelId, err);
      if (get().activeChannelId === channelId) {
        set({
          activeChannelKeyState: getChannelKeyState(channelId), activeChannelKeyError: getChannelKeyError(channelId),
          composerError:
            'Could not confirm this channel is encrypted. Reload before sending.',
        });
      }
      }
    }

    // Fetch history BEFORE subscribing to WS to avoid a race where
    // messages arriving between subscribe() and getMessages() completion
    // are silently dropped when the history response replaces the array.
    try {
      const messages = await api.getMessages(pseudonymId, requestedChannelId, undefined, PAGE_SIZE);
      if (!isCurrent()) return;
      const reversed = messages.reverse();
      // Decrypt E2E history bodies for display. Driven per-message by the body
      // marker, so it works even if E2E was later disabled (old ciphertext still
      // decrypts) or enabled (old plaintext passes through).
      if (isChannelE2e(requestedChannelId) || reversed.some((m) => isE2eBody(m.content))) {
        await Promise.all(
          reversed.map(async (m) => {
            if (m.content && !m.deleted_at) {
              if (isE2eBody(m.content)) m.encrypted_content = m.content;
              m.content = await decryptForDisplay(requestedChannelId, m.content);
            }
          }),
        );
        if (!isCurrent()) return;
      }
      set((state) => {
        const historyById = new Set(reversed.map((m) => m.message_id).filter(Boolean));
        const liveDuringHydration = state.messages.filter((m) => !m.pending && (!m.message_id || !historyById.has(m.message_id)));
        return {
          messages: [...reversed, ...liveDuringHydration],
          hasMoreMessages: messages.length >= PAGE_SIZE,
          historyLoading: false,
          historyError: null,
        };
      });
      const newestMessageId = reversed[reversed.length - 1]?.message_id;
      get().markChannelRead(requestedChannelId, newestMessageId);
      // Track the newest message ID for resume
      if (reversed.length > 0 && ws) {
        ws.trackLastMessageId(requestedChannelId, reversed[reversed.length - 1].message_id);
      }
    } catch (err) {
      if (!isCurrent()) return;
      // Keep the channel selected but surface the history error so the
      // message pane can show a retry affordance instead of staying blank.
      set({
        historyLoading: false,
        historyError: err instanceof Error ? err.message : 'Failed to load channel history',
      });
    }

    // Subscribe to real-time updates AFTER history is loaded so no
    // messages are lost in the gap.
    if (!isCurrent()) return;
    if (ws) {
      ws.subscribe(requestedChannelId);
    }
  },

  retryChannelKey: async (pseudonymId: string) => {
    const channelId = get().activeChannelId;
    if (!channelId) return;
    await get().refreshChannelEncryption(pseudonymId, channelId);
  },

  refreshMigratedContent: async (pseudonymId, channelId) => {
    const generation = serverGeneration, selection = selectionGeneration;
    const current = () => generation === serverGeneration && selection === selectionGeneration
      && get().activeChannelId === channelId && get().joinedChannelIds.has(channelId);
    if (!current()) return;
    await get().refreshChannelEncryption(pseudonymId, channelId);
    if (!current()) return;
    const snapshot = new Map(get().messages.map(message => [message.message_id, message]));
    const replacements = new Map<string, Message>();
    let before: string | undefined;
    // Refresh the bounded visible history without discarding pending sends, edits, or reply state.
    for (let page = 0; page < Math.ceil(MAX_MESSAGE_WINDOW / PAGE_SIZE); page++) {
      const messages = await api.getMessages(pseudonymId, channelId, before, PAGE_SIZE);
      if (!current()) return;
      for (const message of messages) {
        const previous = snapshot.get(message.message_id);
        if (!previous || previous.pending || previous.failed || previous.deleted_at || message.deleted_at) continue;
        const wire = message.content;
        if (!isE2eBody(wire)) continue;
        const content = await decryptForDisplay(channelId, wire);
        if (!current()) return;
        replacements.set(message.message_id, { ...message, encrypted_content: wire, content });
      }
      if (messages.length < PAGE_SIZE) break;
      const next = messages.at(-1)?.message_id;
      if (!next || next === before) throw new Error('The channel history cursor did not advance');
      before = next;
    }
    if (!current()) return;
    set(state => {
      const pending = new Set([...state.pendingMessageOps.values()].map(operation => operation.messageId));
      const replace = (message: Message): Message => {
        if (message !== snapshot.get(message.message_id) || pending.has(message.message_id)) return message;
        return replacements.get(message.message_id) ?? message;
      };
      return { messages: state.messages.map(replace),
        replyToMessage: state.replyToMessage ? replace(state.replyToMessage) : null };
    });
  },

  refreshChannelEncryption: async (pseudonymId, channelId) => {
    if (!get().joinedChannelIds.has(channelId)) return;
    keyChecks.set(channelId, (keyChecks.get(channelId) ?? 0) + 1);
    markChannelE2eUnknown(channelId);
    if (get().activeChannelId === channelId) set({ activeChannelKeyState: 'pending', activeChannelKeyError: null });
    const previous = keyRefreshes.get(channelId);
    if (previous) { previous.repeat = true; return previous.pending; }
    const generation = serverGeneration;
    const current = () => generation === serverGeneration && get().joinedChannelIds.has(channelId);
    const refresh = { pending: Promise.resolve(), repeat: false };
    const work = async () => {
      do {
        refresh.repeat = false;
        if (!current()) return;
        const check = keyChecks.get(channelId);
        try {
          const enabled = await api.getChannelE2e(pseudonymId, channelId);
          if (!current()) return;
          if (keyChecks.get(channelId) !== check) continue;
          markChannelE2e(channelId, enabled);
          if (get().activeChannelId === channelId) set({ activeChannelE2e: enabled,
            activeChannelKeyState: enabled ? 'pending' : 'ready', activeChannelKeyError: null });
          if (enabled) await ensureChannelReady(channelId);
          if (!current()) return;
          if (keyChecks.get(channelId) !== check) continue;
          if (get().activeChannelId === channelId) {
            set(state => ({ activeChannelKeyState: enabled ? getChannelKeyState(channelId) : 'ready', activeChannelKeyError: getChannelKeyError(channelId),
              composerError: state.composerError === 'Could not confirm this channel is encrypted. Reload before sending.' ? null : state.composerError }));
            const candidates = get().messages.filter(message => message.encrypted_content && !message.deleted_at);
            const decoded = await Promise.all(candidates.map(async message => ({
              id: message.message_id, wire: message.encrypted_content!,
              text: await decryptForDisplay(channelId, message.encrypted_content!),
            })));
            if (!current() || get().activeChannelId !== channelId) return;
            set(state => ({ messages: state.messages.map(message => {
              const value = decoded.find(candidate => candidate.id === message.message_id && candidate.wire === message.encrypted_content);
              return value && !message.deleted_at ? { ...message, content: value.text } : message;
            }) }));
          }
        } catch (error) {
          if (!current()) return;
          if (keyChecks.get(channelId) !== check) continue;
          markChannelE2eUnknown(channelId);
          recordChannelKeyFailure(channelId, error);
          if (get().activeChannelId === channelId) set({ activeChannelKeyState: getChannelKeyState(channelId),
            activeChannelKeyError: getChannelKeyError(channelId) });
        }
      } while (refresh.repeat);
    };
    // Start in a microtask so concurrent hints share this entry immediately.
    refresh.pending = Promise.resolve().then(work).finally(() => {
      if (keyRefreshes.get(channelId) === refresh) keyRefreshes.delete(channelId);
    });
    keyRefreshes.set(channelId, refresh);
    return refresh.pending;
  },

  enableChannelE2e: async (pseudonymId: string) => {
    const channelId = get().activeChannelId;
    if (!channelId) return;
    const generation = serverGeneration;
    // Mark the channel E2E on the server (moderator-gated server-side).
    await api.setChannelE2e(pseudonymId, channelId, true);
    if (generation !== serverGeneration) return;
    markChannelE2e(channelId, true);
    if (get().activeChannelId === channelId) set({ activeChannelE2e: true, activeChannelKeyState: 'pending', activeChannelKeyError: null });
    // Provision/resolve the channel key so the next message encrypts.
    await ensureChannelReady(channelId);
    if (generation === serverGeneration && get().activeChannelId === channelId) {
      set({
        activeChannelKeyState: getChannelKeyState(channelId),
        activeChannelKeyError: getChannelKeyError(channelId),
      });
    }
  },

  disableChannelE2e: async (pseudonymId: string) => {
    const channelId = get().activeChannelId;
    if (!channelId) return;
    const generation = serverGeneration;
    await api.setChannelE2e(pseudonymId, channelId, false);
    if (generation !== serverGeneration) return;
    markChannelE2e(channelId, false);
    if (get().activeChannelId === channelId) set({ activeChannelE2e: false, activeChannelKeyState: 'ready', activeChannelKeyError: null });
  },

  connectWs: (pseudonymId: string, baseUrl?: string, sessionToken?: string | null) => {
    // Bind this identity for E2E channel encryption/decryption.
    setE2eIdentity(pseudonymId);
    const existing = get().ws;
    if (existing) existing.disconnect();

    // Clear typing cleanup interval
    if (typingCleanupInterval) {
      clearInterval(typingCleanupInterval);
      typingCleanupInterval = null;
    }

    const ws = new AnnexWebSocket(pseudonymId, baseUrl, sessionToken ?? null);
    const keyRevisions = new Map<string, number>();
    const subscribeJoinedChannels = () => {
      const { joinedChannelIds } = get();
      for (const channelId of joinedChannelIds) ws.subscribe(channelId);
    };

    ws.onStatus((connected, disposition) => {
      if (get().ws !== ws) return;
      const wsSessionState = disposition ?? (connected ? 'connected' : 'disconnected');
      set({ wsConnected: connected, wsSessionState, wsAuthRefreshing: connected || wsSessionState === 'taken_over' || wsSessionState === 'revoked' ? false : get().wsAuthRefreshing });
      if (wsSessionState === 'taken_over' || wsSessionState === 'revoked') {
        const reason = wsSessionState === 'taken_over' ? TAKEOVER_MESSAGE : 'Your session is no longer valid. Sign in again.';
        for (const operation of get().pendingMessageOps.values()) operation.revert(reason);
        set((state) => ({
          messages: state.messages.map((message) => message.pending ? { ...message, pending: false, failed: true } : message),
          composerError: state.pendingSends.size ? reason : state.composerError,
          pendingSends: new Map(),
          pendingMessageOps: new Map(),
          typingUsers: [],
        }));
        // Do not issue HTTP leave: this pseudonym may now own a new call on
        // the other device. Server replacement owns that old-call teardown.
        useVoiceStore.getState().forceReset();
      }
      if (connected) subscribeJoinedChannels();
    });

    ws.onMessage((frame: WsReceiveFrame) => {
      if (frame.type === 'identity_capabilities_changed' && typeof frame.canVoice === 'boolean') {
        // Identity-wide unicast hint. An allow hint never grants permissions:
        // the authenticated identity endpoint must confirm the current state.
        if (useIdentityStore.getState().identity?.pseudonymId === pseudonymId) {
          void useIdentityStore.getState().receiveCapabilitiesHint(frame.canVoice);
        }
        return;
      }
      if (get().ws !== ws) return;
      // Handle error frames — route to composerError for chat-flow errors.
      // If the error carries a clientRequestId, resolve the pending send
      // and mark the optimistic message as failed.
      if (frame.type === 'error') {
        const errorMsg = frame.message ?? frame.error ?? 'Unknown WebSocket error';
        // An edit or delete the server refused, matched back to the operation
        // that caused it. Undoing the optimistic change is the whole point:
        // without this the user reads their correction on screen, and only
        // discovers on the next reload that it never happened.
        const op = frame.clientRequestId
          ? get().pendingMessageOps.get(frame.clientRequestId)
          : undefined;
        if (op) {
          op.revert(errorMsg);
          return;
        }
        if (frame.clientRequestId) {
          get().resolvePendingSend(frame.clientRequestId);
          // Mark the optimistic message as failed
          set((state) => ({
            messages: state.messages.map((m) =>
              m.clientRequestId === frame.clientRequestId
                ? { ...m, pending: false, failed: true }
                : m,
            ),
            composerError: errorMsg,
          }));
        } else {
          set({ composerError: errorMsg });
        }
        return;
      }

      if (frame.type === 'channel_membership_changed' && frame.channelId && frame.pseudonymId && frame.member === false) {
        const id = frame.channelId;
        if (frame.pseudonymId !== pseudonymId) {
          if (get().joinedChannelIds.has(id)) void get().refreshChannelEncryption(pseudonymId, id);
          return;
        }
        membershipIntents.set(id, ++membershipGeneration);
        desiredMembership.set(id, false);
        serverRemovedMembership.add(id);
        if (get().activeChannelId === id) selectionGeneration++;
        markChannelE2eUnknown(id);
        const removedMessageIds = new Set(get().messages.filter(message => message.channel_id === id).map(message => message.message_id));
        for (const operation of get().pendingMessageOps.values()) {
          if (removedMessageIds.has(operation.messageId)) operation.revert('Your channel membership ended.');
        }
        set(state => {
          const joinedChannelIds = new Set(state.joinedChannelIds); joinedChannelIds.delete(id);
          const typingSentAtByChannel = { ...state.typingSentAtByChannel }; delete typingSentAtByChannel[id];
          const removedRequests = new Set(state.messages.filter(message => message.channel_id === id).map(message => message.clientRequestId));
          const pendingSends = new Map([...state.pendingSends].filter(([request, pending]) => pending.channelId !== id && !removedRequests.has(request)));
          return { joinedChannelIds, typingSentAtByChannel, pendingSends,
            channels: state.channels.map(channel => channel.channel_id === id ? { ...channel, is_member: false } : channel),
            ...(state.activeChannelId === id ? { activeChannelId: null, messages: [], typingUsers: [], historyLoading: false,
              loadingOlder: false, pendingMessageOps: new Map(), replyToMessage: null } : {}) };
        });
        ws.unsubscribe(id);
        const voice = useVoiceStore.getState();
        // The server owns removal; a second HTTP leave must not affect a new call.
        if (voice.connectedChannelId === id) voice.forceReset();
        voice.clearChannelCallState(id);
        return;
      }

      // Handle channel lifecycle events (server-wide, not per-channel)
      if (frame.type === 'channel_created' && frame.channel) {
        set((state) => {
          // Avoid duplicates
          if (state.channels.some((c) => c.channel_id === frame.channel!.channel_id)) {
            return state;
          }
          return { channels: [...state.channels, frame.channel!] };
        });
        return;
      }
      if (frame.type === 'channel_deleted' && frame.channelId) {
        set((state) => {
          const typingSentAtByChannel = { ...state.typingSentAtByChannel };
          delete typingSentAtByChannel[frame.channelId!];
          return {
            channels: state.channels.filter((c) => c.channel_id !== frame.channelId),
            typingSentAtByChannel,
          };
        });
        // If the deleted channel was active, clear the view
        if (get().activeChannelId === frame.channelId) {
          set({ activeChannelId: null, messages: [], typingUsers: [] });
        }
        return;
      }

      // A server hint cannot authorize a plaintext downgrade. Keep sending
      // blocked until the member-signed policy has been independently checked.
      if (frame.type === 'channel_e2e_changed' && frame.channelId) {
        markChannelE2eUnknown(frame.channelId);
        if (get().activeChannelId === frame.channelId) {
          set({ activeChannelKeyState: 'pending', activeChannelKeyError: null });
        }
        void get().refreshChannelEncryption(pseudonymId, frame.channelId);
        return;
      }
      if (frame.type === 'channel_key_state_changed' && frame.channelId) {
        if (typeof frame.revision !== 'number' || !Number.isSafeInteger(frame.revision) || frame.revision < 0) return;
        if (frame.revision <= (keyRevisions.get(frame.channelId) ?? -1)) return;
        keyRevisions.set(frame.channelId, frame.revision);
        // This is a hint to fetch the authoritative snapshot, not trusted key state.
        void get().refreshChannelEncryption(pseudonymId, frame.channelId);
        return;
      }

      // Handle typing indicators
      if (frame.type === 'attachment_transfer_changed') { receiveAttachmentTransfer(frame); return; }
      if (frame.type === 'typing' && frame.pseudonymId && frame.channelId) {
        // Ignore own typing echoes
        if (frame.pseudonymId === pseudonymId) return;
        // Only show typing for active channel
        if (frame.channelId !== get().activeChannelId) return;
        set((state) => {
          const now = Date.now();
          const existing = state.typingUsers.find((u) => u.pseudonymId === frame.pseudonymId);
          if (existing) {
            return { typingUsers: state.typingUsers.map((u) => u.pseudonymId === frame.pseudonymId ? { ...u, lastTypedAt: now } : u) };
          }
          return { typingUsers: [...state.typingUsers, { pseudonymId: frame.pseudonymId!, lastTypedAt: now }] };
        });
        return;
      }

      // Live captions from the call.
      //
      // Handled here, above the active-channel guard below, because a
      // transcript belongs to the CALL the user is in, and that is not
      // necessarily the channel they are looking at — voice keeps running
      // while you read another channel. The voice store decides whether the
      // line is for the call in progress.
      // Captions are admitted inside the native media record channel by the
      // voice session. A legacy signaling frame cannot populate that stream.
      if (frame.type === 'transcription') return;

      // Handle resume acknowledgement
      if (frame.type === 'resumed') {
        // A completed resume needs nothing: the missed messages arrived as
        // ordinary `message` frames before this ack.
        //
        // `cursorLost` is the other outcome, and it does need something. It
        // means the server could not work out what this client missed —
        // the message id being resumed from no longer names a live message
        // in the channel, which is what retention does on a schedule. The
        // replay was empty and the count is meaningless, so the timeline on
        // screen has a hole of unknown size. Refetch it. Doing nothing here
        // is what made a purged cursor indistinguishable from being up to
        // date. Only for the channel in view — `selectChannel` moves the
        // user, and any other channel reloads from scratch when opened.
        if (frame.cursorLost && frame.channelId && frame.channelId === get().activeChannelId) {
          void get().selectChannel(pseudonymId, frame.channelId);
        }
        return;
      }

      if (frame.channelId !== get().activeChannelId) {
        // Increment unread count for non-active channels
        if (frame.type === 'message' && frame.channelId) {
          set((state) => ({
            unreadCounts: {
              ...state.unreadCounts,
              [frame.channelId!]: (state.unreadCounts[frame.channelId!] ?? 0) + 1,
            },
          }));
          // Browser notification for background messages
          if (document.hidden && 'Notification' in globalThis && Notification.permission === 'granted') {
            const sender = frame.senderPseudonym?.slice(0, 12) ?? 'Someone';
            // Never surface E2E ciphertext in an OS notification (per-message).
            const body = isE2eBody(frame.content ?? '')
              ? 'New encrypted message'
              : (frame.content ?? '').slice(0, 100);
            try {
              new Notification(`${sender}...`, { body, tag: `annex-${frame.channelId}` });
            } catch { /* Notification API unavailable */ }
          }
        }
        return;
      }

      if (frame.type === 'message') {
        // Request IDs are broadcast to every recipient. Only an actual pending
        // local row from our own identity is an echo whose plaintext we hold.
        const optimisticEcho = frame.senderPseudonym === pseudonymId && frame.clientRequestId
          ? get().messages.find(message => message.pending && message.clientRequestId === frame.clientRequestId
            && message.sender_pseudonym === pseudonymId && message.channel_id === frame.channelId)
          : undefined;
        // Resolve the pending send when the server echoes our message back.
        if (frame.clientRequestId && frame.senderPseudonym === pseudonymId) {
          get().resolvePendingSend(frame.clientRequestId);
        }
        const msg: Message = {
          message_id: frame.messageId ?? '',
          channel_id: frame.channelId,
          sender_pseudonym: frame.senderPseudonym ?? '',
          content: frame.content ?? '',
          reply_to_message_id: frame.replyToMessageId ?? null,
          created_at: frame.createdAt ?? new Date().toISOString(),
          edited_at: frame.editedAt ?? null,
          deleted_at: frame.deletedAt ?? null,
        };
        const bodyIsE2e = isE2eBody(msg.content);
        if (bodyIsE2e) msg.encrypted_content = msg.content;
        set((state) => {
          // If this message confirms an optimistic send, replace it
          if (frame.clientRequestId) {
            if (optimisticEcho) {
              // When the echoed wire `content` is E2E ciphertext, keep the
              // plaintext we already hold from the composer rather than
              // decrypting our own echo.
              //
              // `clientRequestId` is carried over deliberately. MessageView
              // keys rows `msg.clientRequestId ?? msg.message_id`; dropping it
              // here flipped the key on confirmation, so React unmounted the
              // row and mounted a new one. A user editing a message they had
              // just posted — the only time editing is offered, and exactly
              // when the confirmation is still in flight — lost the textarea
              // and had their half-typed edit reset to the original, silently.
              // The field is not a pending marker (`pending` and `failed`
              // are), so keeping it changes nothing else.
              let confirmed = bodyIsE2e
                ? { ...msg, content: optimisticEcho.content, clientRequestId: frame.clientRequestId }
                : { ...msg, clientRequestId: frame.clientRequestId };
              // An authority broadcast can arrive before this replica's send
              // acknowledgement. Merge its already visible server row into the
              // optimistic row, retaining the stable composer key. A deletion or
              // later edit observed in between must not be undone by the ack.
              const received = state.messages.find(m => m.message_id === msg.message_id && m !== optimisticEcho);
              if (received && (received.deleted_at || (received.edited_at && (!msg.edited_at || received.edited_at > msg.edited_at)))) {
                confirmed = { ...received, clientRequestId: frame.clientRequestId };
              }
              const updated = state.messages.flatMap(m => m === optimisticEcho ? [confirmed]
                : m.message_id === msg.message_id ? [] : [m]);
              return { messages: updated };
            }
          }
          // Deduplicate: skip if a message with the same ID already exists
          if (msg.message_id && state.messages.some((m) => m.message_id === msg.message_id)) {
            return state;
          }
          let messages = [...state.messages, msg];
          // Trim to sliding window — remove oldest when exceeding cap
          if (messages.length > MAX_MESSAGE_WINDOW) {
            messages = messages.slice(messages.length - MAX_MESSAGE_WINDOW);
          }
          return { messages };
        });
        // Inbound E2E message from someone else: decrypt asynchronously and
        // patch the body in by message_id (own echoes already hold plaintext).
        if (bodyIsE2e && msg.message_id && !optimisticEcho && msg.content) {
          const cipherChannelId = frame.channelId!;
          const targetId = msg.message_id;
          const cipher = msg.content;
          void decryptForDisplay(cipherChannelId, cipher).then((plain) => {
            if (get().ws !== ws || get().activeChannelId !== cipherChannelId) return;
            set((state) => ({
              messages: state.messages.map((m) =>
                m.message_id === targetId && m.encrypted_content === cipher && !m.deleted_at ? { ...m, content: plain } : m,
              ),
            }));
          });
        }
        // Track last message ID for resume
        if (msg.message_id && ws) {
          ws.trackLastMessageId(frame.channelId!, msg.message_id);
        }
        // Clear typing indicator for the sender
        if (frame.senderPseudonym) {
          set((state) => ({
            typingUsers: state.typingUsers.filter((u) => u.pseudonymId !== frame.senderPseudonym),
          }));
        }
      } else if (frame.type === 'message_edited') {
        get().resolveMessageOp(frame.messageId);
        const editedContent = frame.content ?? '';
        set((state) => ({
          messages: state.messages.map((m) =>
            m.message_id === frame.messageId
              ? { ...m, content: editedContent || m.content,
                encrypted_content: isE2eBody(editedContent) ? editedContent : undefined,
                edited_at: frame.editedAt ?? null }
              : m,
          ),
        }));
        // Decrypt the edited body when it's E2E ciphertext (per-message).
        if (frame.channelId && frame.messageId && isE2eBody(editedContent)) {
          const ch = frame.channelId;
          const mid = frame.messageId;
          void decryptForDisplay(ch, editedContent).then((plain) => {
            if (get().ws !== ws || get().activeChannelId !== ch) return;
            set((state) => ({
              messages: state.messages.map((m) =>
                m.message_id === mid && m.encrypted_content === editedContent && !m.deleted_at ? { ...m, content: plain } : m,
              ),
            }));
          });
        }
      } else if (frame.type === 'message_deleted') {
        get().resolveMessageOp(frame.messageId);
        set((state) => ({
          messages: state.messages.map((m) =>
            m.message_id === frame.messageId
              ? { ...m, content: '', encrypted_content: undefined, deleted_at: frame.deletedAt ?? null }
              : m,
          ),
        }));
      }
    });

    set({ ws });
    ws.connect();
    if (ws.connected) subscribeJoinedChannels();

    // Start typing cleanup interval — remove stale typing indicators every second
    typingCleanupInterval = setInterval(() => {
      const now = Date.now();
      set((state) => {
        const filtered = state.typingUsers.filter((u) => now - u.lastTypedAt < TYPING_TIMEOUT_MS);
        if (filtered.length !== state.typingUsers.length) {
          return { typingUsers: filtered };
        }
        return state;
      });
    }, 1000);
  },

  reconnectHere: () => {
    const { ws } = get();
    if (get().wsSessionState !== 'taken_over' || !ws) return;
    set({ composerError: null, messageActionError: null });
    ws.reconnectHere();
  },

  sendMessage: (content: string, pseudonymId: string, replyTo: string | null = null, attachmentIds?: string[]): string | null => {
    const { ws, activeChannelId, replyToMessage } = get();
    if (get().wsSessionState === 'taken_over') {
      set({ composerError: TAKEOVER_MESSAGE });
      return null;
    }
    if (!ws || !activeChannelId) {
      set({ composerError: 'Cannot send — not connected to the server.' });
      return null;
    }
    // Use the reply context if set and no explicit replyTo was passed
    const effectiveReplyTo = replyTo ?? replyToMessage?.message_id ?? null;
    set({ composerError: null, replyToMessage: null });

    const channelId = activeChannelId;

    // The optimistic message always shows the PLAINTEXT the user typed, even
    // on E2E channels where the wire body is ciphertext.
    const addOptimistic = (clientRequestId: string) => {
      const pending: PendingSend = { clientRequestId, channelId, content, sentAt: Date.now() };
      const optimisticMsg: Message = {
        message_id: '',
        channel_id: channelId,
        sender_pseudonym: pseudonymId,
        content,
        reply_to_message_id: effectiveReplyTo,
        created_at: new Date().toISOString(),
        pending: true,
        clientRequestId,
        ...(attachmentIds ? { attachment_ids: attachmentIds } : {}),
      };
      set((s) => {
        const next = new Map(s.pendingSends);
        next.set(clientRequestId, pending);
        return { pendingSends: next, messages: [...s.messages, optimisticMsg] };
      });
    };
    const failOptimistic = (clientRequestId: string, err: unknown) => {
      if (!get().pendingSends.has(clientRequestId)) return;
      get().resolvePendingSend(clientRequestId);
      set((s) => ({
        messages: s.messages.map((m) =>
          m.clientRequestId === clientRequestId ? { ...m, pending: false, failed: true } : m,
        ),
        composerError: err instanceof Error ? err.message : 'Failed to send message',
      }));
    };

    // Refuse to send while the encryption state is unresolved.
    //
    // The rule below — never put plaintext in an E2E channel — can only hold
    // if "not E2E" means the server said so. When the check failed, sending
    // anything is a guess, and the wrong guess is unrecoverable.
    if (isChannelE2eUnknown(channelId)) {
      set({
        composerError:
          'Could not confirm this channel is encrypted. Reload before sending.',
      });
      return null;
    }

    // Plaintext channels: unchanged synchronous path (ws.send mints the id).
    if (!isChannelE2e(channelId)) {
      if (content.startsWith(PRIVATE_MESSAGE_PREFIX)) { set({ composerError: 'Encrypted attachments require channel encryption. Enable encryption before sending.' }); return null; }
      try {
        const clientRequestId = attachmentIds ? ws.send(channelId, content, effectiveReplyTo, attachmentIds) : ws.send(channelId, content, effectiveReplyTo);
        addOptimistic(clientRequestId);
        return clientRequestId;
      } catch (err) {
        console.error('[channels] sendMessage threw:', err);
        set({ composerError: err instanceof Error ? err.message : 'Failed to send message' });
        return null;
      }
    }

    // E2E channels: show plaintext optimistically, encrypt, then put ciphertext
    // on the wire under the same request id. NEVER send plaintext to an E2E
    // channel — a failure fails the message instead.
    const clientRequestId = crypto.randomUUID();
    addOptimistic(clientRequestId);
    void encryptForWire(channelId, content)
      .then((cipher) => {
        if (get().pendingSends.has(clientRequestId)) {
          if (attachmentIds) ws.sendWithRequestId(channelId, cipher, effectiveReplyTo, clientRequestId, attachmentIds);
          else ws.sendWithRequestId(channelId, cipher, effectiveReplyTo, clientRequestId);
        }
      })
      .catch((err) => {
        console.error('[channels] E2E send failed:', err);
        failOptimistic(clientRequestId, err);
      });
    return clientRequestId;
  },

  resolvePendingSend: (clientRequestId: string): PendingSend | undefined => {
    const { pendingSends } = get();
    const pending = pendingSends.get(clientRequestId);
    if (pending) {
      set((s) => {
        const next = new Map(s.pendingSends);
        next.delete(clientRequestId);
        return { pendingSends: next };
      });
    }
    return pending;
  },

  getPendingSend: (clientRequestId: string): PendingSend | undefined => {
    return get().pendingSends.get(clientRequestId);
  },

  editMessage: (messageId: string, content: string, attachmentIds?: string[]) => {
    if (get().wsSessionState === 'taken_over') { set({ messageActionError: TAKEOVER_MESSAGE }); return; }
    const { ws, activeChannelId } = get();
    if (!ws || !activeChannelId) return;
    const channelId = activeChannelId;

    // Keep the old body so the optimistic update can be undone. An edit that
    // never left the device used to stay on screen looking saved: the socket
    // was down, `ws.editMessage` threw, the catch logged to a console nobody
    // has open, and the user watched their correction apply. It survived
    // until the next reload, at which point the original text came back and
    // the edit was simply gone.
    const previous = get().messages.find((m) => m.message_id === messageId);
    const previousContent = previous?.content;
    const previousEditedAt = previous?.edited_at;

    // Optimistically show the new plaintext locally.
    set((s) => ({
      messages: s.messages.map((m) =>
        m.message_id === messageId ? { ...m, content, edited_at: new Date().toISOString() } : m,
      ),
    }));

    const clientRequestId = crypto.randomUUID();

    // Surfaced where the message is rather than swallowed: the whole point is
    // that the user finds out now, while the text they meant to keep is still
    // in front of them. Takes the reason so the server's own words are used
    // when it is the server that refused.
    const revert = (reason: string, err?: unknown) => {
      if (!get().pendingMessageOps.has(clientRequestId)) return;
      if (err !== undefined) console.error('[channels] editMessage failed:', err);
      set((s) => {
        const pendingMessageOps = new Map(s.pendingMessageOps);
        pendingMessageOps.delete(clientRequestId);
        if (previousContent === undefined) return { pendingMessageOps };
        return {
          pendingMessageOps,
          messages: s.messages.map((m) =>
            m.message_id === messageId
              ? { ...m, content: previousContent, edited_at: previousEditedAt }
              : m,
          ),
          messageActionError: reason,
        };
      });
    };
    const OFFLINE = 'Edit not saved — you appear to be offline. Try again.';
    const failureReason = (err: unknown) => err instanceof Error && err.message !== 'WebSocket is not connected'
      ? err.message : OFFLINE;

    set((s) => {
      const pendingMessageOps = new Map(s.pendingMessageOps);
      pendingMessageOps.set(clientRequestId, { messageId, revert });
      return { pendingMessageOps };
    });

    try {
      if (isChannelE2eUnknown(channelId)) throw new Error('Channel encryption status is unavailable. Retry before editing.');
      if (!isChannelE2e(channelId) && !previous?.encrypted_content?.startsWith('e2e2:')) {
        if (content.startsWith(PRIVATE_MESSAGE_PREFIX)) throw new Error('Private attachment descriptors cannot be sent without encryption.');
        if (attachmentIds) ws.editMessage(channelId, messageId, content, clientRequestId, attachmentIds);
        else ws.editMessage(channelId, messageId, content, clientRequestId);
      } else {
        // Encrypt the edited body before it leaves the device.
        void encryptEditForWire(channelId, content, previous?.encrypted_content)
          .then((cipher) => {
            if (get().pendingMessageOps.has(clientRequestId)) {
              if (attachmentIds) ws.editMessage(channelId, messageId, cipher, clientRequestId, attachmentIds);
              else ws.editMessage(channelId, messageId, cipher, clientRequestId);
            }
          })
          .catch((err) => revert(failureReason(err), err));
      }
    } catch (err) {
      revert(failureReason(err), err);
    }
  },

  clearMessageActionError: () => set({ messageActionError: null }),

  deleteMessage: (messageId: string) => {
    if (get().wsSessionState === 'taken_over') { set({ messageActionError: TAKEOVER_MESSAGE }); return; }
    const { ws, activeChannelId } = get();
    if (!ws || !activeChannelId) return;

    // A delete that never left the device used to log to a console nobody has
    // open and stop there: the confirm dialog closed, the message stayed, and
    // nothing on screen said the request had not been made. Unlike an edit
    // there is no optimistic change to undo — the whole defect was silence.
    const clientRequestId = crypto.randomUUID();
    const fail = (reason: string, err?: unknown) => {
      if (err !== undefined) console.error('[channels] deleteMessage failed:', err);
      set((s) => {
        const pendingMessageOps = new Map(s.pendingMessageOps);
        pendingMessageOps.delete(clientRequestId);
        return { pendingMessageOps, messageActionError: reason };
      });
    };

    set((s) => {
      const pendingMessageOps = new Map(s.pendingMessageOps);
      pendingMessageOps.set(clientRequestId, { messageId, revert: fail });
      return { pendingMessageOps };
    });

    try {
      ws.deleteMessage(activeChannelId, messageId, clientRequestId);
    } catch (err) {
      fail('Message not deleted — you appear to be offline. Try again.', err);
    }
  },

  resolveMessageOp: (messageId?: string) => {
    if (!messageId) return;
    set((s) => {
      let changed = false;
      const pendingMessageOps = new Map(s.pendingMessageOps);
      for (const [id, op] of pendingMessageOps) {
        if (op.messageId === messageId) {
          pendingMessageOps.delete(id);
          changed = true;
        }
      }
      return changed ? { pendingMessageOps } : {};
    });
  },

  retryOlderMessages: async (pseudonymId: string) => {
    set({ olderError: null });
    await get().loadOlderMessages(pseudonymId);
  },

  loadOlderMessages: async (pseudonymId: string) => {
    const { activeChannelId, messages, loadingOlder, hasMoreMessages, olderError } = get();
    const generation = serverGeneration;
    const selection = selectionGeneration;
    const isCurrent = () => generation === serverGeneration && selection === selectionGeneration && get().activeChannelId === activeChannelId;
    if (!activeChannelId || messages.length === 0 || loadingOlder || !hasMoreMessages) return;
    // A previous page failed. Do not retry on every scroll event — that is
    // the loop the old `hasMoreMessages: false` existed to prevent. Retry is
    // available, but the user has to ask for it.
    if (olderError) return;

    set({ loadingOlder: true });
    try {
      // Find the oldest non-pending message for cursor
      const oldest = messages.find((m) => !m.pending && !m.failed);
      if (!oldest) { set({ loadingOlder: false }); return; }
      const older = await api.getMessages(pseudonymId, activeChannelId, oldest.message_id, PAGE_SIZE);
      // The user may have switched channels while the request was in
      // flight — merging would splice another channel's history into the
      // current view, so drop the stale response instead.
      if (!isCurrent()) return;
      const olderReversed = older.reverse();
      // Decrypt older E2E history bodies for display (per-message marker).
      if (isChannelE2e(activeChannelId) || olderReversed.some((m) => isE2eBody(m.content))) {
        await Promise.all(
          olderReversed.map(async (m) => {
            if (m.content && !m.deleted_at) {
              if (isE2eBody(m.content)) m.encrypted_content = m.content;
              m.content = await decryptForDisplay(activeChannelId, m.content);
            }
          }),
        );
        if (!isCurrent()) return;
      }
      set((state) => ({
        messages: [...olderReversed, ...state.messages],
        hasMoreMessages: older.length >= PAGE_SIZE,
        olderError: null,
      }));
    } catch (err) {
      console.warn('[channels] loadOlderMessages failed:', err);
      // Record the failure instead of declaring the history finished.
      //
      // Setting `hasMoreMessages: false` here did stop the scroll handler
      // retrying in a loop, and it also told the user they had reached the
      // beginning of the channel. One dropped request — a flaky network, a
      // token refresh, a server restart — permanently ended scrollback for
      // that channel, and looked identical to a short history. There was no
      // way to tell the difference and no way to retry.
      //
      // `olderError` suppresses the automatic retry the same way, because
      // the scroll handler checks it; the difference is that the UI can now
      // say what happened and offer the retry explicitly.
      if (isCurrent()) {
        set({ olderError: 'Could not load earlier messages.' });
      }
    } finally {
      if (generation === serverGeneration && selection === selectionGeneration) set({ loadingOlder: false });
    }
  },

  createChannel: async (pseudonymId, name, channelType, topic, federated) => {
    await api.createChannel(pseudonymId, name, channelType, topic, federated);
    // Channel list will be updated via WS channel_created event
  },

  joinChannel: async (pseudonymId, channelId) => {
    const generation = serverGeneration;
    const intent = ++membershipGeneration;
    membershipIntents.set(channelId, intent);
    desiredMembership.set(channelId, true);
    serverRemovedMembership.delete(channelId);
    return queueMembership(channelId, generation, async () => {
    if (membershipIntents.get(channelId) !== intent) return;
    await api.joinChannel(pseudonymId, channelId);
    if (generation !== serverGeneration) return;
    if (membershipIntents.get(channelId) !== intent) {
      // A removal may arrive while this request is already committing. Keep the
      // current leave intent authoritative before any later explicit join runs.
      if (serverRemovedMembership.has(channelId) && desiredMembership.get(channelId) === false) await api.leaveChannel(pseudonymId, channelId);
      return;
    }
    membershipGeneration++;
    set((s) => {
      const joined = new Set(s.joinedChannelIds);
      joined.add(channelId);
      return { joinedChannelIds: joined };
    });
    const { ws } = get();
    if (ws?.connected) ws.subscribe(channelId);
    });
  },

  leaveChannel: async (pseudonymId, channelId) => {
    const generation = serverGeneration;
    const intent = ++membershipGeneration;
    membershipIntents.set(channelId, intent);
    desiredMembership.set(channelId, false);
    serverRemovedMembership.delete(channelId);
    if (get().activeChannelId === channelId) selectionGeneration++;
    return queueMembership(channelId, generation, async () => {
    await api.leaveChannel(pseudonymId, channelId);
    if (generation !== serverGeneration || membershipIntents.get(channelId) !== intent) return;
    membershipGeneration++;

    set((s) => {
      const joined = new Set(s.joinedChannelIds);
      joined.delete(channelId);
      const typingSentAtByChannel = { ...s.typingSentAtByChannel };
      delete typingSentAtByChannel[channelId];
      return { joinedChannelIds: joined, typingSentAtByChannel };
    });

    // If the user is in a voice call on this channel, leave it too.
    const voiceStore = useVoiceStore.getState();
    if (voiceStore.connectedChannelId === channelId) {
      try {
        await voiceStore.leaveCall(pseudonymId);
      } catch { /* best effort */ }
      voiceStore.forceReset();
    }
    if (generation !== serverGeneration || membershipIntents.get(channelId) !== intent) return;
    voiceStore.clearChannelCallState(channelId);

    const { activeChannelId, ws } = get();
    if (ws) ws.unsubscribe(channelId);
    if (activeChannelId === channelId) {
      set({ activeChannelId: null, messages: [], typingUsers: [], historyLoading: false });
    }
    });
  },

  clearComposerError: () => {
    set({ composerError: null });
  },

  disconnectWs: () => {
    invalidateChannelRequests();
    const { ws } = get();
    if (ws) {
      ws.disconnect();
      set({ ws: null, wsConnected: false });
    }
    if (typingCleanupInterval) {
      clearInterval(typingCleanupInterval);
      typingCleanupInterval = null;
    }
    // Drop E2E identity + channel flags so nothing bleeds across sessions.
    setE2eIdentity(null);
    resetE2eChannels();
    clearE2eManagers();
  },

  updateWsSessionToken: (token: string | null) => {
    const { ws } = get();
    if (!ws) return;
    if (ws.connected) {
      set({ wsAuthRefreshing: true });
      ws.reconnectForAuthRefresh(token);
      return;
    }
    ws.setSessionToken(token);
  },

  resetServerState: () => {
    invalidateChannelRequests();
    const { ws } = get();
    if (ws) {
      ws.disconnect();
    }
    if (typingCleanupInterval) {
      clearInterval(typingCleanupInterval);
      typingCleanupInterval = null;
    }
    set({
      channels: [],
      activeChannelId: null,
      joinedChannelIds: new Set<string>(),
      messages: [],
      wsConnected: false,
      wsSessionState: 'disconnected',
      wsAuthRefreshing: false,
      loading: false,
      error: null,
      composerError: null,
      historyLoading: false,
      historyError: null,
      loadingOlder: false,
      hasMoreMessages: true,
      ws: null,
      pendingSends: new Map<string, PendingSend>(),
      pendingMessageOps: new Map(),
      messageActionError: null,
      typingUsers: [],
      unreadCounts: {},
      lastReadMessageIds: {},
      typingSentAtByChannel: {},
    });
  },

  sendTyping: () => {
    const { ws, activeChannelId, typingSentAtByChannel } = get();
    if (!ws || !activeChannelId) return;
    const now = Date.now();
    const lastTypingSentAt = typingSentAtByChannel[activeChannelId] ?? 0;
    if (now - lastTypingSentAt < TYPING_DEBOUNCE_MS) return;
    set((state) => ({
      typingSentAtByChannel: {
        ...state.typingSentAtByChannel,
        [activeChannelId]: now,
      },
    }));
    ws.sendTyping(activeChannelId);
  },

  markChannelRead: (channelId: string, lastMessageId?: string) => {
    const { messages } = get();
    const resolvedLastMessageId = lastMessageId
      ?? [...messages].reverse().find((msg) => msg.channel_id === channelId)?.message_id;
    set((state) => ({
      unreadCounts: { ...state.unreadCounts, [channelId]: 0 },
      lastReadMessageIds: resolvedLastMessageId
        ? { ...state.lastReadMessageIds, [channelId]: resolvedLastMessageId }
        : state.lastReadMessageIds,
    }));
  },

  retryMessage: (clientRequestId: string, pseudonymId: string) => {
    const { messages, ws, activeChannelId } = get();
    const failedMsg = messages.find((m) => m.clientRequestId === clientRequestId && m.failed);
    if (!failedMsg || !ws || !activeChannelId) return;

    // Remove the failed message and re-send
    set((state) => ({
      messages: state.messages.filter((m) => m.clientRequestId !== clientRequestId),
      composerError: null,
      wsAuthRefreshing: false,
    }));
    get().sendMessage(failedMsg.content, pseudonymId, failedMsg.reply_to_message_id, failedMsg.attachment_ids);
  },

  dismissFailedMessage: (clientRequestId: string) => {
    const message = get().messages.find(m => m.clientRequestId === clientRequestId);
    if (message?.attachment_ids?.length) {
      void Promise.all(message.attachment_ids.map(id => abortStagedUpload(message.sender_pseudonym, message.channel_id, id)))
        .then(() => set(state => ({ messages: state.messages.filter(m => m.clientRequestId !== clientRequestId) })))
        .catch(error => set({ composerError: error instanceof Error ? error.message : 'The staged attachment could not be removed. Retry dismissal.' }));
      return;
    }
    set((state) => ({
      messages: state.messages.filter((m) => m.clientRequestId !== clientRequestId),
    }));
  },

  setReplyTo: (message: Message | null) => {
    set({ replyToMessage: message });
  },
}));
