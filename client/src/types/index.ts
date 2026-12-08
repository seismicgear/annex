/** Participant types matching server-side enum. */
export type ParticipantType = 'HUMAN' | 'AI_AGENT' | 'COLLECTIVE' | 'BRIDGE' | 'SERVICE';

/** VRP alignment status from handshake. */
export type AlignmentStatus = 'Aligned' | 'Partial' | 'Conflict';

/** VRP transfer scope from negotiation. */
export type TransferScope = 'NoTransfer' | 'ReflectionSummariesOnly' | 'FullKnowledgeBundle';

/** Channel types matching server enum (PascalCase from Rust serde). */
export type ChannelType = 'Text' | 'Voice' | 'Hybrid' | 'Agent' | 'Broadcast';

/** Federation scope for channels (PascalCase from Rust serde). */
export type FederationScope = 'Local' | 'Federated';

/** Stored identity keys in IndexedDB. */
export interface StoredIdentity {
  /** Unique key for IndexedDB storage. */
  id: string;
  /** Secret key (BN254 scalar as hex string). */
  sk: string;
  /** Role code (1=Human, 2=AI_Agent, etc.). */
  roleCode: number;
  /** Node ID for identity commitment. */
  nodeId: number;
  /** Computed identity commitment hex. */
  commitmentHex: string;
  /** Pseudonym ID received after membership verification. */
  pseudonymId: string | null;
  /** HMAC-signed session token for authenticated API calls. */
  sessionToken: string | null;
  /** The server slug this identity is registered on. */
  serverSlug: string;
  /** Merkle leaf index assigned during registration. */
  leafIndex: number | null;
  /**
   * Cached `x-annex-zk-proof` payload (JSON of the server's ZkProofPayload:
   * proof + root_hex + commitment_hex + protocolVersion + publicSignals).
   * Persisted so that on a cold start / identity switch we can re-attach it to
   * protected requests without re-running the (30–60s) proof. Not secret — a
   * ZK membership proof is publicly verifiable and reveals nothing about `sk`,
   * which is itself already stored here.
   */
  zkProofPayload?: string | null;
  /** Timestamp of creation. */
  createdAt: string;
  /** Timestamp of last use (selected, registered, or imported). */
  lastUsedAt?: string;
}

/** Registration response from POST /api/registry/register. */
export interface RegistrationResponse {
  identityId: number;
  leafIndex: number;
  rootHex: string;
  pathElements: string[];
  pathIndexBits: number[];
}

/** Membership verification response from POST /api/zk/verify-membership. */
export interface VerifyMembershipResponse {
  ok: boolean;
  pseudonymId: string;
  sessionToken: string;
  assertionRef: string;
}

/** Capability flags from server. */
export interface Capabilities {
  can_voice: boolean;
  can_moderate: boolean;
  can_invite: boolean;
  can_federate: boolean;
  can_bridge: boolean;
}

/** Identity info from GET /api/identity/:pseudonymId. */
export interface IdentityInfo {
  pseudonymId: string;
  participantType: ParticipantType;
  active: boolean;
  /** Absent on older servers; only an affirmative server response is a founder label. */
  isFounder?: boolean;
  capabilities: Capabilities;
}

/** Channel metadata from API. */
export interface Channel {
  channel_id: string;
  name: string;
  channel_type: ChannelType;
  topic: string | null;
  federation_scope: FederationScope;
  /** Whether the current user is a member of this channel (from API or local cache). */
  is_member?: boolean;
}

/** Message from API or WebSocket. */
export interface Message {
  /** Staged attachment ownership follows failed optimistic messages for retry. */
  attachment_ids?: string[];
  /** Original authenticated wire body retained locally for late key admission. Never sent as display text. */
  encrypted_content?: string;
  message_id: string;
  channel_id: string;
  sender_pseudonym: string;
  content: string;
  reply_to_message_id: string | null;
  created_at: string;
  edited_at?: string | null;
  deleted_at?: string | null;
  /** Client-only: message is optimistically displayed but not yet confirmed by the server. */
  pending?: boolean;
  /** Client-only: server rejected this message (shown with retry affordance). */
  failed?: boolean;
  /** Client-only: the client request ID for correlating with server response. */
  clientRequestId?: string;
}

/** A historical edit of a message. */
export interface MessageEdit {
  id: number;
  message_id: string;
  old_content: string;
  edited_at: string;
}

export interface VoiceMediaState {
  microphone: boolean;
  camera: boolean;
  screenShare: boolean;
}

export interface VoiceMediaStateEvent {
  channelId: string;
  peerId: string;
  generation: number;
  revision: number;
  present: boolean;
  state: VoiceMediaState | null;
}

/** WebSocket frame for sending messages. */
export interface WsSendFrame {
  deviceCertificate?: import('@/lib/device-certificate').DeviceCertificate;
  nativeMediaOffer?: import('@/lib/native-voice-authority').NativeMediaOffer;
  attachmentIds?: string[];
  type: 'message' | 'edit_message' | 'delete_message' | 'typing' | 'resume'
    | 'webrtc_offer' | 'webrtc_answer' | 'webrtc_connect' | 'webrtc_native_prepare' | 'webrtc_ice_candidate' | 'webrtc_media_state';
  channelId: string;
  generation?: number;
  state?: VoiceMediaState;
  content?: string;
  replyTo?: string | null;
  messageId?: string;
  /** Client-generated request ID for correlating server ack/error frames. */
  clientRequestId?: string;
  /** Last received message ID for resume protocol. */
  lastMessageId?: string;
  // WebRTC signaling fields
  sdp?: string;
  /**
   * The join grant from `POST /api/channels/:id/voice/join`, sent with an
   * offer. Required by the server to ENTER a call — without it the offer frame
   * bypassed every check that endpoint performs. `null` for a renegotiation
   * offer from a peer already in the room, which the server permits.
   */
  voiceToken?: string | null;
  candidate?: string;
  sdpMid?: string | null;
  sdpMLineIndex?: number | null;
  usernameFragment?: string | null;
}

/** WebSocket frame received from server. */
export interface WsReceiveFrame {
  context?: import('@/lib/native-voice-authority').NativeVoiceContext;
  nativeMediaAnswer?: import('@/lib/native-voice-authority').NativeMediaAnswer;
  type: 'message' | 'message_edited' | 'message_deleted' | 'rtx_bundle' | 'transcription' | 'error'
    | 'channel_created' | 'channel_updated' | 'channel_deleted' | 'channel_e2e_changed' | 'channel_key_state_changed' | 'typing' | 'resumed'
    | 'webrtc_answer' | 'webrtc_offer' | 'webrtc_native_context' | 'webrtc_ice_candidate' | 'webrtc_media_state' | 'internal_error' | 'federation_history_pruned' | 'attachment_transfer_changed' | 'channel_membership_changed' | 'identity_capabilities_changed';
  peerId?: string;
  generation?: number;
  present?: boolean;
  state?: VoiceMediaState | null;
  canVoice?: boolean;
  member?: boolean;
  attachmentId?: string;
  status?: 'pending' | 'ready' | 'failed' | 'removed';
  transferredBytes?: number;
  totalBytes?: number;
  originatingServer?: string;
  throughSeq?: number;
  // Message fields (camelCase from WsMessagePayload)
  channelId?: string;
  messageId?: string;
  senderPseudonym?: string;
  content?: string;
  replyToMessageId?: string | null;
  createdAt?: string;
  editedAt?: string | null;
  deletedAt?: string | null;
  // Channel event fields
  channel?: Channel;
  /** Whether E2E is now enabled (channel_e2e_changed). */
  e2eEnabled?: boolean;
  revision?: number;
  currentEpoch?: number;
  requiredEpoch?: number;
  keyId?: string | null;
  // Typing indicator fields
  pseudonymId?: string;
  // Resume fields
  missedCount?: number;
  /**
   * The server could not resolve the `lastMessageId` this client resumed
   * from, so `missedCount` means nothing and the replay was empty. Set when
   * retention has deleted the message the cursor names — routine on any
   * channel with a retention window — or when the id belongs to a different
   * channel. A client that treats this as "you missed nothing" keeps a
   * timeline with an unknown-sized hole in it.
   */
  cursorLost?: boolean;
  // Transcription fields
  speakerPseudonym?: string;
  text?: string;
  // Error fields
  error?: string;
  message?: string;
  /** Echoed client request ID from the originating send frame. */
  clientRequestId?: string;
  /** Client-side preview of malformed raw payloads for diagnostics. */
  rawPayloadPreview?: string;
  // WebRTC signaling fields
  sdp?: string;
  /**
   * The join grant from `POST /api/channels/:id/voice/join`, sent with an
   * offer. Required by the server to ENTER a call — without it the offer frame
   * bypassed every check that endpoint performs. `null` for a renegotiation
   * offer from a peer already in the room, which the server permits.
   */
  voiceToken?: string | null;
  candidate?: string;
  sdpMid?: string | null;
  sdpMLineIndex?: number | null;
  usernameFragment?: string | null;
}

/** Agent info from GET /api/public/agents or /api/agents/:id. */
export interface AgentInfo {
  pseudonym_id: string;
  alignment_status: AlignmentStatus;
  transfer_scope: TransferScope;
  reputation_score: number;
  capabilities: string[];
  active: boolean;
}

/** Federation peer info from GET /api/public/federation/peers. */
export interface FederationPeer {
  /**
   * Id of the federation agreement, and the only stable key for a row here.
   *
   * This field was `instance_id`, which `GET /api/public/federation/peers`
   * has never sent — so `FederationPanel` keyed every row on `undefined`.
   * There is no unique constraint on (server, remote instance), so `base_url`
   * is not a safe substitute; the agreement id is what identifies the row,
   * and it is also what `DELETE /api/admin/federation/{id}` takes.
   */
  agreement_id: number;
  base_url: string;
  label: string;
  alignment_status: AlignmentStatus;
  transfer_scope: TransferScope;
  /** Always true on this endpoint — it returns only active agreements. */
  active: boolean;
}

/** Server summary from GET /api/public/server/summary. */
export interface ServerSummary {
  slug: string;
  label: string;
  members_by_type: Record<string, number>;
  total_active_members: number;
  channel_count: number;
  federation_peer_count: number;
  active_agent_count: number;
  /** Server access mode: "public", "invite_only", or "password". */
  access_mode?: AccessMode;
}

/** Graph node for presence. */
export interface GraphNode {
  pseudonym_id: string;
  node_type: ParticipantType;
  active: boolean;
  last_seen_at: string | null;
}

/** Public event from event log. */
export interface PublicEvent {
  id: number;
  server_id: number;
  domain: string;
  event_type: string;
  entity_type: string;
  entity_id: string;
  seq: number;
  payload_json: string;
  occurred_at: string;
  prev_hash: string;
  event_hash: string;
  event_signature: string;
}

/** Rate limiting configuration (matches server RateLimitConfig). */
export interface RateLimitConfig {
  registration_limit: number;
  verification_limit: number;
  default_limit: number;
}

/** Server access mode. */
export type AccessMode = 'public' | 'invite_only' | 'password';

/** Server policy (matches server ServerPolicy). */
export interface ServerPolicy {
  agent_min_alignment_score: number;
  agent_required_capabilities: string[];
  federation_enabled: boolean;
  allow_reflection_summaries: boolean;
  allow_full_knowledge: boolean;
  knowledge_domains_allowed?: string[] | null;
  rtx_retention_seconds?: number | null;
  max_exchange_size?: number;
  default_retention_days: number;
  voice_enabled: boolean;
  max_members: number;
  rate_limit: RateLimitConfig;
  principles: string[];
  prohibited_actions: string[];
  access_mode: AccessMode;
  access_password: string;
  images_enabled: boolean;
  videos_enabled: boolean;
  files_enabled: boolean;
  max_image_size_mb: number;
  max_video_size_mb: number;
  max_file_size_mb: number;
  usernames_enabled: boolean;
}

// ── Multi-Server Hub ──

/** A saved server connection in the user's local node hub. */
export interface SavedServer {
  /** Unique local ID. */
  id: string;
  /** Server's public base URL (e.g. "https://annex.example.com"). */
  baseUrl: string;
  /** Server slug identifier. */
  slug: string;
  /** Human-readable server label. */
  label: string;
  /** The StoredIdentity.id registered on this server. */
  identityId: string;
  /** The Persona.id mapped to this server (if set). */
  personaId: string | null;
  /** Accent color for this server context (hex). */
  accentColor: string;
  /** VRP topic binding for this server. */
  vrpTopic: string;
  /** Last successful connection timestamp. */
  lastConnectedAt: string;
  /** Cached server summary for instant display. */
  cachedSummary: ServerSummary | null;
}

// ── Device Linking ──

/** Payload encoded in QR code for device-to-device identity transfer. */
export interface DeviceLinkPayload {
  /** Current transfer requires a full-entropy pairing secret. */
  v: 2;
  /** Encrypted identity bundle (base64). */
  data: string;
  /** Initialization vector for AES-GCM (base64). */
  iv: string;
  /** HKDF salt for the independent 256-bit pairing secret (base64). */
  salt: string;
}

// ── Invite Routing ──

/** State carried by an invite link for instant channel routing. */
export interface InvitePayload {
  /** Target server's public HTTPS URL. */
  server: string;
  /** Invite code for server access. */
  code: string;
}

/**
 * Legacy invite payload for backwards compatibility with old-style
 * channel-based invite links (/invite/<channelId>?slug=...).
 */
export interface LegacyInvitePayload {
  /** Target server host (e.g. "annex.example.com"). */
  server: string;
  /** Channel ID to join after identity is ready. */
  channelId: string;
  /** Server slug for registration. */
  serverSlug: string;
  /** Optional human-readable server label. */
  label?: string;
}

// ── Persona Management ──

/** A user-defined persona that maps to a server-scoped pseudonym. */
export interface Persona {
  /** Unique local ID. */
  id: string;
  /** User-chosen display name (e.g. "seismicgear", "Jane Doe"). */
  displayName: string;
  /** Optional avatar data URL. */
  avatarUrl: string | null;
  /** The identity ID this persona is bound to. */
  identityId: string;
  /** Server slug scope. */
  serverSlug: string;
  /** Optional bio / status text. */
  bio: string;
  /** Color accent for this persona (hex). */
  accentColor: string;
  /** Timestamp of creation. */
  createdAt: string;
}

// ── Link Preview ──

/** Extracted OpenGraph / meta data from a URL. */
export interface LinkPreviewData {
  /** The original URL. */
  url: string;
  /** Page title from og:title or <title>. */
  title: string | null;
  /** Description from og:description or meta description. */
  description: string | null;
  /** Image URL from og:image. */
  imageUrl: string | null;
  /** Site name from og:site_name. */
  siteName: string | null;
  /** Whether the fetch is still loading. */
  loading: boolean;
  /** Error message if fetch failed. */
  error: string | null;
}

// ── Social Recovery ──

/** A shard of a Shamir-split secret key, held by a trusted peer. */
export interface RecoveryShard {
  /** Shard index (1-based). */
  index: number;
  /** The shard data (hex-encoded). */
  data: string;
  /** Pseudonym ID of the peer holding this shard. */
  holderPseudonymId: string;
  /** User-friendly label for the holder. */
  holderLabel: string;
}

/** Configuration for a social recovery setup. */
export interface RecoveryConfig {
  /** Identity ID this recovery config protects. */
  identityId: string;
  /** Total number of shards distributed. */
  totalShards: number;
  /** Minimum shards needed to reconstruct. */
  threshold: number;
  /** Metadata about each shard holder. */
  shards: RecoveryShard[];
  /** When the recovery was set up. */
  createdAt: string;
}
