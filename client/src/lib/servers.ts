/**
 * Server hub persistence — IndexedDB storage for saved server connections.
 *
 * Each entry represents an established Merkle tree insertion on a remote
 * server. The visual "server list" is a rendering of this local database.
 */

import { openDB, type IDBPDatabase } from 'idb';
import type { SavedServer, ServerSummary } from '@/types';
import { validateSavedHostOwnerLink } from './saved-host-owner';

const DB_NAME = 'annex-servers';
const DB_VERSION = 1;
const SERVER_STORE = 'servers';

let dbPromise: Promise<IDBPDatabase> | null = null;

/** Reset the cached DB connection handle (used after clearAllDatabases). */
export async function resetDbHandle(): Promise<void> {
  const pending = dbPromise;
  dbPromise = null;
  if (pending) (await pending.catch(() => null))?.close();
}

function getDb(): Promise<IDBPDatabase> {
  if (!dbPromise) {
    const opening = openDB(DB_NAME, DB_VERSION, {
      upgrade(db) {
        if (!db.objectStoreNames.contains(SERVER_STORE)) {
          const store = db.createObjectStore(SERVER_STORE, { keyPath: 'id' });
          store.createIndex('identityId', 'identityId', { unique: false });
          store.createIndex('slug', 'slug', { unique: false });
        }
      },
      blocking(_current, _next, event) {
        (event.target as IDBDatabase).close();
        if (dbPromise === opening) dbPromise = null;
      },
      terminated() { if (dbPromise === opening) dbPromise = null; },
    });
    dbPromise = opening;
    void opening.catch(() => { if (dbPromise === opening) dbPromise = null; });
  }
  return dbPromise;
}

import { randomAccentColor } from '@/lib/accent-colors';

export { randomAccentColor };

/** Save or update a server entry. */
export async function saveServer(server: SavedServer): Promise<void> {
  const db = await getDb();
  const tx = db.transaction(SERVER_STORE, 'readwrite');
  const previous = await tx.store.get(server.id) as SavedServer | undefined;
  if (previous && previous.baseUrl !== server.baseUrl) {
    tx.abort();
    throw new Error('The saved owner link changed while this update was pending');
  }
  await tx.store.put(server);
  await tx.done;
}

/** Get a saved server by ID. */
export async function getServer(id: string): Promise<SavedServer | undefined> {
  const db = await getDb();
  return db.get(SERVER_STORE, id);
}

/** List all saved servers, sorted by most recently connected. */
export async function listServers(): Promise<SavedServer[]> {
  const db = await getDb();
  const all = await db.getAll(SERVER_STORE);
  return all.sort(
    (a, b) => new Date(b.lastConnectedAt).getTime() - new Date(a.lastConnectedAt).getTime(),
  );
}

/** Find saved server by identity ID. */
export async function getServerByIdentityId(identityId: string): Promise<SavedServer | undefined> {
  const db = await getDb();
  const matches = await db.getAllFromIndex(SERVER_STORE, 'identityId', identityId);
  return matches[0];
}

/** Find saved server by slug. */
export async function getServerBySlug(slug: string): Promise<SavedServer | undefined> {
  const db = await getDb();
  const matches = await db.getAllFromIndex(SERVER_STORE, 'slug', slug);
  return matches[0];
}

/** Remove a saved server. */
export async function removeServer(id: string): Promise<void> {
  const db = await getDb();
  await db.delete(SERVER_STORE, id);
}

/** Update cached summary for a saved server. */
export async function updateCachedSummary(
  id: string,
  summary: ServerSummary,
  expectedBaseUrl?: string,
): Promise<void> {
  const db = await getDb();
  const tx = db.transaction(SERVER_STORE, 'readwrite');
  const server = await tx.store.get(id) as SavedServer | undefined;
  if (server && (expectedBaseUrl === undefined || server.baseUrl === expectedBaseUrl)) {
    await tx.store.put({ ...server, cachedSummary: summary });
  }
  await tx.done;
}

/** Preserve the existing identity and persona while explicitly adopting an approved owner link. */
export async function replaceOwnerLink(
  id: string,
  previousUrl: string,
  nextUrl: string,
  signal?: AbortSignal,
): Promise<SavedServer> {
  const owner = validateSavedHostOwnerLink(previousUrl, nextUrl);
  signal?.throwIfAborted();
  const db = await getDb();
  signal?.throwIfAborted();
  const tx = db.transaction(SERVER_STORE, 'readwrite');
  const done = tx.done;
  // Abort may arrive while an IndexedDB request is pending. Keep its rejection
  // observed while the actual request unwinds, then propagate the operation error.
  void done.catch(() => {});
  const abort = () => { try { tx.abort(); } catch { /* Already completed. */ } };
  signal?.addEventListener('abort', abort, { once: true });
  try {
    signal?.throwIfAborted();
    const previous = await tx.store.get(id) as SavedServer | undefined;
    signal?.throwIfAborted();
    if (!previous || previous.baseUrl !== previousUrl && previous.baseUrl !== owner.url) {
      throw new Error('This server connection changed before the owner link could be saved');
    }
    validateSavedHostOwnerLink(previous.baseUrl, owner.url);
    const next = { ...previous, baseUrl: owner.url };
    await tx.store.put(next);
    signal?.throwIfAborted();
    await done;
    signal?.throwIfAborted();
    return next;
  } catch (error) {
    abort();
    await done.catch(() => {});
    throw error;
  } finally {
    signal?.removeEventListener('abort', abort);
  }
}

/** A completed connection may update only its still-current saved address. */
export async function recordConnection(id: string, expectedBaseUrl: string, connectedAt: string): Promise<void> {
  const db = await getDb();
  const tx = db.transaction(SERVER_STORE, 'readwrite');
  const server = await tx.store.get(id) as SavedServer | undefined;
  if (!server || server.baseUrl !== expectedBaseUrl) {
    tx.abort();
    throw new Error('The server owner link changed before connection completed');
  }
  await tx.store.put({ ...server, lastConnectedAt: connectedAt });
  await tx.done;
}

/** Create a new SavedServer entry for an identity that just registered. */
export function createServerEntry(
  baseUrl: string,
  slug: string,
  label: string,
  identityId: string,
  accentColor?: string,
): SavedServer {
  return {
    id: crypto.randomUUID(),
    baseUrl,
    slug,
    label,
    identityId,
    personaId: null,
    accentColor: accentColor ?? randomAccentColor(),
    vrpTopic: `annex:server:${slug}:v1`,
    lastConnectedAt: new Date().toISOString(),
    cachedSummary: null,
  };
}
