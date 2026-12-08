// Real role-2 participant for profile-sharing acceptance. Communicates only
// through its parent's private pipes. Never writes credentials or keys to disk.
import { createInterface } from 'node:readline';
import { authenticate, handshake, register, request, encryptBackup, closeIdentity } from './protocol.mjs';
import { createRtxAuthor } from '../rtx-author.mjs';

let identity, policy, serverSlug, author;
function retire() { author?.close(); if (identity) closeIdentity(identity); }
async function update(marker) {
  const payload = handshake(policy);
  payload.capability_contract = {
    ...payload.capability_contract, version: 2,
    offered_capabilities: [...new Set([...policy.agent_required_capabilities, marker])],
    knowledge_domains_allowed: policy.knowledge_domains_allowed ?? null,
    retention_policy: policy.rtx_retention_seconds == null ? { kind: 'unlimited' } : { kind: 'max_age', seconds: policy.rtx_retention_seconds },
    max_exchange_size: policy.max_exchange_size ?? 1_048_576,
  };
  author ??= await createRtxAuthor(identity);
  await author.register(payload);
  // A real membership verification refreshes the graph node from the actual
  // registered capability contract. There is no metadata editor or DB injection.
  await authenticate(identity);
  await author.resume();
  const snapshot = await request(identity.url, '/api/graph/metadata-grants', { token: identity.token });
  if (snapshot.owner_pseudonym !== identity.pseudonym || typeof snapshot.metadata_json !== 'string') throw new Error('Metadata not populated');
  const metadata = JSON.parse(snapshot.metadata_json);
  if (!metadata.capability_contract?.offered_capabilities?.includes(marker)) throw new Error('Actual metadata update not observed');
  return { pseudonym: identity.pseudonym, metadata };
}

process.on('SIGTERM', () => { retire(); process.exit(0); });
process.on('SIGINT', () => { retire(); process.exit(0); });
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of lines) {
  let command;
  try {
    if (Buffer.byteLength(line, 'utf8') > 262_144) throw new Error('Private operation bound');
    command = JSON.parse(line);
    if (command.command === 'close') { retire(); process.exit(0); }
    if (command.command === 'create') {
      if (identity) throw new Error('Already created');
      policy = command.policy; serverSlug = command.serverSlug;
      if (!serverSlug || !command.url || !command.marker || typeof command.recoveryKeyFile !== 'string') throw new Error('Missing protected recovery destination');
      const origin = new URL(command.url);
      if (origin.protocol !== 'https:' || origin.username || origin.password || origin.search || origin.hash
        || (origin.pathname !== '/' && origin.pathname !== '')) throw new Error('Independent HTTPS origin required');
      identity = await register(command.url, 2, `annex:server:${serverSlug}:v2`);
      const actual = await update(command.marker);
      const recovery = await encryptBackup(identity, { recoveryKeyFile: command.recoveryKeyFile, serverSlug });
      // The separate recovery key stays in owner-protected filesystem custody.
      // Only the authenticated encrypted archive crosses this private pipe.
      process.stdout.write(JSON.stringify({ ok: true, ...actual, backup: recovery.archive,
        archiveId: recovery.archiveId, records: recovery.records }) + '\n');
    } else if (command.command === 'update' && identity && command.marker) {
      process.stdout.write(JSON.stringify({ ok: true, ...await update(command.marker) }) + '\n');
    } else throw new Error('Unknown command');
  } catch {
    // Protocol error bodies can include application state; keep this pipe's
    // failure result bounded and never echo private input or a proof.
    process.stdout.write(JSON.stringify({ ok: false, error: `Genuine agent ${command?.command === 'update' ? 'update' : 'registration'} failed` }) + '\n');
  }
}
retire();
process.exit(0);
