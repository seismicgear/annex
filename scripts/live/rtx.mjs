// Actual local and cross-server RTX acceptance. Imported by federation.mjs;
// this file does not start servers, seed databases, or substitute responses.
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import WebSocket from 'ws';
import { register, request, handshake, socket, until, closeIdentity } from './protocol.mjs';
import { createRtxAuthor, authorSigningBytes, verifyAuthorBundle, verifyFederationStatement } from '../rtx-author.mjs';

const sha256 = value => createHash('sha256').update(value).digest();
/** Exact current dual author statement, including the issued enrollment. */
export function authorSigningPayload(bundle) {
  return authorSigningBytes(bundle).toString('utf8');
}
const encodedField = value => `${Buffer.byteLength(value,'utf8')}:${value}\n`;
const encodedU64 = value => { const bytes=Buffer.alloc(8); bytes.writeBigUInt64LE(BigInt(value)); return bytes; };
function absorb(hash,value) { const bytes=Buffer.from(value); hash.update(encodedU64(bytes.length)); hash.update(bytes); }
function scopeInvariant(bundle) {
  const first=createHash('sha256');
  for(const value of ['annex/rtx/scope-invariant/v1',bundle.bundle_id,bundle.source_pseudonym,bundle.source_server,
    bundle.summary,String(bundle.created_at),bundle.signature,bundle.vrp_handshake_ref]) absorb(first,value);
  const second=createHash('sha256').update('annex/rtx/scope-invariant/v2\n').update(first.digest('hex'));
  for(const values of [bundle.domain_tags,bundle.caveats]) { second.update(encodedU64(values.length)); for(const value of values) absorb(second,value); }
  return second.digest('hex');
}
function contentHash(bundle) {
  const hash=createHash('sha256');
  for(const value of [bundle.bundle_id,bundle.source_pseudonym,bundle.source_server,bundle.summary,bundle.reasoning_chain??'']) absorb(hash,value);
  for(const values of [bundle.domain_tags,bundle.caveats]) { hash.update(encodedU64(values.length)); for(const value of values) absorb(hash,value); }
  for(const value of [String(bundle.created_at),bundle.signature,bundle.vrp_handshake_ref]) absorb(hash,value);
  return hash.digest('hex');
}
function contractField(value) {
  assert(value && Number.isSafeInteger(value.max_exchange_size));
  return encodedField(JSON.stringify({knowledge_domains_allowed:value.knowledge_domains_allowed,
    retention_seconds:value.retention_seconds,max_exchange_size:value.max_exchange_size}));
}
/** Verify the actual two-peer native origin and relay tokens under the source's owner pin. */
export async function verifyRtxProvenance(frame,sourceFounder,receiverUrl,original) {
  const provenance=frame.provenance, bundle=frame.bundle, origin=provenance.origin;
  assert.equal(provenance.origin_server,sourceFounder.url); assert.equal(provenance.bundle_id,bundle.bundle_id);
  assert.equal(origin.version,3); assert(Number.isSafeInteger(origin.max_hops)&&origin.max_hops>=1&&origin.max_hops<=3);
  assert.equal(provenance.hops.length,1); assert.equal(provenance.hops[0].server,sourceFounder.url);
  assert.equal(origin.reasoning_commitment,JSON.parse(bundle.signature).reasoning_commitment);
  const payload='annex/rtx/origin-attestation/v3\n'+encodedField(bundle.bundle_id)+encodedField(sourceFounder.url)
    +encodedField(bundle.source_pseudonym)+`${bundle.created_at}\n`+encodedField(bundle.vrp_handshake_ref)
    +encodedField(scopeInvariant(bundle))+encodedField(origin.reasoning_commitment)+`${origin.max_hops}\n`+contractField(origin.contract);
  assert(await verifyFederationStatement(sourceFounder,'annex-federation',sha256(payload),origin.signature),
    'Current independently rooted origin authority must authenticate its exact RTX statement');
  const hop=provenance.hops[0];
  const hopPayload='annex/rtx/hop/v2\n'+encodedField(bundle.bundle_id)+encodedField(sourceFounder.url)+encodedField(origin.signature)
    +'0\n'+encodedField(hop.server)+encodedField(receiverUrl)+encodedField(hop.content_hash)+encodedField('')+contractField(hop.contract);
  assert(await verifyFederationStatement(sourceFounder,'annex-federation',sha256(hopPayload),hop.signature),
    'Current independently rooted relay authority must authenticate its exact recipient');
  assert([contentHash(original),contentHash({...original,reasoning_chain:null})].includes(hop.content_hash));
}
function normalizedStoredBundle(row) {
  return {
    bundle_id: row.bundle_id, source_pseudonym: row.source_pseudonym, source_server: row.source_server,
    domain_tags: row.domain_tags ?? JSON.parse(row.domain_tags_json), summary: row.summary,
    reasoning_chain: row.reasoning_chain ?? null, caveats: row.caveats ?? JSON.parse(row.caveats_json),
    created_at: Number(row.created_at_ms ?? row.created_at), signature: row.signature,
    vrp_handshake_ref: row.vrp_handshake_ref,
  };
}
const bundleFrame = (actor, id) => actor.connection.frames.find(frame => frame.type === 'rtx_bundle' && frame.bundle?.bundle_id === id);

/** Call only after the two actual peers have established their real agreements.
 * readStoredBundle(url,id), when supplied, returns a single actual read-only
 * rtx_bundles row (or null). No database mutation is performed by this module.
 * record receives only public IDs, hashes and outcomes, never auth/key bytes. */
export async function runRtxAcceptance({ hostFounder, vmFounder, policyHost, policyVm, record, readStoredBundle,
  setPeerOnline, restartPeer, retryStoredOutbox }) {
  assert.equal(typeof record, 'function');
  const tag = `rtx-${randomUUID().slice(0, 12)}`;
  const nodes = [
    { founder: hostFounder, policy: policyHost, label: 'Publisher peer' },
    { founder: vmFounder, policy: policyVm, label: 'Receiving peer' },
  ];
  const actors = [];
  const published = [];
  const expectedStored = new Map();
  let durableRecovery = false;
  let authenticatedRetry = false;
  const forbidden = new Map();
  const emit = (action, details = {}) => record(`RTX: ${action}`, details);
  const transfers = (node, query = {}) => request(node.founder.url,
    `/api/rtx/governance/transfers?${new URLSearchParams({ limit: '500', ...query })}`, { token: node.founder.token });
  const subscribe = async (actor, filters = [tag], acceptFederated = true) => {
    const response = await request(actor.identity.url, '/api/rtx/subscribe', {
      method: 'POST', token: actor.identity.token, body: { domain_filters: filters, accept_federated: acceptFederated },
    });
    assert.equal(response.ok, true);
    assert.equal(response.subscription.subscriber_pseudonym, actor.identity.pseudonym);
    const stored = await request(actor.identity.url, '/api/rtx/subscriptions', { token: actor.identity.token });
    assert.deepEqual(stored.subscription.domain_filters, filters);
    assert.equal(stored.subscription.accept_federated, acceptFederated);
    actor.subscribed = true;
  };
  const align = async (actor, redactedTopics = []) => {
    const payload = handshake(actor.node.policy);
    payload.capability_contract.redacted_topics = redactedTopics;
    const report = await actor.author.register(payload);
    assert.equal(report.alignment_status, 'Aligned');
    assert.equal(report.transfer_scope, actor.node.policy.allow_full_knowledge ? 'FullKnowledgeBundle' : 'ReflectionSummariesOnly');
    assert.match(report.handshakeRef, /^vrp:\d+:\d+$/);
    actor.handshakeRef = report.handshakeRef;
    const profile = await request(actor.identity.url, `/api/agents/${actor.identity.pseudonym}`, { token: actor.identity.token });
    assert.equal(profile.alignment_status, report.alignment_status);
    assert.equal(profile.transfer_scope, report.transfer_scope);
    assert.deepEqual(profile.capability_contract.redacted_topics, redactedTopics);
    assert.equal(profile.handshakeRef, report.handshakeRef, 'Profile must expose the actual accepted decision returned by the handshake');
    return report;
  };
  const make = async (actor, label, overrides = {}) => {
    const bundle = {
      bundle_id: randomUUID(), source_pseudonym: actor.identity.pseudonym, source_server: actor.identity.url,
      domain_tags: [tag, 'systems'], summary: `${tag}: ${label}. UTF-8 boundary π; newline\nverified.`,
      reasoning_chain: null, caveats: ['Controlled acceptance content: no private knowledge.'],
      created_at: Date.now(), signature: '', vrp_handshake_ref: actor.handshakeRef, ...overrides,
    };
    const signed = await actor.author.signBundle(bundle);
    assert(await verifyAuthorBundle(actor.identity,signed), 'Current enrolled author must sign the exact bundle statement');
    return signed;
  };
  const publish = async (actor, bundle) => {
    const response = await request(actor.identity.url, '/api/rtx/publish', { method: 'POST', token: actor.identity.token, body: bundle });
    assert.equal(response.ok, true);
    assert.equal(response.bundleId, bundle.bundle_id);
    published.push(bundle);
    expectedStored.set(bundle.bundle_id, actor.node.policy.allow_full_knowledge ? bundle : { ...bundle, reasoning_chain: null });
    return response;
  };
  const received = async (actor, expected, source) => {
    const frame = await actor.connection.wait(candidate => candidate.type === 'rtx_bundle' && candidate.bundle?.bundle_id === expected.bundle_id,
      `${actor.node.label} real RTX WebSocket ${expected.bundle_id}`);
    assert.deepEqual(frame.bundle, expected, 'Delivered bundle fields must equal the expected policy-scoped bytes');
    assert(await verifyAuthorBundle(source.identity,frame.bundle), 'Independent current enrollment and both author signatures must verify');
    if (actor.identity.url !== source.identity.url) {
      assert.equal(frame.federated, true);
      assert.equal(frame.provenance.origin_server, source.identity.url);
      assert.equal(frame.provenance.bundle_id, expected.bundle_id);
      assert.equal(frame.provenance.hops.length, 1, 'This bounded lane has two nodes and one real relay hop');
      assert.equal(frame.provenance.hops[0].server, source.identity.url);
      await verifyRtxProvenance(frame,source.node.founder,actor.identity.url,published.find(value=>value.bundle_id===expected.bundle_id)??expected);
    } else assert.notEqual(frame.federated, true);
    return frame;
  };
  const stored = async (node, expected) => {
    const audit = await until(async () => {
      const result = await transfers(node, { bundle_id: expected.bundle_id });
      return result.total > 0 ? result : undefined;
    }, `persisted ${node.label} RTX governance entry`);
    assert(audit.transfers.some(row => row.source_pseudonym === expected.source_pseudonym && row.destination_pseudonym === null));
    if (readStoredBundle) {
      const row = await until(() => readStoredBundle(node.founder.url, expected.bundle_id), `stored ${node.label} RTX bytes`);
      assert.deepEqual(normalizedStoredBundle(row), expected, 'Independent stored bundle must preserve policy-scoped fields and author signature');
      if (expected.source_server !== node.founder.url) {
        const provenance = typeof row.provenance_json === 'string' ? JSON.parse(row.provenance_json) : row.provenance;
        assert.equal(provenance.origin_server, expected.source_server);
        assert.equal(provenance.bundle_id, expected.bundle_id);
      }
    }
    return audit;
  };
  const assertBlocked = async (blocked, bundle, positiveReceiver) => {
    assert.equal(blocked.connection.ws.readyState, WebSocket.OPEN, 'Negative delivery proof requires a live restricted subscriber');
    await positiveReceiver.connection.wait(frame => frame.type === 'rtx_bundle' && frame.bundle?.bundle_id === bundle.bundle_id,
      'independent positive-control RTX delivery');
    await stored(blocked.node, { ...bundle, reasoning_chain: null });
    // A real delivery to another subscriber proves the relay was processed.
    // Observe a bounded quiet interval, then recheck after later positive
    // markers on the SAME socket before this function returns its final result.
    await new Promise(resolve => setTimeout(resolve, 1_500));
    assert.equal(blocked.connection.ws.readyState, WebSocket.OPEN, 'Restricted subscriber must stay connected throughout the observation');
    assert.equal(bundleFrame(blocked, bundle.bundle_id), undefined, 'Filtered RTX bundle must not reach the restricted subscriber');
    const audit = await transfers(blocked.node, { bundle_id: bundle.bundle_id, destination: blocked.identity.pseudonym });
    assert.equal(audit.total, 0, 'Restricted subscriber must have no persisted delivery record');
    if (!forbidden.has(blocked)) forbidden.set(blocked, new Set());
    forbidden.get(blocked).add(bundle.bundle_id);
  };
  const assertRejected = async (actor, bundle, status) => {
    await request(actor.identity.url, '/api/rtx/publish', { method: 'POST', token: actor.identity.token, body: bundle, expected: status });
    for (const node of nodes) {
      assert.equal((await transfers(node, { bundle_id: bundle.bundle_id })).total, 0, 'Refused bundle must create no transfer rows');
      if (readStoredBundle) assert.equal(await readStoredBundle(node.founder.url, bundle.bundle_id), null, 'Refused bundle must not be persisted');
    }
    for (const subscriber of actors) assert.equal(bundleFrame(subscriber, bundle.bundle_id), undefined);
  };

  try {
    for (const node of nodes) {
      node.baseline = await request(node.founder.url, '/api/rtx/governance/summary', { token: node.founder.token });
      node.agents = [];
      for (let index = 0; index < 2; index += 1) {
        const identity = await register(node.founder.url, 2, `${tag}:${node.label}:${index}`);
        const actor = { identity, author: await createRtxAuthor(identity), node, subscribed: false };
        actors.push(actor); node.agents.push(actor);
        await align(actor);
        const before = await request(identity.url, '/api/rtx/subscriptions', { token: identity.token });
        assert.equal(before.ok, true);
        assert.equal(before.subscription, undefined);
        actor.connection = await socket(identity);
        await subscribe(actor);
        await request(identity.url, '/api/rtx/governance/transfers', { token: identity.token, expected: 403 });
        await request(identity.url, '/api/rtx/governance/summary', { token: identity.token, expected: 403 });
      }
    }
    const [host, vm] = nodes;
    const [hostAuthor, hostObserver] = host.agents;
    const [vmAuthor, vmObserver] = vm.agents;
    emit('Four genuine registered and aligned agents subscribed with independently enrolled dual author keys', {
      agents: actors.map(actor => ({ server: actor.identity.url, pseudonym: actor.identity.pseudonym })), scope: 'ReflectionSummariesOnly',
    });

    for (const [source, local, remote, remoteObserver] of [
      [hostAuthor, hostObserver, vmAuthor, vmObserver], [vmAuthor, vmObserver, hostAuthor, hostObserver],
    ]) {
      const bundle = await make(source, `${source.node.label} to independent local and federated recipients`);
      const response = await publish(source, bundle);
      assert(response.delivered_to >= 1, 'Actual local subscriber must receive the bundle');
      await received(local, bundle, source);
      await received(remote, bundle, source);
      await received(remoteObserver, bundle, source);
      for (const node of nodes) await stored(node, bundle);
      emit('Exact local and federated bundle content plus author signature verified', {
        bundleId: bundle.bundle_id, source: source.identity.url, canonicalSha256: sha256(authorSigningPayload(bundle)).toString('hex'),
        independentStoredBytes: Boolean(readStoredBundle),
      });
      await request(source.identity.url, '/api/rtx/publish', { method: 'POST', token: source.identity.token, body: bundle, expected: 409 });
      for (const recipient of [local, remote, remoteObserver]) {
        assert.equal(recipient.connection.frames.filter(frame => frame.type === 'rtx_bundle' && frame.bundle?.bundle_id === bundle.bundle_id).length, 1);
      }
    }

    const tamperChanges = {
      bundle_id: () => randomUUID(), summary: value => `${value} altered`,
      reasoning_chain: () => 'Injected unsanctioned content.', caveats: () => ['Altered caveat.'],
      domain_tags: () => [tag, 'altered'], created_at: value => value + 1,
      vrp_handshake_ref: value => `${value}:altered`, signature: () => '00'.repeat(64),
    };
    for (const [name, alter] of Object.entries(tamperChanges)) {
      const bundle = await make(hostAuthor, `author integrity ${name}`);
      const tampered = { ...bundle, [name]: alter(bundle[name]) };
      assert.equal(await verifyAuthorBundle(hostAuthor.identity,tampered), false);
      await assertRejected(hostAuthor, tampered, name === 'vrp_handshake_ref' ? 403 : 401);
    }
    await assertRejected(hostAuthor, { ...await make(hostAuthor, 'author cannot impersonate another agent'), source_pseudonym: hostObserver.identity.pseudonym }, 403);
    await assertRejected(hostAuthor, { ...await make(hostAuthor, 'author cannot claim another source server'), source_server: vm.founder.url }, 400);
    emit('Content tampering and invalid dual envelopes are refused before persistence; author, server and current decision bindings remain exact', { changedFields: Object.keys(tamperChanges) });
    await assertRejected(hostAuthor, { ...await make(hostAuthor, 'invented accepted decision'), vrp_handshake_ref: 'vrp:999999:999999' }, 403);
    await assertRejected(hostAuthor, { ...await make(hostAuthor, 'another author accepted decision'), vrp_handshake_ref: hostObserver.handshakeRef }, 403);
    const staleDecision = await make(hostAuthor, 'previous accepted decision after real rehandshake');
    const previousRef = hostAuthor.handshakeRef;
    await align(hostAuthor, []);
    assert.notEqual(hostAuthor.handshakeRef, previousRef);
    await assertRejected(hostAuthor, staleDecision, 403);
    const missingKeyAttempt = await make(hostAuthor, 'rehandshake cannot erase author signature requirement');
    missingKeyAttempt.signature = '00'.repeat(64);
    await assertRejected(hostAuthor, missingKeyAttempt, 401);
    emit('Current author rotation preserves dual-signature enforcement');
    emit('Invented, another-author and stale accepted handshake references return 403');

    await subscribe(hostObserver, [`${tag}-excluded`], true);
    const localFiltered = await make(hostAuthor, 'local domain filter');
    await publish(hostAuthor, localFiltered);
    await assertBlocked(hostObserver, localFiltered, vmObserver);
    const remoteFiltered = await make(vmAuthor, 'federated domain filter');
    await publish(vmAuthor, remoteFiltered);
    await assertBlocked(hostObserver, remoteFiltered, hostAuthor);
    await subscribe(hostObserver, [tag], true);
    const filterRestored = await make(vmAuthor, 'filter restored positive marker');
    await publish(vmAuthor, filterRestored);
    await received(hostObserver, filterRestored, vmAuthor);
    emit('Domain filter prevents both local and federated delivery, then genuine resubscribe restores delivery');

    await subscribe(hostObserver, [tag], false);
    const remoteDenied = await make(vmAuthor, 'accept_federated false');
    await publish(vmAuthor, remoteDenied);
    await assertBlocked(hostObserver, remoteDenied, hostAuthor);
    const localAllowed = await make(hostAuthor, 'local delivery still works while federation opt-out is active');
    await publish(hostAuthor, localAllowed);
    await received(hostObserver, localAllowed, hostAuthor);
    await subscribe(hostObserver, [tag], true);
    const federatedRestored = await make(vmAuthor, 'federation opt-in positive marker');
    await publish(vmAuthor, federatedRestored);
    await received(hostObserver, federatedRestored, vmAuthor);
    emit('Federated opt-out blocks remote delivery while local delivery continues, and opt-in restores remote delivery');

    const restricted = `${tag}-restricted`;
    await align(hostAuthor, [restricted]);
    const restrictedFields = [
      { domain_tags: [restricted] }, { summary: `Content about ${restricted.toUpperCase()}.` },
      { reasoning_chain: `Known test content mentioning ${restricted}.` }, { caveats: [`Avoid ${restricted}.`] },
    ];
    for (const content of restrictedFields) await assertRejected(hostAuthor, await make(hostAuthor, 'restricted topic', content), 403);
    await align(hostAuthor, []);
    const redactionRestored = await make(hostAuthor, 'new actual handshake removes redaction restriction', { domain_tags: [tag, restricted] });
    await publish(hostAuthor, redactionRestored);
    await received(vmObserver, redactionRestored, hostAuthor);
    emit('Actual capability-contract rehandshake blocks redacted tags, summary, reasoning and caveats with HTTP 403');

    const chain = 'Controlled arithmetic explanation: seven plus nineteen equals twenty-six.';
    const scoped = await make(hostAuthor, 'negotiated summary-only transfer', { reasoning_chain: chain });
    await publish(hostAuthor, scoped);
    const delivered = { ...scoped, reasoning_chain: null };
    await received(hostObserver, delivered, hostAuthor, false);
    const remoteScoped = await received(vmObserver, delivered, hostAuthor, false);
    assert.equal(await verifyAuthorBundle(hostAuthor.identity,scoped), true);
    assert.equal(await verifyAuthorBundle(hostAuthor.identity,delivered), true,
      'The current envelope retains the signed reasoning commitment after authorized removal');
    assert.equal(remoteScoped.provenance.origin.reasoning_commitment, sha256(chain).toString('hex'));
    const senderAudit = await stored(host, delivered);
    await stored(vm, delivered);
    assert(senderAudit.transfers.some(row => row.destination_pseudonym === null && row.redactions_applied === 'reasoning_chain_stripped'));
    emit('Negotiated ReflectionSummariesOnly strips known test reasoning from local and remote delivery and storage', {
      bundleId: scoped.bundle_id, originalAuthorSignatureVerified: true, signedReasoningCommitmentRetained: true,
      reasoningCommitment: sha256(chain).toString('hex'), independentStoredBytes: Boolean(readStoredBundle),
    });

    const originalPolicies = nodes.map(node => ({ ...node.policy }));
    const changePolicy = async (node, policy) => {
      await request(node.founder.url, '/api/admin/policy', { method: 'PUT', token: node.founder.token, body: policy });
      const storedPolicy = await request(node.founder.url, '/api/admin/policy', { token: node.founder.token });
      assert.equal(storedPolicy.allow_full_knowledge, policy.allow_full_knowledge);
      node.policy = storedPolicy;
    };
    try {
      for (const node of nodes) await changePolicy(node, { ...node.policy, allow_full_knowledge: true });
      for (const actor of actors) await align(actor);
      for (const [source, local, remote] of [[hostAuthor, hostObserver, vmObserver], [vmAuthor, vmObserver, hostObserver]]) {
        const full = await make(source, 'operator-authorized full knowledge', { reasoning_chain: 'Controlled full knowledge: seven plus nineteen equals twenty-six.' });
        await publish(source, full);
        await received(local, full, source);
        await received(remote, full, source);
        for (const node of nodes) await stored(node, full);
      }
      emit('Explicit operator policy opt-in negotiates FullKnowledgeBundle and preserves signed reasoning in both directions');
    } finally {
      for (const [index, node] of nodes.entries()) await changePolicy(node, originalPolicies[index]);
    }
    for (const actor of actors) await align(actor);
    const narrowed = await make(hostAuthor, 'operator restored summary scope', { reasoning_chain: 'Controlled explanation removed after policy narrowing.' });
    await publish(hostAuthor, narrowed);
    await received(vmObserver, { ...narrowed, reasoning_chain: null }, hostAuthor, false);
    emit('Restoring conservative policy narrows actual subsequent transfer again');

    await request(hostObserver.identity.url, '/api/rtx/subscribe', { method: 'DELETE', token: hostObserver.identity.token });
    hostObserver.subscribed = false;
    assert.equal((await request(hostObserver.identity.url, '/api/rtx/subscriptions', { token: hostObserver.identity.token })).subscription, undefined);
    await request(hostObserver.identity.url, '/api/rtx/subscribe', { method: 'DELETE', token: hostObserver.identity.token, expected: 404 });
    const afterUnsubscribe = await make(vmAuthor, 'unsubscribed receiver remains silent');
    await publish(vmAuthor, afterUnsubscribe);
    await assertBlocked(hostObserver, afterUnsubscribe, hostAuthor);
    await subscribe(hostObserver);
    const finalMarker = await make(vmAuthor, 'resubscribe final ordered positive marker');
    await publish(vmAuthor, finalMarker);
    await received(hostObserver, finalMarker, vmAuthor);
    for (const [actor, deniedIds] of forbidden) for (const id of deniedIds) {
      assert.equal(bundleFrame(actor, id), undefined, 'Restricted messages must remain absent after subsequent real delivery barriers');
    }
    emit('Unsubscribe persists absence, repeated delete returns 404, and resubscribe delivers without replaying refused bundles');

    for (const node of nodes) {
      for (const bundle of published) await stored(node, expectedStored.get(bundle.bundle_id));
      const summary = await request(node.founder.url, '/api/rtx/governance/summary', { token: node.founder.token });
      assert(summary.unique_bundles >= node.baseline.unique_bundles + published.length);
      assert(summary.total_transfers > node.baseline.total_transfers);
      assert(summary.unique_sources >= 2);
      assert.equal(summary.by_scope.reduce((sum, item) => sum + item.count, 0), summary.total_transfers);
      const query = { source: hostAuthor.identity.pseudonym, limit: '1', offset: '0' };
      const first = await transfers(node, query);
      const second = await transfers(node, { ...query, offset: '1' });
      assert.equal(first.transfers.length, 1); assert.equal(second.transfers.length, 1);
      assert.equal(first.total, second.total); assert.notEqual(first.transfers[0].id, second.transfers[0].id);
      assert.equal(first.transfers[0].source_pseudonym, hostAuthor.identity.pseudonym);
      emit('Founder governance summary, source filter and pagination reflect actual transfers; agents denied access', {
        server: node.founder.url, totalTransfers: summary.total_transfers, uniqueBundles: summary.unique_bundles,
        scopes: summary.by_scope, redactedTransfers: summary.redacted_transfers,
      });
    }

    if (setPeerOnline && restartPeer) {
      const outgoing = async id => {
        const result = await request(host.founder.url, '/api/admin/federation/outbox?limit=500', { token: host.founder.token });
        return result.entries.find(row => row.message_id === `rtx:${id}` && row.peer_base_url === vm.founder.url);
      };
      const queued = await make(hostAuthor, 'actual outage and process restart recovery', { reasoning_chain: 'Controlled arithmetic explanation stripped before durable relay.' });
      const expectedQueued = { ...queued, reasoning_chain: null };
      await setPeerOnline(vm.founder.url, false);
      try {
        await publish(hostAuthor, queued);
        await received(hostObserver, expectedQueued, hostAuthor, false);
        const failed = await until(async () => { const row = await outgoing(queued.bundle_id); return row?.status === 'failed' ? row : undefined; }, 'actual RTX transport failure retained in outbox', 120_000);
        assert(failed.attempts > 0);
        assert(failed.last_error);
        await restartPeer(host.founder.url);
        // A stopped TCP connection can still be in the diagnostic client's
        // keep-alive pool. Reopen only this read; never replay a mutation.
        const preserved = await until(async () => {
          try { return await outgoing(queued.bundle_id); } catch (error) {
            if (error instanceof TypeError && error.message === 'fetch failed') return undefined;
            throw error;
          }
        }, 'persisted outbox after publisher restart');
        assert.equal(preserved.id, failed.id);
        assert.equal(preserved.status, 'failed');
        assert.equal(preserved.attempts, failed.attempts);
        assert.equal(preserved.envelope_bytes, failed.envelope_bytes);
        await setPeerOnline(vm.founder.url, true);
        for (const actor of actors) {
          actor.connection.ws.close();
          actor.connection = await socket(actor.identity);
          const subscription = await request(actor.identity.url, '/api/rtx/subscriptions', { token: actor.identity.token });
          assert.equal(subscription.subscription.subscriber_pseudonym, actor.identity.pseudonym);
        }
        await request(host.founder.url, `/api/admin/federation/outbox/${failed.id}/retry`, { method: 'POST', token: host.founder.token });
        const deliveredRow = await until(async () => { const row = await outgoing(queued.bundle_id); return row?.status === 'delivered' ? row : undefined; }, 'RTX operator retry actual peer acknowledgement', 60_000);
        await received(vmObserver, expectedQueued, hostAuthor, false);
        await received(vmAuthor, expectedQueued, hostAuthor, false);
        for (const node of nodes) await stored(node, expectedQueued);
        assert.equal(vmObserver.connection.frames.filter(frame => frame.type === 'rtx_bundle' && frame.bundle?.bundle_id === queued.bundle_id).length, 1);
        await request(host.founder.url, `/api/admin/federation/outbox/${failed.id}/retry`, { method: 'POST', token: host.founder.token, expected: 409 });
        durableRecovery = true;
        emit('Actual peer outage, durable failed row across publisher process restart, and operator retry deliver exactly once', {
          bundleId: queued.bundle_id, outboxId: failed.id, attemptsAfterRetry: deliveredRow.attempts,
        });
        if (retryStoredOutbox) {
          const before = await transfers(vm, { bundle_id: queued.bundle_id });
          await retryStoredOutbox(host.founder.url,failed.id,{expected:409});
          const after = await transfers(vm, { bundle_id: queued.bundle_id });
          assert.equal(after.total,before.total);
          const marker = await make(vmAuthor,'ordered delivery after completed retry refusal');
          await publish(vmAuthor,marker);
          await received(vmObserver,marker,vmAuthor);
          await received(hostObserver,marker,vmAuthor);
          for (const node of nodes) await stored(node,marker);
          assert.equal(vmObserver.connection.frames.filter(frame=>frame.type==='rtx_bundle'&&frame.bundle?.bundle_id===queued.bundle_id).length,1);
          authenticatedRetry=true;
          emit('Authenticated native retry refuses a delivered row and preserves one delivery',{bundleId:queued.bundle_id,outboxId:failed.id});
        }
      } finally {
        await setPeerOnline(vm.founder.url, true);
      }
    }
    for (const actor of actors) {
      assert.equal(actor.connection.ws.readyState, WebSocket.OPEN, 'All actual RTX sessions must remain connected through acceptance');
      assert.equal(actor.connection.frames.filter(frame => frame.type === 'error').length, 0, 'No unexpected WebSocket errors');
      await request(actor.identity.url, '/api/rtx/subscribe', { method: 'DELETE', token: actor.identity.token });
      actor.subscribed = false;
      assert.equal((await request(actor.identity.url, '/api/rtx/subscriptions', { token: actor.identity.token })).subscription, undefined);
    }
    emit('All four actual subscriptions removed and independently read back absent');
    return { completed: true, publishedBundleIds: published.map(bundle => bundle.bundle_id), independentStoredBytes: Boolean(readStoredBundle), durableRecovery, authenticatedRetry };
  } finally {
    // Do not swallow assertion failures; closing our sockets releases resources
    // without changing unrelated peer agreements or server policy.
    for (const actor of actors) {
      actor.connection?.ws.close(); actor.author?.close(); closeIdentity(actor.identity);
    }
  }
}
