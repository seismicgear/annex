import test from 'node:test';
import assert from 'node:assert/strict';
import {dispatchWindowsRelease} from '../dispatch-windows-release.mjs';

const source = 'a'.repeat(40);
function fixture({existing = false, changed = false, foreign = false, missing = false, finalizing = false} = {}) {
  const calls = [];
  let posted = false, heads = 0;
  const run = {id: 123, path: '.github/workflows/release-desktop.yml',
    event: 'workflow_dispatch', head_sha: source, head_branch: finalizing ? 'main' : 'release/consolidated',
    status: 'queued', conclusion: null};
  const options = {request: {schemaVersion: 1, id: 'ki-windows-0-1-3-20261202',
    version: '0.1.3', publisherUnsigned: true, operation: finalizing ? 'finalize' : 'build',
    ...(finalizing ? {candidateRun: '77', sourceCommit: 'c'.repeat(40), draftId: '88', publish: true} : {})}, version: '0.1.3', source,
    repository: 'seismicgear/annex', ref: finalizing ? 'refs/heads/main' : 'refs/heads/release/consolidated', event: 'push',
    token: 'test-only-token', attempts: 2, sleep: async () => {},
    fetchImpl: async (url, options) => {
      calls.push({url, method: options.method, body: options.body && JSON.parse(options.body)});
      assert.equal(options.redirect, 'error');
      assert.equal(options.headers.Authorization, 'Bearer test-only-token');
      if (url.endsWith('/git/ref/heads/' + (finalizing ? 'main' : 'release/consolidated'))) {
        return Response.json({object: {sha: changed && ++heads > 1 ? 'b'.repeat(40) : source}});
      }
      if (url.includes('/actions/runs?')) {
        const runs = existing || posted ? (missing ? [] : [{...run, ...(foreign ? {head_sha: 'b'.repeat(40)} : {})}]) : [];
        return Response.json({total_count: runs.length, workflow_runs: runs});
      }
      assert.ok(url.endsWith('/actions/workflows/release-desktop.yml/dispatches'));
      assert.equal(options.method, 'POST'); posted = true;
      return new Response(null, {status: 204});
    }};
  return {options, calls};
}

test('dispatch pins event SHA while retaining updater signatures and exact Windows inputs', async () => {
  const {options, calls} = fixture();
  const result = await dispatchWindowsRelease(options);
  const writes = calls.filter(call => call.method === 'POST');
  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].body, {ref: 'release/consolidated', inputs: {
    dry_run: 'true', unsigned_dry_run: 'false', native_signing: 'false',
    windows_only: 'true', windows_unsigned_release: 'true', expected_source: source,
  }});
  assert.equal(result.sourceCommit, source); assert.equal(result.runId, 123);
  assert.equal(result.dispatched, true); assert.equal(result.productionPublished, false);
  assert.ok(!JSON.stringify(result).includes(options.token));
});

test('an existing exact candidate is retained without another dispatch', async () => {
  const {options, calls} = fixture({existing: true});
  const result = await dispatchWindowsRelease(options);
  assert.equal(result.dispatched, false);
  assert.ok(calls.every(call => call.method === 'GET'));
});

test('non-release events, version drift and missing explicit waiver fail before network access', async () => {
  for (const change of [
    {ref: 'refs/heads/main'}, {event: 'workflow_dispatch'}, {repository: 'another/repo'},
    {source: 'main'}, {version: '0.1.4'}, {token: ''},
    {request: {schemaVersion: 1, id: 'ki-windows-0-1-3-20261202', version: '0.1.3', publisherUnsigned: false, operation: 'build'}},
  ]) {
    const {options, calls} = fixture();
    await assert.rejects(dispatchWindowsRelease({...options, ...change}));
    assert.equal(calls.length, 0);
  }
});

test('branch movement fails after dispatch without issuing a second request', async () => {
  const {options, calls} = fixture({changed: true});
  await assert.rejects(dispatchWindowsRelease(options), /Release branch changed/);
  assert.equal(calls.filter(call => call.method === 'POST').length, 1);
});

test('a foreign or unobservable run cannot become the candidate receipt', async () => {
  for (const state of [{foreign: true}, {missing: true}]) {
    const {options, calls} = fixture(state);
    await assert.rejects(dispatchWindowsRelease(options), /not yet observable/);
    assert.equal(calls.filter(call => call.method === 'POST').length, 1);
  }
});

test('HTTP and transport failures remain visible without exposing the token', async () => {
  for (const fetchImpl of [
    async () => new Response('private provider response', {status: 403}),
    async () => { throw new Error('provider internals'); },
  ]) {
    const {options} = fixture();
    await assert.rejects(dispatchWindowsRelease({...options, fetchImpl}), error =>
      /GitHub release dispatch/.test(error.message)
      && !error.message.includes(options.token) && !error.message.includes('private provider'));
  }
});


test('only the main promotion dispatches finalization for the exact candidate and draft', async () => {
  const {options, calls} = fixture({finalizing: true});
  const result = await dispatchWindowsRelease(options);
  const writes = calls.filter(call => call.method === 'POST');
  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].body, {ref: 'main', inputs: {
    finalize_run: '77', expected_source: source, reassemble_source: 'c'.repeat(40), existing_draft_id: '88', dry_run: 'false',
  }});
  assert.equal(result.dispatcherCommit, source);
  assert.equal(result.sourceCommit, 'c'.repeat(40));
  assert.equal(result.publicationRequested, true);
  assert.equal(result.productionPublished, false);
});

test('finalization cannot run from a release branch or without explicit publication intent', async () => {
  for (const change of [{ref: 'refs/heads/release/consolidated'},
    {request: {schemaVersion: 1, id: 'ki-finalize-0-1-3', operation: 'finalize', version: '0.1.3',
      publisherUnsigned: true, candidateRun: '77', sourceCommit: 'c'.repeat(40), draftId: '88', publish: false}}]) {
    const {options, calls} = fixture({finalizing: true});
    await assert.rejects(dispatchWindowsRelease({...options, ...change}));
    assert.equal(calls.length, 0);
  }
});
