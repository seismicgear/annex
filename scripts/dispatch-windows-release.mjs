#!/usr/bin/env node
// A reviewed release-branch intent uses only the repository's existing Actions token.
import assert from 'node:assert/strict';
import {readFile, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

export async function dispatchWindowsRelease({request, version, source, repository, ref, event,
  token, fetchImpl = fetch, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  attempts = 60}) {
  assert.equal(repository, 'seismicgear/annex', 'Unexpected release repository');
  assert.equal(event, 'push', 'Release intent requires its source push');
  assert.match(source, /^[a-f0-9]{40}$/, 'Exact source SHA required');
  assert.ok(token, 'Repository Actions token required');
  assert.ok(request && typeof request === 'object', 'Release intent required');
  assert.ok(['build', 'finalize'].includes(request.operation), 'Unknown release operation');
  const finalizing = request.operation === 'finalize';
  const branch = finalizing ? 'main' : 'release/consolidated';
  assert.equal(ref, 'refs/heads/' + branch, 'Release intent targets the wrong branch');
  const fields = ['schemaVersion', 'id', 'operation', 'version', 'publisherUnsigned',
    ...(finalizing ? ['candidateRun', 'sourceCommit', 'draftId', 'publish'] : [])];
  assert.equal(Object.keys(request).sort().join(','), fields.sort().join(','),
    'Unexpected release intent fields');
  assert.equal(request.schemaVersion, 1, 'Unknown release intent version');
  assert.match(request.id, /^[a-z0-9][a-z0-9-]{4,79}$/, 'Invalid release request id');
  assert.match(request.version, /^\d+\.\d+\.\d+$/, 'Invalid release version');
  assert.equal(request.version, version, 'Intent must match source version');
  assert.equal(request.publisherUnsigned, true, 'Explicit owner-authorized publisher waiver required');
  if (finalizing) {
    assert.match(request.candidateRun, /^[1-9][0-9]*$/, 'Exact candidate run required');
    assert.match(request.draftId, /^[1-9][0-9]*$/, 'Exact source draft required');
    assert.match(request.sourceCommit, /^[a-f0-9]{40}$/, 'Exact native source required');
    assert.equal(request.publish, true, 'Coordinated publication intent must be explicit');
  }

  const workflow = '.github/workflows/release-desktop.yml';
  const base = 'https://api.github.com/repos/' + repository;
  async function api(route, body) {
    let response;
    try {
      response = await fetchImpl(base + route, {
        method: body ? 'POST' : 'GET', redirect: 'error',
        signal: AbortSignal.timeout(30_000),
        headers: {Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + token,
          'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'annex-source-bound-release-dispatch',
          ...(body ? {'Content-Type': 'application/json'} : {})},
        ...(body ? {body: JSON.stringify(body)} : {}),
      });
    } catch { throw new Error('GitHub release dispatch request failed'); }
    if (!response.ok) throw new Error('GitHub release dispatch returned HTTP ' + response.status);
    return response.status === 204 ? null : response.json();
  }
  async function assertHead() {
    const branch = await api('/git/ref/heads/' + branch);
    assert.equal(branch.object?.sha, source, 'Release branch changed; receiver will reject another SHA');
  }
  async function matchingRuns() {
    const result = await api('/actions/runs?event=workflow_dispatch&head_sha=' + source + '&per_page=100');
    assert.ok(Array.isArray(result.workflow_runs) && Number.isInteger(result.total_count)
      && result.total_count === result.workflow_runs.length && result.total_count <= 100,
      'Incomplete workflow run inventory');
    const matches = result.workflow_runs.filter(run => run.path === workflow
      && run.event === 'workflow_dispatch' && run.head_sha === source
      && run.head_branch === branch);
    assert.ok(matches.length <= 1, 'More than one candidate run exists for this source');
    return matches;
  }
  function receipt(run, dispatched) {
    assert.ok(Number.isSafeInteger(run.id) && run.id > 0, 'Invalid workflow run id');
    return {schemaVersion: 1, requestId: request.id, operation: request.operation, version,
      dispatcherCommit: source, sourceCommit: finalizing ? request.sourceCommit : source,
      repository, ref, workflow, runId: run.id,
      url: 'https://github.com/' + repository + '/actions/runs/' + run.id,
      status: run.status, conclusion: run.conclusion ?? null,
      dispatched, publisherUnsigned: true, updaterAuthenticationRequired: true,
      publicationRequested: finalizing, productionPublished: false};
  }
  await assertHead();
  const existing = await matchingRuns();
  if (existing.length) return receipt(existing[0], false);
  await api('/actions/workflows/release-desktop.yml/dispatches', {
    ref: branch,
    inputs: finalizing ? {finalize_run: request.candidateRun, expected_source: source,
      reassemble_source: request.sourceCommit, existing_draft_id: request.draftId, dry_run: 'false'}
      : {dry_run: 'true', unsigned_dry_run: 'false', native_signing: 'false',
        windows_only: 'true', windows_unsigned_release: 'true', expected_source: source},
  });
  await assertHead();
  for (let attempt = 0; attempt < attempts; attempt++) {
    const runs = await matchingRuns();
    if (runs.length) return receipt(runs[0], true);
    if (attempt + 1 < attempts) await sleep(2000);
  }
  throw new Error('Dispatch accepted but exact run is not yet observable; inspect runs before retrying');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  let request;
  try {
    const intentPath = process.env.GITHUB_REF === 'refs/heads/main'
      ? '.github/release-requests/windows-finalization.json' : '.github/release-requests/windows.json';
    request = JSON.parse(await readFile(intentPath, 'utf8'));
    const {version} = JSON.parse(await readFile('crates/annex-desktop/tauri.conf.json', 'utf8'));
    const result = await dispatchWindowsRelease({request, version, source: process.env.GITHUB_SHA,
      repository: process.env.GITHUB_REPOSITORY, ref: process.env.GITHUB_REF,
      event: process.env.GITHUB_EVENT_NAME, token: process.env.GH_TOKEN});
    await writeFile('dispatch-receipt.json', JSON.stringify(result, null, 2) + '\n');
    console.log(JSON.stringify(result));
  } catch (error) {
    const failure = {requestId: request?.id ?? null, sourceCommit: process.env.GITHUB_SHA,
      status: 'failed', error: error.message, productionPublished: false};
    await writeFile('dispatch-receipt.json', JSON.stringify(failure, null, 2) + '\n');
    console.error(error.message); process.exitCode = 1;
  }
}
