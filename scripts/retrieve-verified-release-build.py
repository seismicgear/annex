"""Recover immutable native outputs after a release-upload failure, read-only."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import zipfile
from verified_release_build import verify_build_scope

_script_directory = Path(__file__).resolve().parent
_node = os.environ["ANNEX_ADMITTED_NODE"]
assert Path(_node).is_absolute()
_work = Path(os.environ["ANNEX_RELEASE_WORK_ROOT"])
assert _work.is_absolute() and _work.resolve(strict=True) == _work
assert _script_directory.parent not in (_work, *_work.parents)
os.chdir(_work)

repo = os.environ['GITHUB_REPOSITORY']
source = os.environ['SUBJECT_COMMIT']
run_id = os.environ['BUILD_RUN']
assert repo == 'seismicgear/annex'
assert re.fullmatch(r'[a-f0-9]{40}', source)
assert re.fullmatch(r'[1-9][0-9]*', run_id)
assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=os.environ['ANNEX_RELEASE_SUBJECT_CHECKOUT'], text=True).strip() == source

def api(endpoint):
    return json.loads(subprocess.check_output([_node, str(_script_directory / 'github-release-api.mjs'), 'json', endpoint], timeout=180))


base = f'repos/{repo}'
run = api(f'{base}/actions/runs/{run_id}')
jobs = api(f'{base}/actions/runs/{run_id}/jobs?per_page=100')
inventory = api(f'{base}/actions/runs/{run_id}/artifacts?per_page=100')
release_scope = verify_build_scope(run, jobs, inventory, source, run_id)
windows_unsigned = release_scope == 'windows' and any(
    step['name'] == 'Verify Windows publisher signatures and timestamps' and step['conclusion'] == 'skipped'
    for job in jobs['jobs'] if job['name'] == 'Build (Windows x86_64, required)' for step in job['steps'])
artifacts = [row for row in inventory['artifacts']
             if not row['name'].endswith('.dockerbuild')
             and row['name'] not in ('verified-release-assembly', 'release-draft-upload')]
assert len({row['name'] for row in artifacts}) == len(artifacts)
root = _work / 'artifacts'
root.mkdir(mode=0o700, exist_ok=False)
recorded = []
for artifact in artifacts:
    assert re.fullmatch(r'[A-Za-z0-9_.-]+', artifact['name']) and artifact['name'] not in ('.', '..')
    assert not artifact['expired']
    assert artifact['workflow_run']['head_sha'] == source and str(artifact['workflow_run']['id']) == run_id
    assert re.fullmatch(r'sha256:[a-f0-9]{64}', artifact['digest'])
    archive = root / f"{artifact['id']}.zip"
    subprocess.run([_node, str(_script_directory / 'github-release-api.mjs'), 'artifact', str(artifact['id']),
        str(archive), artifact['digest'], str(artifact['size_in_bytes'])], check=True, timeout=1320)
    with archive.open('rb') as stream:
        assert 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest() == artifact['digest']
    assert archive.stat().st_size == artifact['size_in_bytes']
    destination = root / artifact['name']
    destination.mkdir()
    entries = []
    with zipfile.ZipFile(archive) as package:
        assert len(package.infolist()) <= 20000
        assert sum(row.file_size for row in package.infolist()) < 20 * 1024**3
        seen = set()
        for member in package.infolist():
            name = PurePosixPath(member.filename)
            assert not name.is_absolute() and '..' not in name.parts and ':' not in member.filename and '\\' not in member.filename
            assert name.as_posix().casefold() not in seen
            seen.add(name.as_posix().casefold())
            assert not stat.S_ISLNK(member.external_attr >> 16)
            target = destination.joinpath(*name.parts)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with package.open(member) as original, target.open('xb') as output:
                shutil.copyfileobj(original, output)
            assert target.stat().st_size == member.file_size
            with target.open('rb') as stream:
                checksum = hashlib.file_digest(stream, 'sha256').hexdigest()
            entries.append(dict(path=name.as_posix(), bytes=member.file_size, sha256=checksum))
    assert api(f"{base}/actions/artifacts/{artifact['id']}") == artifact
    recorded.append(dict(id=artifact['id'], name=artifact['name'], digest=artifact['digest'],
                         bytes=artifact['size_in_bytes'], entries=entries))
    archive.unlink()  # Only this just-verified temporary ZIP; extracted bytes remain.
    print(f"Verified original {artifact['name']} ({len(entries)} files)")
Path('assembly-provenance.json').write_text(json.dumps(dict(
    source_commit=source, original_build_run=run_id, original_conclusion=run['conclusion'],
    assembly_run=os.environ['GITHUB_RUN_ID'], assembly_harness_commit=os.environ['GITHUB_SHA'],
    read_only=True, no_native_payload_rebuilt=True, release_scope=release_scope,
    windows_only_publisher_unsigned=windows_unsigned, original_jobs=jobs['jobs'],
    original_artifacts=recorded), indent=2) + '\n')

# The reusable workflow consumes only the scope authenticated above. Never take
# this from an input that could bypass a failed native platform.
if os.environ.get('GITHUB_OUTPUT'):
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        output.write(f"release_scope={release_scope}\n")
        output.write(f"windows_only={str(release_scope == 'windows').lower()}\n")
        output.write(f"windows_unsigned={str(windows_unsigned).lower()}\n")
