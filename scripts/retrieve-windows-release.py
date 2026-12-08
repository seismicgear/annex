"""Acquire one completed Windows candidate assembly without executing its source."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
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

source = os.environ["SUBJECT_COMMIT"]
run_id = os.environ["CANDIDATE_RUN"]
draft_id = os.environ["SOURCE_DRAFT_ID"]
assert re.fullmatch(r"[a-f0-9]{40}", source)
assert re.fullmatch(r"[1-9][0-9]*", run_id)
assert re.fullmatch(r"[1-9][0-9]*", draft_id)
assert os.environ["GITHUB_REPOSITORY"] == "seismicgear/annex"
base = "repos/seismicgear/annex"


def api(route):
    return json.loads(subprocess.check_output([_node, str(_script_directory / "github-release-api.mjs"), "json", route], timeout=180))


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_draft():
    draft = api(f"{base}/releases/{draft_id}")
    assert str(draft["id"]) == draft_id and draft["draft"] is True and draft["published_at"] is None
    assert draft["target_commitish"] == source and draft["tag_name"] == "dry-run-" + source
    return draft


draft = check_draft()
run = api(f"{base}/actions/runs/{run_id}")
jobs = api(f"{base}/actions/runs/{run_id}/jobs?per_page=100")
listed = api(f"{base}/actions/runs/{run_id}/artifacts?per_page=100")
assert verify_build_scope(run, jobs, listed, source, run_id) == "windows"
assert run["conclusion"] == "success", "Finalization requires a completed candidate draft upload"
publisher = next(step for job in jobs["jobs"] if job["name"] == "Build (Windows x86_64, required)"
                 for step in job["steps"] if step["name"] == "Verify Windows publisher signatures and timestamps")
matching = [row for row in listed["artifacts"] if row["name"] == "verified-release-assembly"]
assert len(matching) == 1
artifact = matching[0]
assert not artifact["expired"] and str(artifact["workflow_run"]["id"]) == run_id
assert artifact["workflow_run"]["head_sha"] == source
assert re.fullmatch(r"sha256:[a-f0-9]{64}", artifact["digest"])
assert 0 < artifact["size_in_bytes"] < 6 * 1024**3
archive = _work / "annex-windows-candidate-assembly.zip"
subprocess.run([_node, str(_script_directory / "github-release-api.mjs"), "artifact", str(artifact["id"]),
    str(archive), artifact["digest"], str(artifact["size_in_bytes"])], check=True, timeout=1320)
assert archive.stat().st_size == artifact["size_in_bytes"]
assert "sha256:" + digest(archive) == artifact["digest"]
output = Path("release-assets")
output.mkdir(mode=0o700, exist_ok=False)
with zipfile.ZipFile(archive) as package:
    rows = [row for row in package.infolist() if not row.is_dir()]
    assert len(rows) < 300 and sum(row.file_size for row in rows) < 6 * 1024**3
    assert len({row.filename.casefold() for row in rows}) == len(rows)
    for row in rows:
        path = PurePosixPath(row.filename)
        assert "\\" not in row.filename and not path.is_absolute() and ".." not in path.parts
        assert (row.external_attr >> 16) & 0o170000 != 0o120000
        if path.parts[:-1] == ("release-assets",):
            assert re.fullmatch(r"[A-Za-z0-9_.+-]+", path.name)
            target = output / path.name
        else:
            assert row.filename == "RELEASE_NOTES.md"
            target = Path(row.filename)
        with package.open(row) as original, target.open("xb") as destination:
            while chunk := original.read(1024 * 1024):
                destination.write(chunk)
catalog = json.loads((output / "downloads.json").read_text())
assert catalog["sourceCommit"] == source and catalog["tag"] == "dry-run-" + source
assert catalog["releaseScope"] == "windows" and catalog["unsignedDryRun"] is False
assert set(catalog["platforms"]) == {"windows-x86_64"} and not (output / "latest.json").exists()
checksums = {}
for line in (output / "SHA256SUMS").read_text().splitlines():
    match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9_.+-]+)", line)
    assert match and match[2] not in checksums
    assert digest(output / match[2]) == match[1]
    checksums[match[2]] = match[1]
assert set(checksums) == {file.name for file in output.iterdir()} - {"SHA256SUMS"}
draft = check_draft()
assert len(draft["assets"]) == len({asset["name"] for asset in draft["assets"]})
assert {asset["name"] for asset in draft["assets"]} == {file.name for file in output.iterdir()}
for asset in draft["assets"]:
    local = output / asset["name"]
    assert asset["state"] == "uploaded" and asset["size"] == local.stat().st_size
    assert asset["digest"] == "sha256:" + digest(local)
assert api(f"{base}/actions/artifacts/{artifact['id']}") == artifact
Path("windows-release-acquisition.json").write_text(json.dumps(dict(
    repository="seismicgear/annex", sourceCommit=source, candidateRun=run_id,
    sourceDraftId=draft_id, sourceDraftAssets=draft["assets"], artifact=artifact,
    windowsPublisherUnsigned=publisher["conclusion"] == "skipped",
    nativeInstallerKinds=["nsis", "msi"], artifactDigestVerified=True,
    allFilesChecksumVerified=True, sourceDraftMatched=True), indent=2) + "\n")
archive.unlink()
print("Authenticated exact Windows candidate, both installer gates, assembly and source draft")
