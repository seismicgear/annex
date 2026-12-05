"""Authenticate the completed native job matrix before recovery downloads."""
import re

PREFLIGHT = "Pre-flight gates"
WINDOWS = "Build (Windows x86_64, required)"
MACOS = {
    "Build (macOS, required) (aarch64-apple-darwin, aarch64, macos-15)",
    "Build (macOS, required) (x86_64-apple-darwin, x86_64, macos-15-intel)",
}
NON_WINDOWS = {"Build (server container image)", "Build (server tarball)",
               "Build (Linux x86_64, required)"} | MACOS
FULL_JOBS = {PREFLIGHT, WINDOWS, "release"} | NON_WINDOWS
WINDOWS_ACCEPTANCE = {"accept-windows / upgrade (nsis)", "accept-windows / upgrade (msi)"}
WINDOWS_ARTIFACTS = {"annex-windows-x86_64", "exact-windows-nsis-upgrade-evidence",
                     "exact-windows-msi-upgrade-evidence"}
RECOVERY_PLACEHOLDERS = {"reassemble", "resume-draft", "finalize-windows"}


def verify_build_scope(run, inventory, artifacts, source, run_id):
    """Derive scope from authenticated gates, never from a caller's bypass flag."""
    assert re.fullmatch(r"[a-f0-9]{40}", source)
    assert re.fullmatch(r"[1-9][0-9]*", str(run_id))
    assert run["head_sha"] == source and str(run["id"]) == str(run_id)
    assert run["status"] == "completed" and run["conclusion"] in ("success", "failure")
    assert run["event"] == "workflow_dispatch"
    assert run["path"] == ".github/workflows/release-desktop.yml"
    jobs = inventory["jobs"]
    assert inventory["total_count"] == len(jobs) <= 100
    names = {row["name"] for row in jobs}
    assert len(names) == len(jobs), "Duplicate native job identity"
    windows_only = bool(names & WINDOWS_ACCEPTANCE)
    required = {PREFLIGHT, WINDOWS, "release"} | WINDOWS_ACCEPTANCE if windows_only else FULL_JOBS
    # A job-level if runs before matrix expansion. GitHub can report the generic
    # skipped macOS job; older run inventories omit disabled reusable calls.
    skipped = RECOVERY_PLACEHOLDERS | (
        NON_WINDOWS | {"Build (macOS, required)"} if windows_only else {"accept-windows"})
    assert required <= names, "Missing required native or installer acceptance gate"
    assert names <= required | skipped, "Unexpected release job"
    for job in jobs:
        assert job["head_sha"] == source and job["status"] == "completed"
        name = job["name"]
        if name in skipped:
            assert job["conclusion"] == "skipped", f"Unexpected active out-of-scope gate: {name}"
            continue
        if name == "release" and job["conclusion"] == "failure":
            failed = [step["name"] for step in job["steps"] if step["conclusion"] == "failure"]
            assert failed == ["Create GitHub Release"], "Only an upload failure may be recovered"
            stages = [step for step in job["steps"]
                      if step["name"] == "Verify signatures and assemble canonical release assets"]
            assert len(stages) == 1 and stages[0]["conclusion"] == "success"
        else:
            assert job["conclusion"] == "success", f"Native gate failed: {name}"
        if name in MACOS:
            steps = [step for step in job["steps"]
                     if step["name"] == "Verify sealed macOS application and embedded code"]
            assert len(steps) == 1 and steps[0]["conclusion"] == "success"
        if name == WINDOWS:
            for gate in ("Verify authenticated WebView2 installer prerequisites",
                         "Exercise Windows installer prerequisite failures and repairs"):
                steps = [step for step in job["steps"] if step["name"] == gate]
                assert len(steps) == 1 and steps[0]["conclusion"] == "success"

    if windows_only:
        windows_job = next(job for job in jobs if job["name"] == WINDOWS)
        publisher = [step for step in windows_job["steps"]
                     if step["name"] == "Verify Windows publisher signatures and timestamps"]
        assert len(publisher) == 1 and publisher[0]["conclusion"] in ("success", "skipped")

    rows = artifacts["artifacts"]
    assert artifacts["total_count"] == len(rows) <= 100
    artifact_names = {row["name"] for row in rows}
    assert len(artifact_names) == len(rows), "Duplicate artifact identity"
    if windows_only:
        assert WINDOWS_ARTIFACTS <= artifact_names, "Missing Windows packages or installer evidence"
        assert {name for name in artifact_names if name.startswith("annex-")} == {"annex-windows-x86_64"}, \
            "Windows-only recovery cannot mix other platform payloads"
    for artifact in rows:
        if artifact["name"].endswith(".dockerbuild") or artifact["name"] in (
                "verified-release-assembly", "release-draft-upload"):
            continue
        assert not artifact["expired"]
        assert artifact["workflow_run"]["head_sha"] == source
        assert str(artifact["workflow_run"]["id"]) == str(run_id)
        assert re.fullmatch(r"sha256:[a-f0-9]{64}", artifact["digest"])
    return "windows" if windows_only else "all"
