"""Source, archive and draft boundaries for Windows finalization acquisition."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SOURCE = "a" * 40


class WindowsReleaseAcquisitionTests(unittest.TestCase):
    def exercise(self, defect=None):
        catalog = dict(sourceCommit=SOURCE, tag="dry-run-" + SOURCE, releaseScope="windows",
                       unsignedDryRun=False, platforms={"windows-x86_64": {}})
        files = {"downloads.json": json.dumps(catalog).encode(), "component.bin": b"NOT AN INSTALLER"}
        files["SHA256SUMS"] = "".join(hashlib.sha256(value).hexdigest() + "  " + name + "\n"
                                     for name, value in files.items()).encode()
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            for name, value in files.items():
                archive.writestr("release-assets/" + name, value)
            archive.writestr("RELEASE_NOTES.md", "Component fixture only")
            if defect == "unsafe":
                archive.writestr("../escape.txt", b"forbidden")
        content = payload.getvalue()
        names = ["annex-windows-x86_64", "exact-windows-nsis-upgrade-evidence",
                 "exact-windows-msi-upgrade-evidence", "verified-release-assembly"]
        artifacts = [dict(id=i + 1, name=name, expired=False, workflow_run=dict(id=123, head_sha=SOURCE),
                          digest="sha256:" + hashlib.sha256(content).hexdigest(), size_in_bytes=len(content))
                     for i, name in enumerate(names)]
        if defect == "digest":
            artifacts[-1]["digest"] = "sha256:" + "0" * 64
        if defect == "artifact-source":
            artifacts[-1]["workflow_run"]["head_sha"] = "b" * 40
        jobs = []
        for name in ["Pre-flight gates", "Build (Windows x86_64, required)",
                     "accept-windows / upgrade (nsis)", "accept-windows / upgrade (msi)", "release"]:
            steps = []
            if name == "Build (Windows x86_64, required)":
                steps = [dict(name=gate, conclusion="success") for gate in (
                    "Verify authenticated WebView2 installer prerequisites",
                    "Exercise Windows installer prerequisite failures and repairs")]
                steps.append(dict(name="Verify Windows publisher signatures and timestamps", conclusion="skipped"))
            jobs.append(dict(name=name, head_sha=SOURCE, status="completed", conclusion="success", steps=steps))
        if defect == "acceptance":
            jobs[2]["conclusion"] = "failure"
        assets = [dict(id=i + 20, name=name, size=len(value), state="uploaded",
                       digest="sha256:" + hashlib.sha256(value).hexdigest())
                  for i, (name, value) in enumerate(files.items())]
        draft = dict(id=77, draft=True, published_at=None, target_commitish=SOURCE,
                     tag_name="dry-run-" + SOURCE, assets=assets)
        if defect == "draft":
            draft["assets"][0]["digest"] = "sha256:" + "0" * 64
        calls = []

        def api(arguments):
            self.assertEqual(arguments[:2], ["gh", "api"])
            route = arguments[2]
            calls.append(route)
            if route.endswith("/releases/77"):
                result = draft
            elif route.endswith("/actions/runs/123"):
                result = dict(id=123, head_sha=SOURCE, status="completed", conclusion="success",
                              event="workflow_dispatch", path=".github/workflows/release-desktop.yml")
            elif route.endswith("/jobs?per_page=100"):
                result = dict(total_count=len(jobs), jobs=jobs)
            elif route.endswith("/artifacts?per_page=100"):
                result = dict(total_count=len(artifacts), artifacts=artifacts)
            elif route.endswith("/actions/artifacts/4"):
                result = artifacts[-1]
            else:
                self.fail("Unexpected operation " + route)
            return json.dumps(result).encode()

        def download(arguments, *, stdout, check):
            self.assertEqual(arguments, ["gh", "api", "repos/seismicgear/annex/actions/artifacts/4/zip"])
            self.assertTrue(check)
            stdout.write(content)

        with tempfile.TemporaryDirectory(prefix="annex-windows-acquisition-") as temporary:
            prior = Path.cwd()
            try:
                os.chdir(temporary)
                with patch.dict(os.environ, SUBJECT_COMMIT=SOURCE, CANDIDATE_RUN="123",
                                SOURCE_DRAFT_ID="77", GITHUB_REPOSITORY="seismicgear/annex",
                                RUNNER_TEMP=temporary), patch("subprocess.check_output", api), \
                        patch("subprocess.run", download), contextlib.redirect_stdout(io.StringIO()):
                    if defect:
                        with self.assertRaises(AssertionError):
                            runpy.run_path(str(ROOT / "retrieve-windows-release.py"), run_name="__main__")
                        self.assertFalse(Path("windows-release-acquisition.json").exists())
                    else:
                        runpy.run_path(str(ROOT / "retrieve-windows-release.py"), run_name="__main__")
                        receipt = json.loads(Path("windows-release-acquisition.json").read_text())
                        self.assertEqual(receipt["sourceCommit"], SOURCE)
                        self.assertEqual(receipt["sourceDraftId"], "77")
                        self.assertTrue(receipt["windowsPublisherUnsigned"])
                        self.assertTrue(receipt["artifactDigestVerified"])
                        self.assertEqual(Path("release-assets/component.bin").read_bytes(), files["component.bin"])
            finally:
                os.chdir(prior)

    def test_exact_candidate_assembly_and_draft_are_acquired(self):
        self.exercise()

    def test_failed_native_acceptance_is_rejected(self):
        self.exercise("acceptance")

    def test_wrong_artifact_source_is_rejected(self):
        self.exercise("artifact-source")

    def test_corrupt_archive_is_rejected(self):
        self.exercise("digest")

    def test_unsafe_archive_path_is_rejected(self):
        self.exercise("unsafe")

    def test_changed_source_draft_is_rejected(self):
        self.exercise("draft")


if __name__ == "__main__":
    unittest.main()
