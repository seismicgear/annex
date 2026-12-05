"""Recovery must preserve native gates while admitting the Windows-only matrix."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verified_release_build", ROOT / "verified_release_build.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
SOURCE = "a" * 40
RUN = "123"


def fixture(windows_only=True):
    run = dict(id=123, head_sha=SOURCE, status="completed", conclusion="success",
               event="workflow_dispatch", path=".github/workflows/release-desktop.yml")
    names = ({"Pre-flight gates", "Build (Windows x86_64, required)", "release",
              "accept-windows / upgrade (nsis)", "accept-windows / upgrade (msi)"}
             if windows_only else module.FULL_JOBS)
    jobs = []
    for name in sorted(names):
        steps = []
        if name == module.WINDOWS:
            steps = [dict(name=gate, conclusion="success") for gate in (
                "Verify authenticated WebView2 installer prerequisites",
                "Exercise Windows installer prerequisite failures and repairs")]
            steps.append(dict(name="Verify Windows publisher signatures and timestamps",
                              conclusion="skipped" if windows_only else "success"))
        if name in module.MACOS:
            steps = [dict(name="Verify sealed macOS application and embedded code", conclusion="success")]
        if name == "release":
            steps = [dict(name="Verify signatures and assemble canonical release assets", conclusion="success"),
                     dict(name="Create GitHub Release", conclusion="success")]
        jobs.append(dict(name=name, head_sha=SOURCE, status="completed", conclusion="success", steps=steps))
    skipped = ({"Build (server container image)", "Build (server tarball)",
                "Build (Linux x86_64, required)", "Build (macOS, required)"}
               if windows_only else {"accept-windows"})
    for name in skipped | {"reassemble", "resume-draft"}:
        jobs.append(dict(name=name, head_sha=SOURCE, status="completed", conclusion="skipped", steps=[]))
    artifact_names = (module.WINDOWS_ARTIFACTS if windows_only else {
        "annex-windows-x86_64", "annex-linux-x86_64", "annex-macos-aarch64",
        "annex-macos-x86_64", "annex-server-linux-x86_64"})
    artifacts = [dict(id=i + 1, name=name, expired=False,
                      workflow_run=dict(id=123, head_sha=SOURCE), digest="sha256:" + "b" * 64)
                 for i, name in enumerate(sorted(artifact_names))]
    return run, dict(total_count=len(jobs), jobs=jobs), dict(total_count=len(artifacts), artifacts=artifacts)


def check(data):
    return module.verify_build_scope(*data, SOURCE, RUN)


def job(data, name):
    return next(row for row in data[1]["jobs"] if row["name"] == name)


class BuildRecoveryScopeTests(unittest.TestCase):
    def test_valid_windows_only_requires_both_installers_and_source_bound_evidence(self):
        self.assertEqual(check(fixture()), "windows")

    def test_missing_windows_or_native_acceptance_is_rejected(self):
        for name in [module.WINDOWS, module.PREFLIGHT, *module.WINDOWS_ACCEPTANCE]:
            with self.subTest(name=name):
                data = fixture()
                data[1]["jobs"] = [row for row in data[1]["jobs"] if row["name"] != name]
                data[1]["total_count"] -= 1
                with self.assertRaises(AssertionError):
                    check(data)

    def test_failed_native_acceptance_is_rejected(self):
        for name in module.WINDOWS_ACCEPTANCE:
            for conclusion in ("failure", "cancelled", "skipped"):
                with self.subTest(name=name, conclusion=conclusion):
                    data = fixture()
                    job(data, name)["conclusion"] = conclusion
                    with self.assertRaises(AssertionError):
                        check(data)

    def test_full_matrix_remains_required(self):
        self.assertEqual(check(fixture(False)), "all")
        for name in module.NON_WINDOWS:
            with self.subTest(name=name):
                data = fixture(False)
                job(data, name)["conclusion"] = "skipped"
                with self.assertRaises(AssertionError):
                    check(data)

    def test_legacy_full_matrix_without_disabled_call_placeholders_remains_valid(self):
        data = fixture(False)
        data[1]["jobs"] = [row for row in data[1]["jobs"] if row["conclusion"] != "skipped"]
        data[1]["total_count"] = len(data[1]["jobs"])
        self.assertEqual(check(data), "all")

    def test_windows_scope_cannot_hide_an_active_other_platform_job(self):
        data = fixture()
        job(data, "Build (Linux x86_64, required)")["conclusion"] = "failure"
        with self.assertRaises(AssertionError):
            check(data)

    def test_windows_scope_requires_artifact_and_each_acceptance_receipt(self):
        for name in module.WINDOWS_ARTIFACTS:
            with self.subTest(name=name):
                data = fixture()
                data[2]["artifacts"] = [row for row in data[2]["artifacts"] if row["name"] != name]
                data[2]["total_count"] -= 1
                with self.assertRaises(AssertionError):
                    check(data)

    def test_windows_scope_rejects_other_platform_payloads(self):
        data = fixture()
        extra = copy.deepcopy(data[2]["artifacts"][0])
        extra.update(id=99, name="annex-linux-x86_64")
        data[2]["artifacts"].append(extra)
        data[2]["total_count"] += 1
        with self.assertRaises(AssertionError):
            check(data)

    def test_run_job_and_artifact_sources_are_bound_to_exact_commit(self):
        for boundary in ("run", "job", "artifact"):
            with self.subTest(boundary=boundary):
                data = fixture()
                if boundary == "run":
                    data[0]["head_sha"] = "c" * 40
                elif boundary == "job":
                    job(data, module.WINDOWS)["head_sha"] = "c" * 40
                else:
                    data[2]["artifacts"][0]["workflow_run"]["head_sha"] = "c" * 40
                with self.assertRaises(AssertionError):
                    check(data)

    def test_incomplete_or_duplicate_inventory_is_rejected(self):
        for mutate in (
            lambda data: data[1].update(total_count=100),
            lambda data: data[2].update(total_count=100),
            lambda data: data[2]["artifacts"][0].update(expired=True),
            lambda data: data[2]["artifacts"][0].update(digest="sha256:unverified"),
        ):
            data = fixture()
            mutate(data)
            with self.assertRaises(AssertionError):
                check(data)

    def test_only_upload_failure_after_successful_staging_is_recoverable(self):
        for windows in (True, False):
            data = fixture(windows)
            data[0]["conclusion"] = "failure"
            release = job(data, "release")
            release["conclusion"] = "failure"
            release["steps"][1]["conclusion"] = "failure"
            self.assertEqual(check(data), "windows" if windows else "all")
            release["steps"][0]["conclusion"] = "failure"
            with self.assertRaises(AssertionError):
                check(data)

    def test_windows_publisher_evidence_is_explicit_for_signed_and_unsigned_candidates(self):
        data = fixture()
        publisher = job(data, module.WINDOWS)["steps"][-1]
        publisher["conclusion"] = "success"
        self.assertEqual(check(data), "windows")
        publisher["conclusion"] = "failure"
        with self.assertRaises(AssertionError):
            check(data)

    def test_unselected_buildkit_summary_does_not_change_full_recovery(self):
        data = fixture(False)
        data[2]["artifacts"].append(dict(name="summary.dockerbuild"))
        data[2]["total_count"] += 1
        self.assertEqual(check(data), "all")

    def test_full_matrix_still_requires_macos_seal_and_windows_prerequisite_checks(self):
        for name in [module.WINDOWS, *module.MACOS]:
            data = fixture(False)
            job(data, name)["steps"][0]["conclusion"] = "failure"
            with self.assertRaises(AssertionError):
                check(data)


if __name__ == "__main__":
    unittest.main()
