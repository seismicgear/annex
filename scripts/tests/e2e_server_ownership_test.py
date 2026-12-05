#!/usr/bin/env python3
"""Behavioral checks for E2E ownership, foreign state, and normal lifecycle."""

import fcntl
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import uuid


REPO = Path(__file__).resolve().parents[2]
SCRIPT = Path(os.environ.get("ANNEX_E2E_TEST_SCRIPT", REPO / "scripts/e2e-server.sh"))
OWNER = REPO / "scripts/e2e-server-owner.py"
LISTENER = """import socket,time
s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(8)
print(s.getsockname()[1],flush=True)
time.sleep(120)
"""
HEALTH = """import http.server,os
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200); self.end_headers(); self.wfile.write(b'{\"ok\":true}')
 def log_message(self,*args): pass
http.server.HTTPServer(('127.0.0.1',int(os.environ['ANNEX_PORT'])),Handler).serve_forever()
"""


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="annex-lifecycle-test-")
        self.root = Path(self.temporary.name).resolve()
        self.pid_file = self.root / "pid"
        self.dbdir_file = self.root / "dbdir"
        self.owner_file = Path(str(self.pid_file) + ".owner.json")
        self.environment = os.environ.copy()
        self.environment.pop("ANNEX_AUDIT_CHILD", None)
        self.environment["TMPDIR"] = str(self.root)
        self.processes = []
        self.port = self.available_port()

    def tearDown(self):
        # Only processes launched by this test are signalled. No port discovery.
        for process in reversed(self.processes):
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            if process.stdout:
                process.stdout.close()
        self.temporary.cleanup()

    @staticmethod
    def available_port():
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            return listener.getsockname()[1]

    def listener(self, token=None):
        environment = self.environment.copy()
        if token:
            environment["ANNEX_E2E_OWNER_TOKEN"] = token
            environment["ANNEX_DB_PATH"] = str(self.root / "annex-e2e-db/annex.db")
            environment["ANNEX_E2E_REPOSITORY"] = str(REPO)
        process = subprocess.Popen(
            [sys.executable, "-u", "-c", LISTENER], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, env=environment,
        )
        self.processes.append(process)
        self.port = int(process.stdout.readline())
        return process

    def sleeper(self):
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        self.processes.append(process)
        return process

    def connected_client(self):
        process = subprocess.Popen([
            sys.executable, "-u", "-c",
            "import socket,sys,time; s=socket.create_connection(('127.0.0.1',int(sys.argv[1]))); print('connected',flush=True); time.sleep(120)",
            str(self.port),
        ], stdout=subprocess.PIPE, text=True)
        self.processes.append(process)
        self.assertEqual(process.stdout.readline().strip(), "connected")
        return process

    def harness(self, action, **environment):
        command = (
            'source "$1"; PORT="$2"; PID_FILE="$3"; DB_DIR_FILE="$4"; '
            'LOG_FILE="$5"; "$6"'
        )
        return subprocess.run(
            ["bash", "-c", command, "fixture", str(SCRIPT), str(self.port),
             str(self.pid_file), str(self.dbdir_file), str(self.root / "server.log"), action],
            capture_output=True, text=True, env={**self.environment, **environment}, timeout=20,
        )

    def owned_listener(self):
        token = uuid.uuid4().hex
        directory = self.root / "annex-e2e-db"
        directory.mkdir()
        (directory / "sentinel").write_text("owned database")
        metadata = directory.stat()
        process = self.listener(token)
        result = self.record(process, directory, token, metadata)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return process, directory

    def record(self, process, directory, token, metadata):
        return subprocess.run(
            [sys.executable, str(OWNER), "record", "--repository", str(REPO),
             "--pid-file", str(self.pid_file), "--dbdir-file", str(self.dbdir_file),
             "--pid", str(process.pid), "--database-dir", str(directory),
             "--directory-identity", f"{metadata.st_dev}:{metadata.st_ino}"],
            env={**self.environment, "ANNEX_E2E_OWNER_TOKEN": token}, timeout=15,
            capture_output=True, text=True,
        )

    def assert_refused_and_alive(self, process, action="stop_server"):
        result = self.harness(action)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIsNone(process.poll(), result.stdout + result.stderr)
        self.assertNotIn("Server ready", result.stdout)
        return result

    def test_stop_preserves_unowned_listener_and_client(self):
        listener = self.listener()
        client = self.connected_client()
        result = self.assert_refused_and_alive(listener)
        self.assertIsNone(client.poll())
        self.assertIn("unowned", result.stdout)

    def test_start_preserves_unowned_listener_before_build(self):
        result = self.assert_refused_and_alive(self.listener(), "start_server")
        self.assertNotIn("Preparing ZK", result.stdout)

    def test_legacy_pid_and_database_pointers_are_not_ownership(self):
        process = self.sleeper()
        foreign = self.root / "unrelated-data"
        foreign.mkdir()
        sentinel = foreign / "sentinel"
        sentinel.write_text("keep")
        self.pid_file.write_text(str(process.pid))
        self.dbdir_file.write_text(str(foreign))
        self.assert_refused_and_alive(process)
        self.assertEqual(sentinel.read_text(), "keep")

    def test_normal_owned_shutdown_preserves_connected_client(self):
        process, directory = self.owned_listener()
        client = self.connected_client()
        result = self.harness("stop_server")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIsNotNone(process.poll())
        self.assertIsNone(client.poll())
        self.assertFalse(directory.exists())
        self.assertFalse(self.owner_file.exists())
        self.assertFalse(self.pid_file.exists())
        self.assertFalse(self.dbdir_file.exists())
        self.assertEqual(self.harness("stop_server").returncode, 0)

    def test_forged_pid_pointer_preserves_both_processes(self):
        owned, directory = self.owned_listener()
        foreign = self.sleeper()
        self.pid_file.write_text(str(foreign.pid))
        self.assert_refused_and_alive(foreign)
        self.assertIsNone(owned.poll())
        self.assertTrue(directory.exists())

    def test_forged_database_pointer_preserves_both_directories(self):
        owned, directory = self.owned_listener()
        foreign = self.root / "unrelated-data"
        foreign.mkdir()
        (foreign / "sentinel").write_text("keep")
        self.dbdir_file.write_text(str(foreign))
        self.assert_refused_and_alive(owned)
        self.assertTrue(directory.exists())
        self.assertEqual((foreign / "sentinel").read_text(), "keep")

    def test_reused_pid_identity_is_not_signalled(self):
        owned, directory = self.owned_listener()
        state = json.loads(self.owner_file.read_text())
        state["processIdentity"] += ":stale"
        self.owner_file.write_text(json.dumps(state))
        self.assert_refused_and_alive(owned)
        self.assertTrue(directory.exists())

    def test_foreign_checkout_cannot_stop_recorded_server(self):
        owned, directory = self.owned_listener()
        state = json.loads(self.owner_file.read_text())
        state["repository"] = str(self.root / "another-checkout")
        self.owner_file.write_text(json.dumps(state))
        self.assert_refused_and_alive(owned)
        self.assertTrue(directory.exists())

    def test_replaced_directory_is_not_deleted(self):
        owned, directory = self.owned_listener()
        directory.rename(self.root / "saved-original")
        directory.mkdir()
        (directory / "sentinel").write_text("foreign replacement")
        self.assert_refused_and_alive(owned)
        self.assertEqual((directory / "sentinel").read_text(), "foreign replacement")

    def test_directory_symlink_is_not_followed(self):
        owned, directory = self.owned_listener()
        original = self.root / "saved-original"
        directory.rename(original)
        directory.symlink_to(original, target_is_directory=True)
        self.assert_refused_and_alive(owned)
        self.assertTrue((original / "sentinel").exists())

    def test_missing_directory_token_preserves_state(self):
        owned, directory = self.owned_listener()
        (directory / ".annex-e2e-owner").unlink()
        self.assert_refused_and_alive(owned)
        self.assertTrue((directory / "sentinel").exists())

    def test_exited_owned_process_allows_database_cleanup(self):
        owned, directory = self.owned_listener()
        owned.terminate()
        owned.wait(timeout=3)
        result = self.harness("stop_server")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(directory.exists())

    @unittest.skipUnless(shutil.which("flock"), "the separate UI audit requires the flock executable")
    def test_audit_lock_preserves_foreign_listener(self):
        process = self.listener()
        with (self.root / "annex-ui-audit.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.assert_refused_and_alive(process, "start_server")
            self.assertIn("UI audit", result.stdout)
            result = self.harness("start_server", ANNEX_AUDIT_CHILD="1")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unowned", result.stdout)
            self.assertIsNone(process.poll())

    def test_lifecycle_lock_preserves_server(self):
        process, directory = self.owned_listener()
        with Path(str(self.pid_file) + ".lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.assert_refused_and_alive(process)
            self.assertIn("another E2E start/stop", result.stdout + result.stderr)
            self.assertTrue(directory.exists())

    def test_lifecycle_does_not_require_flock_executable(self):
        binaries = self.root / "portable-bin"
        binaries.mkdir()
        for name in ("bash", "python3", "dirname", "lsof"):
            (binaries / name).symlink_to(shutil.which(name))
        result = self.harness("stop_server", PATH=str(binaries))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_partial_record_failure_removes_only_its_own_writes(self):
        token = uuid.uuid4().hex
        directory = self.root / "annex-e2e-db"
        directory.mkdir()
        metadata = directory.stat()
        process = self.listener(token)
        foreign = self.root / "unrelated-data"
        foreign.mkdir()
        (foreign / "sentinel").write_text("preserve")
        self.dbdir_file.write_text(str(foreign))
        foreign_pointer_inode = self.dbdir_file.stat().st_ino
        # The marker and PID publish first. An existing foreign DB pointer
        # forces the third write to fail without replacing that pointer.
        result = self.record(process, directory, token, metadata)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIsNotNone(process.poll())
        self.assertFalse(directory.exists())
        self.assertFalse(self.pid_file.exists())
        self.assertFalse(self.owner_file.exists())
        self.assertEqual(self.dbdir_file.read_text(), str(foreign))
        self.assertEqual(self.dbdir_file.stat().st_ino, foreign_pointer_inode)
        self.assertEqual((foreign / "sentinel").read_text(), "preserve")

    def prepare_launch_fixture(self):
        binaries = self.root / "bin"
        binaries.mkdir()
        health = self.root / "health.py"
        health.write_text(HEALTH)
        for name in ("node", "npx"):
            executable = binaries / name
            executable.write_text("#!/usr/bin/env bash\nexit 0\n")
            executable.chmod(0o700)
        cargo = binaries / "cargo"
        cargo.write_text('#!/usr/bin/env bash\nif [ "$1" = build ]; then exit 0; fi\nexec python3 "$ANNEX_TEST_HEALTH"\n')
        cargo.chmod(0o700)
        self.environment["PATH"] = str(binaries) + os.pathsep + self.environment["PATH"]
        self.environment["ANNEX_TEST_HEALTH"] = str(health)
        return cargo

    def test_early_exit_leaves_no_stale_launch_and_allows_next_start(self):
        cargo = self.prepare_launch_fixture()
        normal = cargo.read_text()
        cargo.write_text('#!/usr/bin/env bash\nif [ "$1" = build ]; then exit 0; fi\nexit 23\n')
        result = self.harness("start_server")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Server ready", result.stdout)
        database_line = next(line for line in result.stdout.splitlines() if "Starting server (db:" in line)
        directory = Path(database_line.split("(db: ", 1)[1].split(", log:", 1)[0])
        self.assertFalse(directory.exists(), result.stdout + result.stderr)
        self.assertFalse(self.pid_file.exists())
        self.assertFalse(self.dbdir_file.exists())
        self.assertFalse(self.owner_file.exists())
        cargo.write_text(normal)
        try:
            result = self.harness("start_server")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        finally:
            result = self.harness("stop_server")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_start_restart_and_stop_use_actual_launch_receipt(self):
        # Only compilers are replaced with bounded fixtures. The real shell
        # lifecycle, process identity, HTTP health check and cleanup execute.
        self.prepare_launch_fixture()
        try:
            result = self.harness("start_server")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            first = json.loads(self.owner_file.read_text())
            self.assertIn("Server ready", result.stdout)
            result = self.harness("restart_server")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            second = json.loads(self.owner_file.read_text())
            self.assertNotEqual(first["token"], second["token"])
            self.assertFalse(Path(first["databaseDir"]).exists())
            self.assertTrue(Path(second["databaseDir"]).exists())
        finally:
            result = self.harness("stop_server")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.owner_file.exists())


if __name__ == "__main__":
    if not shutil.which("lsof"):
        sys.exit("lsof is required to exercise the actual E2E lifecycle")
    unittest.main(verbosity=2)
