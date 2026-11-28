#!/usr/bin/env python3
"""Record and stop the exact process and temporary database launched by E2E."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


def regular_text(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise ValueError(f"ownership record is not our regular file: {path}")
    if metadata.st_size > 16384:
        raise ValueError(f"ownership record is too large: {path}")
    return path.read_text()


def process_identity(pid):
    if not isinstance(pid, int) or pid <= 1:
        raise ValueError("invalid recorded server PID")
    if sys.platform == "linux":
        proc = Path(f"/proc/{pid}")
        try:
            uid = proc.stat().st_uid
            fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        except FileNotFoundError:
            return None
        if fields[0] == "Z":
            return None
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return f"{boot}:{uid}:{fields[19]}"
    result = subprocess.run(
        ["ps", "-p", str(pid), "-o", "lstart=", "-o", "uid=", "-o", "stat="],
        capture_output=True, text=True, check=False,
    )
    value = result.stdout.strip()
    if result.returncode != 0 or not value or value.split()[-1].startswith("Z"):
        return None
    # State (running/sleeping) can change without changing process identity.
    return " ".join(value.split()[:-1])


def has_launch_context(pid, token, directory, repository):
    expected = {
        f"ANNEX_E2E_OWNER_TOKEN={token}",
        f"ANNEX_DB_PATH={directory}/annex.db",
        f"ANNEX_E2E_REPOSITORY={repository}",
    }
    try:
        if sys.platform == "linux":
            actual = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
            return all(value.encode() in actual for value in expected)
        result = subprocess.run(
            ["ps", "eww", "-p", str(pid), "-o", "command="],
            capture_output=True, text=True, check=False,
        )
        return result.returncode == 0 and all(
            re.search(r"(?:^|\s)" + re.escape(value) + r"(?:\s|$)", result.stdout)
            for value in expected
        )
    except FileNotFoundError:
        return False


def write_record(path, text, written):
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as output:
            output.write(text)
        # Publish without replacing a file left by another launch. Keep the
        # exact inode and contents so failure recovery removes only our writes.
        metadata = os.stat(temporary)
        os.link(temporary, path)
        written.append((path, (metadata.st_dev, metadata.st_ino), text))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def owner_path(args):
    return Path(str(args.pid_file) + ".owner.json")


def validate_directory(directory, identity):
    if directory.is_symlink() or directory.resolve() != directory:
        raise ValueError("recorded database directory was replaced with a link")
    metadata = directory.stat()
    if [metadata.st_dev, metadata.st_ino] != identity:
        raise ValueError("recorded database directory was replaced")
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise ValueError("recorded database directory has different ownership")


def validate_written_records(written):
    for path, identity, contents in written:
        metadata = path.lstat()
        if (metadata.st_dev, metadata.st_ino) != identity or regular_text(path) != contents:
            raise ValueError(f"launch record changed during failed startup: {path}")


def rollback_record(state, written):
    directory = Path(state["databaseDir"])
    validate_directory(directory, state["directoryIdentity"])
    validate_written_records(written)
    if state["processIdentity"] is None:
        if process_identity(state["pid"]) is not None:
            raise ValueError("launch ownership was not established; preserve the active process")
    else:
        stop_process(state)
    validate_directory(directory, state["directoryIdentity"])
    validate_written_records(written)
    if process_identity(state["pid"]) is not None:
        raise ValueError("PID is active after failed startup; preserve the launch state")
    # Only this launch's freshly allocated directory and exact metadata writes
    # are eligible. A pre-existing or altered pointer is never unlinked.
    shutil.rmtree(directory)
    for path, _, _ in reversed(written):
        if path.parent != directory:
            path.unlink()


def record(args):
    token = os.environ.get("ANNEX_E2E_OWNER_TOKEN", "")
    if not token or len(token) != 32 or any(c not in "0123456789abcdef" for c in token):
        raise ValueError("missing E2E launch token")
    directory = args.database_dir
    if not directory.name.startswith("annex-e2e-"):
        raise ValueError("database directory was not allocated for this E2E run")
    directory_identity = [int(value) for value in args.directory_identity.split(":")]
    if len(directory_identity) != 2:
        raise ValueError("invalid pre-launch database directory identity")
    validate_directory(directory, directory_identity)
    repository = str(args.repository.resolve())
    state = {
        "version": 1, "repository": repository,
        "pid": args.pid, "processIdentity": None, "token": token,
        "databaseDir": str(directory), "directoryIdentity": directory_identity,
    }
    written = []
    try:
        for _ in range(100):
            identity = process_identity(args.pid)
            if identity is None:
                raise ValueError("server exited before its ownership could be recorded")
            if has_launch_context(args.pid, token, directory, repository):
                state["processIdentity"] = identity
                break
            time.sleep(0.01)
        else:
            raise ValueError("server does not carry this run's launch token")
        for path, contents in (
            (directory / ".annex-e2e-owner", token + "\n"),
            (args.pid_file, str(args.pid) + "\n"),
            (args.dbdir_file, str(directory) + "\n"),
            (owner_path(args), json.dumps(state, sort_keys=True) + "\n"),
        ):
            write_record(path, contents, written)
    except (OSError, ValueError) as error:
        try:
            rollback_record(state, written)
        except (OSError, ValueError) as cleanup_error:
            raise ValueError(f"{error}; failed launch state retained: {cleanup_error}") from error
        raise


def validate(args, state):
    if state.get("version") != 1 or state.get("repository") != str(args.repository.resolve()):
        raise ValueError("server belongs to a different checkout or an unknown record version")
    pid = state["pid"]
    if regular_text(args.pid_file).strip() != str(pid):
        raise ValueError("PID file differs from the recorded launch")
    directory = Path(state["databaseDir"])
    if regular_text(args.dbdir_file).strip() != str(directory):
        raise ValueError("database pointer differs from the recorded launch")
    validate_directory(directory, state["directoryIdentity"])
    if regular_text(directory / ".annex-e2e-owner").strip() != state["token"]:
        raise ValueError("database directory does not carry the recorded launch token")
    identity = process_identity(pid)
    if identity is not None and (
        identity != state["processIdentity"] or not has_launch_context(
            pid, state["token"], directory, state["repository"]
        )
    ):
        raise ValueError("recorded PID now identifies a different process")
    return identity, directory


def stop_process(state):
    pid = state["pid"]
    descriptor = None
    try:
        if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            try:
                descriptor = os.pidfd_open(pid)
            except ProcessLookupError:
                return
        # Recheck after opening the handle; a reused numeric PID is never signalled.
        current = process_identity(pid)
        if current is None:
            return
        if current != state["processIdentity"] or not has_launch_context(
            pid, state["token"], state["databaseDir"], state["repository"]
        ):
            raise ValueError("server identity changed before shutdown")
        for sig, timeout in ((signal.SIGTERM, 10), (signal.SIGKILL, 2)):
            try:
                if descriptor is not None:
                    signal.pidfd_send_signal(descriptor, sig)
                    if select.select([descriptor], [], [], timeout)[0]:
                        return
                else:
                    if process_identity(pid) != state["processIdentity"]:
                        return
                    os.kill(pid, sig)
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        if process_identity(pid) != state["processIdentity"]:
                            return
                        time.sleep(0.05)
            except ProcessLookupError:
                return
        raise ValueError("owned server did not stop; its database and records are preserved")
    finally:
        if descriptor is not None:
            os.close(descriptor)


def stop(args):
    path = owner_path(args)
    if not path.exists() and not path.is_symlink():
        if args.pid_file.exists() or args.pid_file.is_symlink() or args.dbdir_file.exists() or args.dbdir_file.is_symlink():
            raise ValueError("legacy or incomplete E2E state has no launch record; preserve it and inspect its original owner")
        return
    original = regular_text(path)
    state = json.loads(original)
    identity, directory = validate(args, state)
    if identity is not None:
        print(f"[e2e] Stopping owned server (PID {state['pid']})...")
        stop_process(state)
    # Validate again before deleting data; changed metadata is retained for inspection.
    if regular_text(path) != original:
        raise ValueError("ownership record changed during shutdown")
    identity, directory = validate(args, state)
    if identity is not None:
        raise ValueError("server remains active; preserving its database")
    shutil.rmtree(directory)
    args.pid_file.unlink()
    args.dbdir_file.unlink()
    path.unlink()


def lock(args):
    path = Path(str(args.pid_file) + ".lock")
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise ValueError(f"lifecycle lock is not our regular file: {path}")
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise ValueError(f"another E2E start/stop owns {path}") from error
    # The lifecycle shell inherits the locked descriptor. The launched server
    # closes FD 9, so a successful start does not lock out a later stop.
    if descriptor != 9:
        os.dup2(descriptor, 9)
        os.close(descriptor)
    os.set_inheritable(9, True)
    command = 'source "$1"; PORT="$2"; PID_FILE="$3"; DB_DIR_FILE="$4"; LOG_FILE="$5"; "$6"'
    os.execvp("bash", [
        "bash", "-c", command, "e2e-lifecycle",
        str(args.repository / "scripts/e2e-server.sh"), str(args.port),
        str(args.pid_file), str(args.dbdir_file), str(args.log_file), args.command,
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("record", "stop", "lock"))
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--pid-file", type=Path, required=True)
    parser.add_argument("--dbdir-file", type=Path, required=True)
    parser.add_argument("--pid", type=int)
    parser.add_argument("--database-dir", type=Path)
    parser.add_argument("--directory-identity")
    parser.add_argument("--port", type=int)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--command", choices=("start_server_locked", "stop_server_locked", "restart_server_locked"))
    args = parser.parse_args()
    try:
        if args.action == "record":
            if args.pid is None or args.database_dir is None or args.directory_identity is None:
                parser.error("record requires --pid, --database-dir and --directory-identity")
            record(args)
        elif args.action == "lock":
            if args.command is None or args.port is None or args.log_file is None:
                parser.error("lock requires --command, --port and --log-file")
            lock(args)
        else:
            stop(args)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"[e2e] ERROR: {error}; no unowned process or directory will be removed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
