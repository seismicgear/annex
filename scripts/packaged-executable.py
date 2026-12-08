#!/usr/bin/env python3
"""Measure the actual final package and optionally retain its fixed native members.

Tauri patches its bundle marker and macOS seals executable bytes after compilation.
Only package members are release identities; compiler output is never substituted.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tarfile
import tempfile

MAX_EXECUTABLE = 1024 ** 3
MAGIC = {
    "nsis": (b"MZ",), "msi": (b"MZ",), "deb": (b"\x7fELF",),
    "appimage": (b"\x7fELF",),
    "dmg": (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"),
    "app": (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"),
}
MAC_MEMBERS = {
    "Annex.app/Contents/MacOS/annex-desktop": "annex-desktop",
    "Annex.app/Contents/XPCServices/com.annex.desktop.installer.xpc/Contents/MacOS/annex-macos-updater": "annex-macos-updater",
}


@contextmanager
def output_file(directory, name):
    if directory is None:
        yield None
        return
    target = directory / name
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as output:
        yield output
        output.flush()
        os.fsync(output.fileno())


def hash_stream(stream, kind, output=None):
    first = stream.read(4096)
    if not any(first.startswith(magic) for magic in MAGIC[kind]):
        raise ValueError("Packaged executable has the wrong native format")
    digest, size = hashlib.sha256(first), len(first)
    if output is not None:
        output.write(first)
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        size += len(block)
        if size > MAX_EXECUTABLE:
            raise ValueError("Packaged executable exceeds the size limit")
        digest.update(block)
        if output is not None:
            output.write(block)
    return dict(sha256=digest.hexdigest(), size=size)


def hash_regular(path, kind, directory=None, name="annex-desktop"):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or not 0 < metadata.st_size <= MAX_EXECUTABLE:
        raise ValueError("Expected a regular packaged executable")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream, output_file(directory, name) as output:
        before = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino, before.st_size) != (metadata.st_dev, metadata.st_ino, metadata.st_size):
            raise ValueError("Packaged executable changed before hashing")
        result = hash_stream(stream, kind, output)
        after = os.fstat(stream.fileno())
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
    ) or result["size"] != metadata.st_size:
        raise ValueError("Packaged executable changed while hashing")
    return result


def hash_tar(stream, kind, directory=None):
    expected = {"usr/bin/annex-desktop": "annex-desktop"} if kind == "deb" else MAC_MEMBERS
    found, count, expanded = {}, 0, 0
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for entry in archive:
            count += 1
            expanded += entry.size
            if count > 100000 or entry.size < 0 or expanded > 8 * 1024 ** 3:
                raise ValueError("Native package exceeds its expanded bound")
            member = str(PurePosixPath(entry.name))
            if member not in expected:
                continue
            name = expected[member]
            if name in found or not entry.isfile() or not 0 < entry.size <= MAX_EXECUTABLE:
                raise ValueError("Duplicate, linked or oversized native executable")
            with archive.extractfile(entry) as executable, output_file(directory, name) as output:
                result = hash_stream(executable, kind, output)
            if result["size"] != entry.size:
                raise ValueError("Truncated native executable")
            found[name] = result
    if set(found) != set(expected.values()):
        raise ValueError("Native package is missing a required executable")
    return found


def hash_deb_tar(stream):
    return hash_tar(stream, "deb")["annex-desktop"]


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, timeout=180,
                          creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)


def inspect(package, kind, native_directory=None):
    selected = package.lstat()
    if not stat.S_ISREG(selected.st_mode) or not 0 < selected.st_size <= 2 * 1024 ** 3:
        raise ValueError("Expected a bounded ordinary package")
    package = package.resolve(strict=True)
    if native_directory is not None:
        native_directory = native_directory.absolute()
        native_directory.mkdir(mode=0o700)
        if native_directory.is_symlink():
            raise ValueError("Native output must be an ordinary new directory")
    if kind == "appimage":
        members = {"annex-desktop": hash_regular(package,kind,native_directory)}
    elif kind == "app":
        with package.open("rb") as compressed:
            import gzip
            with gzip.GzipFile(fileobj=compressed) as stream:
                members = hash_tar(stream,kind,native_directory)
    elif kind == "deb":
        child = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(package)], stdout=subprocess.PIPE)
        try:
            members = hash_tar(child.stdout,"deb",native_directory)
            if child.wait(timeout=30) != 0:
                raise ValueError("Debian package reader failed")
        finally:
            child.stdout.close()
            if child.poll() is None:
                child.kill()
            child.wait()
    else:
        with tempfile.TemporaryDirectory(prefix="annex-packaged-executable-") as temporary:
            root = Path(temporary).resolve(strict=True)
            if kind in ("nsis", "msi"):
                reader = os.environ.get("ANNEX_7ZIP_BINARY", "7z")
                member = "annex-desktop.exe" if kind == "nsis" else "app.cab"
                run(reader,"e",str(package),member,"-o"+str(root),"-y","-bso0","-bsp0")
                executable = root / member
                if kind == "msi":
                    run(reader,"e",str(executable),"Path","-o"+str(root),"-y","-bso0","-bsp0")
                    executable = root / "Path"
                members = {"annex-desktop": hash_regular(executable,kind,native_directory)}
            elif kind == "dmg":
                mount = root / "mounted"
                mount.mkdir()
                run("hdiutil","attach",str(package),"-readonly","-nobrowse","-mountpoint",str(mount))
                try:
                    members = {}
                    for member,name in MAC_MEMBERS.items():
                        executable = mount / member
                        if not executable.resolve(strict=True).is_relative_to(mount):
                            raise ValueError("DMG executable escapes its package")
                        members[name] = hash_regular(executable,kind,native_directory,name)
                finally:
                    run("hdiutil","detach",str(mount))
            else:
                raise ValueError("Unsupported native package format")
    result = dict(members["annex-desktop"])
    if native_directory is not None:
        result["native_files"] = [{"name":name,**value} for name,value in sorted(members.items())]
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--kind", choices=MAGIC, required=True)
    parser.add_argument("--native-directory", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(inspect(args.package,args.kind,args.native_directory)))
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        print(str(error),file=sys.stderr)
        sys.exit(1)
