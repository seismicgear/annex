#!/usr/bin/env python3
"""Extract only the pinned public Emscripten archive into a private generation."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import zipfile

MAX_ARCHIVE = 2 * 1024 ** 3
MAX_EXPANDED = 8 * 1024 ** 3
MAX_FILE = 2 * 1024 ** 3
MAX_ENTRIES = 200000


def require(value):
    if not value:
        raise RuntimeError('ANNEX_EMSCRIPTEN_SOURCE_REFUSED')


def relative(value):
    require(isinstance(value, str) and 0 < len(value) <= 2048 and '\\' not in value and ':' not in value
            and not any(ord(c) < 32 for c in value))
    parts = PurePosixPath(value).parts
    require(parts and parts[0] == 'install' and all(p not in ('', '.', '..') for p in parts))
    return '/'.join(parts[1:])


def extract(archive, expected, output, kind):
    archive, output = Path(archive), Path(output)
    require(archive.is_absolute() and output.is_absolute() and archive.resolve(strict=True) == archive
            and output.resolve(strict=False) == output and not output.exists())
    info = archive.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not getattr(info, 'st_file_attributes', 0) & 0x400
            and 0 < info.st_size <= MAX_ARCHIVE)
    handle = os.open(archive, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0))
    try:
        held = os.fstat(handle)
        require((held.st_dev, held.st_ino, held.st_size) == (info.st_dev, info.st_ino, info.st_size))
        with os.fdopen(handle, 'rb', closefd=False) as stream:
            digest = hashlib.sha256()
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
            require(digest.hexdigest() == expected)
            stream.seek(0)
            container = zipfile.ZipFile(stream) if kind == 'zip' else tarfile.open(fileobj=stream, mode='r:xz')
            with container:
                entries = container.infolist() if kind == 'zip' else container.getmembers()
                require(0 < len(entries) <= MAX_ENTRIES)
                indexed, folded, total = {}, set(), 0
                for entry in entries:
                    name = relative(entry.filename if kind == 'zip' else entry.name)
                    if not name:
                        require(entry.is_dir() if kind == 'zip' else entry.isdir())
                        continue
                    require(name not in indexed and name.casefold() not in folded)
                    indexed[name] = entry
                    folded.add(name.casefold())
                output.mkdir(mode=0o700)
                for name, entry in indexed.items():
                    destination = output.joinpath(*name.split('/'))
                    destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                    directory = entry.is_dir() if kind == 'zip' else entry.isdir()
                    if directory:
                        destination.mkdir(mode=0o700, exist_ok=True)
                        continue
                    actual, visited = entry, {name}
                    if kind == 'zip':
                        mode = actual.external_attr >> 16
                        require(not stat.S_ISLNK(mode) and not actual.flag_bits & 1)
                        length = actual.file_size
                        reader = container.open(actual)
                    else:
                        for _ in range(16):
                            if actual.isfile():
                                break
                            require(actual.issym() or actual.islnk())
                            if actual.islnk():
                                linked = relative(actual.linkname)
                            else:
                                target = PurePosixPath(actual.name).parent / actual.linkname
                                normalized = []
                                for component in target.parts:
                                    if component == '..':
                                        require(len(normalized) > 1)
                                        normalized.pop()
                                    elif component != '.':
                                        normalized.append(component)
                                linked = relative('/'.join(normalized))
                            require(linked not in visited and linked in indexed)
                            visited.add(linked)
                            actual = indexed[linked]
                        require(actual.isfile())
                        mode, length = actual.mode, actual.size
                        reader = container.extractfile(actual)
                    require(0 <= length <= MAX_FILE and reader is not None)
                    total += length
                    require(total <= MAX_EXPANDED)
                    written = 0
                    with reader, destination.open('xb') as out:
                        os.chmod(destination, 0o700 if mode & 0o111 or name.endswith(('.exe', '.bat', '.cmd')) else 0o600)
                        while written < length:
                            chunk = reader.read(min(65536, length - written))
                            require(chunk)
                            written += len(chunk)
                            out.write(chunk)
                        require(not reader.read(1))
        after = os.fstat(handle)
        named = archive.lstat()
        require((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                == (held.st_dev, held.st_ino, held.st_size, held.st_mtime_ns, held.st_ctime_ns))
        require((named.st_dev, named.st_ino, named.st_size, named.st_mtime_ns, named.st_ctime_ns)
                == (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
        require((named.st_dev, named.st_ino, named.st_size, named.st_mtime_ns)
                == (held.st_dev, held.st_ino, held.st_size, held.st_mtime_ns))
        require((output / 'emscripten/emscripten-version.txt').read_text().strip().strip('"') in ('7.0.3', '7.0.2-git'))
    except BaseException:
        if output.exists():
            shutil.rmtree(output)
        raise
    finally:
        os.close(handle)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--archive', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--kind', choices=['tar.xz', 'zip'], required=True)
    args = parser.parse_args()
    extract(args.archive, args.sha256, args.output, args.kind)
