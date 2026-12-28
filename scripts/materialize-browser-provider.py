#!/usr/bin/env python3
"""Materialize the exact admitted RTC native provider into an external build generation."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile

ARCHIVE_BYTES = 75433454
ARCHIVE_SHA256 = '57951d43dec3d3bf77ebb6bffbc32e911c0bb6b044f7394a6c6749dd61920ef1'
ARCHIVE_ROOT = 'boringssl-9c0e2c3d9b4a4ba34906f49a611514e32a2a422b'
PARTS = [
    (8000001, 'a862874d8054c984cb38ff2f79435d770d85fea17d2cead8f178d06008fcb2b7'),
    (8000001, 'c66a3db052382e22dc39e94ba9e5791009d7b2838e66124a8a778650698a1179'),
    (8000001, '42c1711156f778424098bec94a08e9fee5cd20822ee989aaaa5fedbac2cc788e'),
    (8000001, '93100563cffb90b2df033c134928144589d6bff729872b3196d93d567211b3f3'),
    (8000001, '1a84f0d2d9f6079cedafa9f93e4bb02a31ccda65fe7b0adb7b6e3be538572b48'),
    (8000001, 'db92b0ddbac11869f8c159cb6c80f32ab748132dfcf9987d0fa4cabd85301989'),
    (8000001, '43b83744e3401d1f2c55e168c207980ec6500a347202247f7bd231f485ae1521'),
    (8000001, 'e1b9fa7bd9b79fc544fc9184d6a5d4971a8eb7b9726cf8abee542006b650302a'),
    (8000001, 'a8a31866cd4d79b9160365948cc88b8a31ce0a659cd46c0a9c5e562c536beea1'),
    (3433445, 'c7e79da3a9a29ff4fab883d5550ead52318f3d324eec8d55471085b6719fa647'),
]


def require(value):
    if not value:
        raise RuntimeError('ANNEX_NATIVE_PROVIDER_REFUSED')


def identity(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns) if os.name == 'nt' else (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def ordinary(path, directory=False):
    value = path.lstat()
    require(not stat.S_ISLNK(value.st_mode) and not getattr(value, 'st_file_attributes', 0) & 0x400)
    require(stat.S_ISDIR(value.st_mode) if directory else stat.S_ISREG(value.st_mode) and value.st_nlink == 1)
    require(path.resolve(strict=True) == path)
    return value


def materialize(source, output):
    source = Path(source)
    output = Path(output)
    require(source.is_absolute() and output.is_absolute() and source.resolve(strict=True) == source)
    require(output.resolve(strict=False) == output and output != source and source not in output.parents)
    ordinary(output.parent, True)
    output.mkdir(mode=0o700)
    packed = output / 'source.tar.gz'
    full, size = hashlib.sha256(), 0
    with packed.open('xb') as archive:
        os.chmod(packed, 0o600)
        for index, (maximum, expected) in enumerate(PARTS):
            part = source / 'third_party/rtc/rtc-dtls/vendor/boringssl-source' / ('source.tar.gz.part-' + str(index))
            before = ordinary(part)
            require(before.st_size == maximum)
            descriptor = os.open(part, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0))
            digest, count = hashlib.sha256(), 0
            try:
                require(identity(os.fstat(descriptor)) == identity(before))
                with os.fdopen(descriptor, 'rb', closefd=False) as stream:
                    while True:
                        chunk = stream.read(65536)
                        if not chunk:
                            break
                        count += len(chunk)
                        size += len(chunk)
                        require(count <= maximum and size <= ARCHIVE_BYTES)
                        digest.update(chunk)
                        full.update(chunk)
                        archive.write(chunk)
                require(count == maximum and digest.hexdigest() == expected
                        and identity(os.fstat(descriptor)) == identity(before)
                        and identity(ordinary(part)) == identity(before))
            finally:
                os.close(descriptor)
        require(size == ARCHIVE_BYTES and full.hexdigest() == ARCHIVE_SHA256)
        archive.flush()
        os.fsync(archive.fileno())
    target = output / 'source'
    target.mkdir(mode=0o700)
    seen, folded, total = set(), set(), 0
    with tarfile.open(packed, mode='r|gz') as archive:
        for index, entry in enumerate(archive):
            require(index < 10000 and (entry.isfile() or entry.isdir()))
            path = PurePosixPath(entry.name)
            require(not path.is_absolute() and path.parts and path.parts[0] == ARCHIVE_ROOT
                    and all(p not in ('', '.', '..') and '\\' not in p and ':' not in p
                            and not p.endswith(('.', ' ')) for p in path.parts))
            if len(path.parts) == 1:
                require(entry.isdir())
                continue
            relative = '/'.join(path.parts[1:])
            require(relative not in seen and relative.casefold() not in folded)
            seen.add(relative)
            folded.add(relative.casefold())
            destination = target.joinpath(*path.parts[1:])
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            for ancestor in destination.parents:
                if ancestor == output:
                    break
                ordinary(ancestor, True)
            if entry.isdir():
                destination.mkdir(mode=0o700, exist_ok=True)
                continue
            require(0 <= entry.size <= 16 * 1024 * 1024)
            total += entry.size
            require(total <= 300 * 1024 * 1024)
            stream = archive.extractfile(entry)
            require(stream is not None)
            copied = 0
            with stream, destination.open('xb') as out:
                os.chmod(destination, 0o700 if entry.mode & 0o111 else 0o600)
                while copied < entry.size:
                    chunk = stream.read(min(65536, entry.size - copied))
                    require(chunk)
                    copied += len(chunk)
                    out.write(chunk)
                require(not stream.read(1))
    packed.unlink()
    ordinary(target / 'include/openssl/prefix_symbols.h')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    materialize(args.source, args.output)
