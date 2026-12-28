#!/usr/bin/env python3
"""Package or materialize the exact maintained offline binding-tool source closure."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tarfile
import tempfile
import tomllib

TOOL = 'wasm-bindgen-cli'
VERSION = '0.2.108'
PACKAGE = '44ec68e22cd8878c34e01b55fc514eaf75bd3b1c2d095deeb022fa6f8856d174'
SCHEMA = 'annex-offline-tool-sources-v1'
PART_BYTES = 8_000_001
MAX_BYTES = 768 * 1024 * 1024
MAX_FILES = 32768
MAX_FILE = 64 * 1024 * 1024
HASH = re.compile(r'[a-f0-9]{64}')
PREFIX = 'third_party/rust/vendor/'


def require(value):
    if not value:
        raise ValueError('ANNEX_OFFLINE_TOOL_SOURCE_REFUSED')


def pairs(values):
    result = {}
    for key, value in values:
        require(key not in result)
        result[key] = value
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode() + b'\n'


def relative(value):
    require(isinstance(value, str) and 0 < len(value) <= 1024 and '\\' not in value and ':' not in value
            and not any(ord(c) < 32 or ord(c) == 127 for c in value))
    parts = value.split('/')
    require(all(p and p not in {'.', '..'} and not p.endswith(('.', ' ')) for p in parts))
    return parts


def identity(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns) if os.name == 'nt' else (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def ordinary(file, directory=False):
    file = Path(file)
    require(file.is_absolute() and file.resolve(strict=True) == file)
    for parent in [file, *file.parents]:
        meta = parent.lstat()
        require(not stat.S_ISLNK(meta.st_mode) and not getattr(meta, 'st_file_attributes', 0) & 0x400)
        if parent != file:
            require(stat.S_ISDIR(meta.st_mode))
    meta = file.lstat()
    require(stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode))
    return meta


def retained(file, maximum, effect=None):
    before = ordinary(file)
    require(0 <= before.st_size <= maximum)
    fd = os.open(file, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0))
    digest = hashlib.sha256()
    try:
        opened = os.fstat(fd)
        if os.name == 'nt':
            require(opened.st_size == before.st_size and opened.st_mtime_ns == before.st_mtime_ns)
        else:
            require(identity(opened) == identity(before))
        total = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            total += len(block)
            require(total <= maximum)
            digest.update(block)
            if effect:
                effect(block)
        after = os.fstat(fd)
        require(total == before.st_size and identity(after) == identity(opened)
                and identity(Path(file).lstat()) == identity(before))
        return digest.hexdigest(), total
    finally:
        os.close(fd)


def read_json(file, maximum=16 * 1024 * 1024):
    data = bytearray()
    retained(file, maximum, data.extend)
    return json.loads(data.decode('utf-8'), object_pairs_hook=pairs)


def check_packages(directory, packages, files):
    expected = {(v['name'], v['version']): v['checksum'] for v in packages}
    require(len(expected) == len(packages) and expected.get((TOOL, VERSION)) == PACKAGE)
    lock = directory / (TOOL + '-' + VERSION) / 'Cargo.lock'
    lock_data = bytearray()
    retained(lock, 4 * 1024 * 1024, lock_data.extend)
    locked = tomllib.loads(lock_data.decode('utf-8'))
    required = {(TOOL, VERSION): PACKAGE}
    for package in locked['package']:
        if package.get('source', '').startswith('registry+'):
            require(package['source'] == 'registry+https://github.com/rust-lang/crates.io-index'
                    and HASH.fullmatch(package.get('checksum', '')))
            required[(package['name'], package['version'])] = package['checksum']
        else:
            require(package['name'] == TOOL and package['version'] == VERSION)
    require(required == expected)
    inventory = {v['path']: v for v in files}
    for (name, version), checksum in expected.items():
        root = name + '-' + version
        metadata = read_json(directory / root / '.cargo-checksum.json')
        require(set(metadata) == {'package', 'files'} and metadata['package'] == checksum
                and isinstance(metadata['files'], dict))
        wanted = {root + '/' + key: value for key, value in metadata['files'].items()}
        actual = {key: value['sha256'] for key, value in inventory.items()
                  if key.startswith(root + '/') and key != root + '/.cargo-checksum.json'}
        require(wanted == actual)
    return hashlib.sha256(lock_data).hexdigest()


class PartsWriter:
    def __init__(self, directory):
        self.directory = directory
        self.output = None
        self.parts = []
        self.total = 0
        self.digest = hashlib.sha256()
        self.size = 0
        self.part_hash = None

    def write(self, value):
        count = len(value)
        require(self.total + count <= MAX_BYTES)
        self.digest.update(value)
        while value:
            if self.output is None:
                name = 'source.tar.gz.part-' + str(len(self.parts))
                self.output = open(self.directory / name, 'xb')
                os.chmod(self.directory / name, 0o600)
                self.parts.append({'name': name})
                self.size = 0
                self.part_hash = hashlib.sha256()
            chunk, value = value[:PART_BYTES - self.size], value[PART_BYTES - self.size:]
            self.output.write(chunk)
            self.part_hash.update(chunk)
            self.size += len(chunk)
            self.total += len(chunk)
            if self.size == PART_BYTES:
                self.finish_part()
        return count

    def flush(self):
        if self.output:
            self.output.flush()

    def finish_part(self):
        if self.output:
            self.output.flush()
            os.fsync(self.output.fileno())
            self.output.close()
            self.parts[-1].update(bytes=self.size, sha256=self.part_hash.hexdigest())
            self.output = None

    def finish(self):
        self.finish_part()
        return {'format': 'tar.gz', 'sha256': self.digest.hexdigest(), 'bytes': self.total, 'parts': self.parts}


def pack(vendor, inventory_file, destination):
    ordinary(vendor, True)
    inventory = read_json(inventory_file)
    require(inventory.get('repository') == 'seismicgear/annex' and isinstance(inventory.get('packages'), list)
            and isinstance(inventory.get('files'), list) and 0 < len(inventory['files']) <= MAX_FILES)
    require(not destination.exists())
    ordinary(destination.parent, True)
    rows = []
    for item in inventory['files']:
        require(item['path'].startswith(PREFIX) and HASH.fullmatch(item['sha256']))
        name = item['path'][len(PREFIX):]
        relative(name)
        mode = int(str(item.get('mode', '100644')), 8)
        require(mode in {0o100644, 0o100755})
        actual_hash, actual_bytes = retained(vendor.joinpath(*relative(name)), MAX_FILE)
        require(actual_hash == item['sha256'] and actual_bytes == item['bytes'])
        rows.append({'path': name, 'sha256': actual_hash, 'bytes': actual_bytes, 'mode': mode & 0o777})
    rows.sort(key=lambda v: v['path'])
    require(len({v['path'].casefold() for v in rows}) == len(rows))
    packages = sorted(inventory['packages'], key=lambda v: (v['name'], v['version']))
    require(all(set(v) == {'name', 'version', 'checksum'} and HASH.fullmatch(v['checksum']) for v in packages))
    lock_hash = check_packages(vendor, packages, rows)
    destination.mkdir(mode=0o700)
    completed = False
    writer = PartsWriter(destination)
    try:
        with gzip.GzipFile(filename='', mode='wb', fileobj=writer, compresslevel=9, mtime=0) as compressed:
            with tarfile.open(mode='w|', fileobj=compressed, format=tarfile.PAX_FORMAT) as archive:
                for item in rows:
                    source = vendor.joinpath(*relative(item['path']))
                    before = ordinary(source)
                    fd = os.open(source, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0))
                    try:
                        require(identity(os.fstat(fd)) == identity(before))
                        header = tarfile.TarInfo(item['path'])
                        header.size = item['bytes']
                        header.mode = item['mode']
                        header.mtime = 0
                        header.uid = header.gid = 0
                        header.uname = header.gname = ''
                        with os.fdopen(fd, 'rb', closefd=False) as stream:
                            archive.addfile(header, stream)
                        require(identity(os.fstat(fd)) == identity(before) and identity(source.lstat()) == identity(before))
                    finally:
                        os.close(fd)
                    digest, length = retained(source, MAX_FILE)
                    require(digest == item['sha256'] and length == item['bytes'])
        compressed = writer.finish()
        compressed['expandedBytes'] = sum(v['bytes'] for v in rows)
        manifest = {'schema': SCHEMA, 'version': 1, 'repository': 'seismicgear/annex',
                    'tool': {'name': TOOL, 'version': VERSION, 'packageSha256': PACKAGE, 'lockSha256': lock_hash},
                    'archive': compressed, 'packages': packages, 'files': rows}
        output = destination / 'source-manifest.json'
        with open(output, 'xb') as stream:
            os.chmod(output, 0o600)
            stream.write(canonical(manifest))
            stream.flush()
            os.fsync(stream.fileno())
        completed = True
        return {'directory': str(destination), 'manifestSha256': hashlib.sha256(canonical(manifest)).hexdigest(),
                'packages': len(packages), 'files': len(rows), 'archiveBytes': compressed['bytes']}
    finally:
        writer.finish_part()
        if not completed:
            shutil.rmtree(destination)


class PartReader(io.RawIOBase):
    def __init__(self, directory, archive):
        self.directory, self.archive = directory, archive
        self.index, self.current, self.remaining = 0, None, 0
        self.digest, self.total = hashlib.sha256(), 0

    def readable(self):
        return True

    def readinto(self, output):
        if self.current is None:
            if self.index >= len(self.archive['parts']):
                require(self.total == self.archive['bytes'] and self.digest.hexdigest() == self.archive['sha256'])
                return 0
            self.part = self.archive['parts'][self.index]
            self.file = self.directory / self.part['name']
            self.before = ordinary(self.file)
            self.current = os.open(self.file, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0))
            require(identity(os.fstat(self.current)) == identity(self.before))
            self.remaining = self.part['bytes']
            self.part_hash = hashlib.sha256()
        count = min(len(output), self.remaining)
        value = os.read(self.current, count)
        require(value or not self.remaining)
        output[:len(value)] = value
        self.remaining -= len(value)
        self.total += len(value)
        self.part_hash.update(value)
        self.digest.update(value)
        if not self.remaining:
            require(not os.read(self.current, 1) and self.part_hash.hexdigest() == self.part['sha256']
                    and identity(os.fstat(self.current)) == identity(self.before) and identity(self.file.lstat()) == identity(self.before))
            os.close(self.current)
            self.current = None
            self.index += 1
        return len(value)

    def close(self):
        if self.current is not None:
            os.close(self.current)
            self.current = None
        super().close()


class BoundedInflated:
    def __init__(self, stream, maximum):
        self.stream, self.maximum, self.total = stream, maximum, 0

    def read(self, size=-1):
        require(size >= 0)
        value = self.stream.read(min(size, self.maximum - self.total + 1))
        self.total += len(value)
        require(self.total <= self.maximum)
        return value


def validated_manifest(manifest):
    require(set(manifest) == {'schema', 'version', 'repository', 'tool', 'archive', 'packages', 'files'}
            and manifest['schema'] == SCHEMA and manifest['version'] == 1 and manifest['repository'] == 'seismicgear/annex'
            and manifest['tool']['name'] == TOOL and manifest['tool']['version'] == VERSION
            and manifest['tool']['packageSha256'] == PACKAGE and HASH.fullmatch(manifest['tool']['lockSha256']))
    archive, rows = manifest['archive'], manifest['files']
    require(set(archive) == {'format', 'sha256', 'bytes', 'parts', 'expandedBytes'} and archive['format'] == 'tar.gz'
            and HASH.fullmatch(archive['sha256']) and 0 < archive['bytes'] <= MAX_BYTES
            and 0 < archive['expandedBytes'] <= MAX_BYTES and 0 < len(archive['parts']) <= 128)
    require(sum(p['bytes'] for p in archive['parts']) == archive['bytes'])
    for index, part in enumerate(archive['parts']):
        require(set(part) == {'name', 'bytes', 'sha256'} and part['name'] == 'source.tar.gz.part-' + str(index)
                and type(part['bytes']) is int and 0 < part['bytes'] <= PART_BYTES and HASH.fullmatch(part['sha256']))
    require(isinstance(rows, list) and 0 < len(rows) <= MAX_FILES and rows == sorted(rows, key=lambda v: v['path']))
    paths = set()
    total = 0
    for row in rows:
        require(set(row) == {'path', 'sha256', 'bytes', 'mode'} and HASH.fullmatch(row['sha256'])
                and type(row['bytes']) is int and 0 <= row['bytes'] <= MAX_FILE and row['mode'] in {0o644, 0o755})
        relative(row['path'])
        require(row['path'].casefold() not in paths)
        paths.add(row['path'].casefold())
        total += row['bytes']
    require(total == archive['expandedBytes'])
    return {v['path']: v for v in rows}


def validate_tree(directory, wanted):
    present = set()
    directories = {''}
    for name in wanted:
        pieces = relative(name)
        directories.update('/'.join(pieces[:i]) for i in range(1, len(pieces)))
    for parent, names, files in os.walk(directory, followlinks=False):
        base = Path(parent)
        ordinary(base, True)
        for name in names:
            full = base / name
            require(full.relative_to(directory).as_posix() in directories)
            ordinary(full, True)
        for name in files:
            file = base / name
            key = file.relative_to(directory).as_posix()
            require(key in wanted and key not in present)
            digest, length = retained(file, MAX_FILE)
            require(digest == wanted[key]['sha256'] and length == wanted[key]['bytes'])
            present.add(key)
    require(present == set(wanted))


def materialize(directory, output, pin):
    require(HASH.fullmatch(pin))
    raw = bytearray()
    actual, _ = retained(directory / 'source-manifest.json', 16 * 1024 * 1024, raw.extend)
    require(actual == pin)
    manifest = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs)
    require(canonical(manifest) == raw)
    wanted = validated_manifest(manifest)
    ordinary(output.parent, True)
    lock_path = output.parent / (output.name + '.lock')
    lock = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    stage = None
    try:
        require(stat.S_ISREG(os.fstat(lock).st_mode) and os.fstat(lock).st_nlink == 1)
        if os.name == 'nt':
            import msvcrt
            if os.fstat(lock).st_size == 0:
                os.write(lock, b'0')
            os.lseek(lock, 0, os.SEEK_SET)
            msvcrt.locking(lock, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for part in manifest['archive']['parts']:
            digest, length = retained(directory / part['name'], PART_BYTES)
            require(digest == part['sha256'] and length == part['bytes'])
        if output.exists():
            ordinary(output, True)
            validate_tree(output, wanted)
            require(check_packages(output, manifest['packages'], manifest['files']) == manifest['tool']['lockSha256'])
        else:
            require(not output.is_symlink())
            stage = Path(tempfile.mkdtemp(prefix=output.name + '.pending-', dir=output.parent))
            with io.BufferedReader(PartReader(directory, manifest['archive']), 65536) as joined:
                with gzip.GzipFile(fileobj=joined, mode='rb') as compressed:
                    inflated = BoundedInflated(compressed, manifest['archive']['expandedBytes'] + len(wanted) * 4096 + 1024 * 1024)
                    seen = set()
                    with tarfile.open(fileobj=inflated, mode='r|') as archive:
                        for member in archive:
                            require(member.isfile() and not member.issym() and not member.islnk() and member.name in wanted
                                    and member.name not in seen and not member.sparse
                                    and set(member.pax_headers).issubset({'path'})
                                    and member.uid == 0 and member.gid == 0 and member.mtime == 0)
                            target = wanted[member.name]
                            require(member.size == target['bytes'] and member.mode == target['mode'])
                            file = stage.joinpath(*relative(member.name))
                            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                            ordinary(file.parent, True)
                            fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0),
                                         0o700 if target['mode'] & 0o111 else 0o600)
                            try:
                                stream = archive.extractfile(member)
                                digest, remaining = hashlib.sha256(), member.size
                                while remaining:
                                    chunk = stream.read(min(65536, remaining))
                                    require(chunk)
                                    digest.update(chunk)
                                    offset = 0
                                    while offset < len(chunk):
                                        written = os.write(fd, chunk[offset:])
                                        require(written > 0)
                                        offset += written
                                    remaining -= len(chunk)
                                require(not stream.read(1) and digest.hexdigest() == target['sha256'])
                                os.fsync(fd)
                            finally:
                                os.close(fd)
                            seen.add(member.name)
                    require(seen == set(wanted))
                    while True:
                        tail = inflated.read(65536)
                        if not tail:
                            break
                        require(not any(tail))
                require(not joined.read(1))
            validate_tree(stage, wanted)
            require(check_packages(stage, manifest['packages'], manifest['files']) == manifest['tool']['lockSha256'])
            os.rename(stage, output)
            stage = None
        require(retained(directory / 'source-manifest.json', 16 * 1024 * 1024)[0] == pin)
        return {'directory': str(output), 'manifestSha256': pin, 'packages': len(manifest['packages']), 'files': len(wanted)}
    finally:
        if stage:
            shutil.rmtree(stage)
        os.close(lock)



REGISTRY_SCHEMA = 'annex-offline-tool-registry-v1'
MAX_CRATE_BYTES = 64 * 1024 * 1024
MAX_REGISTRY_BYTES = 512 * 1024 * 1024
PACKAGE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}')
PACKAGE_VERSION = re.compile(r'[0-9][A-Za-z0-9.+-]{0,127}')


def package_name(name, version):
    require(isinstance(name, str) and PACKAGE_NAME.fullmatch(name)
            and isinstance(version, str) and PACKAGE_VERSION.fullmatch(version))
    return name + '-' + version


def read_registry_archive(directory, package, consume):
    root = package_name(package['name'], package['version'])
    require(HASH.fullmatch(package['checksum']))
    encoded = bytearray()
    digest, length = retained(directory / (root + '.crate'), MAX_CRATE_BYTES, encoded.extend)
    require(length > 0 and digest == package['checksum'])
    # Authentication covers the original registry archive, before decompression
    # or interpretation of any package-controlled path, lockfile or build code.
    names, count, expanded = set(), 0, 0
    with gzip.GzipFile(fileobj=io.BytesIO(encoded), mode='rb') as compressed:
        inflated = BoundedInflated(compressed, MAX_BYTES)
        with tarfile.open(fileobj=inflated, mode='r|') as archive:
            for member in archive:
                require(not member.issym() and not member.islnk() and not member.sparse)
                name = member.name.rstrip('/') if member.isdir() else member.name
                pieces = relative(name)
                require(pieces[0] == root)
                if member.isdir():
                    continue
                require(member.isfile() and len(pieces) > 1 and 0 <= member.size <= MAX_FILE
                        and pieces[1:] != ['.cargo-checksum.json'] and name.casefold() not in names)
                names.add(name.casefold())
                count += 1
                expanded += member.size
                require(count <= MAX_FILES and expanded <= MAX_BYTES)
                stream = archive.extractfile(member)
                require(stream is not None)
                consume('/'.join(pieces[1:]), 0o755 if member.mode & 0o111 else 0o644, member.size, stream)
                require(not stream.read(1))
        while True:
            tail = inflated.read(65536)
            if not tail:
                break
            require(not any(tail))
    require(count > 0)
    return length


def registry_plan(directory):
    ordinary(directory, True)
    documents = {}
    def document(name, mode, size, stream):
        if name in {'Cargo.lock', 'Cargo.toml'}:
            require(size <= 4 * 1024 * 1024 and name not in documents)
            documents[name] = stream.read(size)
            require(len(documents[name]) == size)
        else:
            remaining = size
            while remaining:
                chunk = stream.read(min(remaining, 65536))
                require(chunk)
                remaining -= len(chunk)
    read_registry_archive(directory, {'name': TOOL, 'version': VERSION, 'checksum': PACKAGE}, document)
    require(set(documents) == {'Cargo.lock', 'Cargo.toml'})
    manifest = tomllib.loads(documents['Cargo.toml'].decode('utf-8'))
    require(manifest['package']['name'] == TOOL and manifest['package']['version'] == VERSION)
    locked = tomllib.loads(documents['Cargo.lock'].decode('utf-8'))
    require(isinstance(locked.get('package'), list) and 0 < len(locked['package']) <= 512)
    required = {(TOOL, VERSION): PACKAGE}
    for package in locked['package']:
        package_name(package['name'], package['version'])
        if package.get('source'):
            require(package['source'] == 'registry+https://github.com/rust-lang/crates.io-index'
                    and HASH.fullmatch(package.get('checksum', '')))
            key = (package['name'], package['version'])
            require(key not in required)
            required[key] = package['checksum']
        else:
            require(package['name'] == TOOL and package['version'] == VERSION)
    packages = [{'name': name, 'version': version, 'checksum': checksum}
                for (name, version), checksum in sorted(required.items())]
    tool = {'name': TOOL, 'version': VERSION, 'packageSha256': PACKAGE,
            'lockSha256': hashlib.sha256(documents['Cargo.lock']).hexdigest()}
    identity = {'schema': REGISTRY_SCHEMA, 'version': 1, 'tool': tool, 'packages': packages}
    return {**identity, 'closureSha256': hashlib.sha256(canonical(identity)).hexdigest()}


def registry_materialize(directory, output, expected_closure):
    require(HASH.fullmatch(expected_closure))
    plan = registry_plan(directory)
    require(plan['closureSha256'] == expected_closure)
    ordinary(output.parent, True)
    lock_path = output.parent / (output.name + '.lock')
    lock = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    stage = None
    try:
        require(stat.S_ISREG(os.fstat(lock).st_mode) and os.fstat(lock).st_nlink == 1)
        if os.name == 'nt':
            import msvcrt
            if os.fstat(lock).st_size == 0:
                os.write(lock, b'0')
            os.lseek(lock, 0, os.SEEK_SET)
            msvcrt.locking(lock, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if output.exists():
            ordinary(output, True)
        else:
            require(not output.is_symlink())
            stage = Path(tempfile.mkdtemp(prefix=output.name + '.pending-', dir=output.parent))
        inventory, seen, expanded, compressed = [], set(), 0, 0

        for package in plan['packages']:
            root = package_name(package['name'], package['version'])
            file_hashes = {}
            def write_member(name, mode, size, stream):
                nonlocal expanded
                relative_name = root + '/' + name
                require(relative_name.casefold() not in seen and len(inventory) < MAX_FILES)
                seen.add(relative_name.casefold())
                expanded += size
                require(expanded <= MAX_BYTES)
                digest, remaining, fd = hashlib.sha256(), size, None
                if stage:
                    target = stage.joinpath(*relative(relative_name))
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    ordinary(target.parent, True)
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
                                 | getattr(os, 'O_BINARY', 0), 0o700 if mode & 0o111 else 0o600)
                try:
                    while remaining:
                        chunk = stream.read(min(remaining, 65536))
                        require(chunk)
                        digest.update(chunk)
                        if fd is not None:
                            offset = 0
                            while offset < len(chunk):
                                written = os.write(fd, chunk[offset:])
                                require(written > 0)
                                offset += written
                        remaining -= len(chunk)
                    if fd is not None:
                        os.fsync(fd)
                finally:
                    if fd is not None:
                        os.close(fd)
                file_hashes[name] = digest.hexdigest()
                inventory.append({'path': relative_name, 'sha256': digest.hexdigest(), 'bytes': size, 'mode': mode})

            compressed += read_registry_archive(directory, package, write_member)
            require(compressed <= MAX_REGISTRY_BYTES)
            checksum = canonical({'package': package['checksum'], 'files': file_hashes})
            require(len(checksum) <= 16 * 1024 * 1024 and len(inventory) < MAX_FILES)
            relative_name = root + '/.cargo-checksum.json'
            require(relative_name.casefold() not in seen)
            seen.add(relative_name.casefold())
            expanded += len(checksum)
            require(expanded <= MAX_BYTES)
            inventory.append({'path': relative_name, 'sha256': hashlib.sha256(checksum).hexdigest(),
                              'bytes': len(checksum), 'mode': 0o644})
            if stage:
                destination = stage / root / '.cargo-checksum.json'
                with open(destination, 'xb') as stream:
                    os.chmod(destination, 0o600)
                    stream.write(checksum)
                    stream.flush()
                    os.fsync(stream.fileno())
        inventory.sort(key=lambda value: value['path'])
        target = stage or output
        validate_tree(target, {entry['path']: entry for entry in inventory})
        require(check_packages(target, plan['packages'], inventory) == plan['tool']['lockSha256'])
        require(registry_plan(directory) == plan)
        # The inventory is derived from authenticated archive bytes on every
        # admission; a self-asserted package checksum cannot bless altered files.
        receipt = {'schema': REGISTRY_SCHEMA, 'version': 1, 'repository': 'seismicgear/annex',
                   'tool': plan['tool'], 'packages': plan['packages'], 'files': inventory,
                   'closureSha256': expected_closure}
        manifest_sha256 = hashlib.sha256(canonical(receipt)).hexdigest()
        if stage:
            os.rename(stage, output)
            stage = None
        return {'directory': str(output), 'manifestSha256': manifest_sha256,
                'closureSha256': expected_closure, 'lockSha256': plan['tool']['lockSha256'],
                'packages': len(plan['packages']), 'files': len(inventory), 'archiveBytes': compressed,
                'expandedBytes': expanded}
    finally:
        if stage:
            shutil.rmtree(stage)
        os.close(lock)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('pack')
    create.add_argument('--vendor', type=Path, required=True)
    create.add_argument('--inventory', type=Path, required=True)
    create.add_argument('--directory', type=Path, required=True)
    extract = commands.add_parser('materialize')
    extract.add_argument('--directory', type=Path, required=True)
    extract.add_argument('--output', type=Path, required=True)
    extract.add_argument('--sha256', required=True)
    plan = commands.add_parser('registry-plan')
    plan.add_argument('--directory', type=Path, required=True)
    registry = commands.add_parser('registry-materialize')
    registry.add_argument('--directory', type=Path, required=True)
    registry.add_argument('--output', type=Path, required=True)
    registry.add_argument('--closure-sha256', required=True)
    arguments = parser.parse_args()
    if arguments.command == 'pack':
        result = pack(arguments.vendor.absolute(), arguments.inventory.absolute(), arguments.directory.absolute())
    elif arguments.command == 'materialize':
        result = materialize(arguments.directory.absolute(), arguments.output.absolute(), arguments.sha256)
    elif arguments.command == 'registry-plan':
        result = registry_plan(arguments.directory.absolute())
    else:
        result = registry_materialize(arguments.directory.absolute(), arguments.output.absolute(), arguments.closure_sha256)
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('ANNEX_OFFLINE_TOOL_SOURCE_REFUSED', file=__import__('sys').stderr)
        raise SystemExit(1)
