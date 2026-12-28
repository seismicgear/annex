"""Relocate a separately pinned public build bundle before executing its Node.

This preloader uses only Python's standard library. Source manifests, public
root transitions, retained heads, SDK runtime and verifier files are copied;
private issuer keys and unlock custody have no field in this format.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import queue
import threading
import platform
import shutil
import stat
import struct
import subprocess
import sys
import time
import unicodedata

MAGIC = b'KI-ANNEX-BUILD-INPUTS-V1\n'
MAXIMUM = 1536 * 1024 * 1024
HEADER_LIMIT = 16 * 1024 * 1024
HASH = re.compile(r'[a-f0-9]{64}')
NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
NONBLOCK = getattr(os, 'O_NONBLOCK', 0)
REPARSE_POINT = 0x400
WINDOWS_PRIVATE_SCRIPT = "$ErrorActionPreference='Stop';$p=ConvertFrom-Json ([Console]::In.ReadToEnd());$f=[IO.Path]::GetFullPath($p.path);if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($f)).DriveType-eq[IO.DriveType]::Network){throw 'network'};$n=$f;while($n){$i=Get-Item -LiteralPath $n -Force;if(($i.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne 0){throw 'reparse'};$n=[IO.Path]::GetDirectoryName($n)};$i=Get-Item -LiteralPath $f -Force;if([bool]$i.PSIsContainer-ne[bool]$p.directory){throw 'kind'};$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$a=Get-Acl -LiteralPath $f;if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value-ne$sid.Value){throw 'owner'};if($p.created){$a.SetAccessRuleProtection($true,$false);foreach($r in @($a.Access)){$a.RemoveAccessRuleSpecific($r)};$inh=if($p.directory){[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{[Security.AccessControl.InheritanceFlags]::None};$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inh,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow));Set-Acl -LiteralPath $f -AclObject $a;$a=Get-Acl -LiteralPath $f};if(-not$a.AreAccessRulesProtected){throw 'inheritance'};$rs=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($rs.Count-ne 1-or$rs[0].IdentityReference.Value-ne$sid.Value-or$rs[0].AccessControlType-ne[Security.AccessControl.AccessControlType]::Allow-or$rs[0].FileSystemRights-ne[Security.AccessControl.FileSystemRights]::FullControl){throw 'acl'};[Console]::Out.Write('private')"



def require(value):
    if not value:
        raise RuntimeError('ANNEX_BUILD_INPUTS_REFUSED')


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()


def absolute(value):
    path = Path(value)
    require(path.is_absolute() and str(path) == value and path.resolve(strict=False) == path
            and not any(ord(char) < 32 for char in value))
    return path


def windows_private(paths, created=False):
    """Apply the portable SDK's exact current-owner protected-DACL rule."""
    root = os.environ.get('SystemRoot') or os.environ.get('WINDIR')
    require(root and re.fullmatch(r'[A-Za-z]:\\.*', root)
            and (not os.environ.get('SystemRoot') or not os.environ.get('WINDIR')
                 or os.environ['SystemRoot'].casefold() == os.environ['WINDIR'].casefold()))
    executable = absolute(str(Path(root) / 'System32/WindowsPowerShell/v1.0/powershell.exe'))
    ordinary(executable)
    body = WINDOWS_PRIVATE_SCRIPT.replace("$p=ConvertFrom-Json ([Console]::In.ReadToEnd());", "")
    body = body.replace("[Console]::Out.Write('private')", "")
    program = "$items=ConvertFrom-Json ([Console]::In.ReadToEnd());foreach($p in $items){" + body + "};[Console]::Out.Write('private')"
    for offset in range(0, len(paths), 512):
        values = [{'path': str(file), 'directory': directory, 'created': created}
                  for file, directory in paths[offset:offset + 512]]
        result = subprocess.run([str(executable), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', program],
            input=json.dumps(values), text=True, capture_output=True, timeout=120,
            env={'SystemRoot': root, 'WINDIR': root}, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        require(result.returncode == 0 and result.stdout == 'private' and len(result.stderr) <= 16384)


def ordinary(path, directory=False):
    info = path.lstat()
    require(path.resolve(strict=True) == path and not stat.S_ISLNK(info.st_mode)
            and not getattr(info, 'st_file_attributes', 0) & REPARSE_POINT
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
    for parent in path.parents:
        value = parent.lstat()
        require(stat.S_ISDIR(value.st_mode) and not stat.S_ISLNK(value.st_mode)
                and not getattr(value, 'st_file_attributes', 0) & REPARSE_POINT)
    return info


def retained(path, directory=False, private=False):
    info = ordinary(path, directory)
    if os.name == 'nt':
        if private:
            windows_private([(path, directory)])
    else:
        require(info.st_uid == os.geteuid() and not info.st_mode & (0o077 if private else 0o022))
        for parent in path.parents:
            value = parent.lstat()
            require(value.st_uid in {0, os.geteuid()} and not value.st_mode & 0o022)
    return info


def protect_created(path, directory=False):
    if os.name == 'nt':
        windows_private([(path, directory)], True)
    else:
        os.chmod(path, 0o700 if directory else 0o600, follow_symlinks=False)


def protect_tree(path):
    if os.name != 'nt':
        return
    values = [(path, True)]
    for parent, directories, files in os.walk(path, topdown=True, followlinks=False):
        for name in directories:
            child = Path(parent) / name
            ordinary(child, True)
            values.append((child, True))
        for name in files:
            child = Path(parent) / name
            ordinary(child)
            values.append((child, False))
        require(len(values) <= 262144)
    windows_private(values, True)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) if os.name == 'nt' else (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def exact_read(stream, size):
    value = bytearray()
    while len(value) < size:
        part = stream.read(size - len(value))
        require(part)
        value.extend(part)
    return bytes(value)


def relative(value):
    require(isinstance(value, str) and 0 < len(value) <= 1024 and unicodedata.normalize('NFC', value) == value
            and not any(ord(char) < 32 or ord(char) == 127 for char in value) and '\\' not in value and ':' not in value)
    pieces = value.split('/')
    require(all(piece and piece not in {'.', '..'} and len(piece) <= 255 and not piece.endswith(('.', ' ')) for piece in pieces))
    require(value.startswith(('node/', 'verifier/', 'release/')) or value == 'public-authority.json')
    return pieces


def header_value(raw):
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                      parse_constant=lambda _: require(False), parse_float=lambda _: require(False))
    require(canonical(value) == raw and set(value) == {'schema', 'version', 'repository', 'packageVersion',
        'manifestSha256', 'minimumReleaseSequence', 'minimumSecurityEpoch', 'runtimeManifestSha256', 'bootstrapLockSha256',
        'createdAt', 'expiresAt', 'files'} and value['schema'] == 'ki.annex.build-inputs.v1' and value['version'] == 1
        and value['repository'] == 'seismicgear/annex' and value['packageVersion'] == '0.1.3')
    require(all(isinstance(value[key], str) and HASH.fullmatch(value[key]) for key in
        ('manifestSha256', 'runtimeManifestSha256', 'bootstrapLockSha256')))
    require(isinstance(value['minimumReleaseSequence'], str) and re.fullmatch(r'[1-9][0-9]{0,19}', value['minimumReleaseSequence'])
            and int(value['minimumReleaseSequence']) <= (1 << 64) - 1
            and type(value['minimumSecurityEpoch']) is int and value['minimumSecurityEpoch'] > 0)
    current = int(time.time())
    require(type(value['createdAt']) is int and type(value['expiresAt']) is int
            and value['createdAt'] <= current < value['expiresAt'] <= value['createdAt'] + 86400)
    files = value['files']
    require(isinstance(files, list) and 0 < len(files) <= 65536)
    total, seen, directories, previous = 0, set(), set(), ''
    for entry in files:
        require(isinstance(entry, dict) and set(entry) == {'path', 'sha256', 'bytes', 'mode'}
                and isinstance(entry['sha256'], str) and HASH.fullmatch(entry['sha256'])
                and type(entry['bytes']) is int and 0 <= entry['bytes'] <= 512 * 1024 * 1024
                and type(entry['mode']) is int and entry['mode'] in {0o600, 0o700})
        parts = relative(entry['path'])
        name = entry['path']
        require(name > previous and name.casefold() not in seen and name.casefold() not in directories)
        for index in range(1, len(parts)):
            parent = '/'.join(parts[:index]).casefold()
            require(parent not in seen)
            directories.add(parent)
        seen.add(name.casefold()); previous = name; total += entry['bytes']
    require(total <= MAXIMUM - HEADER_LIMIT and {'node/runtime.json', 'node/LICENSE-node.txt'.casefold(),
        'node/LICENSE-openssl.txt'.casefold(), 'verifier/build-inputs.mjs', 'verifier/bootstrap.cjs', 'verifier/bootstrap-lock.json',
        'release/source-manifest.json', 'release/source-provenance.json', 'public-authority.json'} <= seen)
    require(('node/bin/node' in seen) != ('node/bin/node.exe' in seen))
    return value


def private_directory(path):
    if path.exists():
        retained(path, directory=True, private=True)
        return
    private_directory(path.parent)
    path.mkdir(mode=0o700)
    protect_created(path, True)


def source_path(value):
    require(isinstance(value, str) and 0 < len(value) <= 1024 and unicodedata.normalize('NFC', value) == value
            and not any(ord(char) < 32 or ord(char) == 127 for char in value) and '\\' not in value and ':' not in value)
    parts = value.split('/')
    require(parts[0] != '.git' and all(part and part not in {'.', '..'} and len(part) <= 255
            and not part.endswith(('.', ' ')) for part in parts))
    return parts


def source_manifest(directory, header, commit, tree):
    require(re.fullmatch(r'[a-f0-9]{40}', commit) and re.fullmatch(r'[a-f0-9]{40}', tree))
    path = directory / 'release/source-manifest.json'
    info = retained(path, private=True)
    require(0 < info.st_size <= 64 * 1024 * 1024)
    descriptor = os.open(path, os.O_RDONLY | NOFOLLOW | NONBLOCK)
    try:
        require(identity(os.fstat(descriptor)) == identity(info))
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
        require(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == header['manifestSha256']
                and identity(os.fstat(descriptor)) == identity(info) and identity(path.lstat()) == identity(info))
    finally:
        os.close(descriptor)
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                       parse_constant=lambda _: require(False), parse_float=lambda _: require(False))
    require(canonical(value) == raw and value.get('schema') == 'ki.rtc.source-release.v1'
            and value.get('version') == 1 and value.get('packageId') == 'annex'
            and value.get('packageVersion') == '0.1.3'
            and value.get('source') == {'repository': 'seismicgear/annex', 'commit': commit, 'tree': tree})
    files = value.get('files')
    require(isinstance(files, list) and 0 < len(files) <= 131072)
    expected, folded, directories, total = {}, set(), set(), 0
    for item in files:
        require(isinstance(item, dict) and set(item) == {'path', 'sha256', 'byteLength', 'mode', 'gitBlob'}
                and isinstance(item['sha256'], str) and HASH.fullmatch(item['sha256'])
                and type(item['byteLength']) is int and 0 <= item['byteLength'] <= 2 * 1024 * 1024 * 1024
                and type(item['mode']) is int and item['mode'] in {0o600, 0o700}
                and isinstance(item['gitBlob'], str) and re.fullmatch(r'[a-f0-9]{40}', item['gitBlob']))
        parts = source_path(item['path'])
        require(item['path'] not in expected and item['path'].casefold() not in folded)
        expected[item['path']] = item
        folded.add(item['path'].casefold())
        for count in range(1, len(parts)):
            directories.add('/'.join(parts[:count]))
        total += item['byteLength']
        require(total <= 8 * 1024 * 1024 * 1024)
    require(not set(expected).intersection(directories))
    return expected, directories


def normalize_source(source, destination, directory, header, commit, tree):
    """Copy the complete pinned Git payload into its own owner-only generation.

    The input is the read-only Docker context. Its mount root may be 0755;
    source admission runs only against this separately created 0600/0700 tree.
    The following Docker stage mounts the completed tree read-only for Cargo.
    """
    expected, directories = source_manifest(directory, header, commit, tree)
    require(not destination.exists() and not destination.is_symlink())
    retained(destination.parent, directory=True)
    present = set()
    count = 0
    for parent, names, files in os.walk(source, topdown=True, followlinks=False):
        base = Path(parent)
        retained(base, directory=True)
        for name in list(names):
            relative_name = (base / name).relative_to(source).as_posix()
            if relative_name == '.git':
                names.remove(name)
                continue
            require(relative_name in directories)
            retained(base / name, directory=True)
        for name in files:
            relative_name = (base / name).relative_to(source).as_posix()
            if relative_name == '.git':
                continue
            require(relative_name in expected and relative_name not in present)
            retained(base / name)
            present.add(relative_name)
            count += 1
            require(count <= 131072)
    require(present == set(expected))
    destination.mkdir(mode=0o700)
    protect_created(destination, True)
    completed = False
    try:
        for name, wanted in expected.items():
            original = source.joinpath(*source_path(name))
            before = retained(original)
            require(before.st_size == wanted['byteLength'] and not before.st_mode & 0o7000
                    and (os.name == 'nt' or bool(before.st_mode & 0o111) == (wanted['mode'] == 0o700)))
            descriptor = os.open(original, os.O_RDONLY | NOFOLLOW | NONBLOCK)
            output_path = destination.joinpath(*source_path(name))
            private_directory(output_path.parent)
            output = None
            try:
                require(identity(os.fstat(descriptor)) == identity(before))
                output = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, wanted['mode'])
                digest = hashlib.sha256()
                git_digest = hashlib.sha1(b'blob ' + str(wanted['byteLength']).encode() + b'\0')
                remaining = wanted['byteLength']
                while remaining:
                    block = os.read(descriptor, min(1024 * 1024, remaining))
                    require(block)
                    digest.update(block); git_digest.update(block); remaining -= len(block)
                    offset = 0
                    while offset < len(block):
                        written = os.write(output, block[offset:])
                        require(written > 0)
                        offset += written
                require(not os.read(descriptor, 1) and digest.hexdigest() == wanted['sha256']
                        and git_digest.hexdigest() == wanted['gitBlob']
                        and identity(os.fstat(descriptor)) == identity(before)
                        and identity(original.lstat()) == identity(before))
                if os.name != 'nt':
                    os.fchmod(output, wanted['mode'])
                os.fsync(output)
            finally:
                os.close(descriptor)
                if output is not None:
                    os.close(output)
        for name in ([] if os.name == 'nt' else sorted(directories, key=lambda value: len(value.split('/')), reverse=True) + ['']):
            descriptor = os.open(destination / name, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
            try:
                os.fchmod(descriptor, 0o700); os.fsync(descriptor)
            finally:
                os.close(descriptor)
        protect_tree(destination)
        completed = True
    finally:
        if not completed:
            shutil.rmtree(destination)


def selected_node(directory, header):
    manifest = directory / 'node/runtime.json'
    raw = manifest.read_bytes()
    require(len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == header['runtimeManifestSha256'])
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=lambda _: require(False))
    host_platform = {'Linux': 'linux', 'Darwin': 'darwin', 'Windows': 'win32'}.get(platform.system())
    host_arch = {'x86_64': 'x64', 'AMD64': 'x64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine())
    executable_name = 'bin/node.exe' if os.name == 'nt' else 'bin/node'
    require(value.get('platform') == host_platform and value.get('architecture') == host_arch
            and value.get('executable') == executable_name)
    executable = directory / 'node' / executable_name
    retained(executable, private=True)
    return executable


def child_admission(directory, source, pin, header):
    executable = selected_node(directory, header)
    environment = {'PATH': str(executable.parent) + os.pathsep + os.defpath}
    for name in ('SystemRoot', 'WINDIR', 'HOME', 'USERPROFILE', 'TMPDIR', 'TEMP', 'TMP', 'LANG'):
        if name in os.environ:
            environment[name] = os.environ[name]
    options = {'creationflags': getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0) | getattr(subprocess, 'CREATE_NO_WINDOW', 0)} if os.name == 'nt' else {'start_new_session': True, 'umask': 0o077}
    process = subprocess.Popen([str(executable), str(directory / 'verifier/build-inputs.mjs'), 'import',
        '--directory', str(directory), '--source', str(source), '--sha256', pin],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=environment, close_fds=True, **options)
    events = queue.Queue(maxsize=8)
    stopped = threading.Event()
    def reader(stream, kind):
        try:
            while not stopped.is_set():
                chunk = os.read(stream.fileno(), 16384)
                while not stopped.is_set():
                    try:
                        events.put((kind, chunk), timeout=0.1)
                        break
                    except queue.Full:
                        pass
                if not chunk:
                    return
        except BaseException:
            while not stopped.is_set():
                try:
                    events.put(('failed', b''), timeout=0.1)
                    return
                except queue.Full:
                    pass
    for stream, kind in ((process.stdout, 'out'), (process.stderr, 'err')):
        threading.Thread(target=reader, args=(stream, kind), daemon=True).start()
    output = bytearray()
    diagnostics = 0
    deadline = min(time.monotonic() + 1200, time.monotonic() + header['expiresAt'] - time.time())
    finished = set()
    try:
        while len(finished) != 2:
            remaining = deadline - time.monotonic()
            require(remaining > 0)
            try:
                kind, chunk = events.get(timeout=min(1, remaining))
            except queue.Empty:
                continue
            require(kind != 'failed')
            if not chunk:
                finished.add(kind)
            elif kind == 'out':
                require(len(output) + len(chunk) <= 65536)
                output.extend(chunk)
            else:
                diagnostics += len(chunk)
                require(diagnostics <= 16384)
        require(process.wait(timeout=max(0.001, deadline - time.monotonic())) == 0)
        value = json.loads(output.decode('utf-8'), object_pairs_hook=pairs)
        require(value.get('manifestSha256') == header['manifestSha256'] and value.get('sourceDirectory') == str(source))
    finally:
        stopped.set()
        if process.poll() is None:
            if os.name == 'nt':
                process.kill()
            else:
                os.killpg(process.pid, 9)
            process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bundle', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--source-directory', required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--source-tree', required=True)
    args = parser.parse_args()
    require(os.name in {'posix', 'nt'} and HASH.fullmatch(args.sha256))
    bundle, directory, source = absolute(args.bundle), absolute(args.directory), absolute(args.source)
    normalized = absolute(args.source_directory)
    retained(source, directory=True)
    retained(directory.parent, directory=True)
    require(not directory.exists() and not directory.is_symlink() and directory not in source.parents and source not in directory.parents
            and directory != source)
    require(normalized not in {source, directory} and normalized not in source.parents and source not in normalized.parents
            and normalized not in directory.parents and directory not in normalized.parents
            and not normalized.exists() and not normalized.is_symlink())
    before = retained(bundle)
    require(0 < before.st_size <= MAXIMUM)
    fd = os.open(bundle, os.O_RDONLY | NOFOLLOW | NONBLOCK)
    made = False
    made_source = False
    try:
        require(identity(os.fstat(fd)) == identity(before))
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            require(digest.hexdigest() == args.sha256 and identity(os.fstat(fd)) == identity(before))
            stream.seek(0)
            require(exact_read(stream, len(MAGIC)) == MAGIC)
            size = struct.unpack('>I', exact_read(stream, 4))[0]
            require(0 < size <= HEADER_LIMIT)
            raw = exact_read(stream, size); header = header_value(raw)
            digest = hashlib.sha256(MAGIC + struct.pack('>I', size) + raw)
            directory.mkdir(mode=0o700); protect_created(directory, True); made = True
            for entry in header['files']:
                destination = directory.joinpath(*relative(entry['path']))
                private_directory(destination.parent)
                output_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, entry['mode'])
                try:
                    file_hash = hashlib.sha256(); remaining = entry['bytes']
                    with os.fdopen(output_fd, 'wb', closefd=False) as output:
                        while remaining:
                            chunk = exact_read(stream, min(1024 * 1024, remaining))
                            file_hash.update(chunk); digest.update(chunk); output.write(chunk); remaining -= len(chunk)
                        output.flush(); os.fsync(output_fd)
                    require(file_hash.hexdigest() == entry['sha256'])
                finally:
                    os.close(output_fd)
            require(not stream.read(1) and digest.hexdigest() == args.sha256
                    and identity(os.fstat(fd)) == identity(before) and identity(bundle.lstat()) == identity(before))
        manifest = directory / 'bundle-manifest.json'
        descriptor = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(raw); output.flush(); os.fsync(output.fileno())
        protect_tree(directory)
        normalize_source(source, normalized, directory, header, args.source_commit, args.source_tree)
        made_source = True
        child_admission(directory, normalized, args.sha256, header)
        made = False
        made_source = False
    finally:
        os.close(fd)
        if made:
            shutil.rmtree(directory)
        if made_source:
            shutil.rmtree(normalized)


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        print('ANNEX_BUILD_INPUTS_REFUSED', file=sys.stderr)
        sys.exit(1)

