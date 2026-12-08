#!/usr/bin/env python3
"""Install only independently pinned public release inputs on a clean runner.

The source exporter supplies the approved full Git payload, public roots/floors,
verifier closure and admitted SDK runtime. No issuer/private key can be selected
by a candidate checkout or downloaded response.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request

LIMIT = 1536 * 1024 * 1024


def require(value):
    if not value:
        raise RuntimeError('ANNEX_RELEASE_INPUTS_REFUSED')


def ordinary(file):
    require(file.is_absolute() and file.resolve(strict=True) == file)
    for item in (file, *file.parents):
        value = item.lstat()
        require(not stat.S_ISLNK(value.st_mode) and not getattr(value, 'st_file_attributes', 0) & 0x400)
    value = file.lstat()
    require(stat.S_ISREG(value.st_mode) and value.st_nlink == 1)
    return value


def plain(value):
    require(isinstance(value, str) and value and not any(ord(c) < 32 or ord(c) == 127 for c in value))
    return value


def git(source, *args):
    result = subprocess.run(['git', '-C', str(source), *args], check=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=30, env={**os.environ, 'GIT_OPTIONAL_LOCKS': '0'})
    require(len(result.stdout) <= 4096 and len(result.stderr) <= 16384)
    return result.stdout.decode('ascii').strip()


def public_url(value):
    url = urllib.parse.urlsplit(value)
    require(url.scheme == 'https' and url.hostname and not url.username and not url.password
            and not url.fragment and url.port in (None, 443))
    return url


def acquire(url, destination, pin):
    # This public bootstrap contains no bearer, private seed or unlock data.
    # Its independent owner-selected digest is checked before any bundled code
    # executes. Redirects cannot change that pin or introduce credentials.
    public_url(url)
    require(not urllib.parse.urlsplit(url).query)
    class Redirect(urllib.request.HTTPRedirectHandler):
        maximum = 5
        def redirect_request(self, request, fp, code, message, headers, newurl):
            public_url(newurl)
            self.maximum -= 1
            require(self.maximum >= 0)
            return super().redirect_request(request, fp, code, message, headers, newurl)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), Redirect())
    deadline = time.monotonic() + 1200
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    digest, total = hashlib.sha256(), 0
    try:
        with os.fdopen(descriptor, 'wb', closefd=False) as output:
            with opener.open(urllib.request.Request(url, headers={'Accept-Encoding': 'identity'}), timeout=60) as response:
                require(response.status == 200 and response.headers.get('Content-Encoding', 'identity') == 'identity')
                length = response.headers.get('Content-Length')
                require(length is None or length.isdecimal() and 0 < int(length) <= LIMIT)
                while True:
                    require(time.monotonic() < deadline)
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    require(total <= LIMIT)
                    digest.update(block)
                    output.write(block)
                require(total > 0 and (length is None or total == int(length)) and digest.hexdigest() == pin)
            output.flush()
            os.fsync(descriptor)
    finally:
        os.close(descriptor)


def npm_cli():
    selected = os.environ.get('ANNEX_NPM_CLI')
    if selected:
        file = Path(selected)
    else:
        launcher = shutil.which('npm')
        require(launcher)
        launcher = Path(launcher)
        file = launcher.parent / 'node_modules/npm/bin/npm-cli.js' if os.name == 'nt' else launcher.resolve(strict=True)
    file = file.resolve(strict=True)
    ordinary(file)
    require(file.name == 'npm-cli.js')
    return str(file)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--no-export', action='store_true')
    args = parser.parse_args()
    source = Path(args.source).resolve(strict=True)
    base = Path(args.directory).resolve(strict=False)
    require(base.is_absolute() and base != source and source not in base.parents and base not in source.parents
            and not base.exists() and not base.is_symlink())
    pin = os.environ.get('ANNEX_BUILD_INPUTS_SHA256', '')
    require(re.fullmatch(r'[a-f0-9]{64}', pin))
    url, selected_file = os.environ.get('ANNEX_BUILD_INPUTS_URL'), os.environ.get('ANNEX_BUILD_INPUTS_FILE')
    require(bool(url) != bool(selected_file))
    commit, tree = git(source, 'rev-parse', 'HEAD'), git(source, 'rev-parse', 'HEAD^{tree}')
    require(re.fullmatch(r'[a-f0-9]{40}', commit) and re.fullmatch(r'[a-f0-9]{40}', tree))
    git_directory = Path(git(source, 'rev-parse', '--absolute-git-dir')).resolve(strict=True)
    require(git_directory.is_absolute() and git_directory.is_dir())
    selected_npm = npm_cli()
    # The dispatch supplies the importer; an original release subject is data
    # until the existing source/signature gates explicitly admit execution.
    script = Path(__file__).resolve().parent / 'import-build-inputs.py'
    ordinary(script)
    spec = importlib.util.spec_from_file_location('annex_public_build_inputs', script)
    importer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(importer)
    base.mkdir(mode=0o700)
    importer.protect_created(base, True)
    bundle = base / 'public-build-inputs.bin'
    if url:
        acquire(url, bundle, pin)
    else:
        original = Path(selected_file).resolve(strict=True)
        before = ordinary(original)
        require(0 < before.st_size <= LIMIT)
        src = os.open(original, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        dst = os.open(bundle, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            require(importer.identity(os.fstat(src)) == importer.identity(before))
            digest, total = hashlib.sha256(), 0
            with os.fdopen(dst, 'wb', closefd=False) as output:
                while block := os.read(src, 1024 * 1024):
                    total += len(block)
                    require(total <= LIMIT)
                    digest.update(block)
                    output.write(block)
                output.flush()
                os.fsync(dst)
            require(total == before.st_size and digest.hexdigest() == pin
                    and importer.identity(os.fstat(src)) == importer.identity(before)
                    and importer.identity(original.lstat()) == importer.identity(before))
        finally:
            os.close(src)
            os.close(dst)
    importer.protect_created(bundle)
    custody, admitted, build = base / 'inputs', base / 'source', base / 'build'
    sys.argv = [str(script), '--bundle', str(bundle), '--sha256', pin, '--directory', str(custody),
        '--source', str(source), '--source-directory', str(admitted), '--source-commit', commit, '--source-tree', tree]
    importer.main()
    build.mkdir(mode=0o700)
    importer.protect_created(build, True)
    work = build / 'release'
    work.mkdir(mode=0o700)
    importer.protect_created(work, True)
    environment_file = custody / 'environment.json'
    raw = environment_file.read_bytes()
    require(len(raw) <= 65536)
    environment = json.loads(raw.decode('utf-8'), object_pairs_hook=importer.pairs)
    require(set(environment) == {'KI_RTC_SOURCE_CUSTODY', 'KI_SDK_RUNTIME_MANIFEST_FILE', 'KI_SDK_RUNTIME_MANIFEST_SHA256'})
    runtime = json.loads((custody / 'node/runtime.json').read_text('utf-8'), object_pairs_hook=importer.pairs)
    node = custody / 'node' / runtime['executable']
    ordinary(node)
    environment.update({
        'ANNEX_ADMITTED_SOURCE_ROOT': str(admitted), 'ANNEX_SOURCE_COMMIT': commit, 'ANNEX_SOURCE_TREE': tree,
        'ANNEX_SOURCE_GIT_DIRECTORY': str(git_directory), 'ANNEX_RELEASE_WORK_ROOT': str(work),
        'ANNEX_WASM_BINDGEN_CRATE_CACHE': str(build / 'binding-crates'),
        'ANNEX_BUILD_INPUTS_FILE': str(bundle), 'ANNEX_BUILD_INPUTS_SHA256': pin, 'ANNEX_NPM_CLI': selected_npm,
        'ANNEX_ADMITTED_NODE': str(node), 'ANNEX_CRYPTO_BUILD_ROOT': str(build),
        'CARGO_TARGET_DIR': str(build / 'cargo-target'),
        'ANNEX_DESKTOP_ASSETS_DIR': str(build / 'assets'), 'ANNEX_CLIENT_STAGING_DIR': str(build / 'frontend'),
        'ANNEX_CLIENT_OUTPUT_DIR': str(build / 'frontend-dist'), 'ANNEX_TAURI_TOOLS_DIR': str(build / 'tauri-cli'),
        'ANNEX_MEMBERSHIP_PROOF_OUTPUT': str(build / 'browser-generated/membership-proof'),
        'ANNEX_BROWSER_DTLS_OUTPUT': str(build / 'browser-generated/browser-dtls'),
        'ANNEX_BROWSER_MEDIA_OUTPUT_DIR': str(build / 'browser-generated/browser-media'),
        'ANNEX_BROWSER_MEDIA_OUTPUT': str(build / 'browser-generated/browser-media'),
        'NPM_CONFIG_CACHE': str(build / 'npm-cache'),
    })
    for value in environment.values():
        plain(value)
    output = base / 'release-environment.json'
    output.write_text(json.dumps(environment, sort_keys=True, separators=(',', ':')) + '\n', encoding='utf-8')
    importer.protect_created(output)
    if os.environ.get('GITHUB_ENV') and not args.no_export:
        with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as stream:
            for key, value in environment.items():
                stream.write(key + '=' + value + '\n')
        with open(os.environ['GITHUB_PATH'], 'a', encoding='utf-8') as stream:
            stream.write(str(node.parent) + '\n')
    print(json.dumps({'environmentFile': str(output), 'sourceCommit': commit, 'sourceTree': tree}, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        print('ANNEX_RELEASE_INPUTS_REFUSED', file=sys.stderr)
        sys.exit(1)
