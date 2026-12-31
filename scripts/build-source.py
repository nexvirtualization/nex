#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Snapshot corresponding source; never include runtime state or private keys."""
import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ('go.mod', 'go.sum', 'LICENSE', 'NOTICE', 'ARTWORK-LICENSE.md', 'Makefile',
         'cmd/nex-controller/main.go', 'cmd/nex-core-agent/main.go',
         'web/public/third-party-notices.txt', 'CONTRIBUTING.md',
         'web/package.json', 'web/package-lock.json', 'web/build.mjs', 'web/tsconfig.json',
         'docs/LICENSING.md',
         'installer/build.sh', 'installer/netinst-manifest.py',
         'appliance/Dockerfile', 'packaging/core-local/Dockerfile',
         'packaging/core-local/core-local-setup', 'packaging/core-local/qemu-vnc-lossy',
         'image/snapshot', 'image/mkosi.conf', 'image/build.sh', 'image/release.py', 'image/base.packages',
         'image/packages.lock', 'image/denylist.txt', 'image/mkosi.finalize', 'image/mkosi.postinst.chroot',
         'image/mkosi.extra/etc/docker/daemon.json',
         'scripts/image-lock.py', 'scripts/update-publish.py', 'scripts/layer-finalize.py',
         'scripts/build-zfs-modules.sh', 'scripts/build-vendor-reset-module.sh',
         'docs/api/openapi.json', 'docs/api/index.html', 'docs/api/reference.css',
         'docs/api/reference.js')
TREES = {'docs/brand/logo': {'.png'}, 'cmd': {'.go'}, 'internal': {'.go', '.sql'}, 'web/src': {'.tsx', '.ts', '.css'},
         'web/public': {'.html', '.svg'}, 'web/public/fonts': {'.woff2', '.txt'}, 'web/public/guest-os': {'', '.md', '.txt', '.png', '.ico'},
         'web/public/google': {'.md', '.png'},
         'packaging/systemd': {'.service'}, 'packaging/controller-bundle': {'.sh', '.service', '.path'},
         # the image build recipe: what builds the shipped Core image, its layers and the Controller guest
         'image/controller': {'', '.cfg', '.chroot', '.conf', '.service', '.packages'},
         'image/mkosi.extra': {'', '.automount', '.conf', '.service', '.preset', '.mount', '.socket'},
         'image/mkosi.skeleton': {''}, 'image/initrd': {'.service', '.conf', '.rules'}, 'image/tools': {''},
         'image/zfs-builder': {''},
         'image/zfs-signer': {''},
         'image/mkosi.images': {'', '.sh', '.json', '.conf', '.packages', '.pin'},
         'appliance': {'.py', '.sh', '.service', '.md'},
         'packaging/core-local': {'.py', '.sh', '.service', '.md', '.c', '.pam', '.conf', '.preset'},
         'packaging/libvirt': {'.sh', '.patch'},
         'packaging/edk2': {'.sh', '.bmp'},
         'docs/api': {'.json', '.html', '.css'}}
SCRIPTS = ('scripts/build-source.py', 'tests/_support.py', 'tests/test_build_source.py',
           'scripts/build-source-bundle.py', 'scripts/prune-iso-packages.py', 'scripts/build-controller-bundle.py',
           'tests/test_image_layout.py',
           'tests/test_netinst.py',
           'tests/test_source_bundle.py',
           'tests/test_prune_iso_packages.py',
           'scripts/generate_api.py', 'tests/test_api_contract.py',
           'tests/test_agent_service.py',
           'tests/integration/libvirt_recovery_ci.py',
           'tests/integration/recovery_s0.py',
           'tests/integration/recovery_s0_consolidate.py',
           'tests/integration/libvirt_readonly_policy.py',
           'tests/integration/ovmf_logo.py',
           'tests/test_libvirt_recovery_ci.py',
           'tests/test_appliance_build.py', 'tests/test_core_local_package.py',
           'tests/test_host_recovery.py')


def copy_sources(root, target):
    paths = [root / name for name in FILES + SCRIPTS]
    for name, suffixes in TREES.items():
        paths.extend(p for p in (root / name).rglob('*') if (p.is_file() or p.is_symlink()) and p.suffix in suffixes)
    paths = set(paths)
    for source in sorted(paths):
        if any(p.is_symlink() for p in source.parents if p != root.parent):
            raise ValueError(f'symlink refused: {source}')
        destination = target / source.relative_to(root)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not source.is_symlink():
            # Match the image build's canonical modes regardless of the checkout permissions.
            shutil.copyfile(source, destination)
            destination.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)
            continue
        # The image recipe's unit masks and wants/requires entries stay links: to /dev/null, or relative to a file
        # this archive retains. Any other link could pull an outside file into the archive.
        link = os.readlink(source)
        if link != '/dev/null' and (os.path.isabs(link) or Path(os.path.normpath(source.parent / link)) not in paths):
            raise ValueError(f'symlink refused: {source}')
        destination.symlink_to(link)


GO_LICENSE_SYSTEM_PATHS = (Path('/usr/share/licenses/go/LICENSE'),)


def go_license_path(goroot, system_candidates=GO_LICENSE_SYSTEM_PATHS):
    """Locate the Go toolchain's LICENSE file.

    Official go.dev/actions-setup-go distributions ship it at GOROOT/LICENSE.
    Distro-packaged Go (e.g. Arch/CachyOS `go`) omits it from GOROOT and
    installs it under the system license directory instead.
    """
    override = os.environ.get('GO_LICENSE')
    if override:
        return Path(override)
    for candidate in (goroot / 'LICENSE', *system_candidates):
        if candidate.is_file():
            return candidate
    searched = ', '.join(str(p) for p in (goroot / 'LICENSE', *system_candidates))
    raise RuntimeError(f'no Go LICENSE file found (searched {searched}); set GO_LICENSE to its path')


def verify(data, integrity):
    algorithm, expected = integrity.split('-', 1)
    if algorithm not in ('sha256', 'sha384', 'sha512'):
        raise ValueError('unsupported npm integrity algorithm')
    if base64.b64encode(hashlib.new(algorithm, data).digest()).decode() != expected:
        raise ValueError('npm package integrity mismatch')


def write_archive(target, output):
    def public_metadata(info):
        info.uid = info.gid = 0
        info.uname = info.gname = ''
        info.pax_headers = {}
        return info
    with tarfile.open(output, 'w:gz') as archive:
        archive.add(target, arcname='nex-source', filter=public_metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default='dist/nex-source.tar.gz')
    args = parser.parse_args()
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='nex-source-') as temporary:
        target = Path(temporary) / 'nex-source'
        target.mkdir()
        copy_sources(ROOT, target)
        go = os.environ.get('GO', 'go')
        subprocess.run([go, 'mod', 'vendor'], cwd=target, check=True)
        goroot = Path(subprocess.check_output([go, 'env', 'GOROOT'], text=True).strip())
        toolchain = target / 'third_party/go'
        toolchain.mkdir(parents=True)
        shutil.copyfile(go_license_path(goroot), toolchain / 'LICENSE')
        (toolchain / 'VERSION').write_text(subprocess.check_output([go, 'version'], text=True))
        packages = json.loads((target / 'web/package-lock.json').read_text())['packages']
        cache = ROOT / '.cache/source-packages'
        cache.mkdir(parents=True, exist_ok=True)
        npm = target / 'third_party/npm'
        npm.mkdir(parents=True)
        for name, package in sorted(packages.items()):
            if not name:
                continue
            url = package['resolved']
            if not url.startswith('https://registry.npmjs.org/'):
                raise ValueError(f'unreviewed dependency origin: {url}')
            filename = name.removeprefix('node_modules/').replace('/', '-') + '-' + package['version'] + '.tgz'
            cached = cache / filename
            if not cached.exists():
                with urllib.request.urlopen(url, timeout=60) as response:
                    data = response.read()
                verify(data, package['integrity'])
                cached.write_bytes(data)
            verify(cached.read_bytes(), package['integrity'])
            shutil.copyfile(cached, npm / filename)
        manifest = {str(p.relative_to(target)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted(target.rglob('*')) if p.is_file()}
        (target / 'SOURCE-MANIFEST.json').write_text(json.dumps(manifest, indent=2) + '\n')
        write_archive(target, output)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(output.suffix + '.sha256').write_text(f'{digest}  {output.name}\n')
    print(f'{output}: {digest}')


if __name__ == '__main__':
    main()
