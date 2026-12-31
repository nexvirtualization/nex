#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Build the Nex Controller bundle: dist/controller-bundle/nex-controller-<version>-linux-amd64.tar.gz.

The bundle is the install form for any systemd Linux (static amd64 Controller, web UI, matching source, pinned update
trust, installer files). It is built in the same pinned appliance builder image as the Controller guest image; nothing
is installed on or provisioned to a live host. --trust is the signed trust.json the Controller verifies updates with
(CI writes it from NEX_UPDATE_TRUST_B64).
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'appliance'))
from build import stage_build_context  # noqa: E402  # pyright: ignore[reportMissingImports]  (appliance/build.py: the builder's Docker context from the source archive)


def stage_musl_notice(share, copyright_path=Path('/usr/share/doc/musl-dev/copyright')):
    """Retain the notice and installed binary/source identity of the static libc."""
    fields = subprocess.check_output(
        ['dpkg-query', '-W', '-f=${db:Status-Status}\t${Package}\t${Version}\t'
         '${Architecture}\t${source:Package}\t${source:Version}', 'musl-dev'],
        text=True).strip().split('\t')
    if len(fields) != 6 or fields[0] != 'installed' or fields[1] != 'musl-dev' or not all(fields):
        raise RuntimeError('installed musl-dev package metadata is incomplete')
    notice = copyright_path.read_bytes()
    if not notice.strip():
        raise RuntimeError('installed musl-dev copyright notice is empty')
    (share / 'musl-copyright').write_bytes(notice)
    (share / 'musl-package.txt').write_text(
        f'Package: {fields[1]}\nVersion: {fields[2]}\nArchitecture: {fields[3]}\n'
        f'Source: {fields[4]}\nSource-Version: {fields[5]}\n', encoding='utf-8')


def build(args, output):
    source = ROOT / 'dist/nex-source.tar.gz'
    subprocess.run([sys.executable, str(ROOT / 'scripts/build-source.py')], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix='nex-bundle-input-') as temporary:
        inputs = Path(temporary)
        shutil.copyfile(source, inputs / 'nex-source.tar.gz')
        shutil.copyfile(args.trust, inputs / 'trust.json')
        stage_build_context(inputs / 'nex-source.tar.gz', inputs / 'appliance')
        snapshot = (ROOT / 'image/snapshot').read_text().strip()
        subprocess.run([args.docker, 'build', '-t', 'nex-appliance-builder', '--build-arg', 'SNAPSHOT=' + snapshot,
                        str(inputs / 'appliance')], check=True)
        # The container chowns /output back to the invoking user; Windows has no ids and needs none.
        uid, gid = (os.getuid(), os.getgid()) if hasattr(os, 'getuid') else (0, 0)
        subprocess.run([args.docker, 'run', '--rm', '--entrypoint', '/usr/local/bin/nex-controller-bundle',
                        '-e', f'OUTPUT_UID={uid}', '-e', f'OUTPUT_GID={gid}', '-e', f'NEX_VERSION={args.version}',
                        '-v', f'{inputs}:/input:ro', '-v', f'{output}:/output', 'nex-appliance-builder'], check=True)
    print(output / f'nex-controller-{args.version}-linux-amd64.tar.gz')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True, help='the public release version, for example 0.5.0 or 0.5.0-dev.12')
    parser.add_argument('--trust', type=Path, required=True, help='signed trust.json to pin into the bundle')
    parser.add_argument('--output', type=Path, default=ROOT / 'dist/controller-bundle')
    parser.add_argument('--docker', default='docker', help='docker executable; use a wrapper if sudo is needed')
    args = parser.parse_args()
    if not args.trust.is_file():
        parser.error(f'--trust file not found: {args.trust}')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error('output directory must be empty')
    build(args, output)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--stage-musl-notice':
        stage_musl_notice(Path(sys.argv[2]))
    else:
        main()
