#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Build the retained source bundle for one exact Nex ISO."""
import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from itertools import groupby
from operator import itemgetter
from pathlib import Path


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def source_name_version(field, binary_version, package=None):
    """Return Debian source name/version from a binary package Source field."""
    field = field.strip()
    if not field:
        # Debian omits Source when it is the binary package name. A binNMU suffix
        # is not part of the source package version.
        if not package:
            return None, None
        return package, re.sub(r'\+b[0-9]+$', '', binary_version)
    if ' (' not in field:
        return field, re.sub(r'\+b[0-9]+$', '', binary_version)
    name, version = field[:-1].split(' (', 1)
    return name, version


def static_sources(field):
    dependencies = []
    for entry in field.split(',') if field.strip() else []:
        match = re.fullmatch(r'\s*([a-z0-9][a-z0-9+.-]*)\s+\(=\s*([^\s()]+)\)\s*', entry)
        if not match:
            raise RuntimeError(f'invalid static source identity: {entry}')
        dependencies.append({'source_package': match[1], 'source_version': match[2]})
    return dependencies


def deb_component(path, origin, display_path=None):
    fields = control_fields(subprocess.check_output(['dpkg-deb', '-f', str(path)], text=True))
    package, version, arch = (fields[key] for key in ('Package', 'Version', 'Architecture'))
    source = fields.get('Source', '')
    source_package, source_version = source_name_version(source, version, package)
    return {'kind': 'deb', 'path': display_path or path.name, 'origin': origin, 'package': package,
            'version': version, 'architecture': arch, 'sha256': digest(path),
            'source_package': source_package, 'source_version': source_version,
            'built_using': static_sources(fields.get('Built-Using', '')),
            'static_built_using': static_sources(fields.get('Static-Built-Using', ''))}


def deb_member(path, suffix):
    """Read one member without unpacking a potentially large package."""
    process = subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(path)], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    matched = False
    try:
        with tarfile.open(fileobj=process.stdout, mode='r|*') as archive:
            for member in archive:
                if member.name.endswith(suffix):
                    handle = archive.extractfile(member)
                    matched = True
                    return handle.read() if handle else None
    finally:
        if process.stdout:
            process.stdout.close()
        # Closing after a matching member intentionally gives dpkg-deb SIGPIPE.
        if process.wait() not in (0, -13, 141) and not matched:
            raise RuntimeError(f'cannot read {path}')
    return None


def iso_files(root):
    return [{'path': str(path.relative_to(root)), 'sha256': digest(path), 'size': path.stat().st_size}
            for path in sorted(root.rglob('*')) if path.is_file()]


def components_for_tree(tree, component_dirs=(), image_dirs=()):
    debs = sorted({*tree.rglob('*.deb'), *tree.rglob('*.udeb')})
    components = [deb_component(path, 'Debian installer media', str(path.relative_to(tree))) for path in debs]
    for directory in component_dirs:
        extra = sorted(directory.glob("*.deb"))
        if not extra:
            raise RuntimeError(f"external component directory has no binary packages: {directory}")
        rows = [deb_component(path, "Nex optional layer", f"layers/{directory.name}/{path.name}") for path in extra]
        expected = {tuple(line.split()) for line in (directory / 'layer.packages').read_text().splitlines() if line.strip()}
        actual = {(row['package'], row['version'], row['architecture']) for row in rows}
        if expected != actual:
            raise RuntimeError(f"external layer binary closure does not match installed packages: {directory}")
        checksums = {Path(name).name: checksum for checksum, name in
                     (line.split(maxsplit=1) for line in (directory / 'SHA256SUMS').read_text().splitlines())}
        if any(checksums.get(path.name) != row['sha256'] for path, row in zip(extra, rows)):
            raise RuntimeError(f"external layer binary checksum mismatch: {directory}")
        debs.extend(extra)
        components.extend(rows)
    images = [('core', path) for path in [tree / 'nex/image/root.erofs'] if path.is_file()]
    images.extend(('controller', path) for path in tree.glob('nex/payload/*/controller-system.img'))
    accounted = set()
    for directory in image_dirs:
        identity = json.loads((directory / 'image.json').read_text())
        matches = [path for profile, path in images if profile == identity['profile']
                   and path.stat().st_size == identity['size'] and digest(path) == identity['sha256']]
        if len(matches) != 1 or matches[0] in accounted:
            raise RuntimeError(f'image accounting does not match staged image: {directory}')
        accounted.add(matches[0])
        extra = sorted(directory.glob('*.deb'))
        rows = [deb_component(path, f"Nex {identity['profile']} image",
                              f"images/{identity['profile']}/{path.name}") for path in extra]
        inventory = directory / 'components.tsv'
        if identity.get('components_sha256') != digest(inventory):
            raise RuntimeError(f'image inventory checksum mismatch: {directory}')
        expected = []
        for line in inventory.read_text().splitlines():
            package, version, arch, source, source_version, built_using, static_built_using = line.split('\t')
            expected.append((package, version, arch, source, source_version,
                             static_sources(built_using), static_sources(static_built_using)))
        actual = [(row['package'], row['version'], row['architecture'], row['source_package'],
                   row['source_version'], row['built_using'], row['static_built_using']) for row in rows]
        if not expected or sorted(expected) != sorted(actual):
            raise RuntimeError(f'image binary closure does not match installed packages: {directory}')
        checksums = [(checksum, name.removeprefix('./')) for checksum, name in
                     (line.split(maxsplit=1) for line in (directory / 'SHA256SUMS').read_text().splitlines())]
        if sorted(checksums) != sorted((row['sha256'], path.name) for path, row in zip(extra, rows)):
            raise RuntimeError(f'image binary checksum mismatch: {directory}')
        debs.extend(extra)
        components.extend(rows)
    if accounted != {path for _, path in images}:
        raise RuntimeError('missing image accounting for installed Core or Controller profile')
    return debs, components


def control_fields(text):
    fields = {}
    key = None
    for line in text.splitlines():
        if line == '-----BEGIN PGP SIGNATURE-----':
            break
        if line[:1].isspace() and key:
            fields[key] += '\n' + line.strip()
        elif ':' in line:
            key, value = line.split(':', 1)
            fields[key] = value.lstrip()
    return fields


def dsc_fields(dsc):
    return control_fields(dsc.read_text(errors='replace'))


def download_binaries(apt, packages, output, cache):
    """Reuse only exact binary files authenticated by the current APT metadata."""
    cache.mkdir(parents=True, exist_ok=True)
    # Resolve in an empty directory so APT prints metadata even for cached files.
    with tempfile.TemporaryDirectory(prefix='nex-package-uris-') as temporary:
        uris = subprocess.check_output([*apt, '--print-uris', 'download', *packages],
                                       cwd=temporary, text=True)
    rows = [shlex.split(line) for line in uris.splitlines() if line.strip()]
    if len(rows) != len(packages):
        raise RuntimeError('APT did not resolve the complete binary closure')
    files = []
    for row in rows:
        if (len(row) != 4 or Path(row[1]).name != row[1] or not row[1].endswith('.deb')
                or not row[2].isdigit() or not re.fullmatch(r'SHA256:[a-fA-F0-9]{64}', row[3])):
            raise RuntimeError('APT returned invalid binary download metadata')
        files.append((cache / row[1], int(row[2]), row[3].split(':', 1)[1].lower()))

    def valid(path, size, checksum):
        return (not path.is_symlink() and path.is_file() and path.stat().st_size == size
                and digest(path) == checksum)

    missing = [path for path, size, checksum in files if not valid(path, size, checksum)]
    if missing:
        for path in missing:
            path.unlink(missing_ok=True)
        subprocess.run([*apt, 'download', *packages], cwd=cache, check=True)
    for path, size, checksum in files:
        if not valid(path, size, checksum):
            raise RuntimeError(f'binary cache checksum mismatch: {path.name}')
        shutil.copy2(path, output / path.name)


def image_inventory(args):
    output = args.inventory_output
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='nex-image-inventory-') as temporary:
        temporary = Path(temporary)
        database = args.inventory_dpkg
        if database.is_file():
            with tarfile.open(database) as archive:
                archive.extractall(temporary / 'database', filter='data')
            database = temporary / 'database/var/lib/dpkg'
        fields = ('${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}'
                  '\t${Built-Using}\t${Static-Built-Using}\t${db:Status-Status}\n')
        installed = subprocess.check_output(
            ['dpkg-query', f'--admindir={database}', '-W', f'-f={fields}'], text=True)
        # Debian control continuations belong to the field, not another package row.
        installed = re.sub(r'\n[ \t]+', ' ', installed)
        rows = [line.rsplit('\t', 1)[0] for line in installed.splitlines() if line.endswith('\tinstalled')]
        if not rows:
            raise RuntimeError('image accounting has no installed packages')
        (output / 'components.tsv').write_text('\n'.join(sorted(rows)) + '\n')
        local = {}
        for directory in args.package_dir:
            for deb in directory.glob('*.deb'):
                row = deb_component(deb, 'local image input')
                local[(row['package'], row['version'], row['architecture'])] = deb
        downloads = []
        for line in rows:
            package, version, arch = line.split('\t')[:3]
            deb = local.get((package, version, arch))
            if deb:
                shutil.copy2(deb, output / deb.name)
                source = deb.parent / 'source'
                if source.is_dir():
                    shutil.copytree(source, output / 'local-sources' / deb.parent.name, dirs_exist_ok=True)
            else:
                downloads.append(f'{package}:{arch}={version}')
        sources = temporary / 'sources.list'
        sources.write_text(''.join(
            f'deb https://snapshot.debian.org/archive/{archive}/{args.inventory_snapshot}/ {suite} '
            'main contrib non-free non-free-firmware\n'
            for archive, suite in [('debian', 'trixie'), ('debian', 'trixie-updates'),
                                   ('debian-security', 'trixie-security')]))
        if downloads:
            cache = (Path(os.environ.get('NEX_DOWNLOADS', str(output.parent / 'downloads')))
                     / 'image-packages' / args.inventory_snapshot)
            # APT does not re-hash restored lists when InRelease is unchanged: fetch the
            # authenticated index afresh rather than trusting cache-owned binary hashes.
            lists = temporary / 'lists'; (lists / 'partial').mkdir(parents=True)
            apt = ['apt-get', '-o', f'Dir::Etc::sourcelist={sources}', '-o', 'Dir::Etc::sourceparts=-',
                   '-o', f'Dir::State::lists={lists}', '-o', 'Acquire::Check-Valid-Until=false',
                   '-o', 'APT::Update::Error-Mode=any']
            subprocess.run([*apt, 'update'], check=True)
            for start in range(0, len(downloads), 50):
                download_binaries(apt, downloads[start:start + 50], output, cache)
        (output / 'SHA256SUMS').write_text(''.join(
            f'{digest(path)}  {path.name}\n' for path in sorted(output.glob('*.deb'))))
        (output / 'image.json').write_text(json.dumps({
            'profile': args.inventory_profile, 'sha256': digest(args.inventory_image),
            'size': args.inventory_image.stat().st_size,
            'dpkg_status_sha256': digest(database / 'status'),
            'components_sha256': digest(output / 'components.tsv')}, indent=2, sort_keys=True) + '\n')


def dsc_checksums(dsc):
    """(sha256, size, name) for every file the source descriptor lists."""
    return [row.split(maxsplit=2) for row in dsc_fields(dsc).get('Checksums-Sha256', '').splitlines() if row]


def retained_dsc(directory, source, version):
    """Return a complete matching Debian source descriptor, if one is retained."""
    for dsc in Path(directory).rglob('*.dsc'):
        fields = dsc_fields(dsc)
        if fields.get('Source') != source or fields.get('Version') != version:
            continue
        checksums = dsc_checksums(dsc)
        if not checksums:
            continue
        for expected, size, name in checksums:
            artifact = dsc.parent / name
            if not artifact.is_file() or artifact.stat().st_size != int(size) or digest(artifact) != expected:
                break
        else:
            return dsc
    return None


def fetch_sources(sources, destination, apt_sources, batch_size=25, workers=6):
    # Every name is a source package. Without Only-Source, apt maps a name that is also an installed
    # binary through that binary and prefix-matches its version: ca-certificates=20250419 became
    # 20250419+deb13u1 from the builder image, which the pinned snapshot does not carry.
    options = ['-o', 'Acquire::Retries=3', '-o', 'Acquire::https::Timeout=30', '-o', 'APT::Get::Only-Source=true']
    if apt_sources:
        options += ['-o', f'Dir::Etc::sourcelist={apt_sources}', '-o', 'Dir::Etc::sourceparts=-',
                    '-o', 'Acquire::Check-Valid-Until=false']

    def download(batch):
        subprocess.run(['apt-get', '-y', *options, 'source', '--download-only',
                        *[f'{source}={version}' for source, version in batch]], cwd=destination, check=True)

    # snapshot.debian.org serves one connection at 100-700 kB/s, so fetching a cold cache one
    # batch at a time took 45 minutes. Versions of one source can share an orig tarball, so they
    # stay in one batch; `sources` is sorted by name.
    batches, batch = [], []
    for _, versions in groupby(sources, key=itemgetter(0)):
        batch.extend(versions)
        if len(batch) >= batch_size:
            batches.append(batch)
            batch = []
    if batch:
        batches.append(batch)
    with ThreadPoolExecutor(max_workers=workers) as cluster:
        list(cluster.map(download, batches))


def update_sources(apt_sources):
    if not apt_sources:
        return
    subprocess.run(['apt-get', 'update', '-o', f'Dir::Etc::sourcelist={apt_sources}',
                    '-o', 'Dir::Etc::sourceparts=-',
                    '-o', 'Acquire::Check-Valid-Until=false'], check=True)


def archive_directory(source, output):
    def public_metadata(info):
        info.uid = info.gid = 0
        info.uname = info.gname = ''
        info.pax_headers = {}
        return info
    # The bundle is mostly compressed source tarballs: level 1 is several times faster than
    # the default and the archive is no larger for it.
    with tarfile.open(output, 'w:gz', compresslevel=1) as archive:
        for path in sorted(source.rglob('*')):
            archive.add(path, arcname=str(Path('nex-iso-source') / path.relative_to(source)),
                        recursive=False, filter=public_metadata)


def archive_notices(source_bundle):
    with tarfile.open(source_bundle, 'r:*') as archive:
        return sorted(member.name.removeprefix('nex-iso-source/') for member in archive.getmembers()
                      if member.isfile() and member.name.startswith('nex-iso-source/notices/'))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iso', type=Path)
    parser.add_argument('--tree', type=Path,
                        help='assembled ISO tree; inventories base firmware and installer files before mastering')
    parser.add_argument('--version')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--compliance-manifest', type=Path,
                        help='write final ISO/source-bundle binding after mastering')
    parser.add_argument('--source-bundle', type=Path)
    parser.add_argument('--apt-sources', type=Path, help='pinned deb-src list for Debian source retrieval')
    parser.add_argument('--source-cache', type=Path,
                        help='directory kept between builds; apt-get source skips files already there')
    parser.add_argument('--source-input', action='append', default=[], type=Path,
                        help='already retained source tree/archive, repeated for rebuilt packages')
    parser.add_argument('--component-dir', action='append', default=[], type=Path,
                        help='exact external layer binary closure, included in source and compliance inventory')
    parser.add_argument('--image-component-dir', action='append', default=[], type=Path,
                        help='exact installed image binary closure bound to a staged Core or Controller image')
    parser.add_argument('--inventory-dpkg', type=Path)
    parser.add_argument('--inventory-profile', choices=('core', 'controller'))
    parser.add_argument('--inventory-image', type=Path)
    parser.add_argument('--inventory-output', type=Path)
    parser.add_argument('--inventory-snapshot')
    parser.add_argument('--package-dir', action='append', default=[], type=Path)
    args = parser.parse_args(argv)
    if args.inventory_output:
        if not all((args.inventory_dpkg, args.inventory_profile, args.inventory_image, args.inventory_snapshot)):
            parser.error('image inventory needs dpkg database, profile, image and snapshot')
        image_inventory(args)
        return
    if not args.iso or not args.version:
        parser.error('--iso and --version are required')
    if not args.iso.is_file():
        raise SystemExit('ISO must exist')
    if not args.output and not args.compliance_manifest:
        raise SystemExit('provide --output or --compliance-manifest')
    if args.compliance_manifest:
        if not args.tree or not args.source_bundle or not args.source_bundle.is_file():
            raise SystemExit('--compliance-manifest needs --tree and an existing --source-bundle')
        _, components = components_for_tree(args.tree, args.component_dir, args.image_component_dir)
        data = {'version': args.version,
                'iso': {'file': args.iso.name, 'sha256': digest(args.iso)},
                'source_bundle': {'file': args.source_bundle.name, 'sha256': digest(args.source_bundle)},
                'components': components,
                'images': [json.loads((directory / 'image.json').read_text()) for directory in args.image_component_dir],
                'layers': [json.loads((directory / 'layer.json').read_text()) for directory in args.component_dir],
                'notices': ['nex/docs/LICENSE', 'nex/docs/NOTICE', 'nex/docs/LICENSING.md', 'nex/docs/ARTWORK-LICENSE.md'] +
                           archive_notices(args.source_bundle)}
        args.compliance_manifest.parent.mkdir(parents=True, exist_ok=True)
        args.compliance_manifest.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
        return
    if args.tree is None and shutil.which('xorriso') is None:
        raise SystemExit('xorriso is required to inventory the ISO')

    with tempfile.TemporaryDirectory(prefix='nex-iso-source-') as temporary:
        temporary = Path(temporary)
        extracted = args.tree or temporary / 'iso'
        if args.tree is None:
            subprocess.run(['xorriso', '-osirrox', 'on', '-indev', str(args.iso), '-extract', '/', str(extracted)], check=True,
                           stdout=subprocess.DEVNULL)
        debs, components = components_for_tree(extracted, args.component_dir, args.image_component_dir)
        manifest = {'version': args.version,
                    'input_iso': {'file': args.iso.name, 'sha256': digest(args.iso)},
                    'staged_files': iso_files(extracted), 'components': components,
                    'images': [json.loads((directory / 'image.json').read_text()) for directory in args.image_component_dir],
                    'layers': [json.loads((directory / 'layer.json').read_text()) for directory in args.component_dir],
                    'notice_inputs': [p.name for p in args.source_input]}
        bundle = temporary / 'bundle'
        (bundle / 'sources').mkdir(parents=True)
        for source_input in dict.fromkeys([*args.source_input, *args.image_component_dir]):
            if source_input.is_dir():
                shutil.copytree(source_input, bundle / 'provided-sources' / source_input.name, dirs_exist_ok=True)
            else:
                target = bundle / 'provided-sources' / source_input.name
                target.parent.mkdir(exist_ok=True)
                shutil.copy2(source_input, target)
        notices = bundle / 'notices'
        notices.mkdir()
        components_by_digest = {row['sha256']: row for row in components if row['kind'] == 'deb'}
        for deb in debs:
            component = components_by_digest[digest(deb)]
            if component['package'].startswith('nex-'):
                continue
            copyright_notice = deb_member(deb, '/copyright')
            if copyright_notice:
                (notices / f"{component['package']}_{component['version']}.copyright").write_bytes(copyright_notice)
        needed = sorted({(row['source_package'], row['source_version']) for row in components
                         if row['source_package'] and not row['source_package'].startswith('nex-')} |
                        {(dependency['source_package'], dependency['source_version']) for row in components
                         for dependency in row['built_using'] + row['static_built_using']})
        fetched = bundle / 'debian-sources'
        fetched.mkdir()
        update_sources(args.apt_sources)
        provided = bundle / 'provided-sources'
        missing = [(source, version) for source, version in needed
                   if not provided.exists() or not retained_dsc(provided, source, version)]
        if missing and args.source_cache:
            args.source_cache.mkdir(parents=True, exist_ok=True)
            fetch_sources(missing, args.source_cache, args.apt_sources)
            for source, version in missing:
                dsc = retained_dsc(args.source_cache, source, version)
                if dsc:
                    for name in [dsc.name, *(name for _, _, name in dsc_checksums(dsc))]:
                        shutil.copy2(dsc.parent / name, fetched / name)
        elif missing:
            fetch_sources(missing, fetched, args.apt_sources)
        incomplete = [(source, version) for source, version in needed
                      if not retained_dsc(provided, source, version)
                      and not retained_dsc(fetched, source, version)]
        if incomplete:
            raise RuntimeError(f'incomplete retained sources: {incomplete}')
        manifest['retained_source_files'] = iso_files(bundle)
        (bundle / 'COMPONENTS.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
        (bundle / 'SOURCE-DELIVERY.txt').write_text(
            'Distribute this exact archive beside the ISO. Verify SHA256SUMS before use.\n'
            'The Debian source directory retains exact Source, Built-Using and Static-Built-Using inputs\n'
            'for every media binary/udeb and installed Core, Controller and optional-layer package;\n'
            'component notices and the recorded firmware/artwork review accompany the release.\n'
            'It holds third-party source only. Nex source code: https://github.com/nexvirtualization/nex\n'
            'When a compressed nex/payload/<sha256>/virtio-win.iso.gz is on the media, provided sources retain\n'
            'the matching Fedora virtio-win source RPM and nested corresponding source.\n')
        virtio_payload = extracted / 'nex' / 'payload'
        if any(virtio_payload.glob('*/virtio-win.iso.gz')):
            virtio_stage = provided / 'third-party' / 'virtio-win'
            virtio_root = provided / 'virtio-win-retained-source'
            virtio_src = virtio_stage / 'source' / 'virtio-win-0.1.302-1.src.rpm'
            virtio_notice = virtio_stage / 'NOTICE'
            if not virtio_src.is_file() or not virtio_notice.is_file():
                raise RuntimeError(
                    'virtio-win.iso is staged without retained Fedora corresponding source and NOTICE')
            virtio_source = virtio_root / 'source' if virtio_root.is_dir() else virtio_stage / 'source'
            for required in (
                    'virtio-win-prewhql-0.1-302-sources.zip',
                    'mingw-qemu-ga-win-110.2.3-2.el10.src.rpm',
                    'spice-vdagent-win-0.10.0-5-sources.zip',
                    'spice-qxl-wddm-dod-0.21-2-sources.zip',
                    'virtio-win-guest-tools-installer-0.1.302.tar.gz',
                    'winfsp-master-sources.zip'):
                if not (virtio_source / required).is_file():
                    raise RuntimeError(f'virtio-win corresponding source missing {required}')
            if not (virtio_source / 'mingw-qemu-ga-win').is_dir():
                raise RuntimeError('virtio-win nested qemu-ga source missing')
        checksums = ''.join(f'{digest(path)}  {path.relative_to(bundle)}\n' for path in sorted(bundle.rglob('*')) if path.is_file())
        (bundle / 'SHA256SUMS').write_text(checksums)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        archive_directory(bundle, args.output)
        args.output.with_suffix(args.output.suffix + '.sha256').write_text(f'{digest(args.output)}  {args.output.name}\n')


if __name__ == '__main__':
    main()
