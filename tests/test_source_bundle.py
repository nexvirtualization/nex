# SPDX-License-Identifier: AGPL-3.0-only
import functools
import http.server
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('source_bundle', str(ROOT / 'scripts/build-source-bundle.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
assert spec
source_bundle = importlib.util.module_from_spec(spec)
loader.exec_module(source_bundle)


class SourceBundleTests(unittest.TestCase):
    def build_package(self, root, destination, package='image-only'):
        control = root / package / 'DEBIAN'
        control.mkdir(parents=True)
        (control / 'control').write_text(
            f'Package: {package}\nVersion: 1+b2\nArchitecture: amd64\n'
            'Source: image-source (1)\nBuilt-Using: legacy-static (= 2), shared-static (= 4)\n'
            'Static-Built-Using: modern-static (= 3), shared-static (= 4)\n'
            'Maintainer: test\nDescription: test\n')
        notice = control.parent / f'usr/share/doc/{package}/copyright'
        notice.parent.mkdir(parents=True)
        notice.write_text('image package notice')
        subprocess.run(['dpkg-deb', '--build', str(control.parent), str(destination)],
                       check=True, stdout=subprocess.DEVNULL)

    def retain_source(self, directory, source, version):
        directory.mkdir(parents=True, exist_ok=True)
        artifact = directory / f'{source}_{version}.tar.gz'
        artifact.write_bytes(b'exact source')
        (directory / f'{source}_{version}.dsc').write_text(
            f'Source: {source}\nVersion: {version}\nChecksums-Sha256:\n'
            f' {source_bundle.digest(artifact)} {artifact.stat().st_size} {artifact.name}\n')

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'requires dpkg-deb')
    def test_image_only_packages_and_both_static_fields_have_exact_source_closure(self):
        for origin in ('media', 'core', 'controller', 'layer'):
            with self.subTest(origin=origin), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                tree = root / 'tree'; tree.mkdir()
                inventory = root / 'inventory'; inventory.mkdir()
                iso = root / 'base.iso'; iso.write_bytes(b'iso')
                output = root / 'source.tar.gz'
                deb = inventory / 'image-only.deb'
                self.build_package(root, deb)
                identity = 'image-only\t1+b2\tamd64'
                (inventory / 'SHA256SUMS').write_text(f'{source_bundle.digest(deb)}  {deb.name}\n')
                args = ['--iso', str(iso), '--tree', str(tree), '--version', '1',
                        '--source-input', str(inventory)]
                binding, installed, image = {}, '', tree  # real values for the core and controller origins below
                if origin == 'media':
                    shutil.copyfile(deb, tree / deb.name)
                elif origin == 'layer':
                    (inventory / 'layer.packages').write_text(identity + '\n')
                    (inventory / 'layer.json').write_text('{"id":"nex-cluster"}')
                    args.extend(['--component-dir', str(inventory)])
                else:
                    image = tree / ('nex/image/root.erofs' if origin == 'core' else
                                    'nex/payload/example/controller-system.img')
                    image.parent.mkdir(parents=True)
                    image.write_bytes(b'image')
                    binding = {'profile': origin, 'sha256': source_bundle.digest(image), 'size': image.stat().st_size}
                    installed = (identity + '\timage-source\t1\tlegacy-static (= 2), shared-static (= 4)'
                                 '\tmodern-static (= 3), shared-static (= 4)\n')
                    (inventory / 'components.tsv').write_text(installed)
                    binding['components_sha256'] = source_bundle.digest(inventory / 'components.tsv')
                    (inventory / 'image.json').write_text(json.dumps(binding))
                    args.extend(['--image-component-dir', str(inventory)])
                pairs = [('image-source', '1'), ('legacy-static', '2'),
                         ('modern-static', '3'), ('shared-static', '4')]
                for source, version in pairs:
                    self.retain_source(inventory, source, version)
                with mock.patch.object(source_bundle, 'update_sources'), \
                        mock.patch.object(source_bundle, 'fetch_sources'):
                    for source, version in pairs:
                        (inventory / f'{source}_{version}.dsc').unlink()
                        with self.subTest(missing=source), self.assertRaisesRegex(RuntimeError, 'incomplete retained sources'):
                            source_bundle.main([*args, '--output', str(output)])
                        self.retain_source(inventory, source, version + '.wrong')
                        with self.subTest(wrong_version=source), self.assertRaisesRegex(RuntimeError, 'incomplete retained sources'):
                            source_bundle.main([*args, '--output', str(output)])
                        self.retain_source(inventory, source, version)
                    source_bundle.main([*args, '--output', str(output)])
                    with source_bundle.tarfile.open(output) as archive:
                        manifest = json.load(archive.extractfile('nex-iso-source/COMPONENTS.json'))
                        self.assertEqual(archive.extractfile('nex-iso-source/notices/image-only_1+b2.copyright').read(),
                                         b'image package notice')
                        for source, version in pairs:
                            self.assertIn(f'nex-iso-source/provided-sources/inventory/{source}_{version}.dsc',
                                          archive.getnames())
                    row = manifest['components'][0]
                    self.assertEqual(row['built_using'][0], {'source_package': 'legacy-static', 'source_version': '2'})
                    self.assertEqual(row['static_built_using'][0], {'source_package': 'modern-static', 'source_version': '3'})
                    compliance = root / 'compliance.json'
                    source_bundle.main([*args, '--source-bundle', str(output), '--compliance-manifest', str(compliance)])
                    self.assertEqual(json.loads(compliance.read_text())['components'], manifest['components'])
                    for source, version in pairs:
                        artifact = inventory / f'{source}_{version}.tar.gz'
                        artifact.write_bytes(b'tampered')
                        with self.subTest(checksum=source), self.assertRaisesRegex(RuntimeError, 'incomplete retained sources'):
                            source_bundle.main([*args, '--output', str(output)])
                        self.retain_source(inventory, source, version)
                    if origin in ('core', 'controller'):
                        for bad_identity in (identity.replace('1+b2', '9'), identity.replace('amd64', 'arm64')):
                            (inventory / 'components.tsv').write_text(bad_identity + '\timage-source\t1\t\t\n')
                            binding['components_sha256'] = source_bundle.digest(inventory / 'components.tsv')
                            (inventory / 'image.json').write_text(json.dumps(binding))
                            with self.assertRaisesRegex(RuntimeError, 'does not match installed packages'):
                                source_bundle.main([*args, '--output', str(output)])
                        (inventory / 'components.tsv').write_text(installed)
                        binding['components_sha256'] = source_bundle.digest(inventory / 'components.tsv')
                        (inventory / 'image.json').write_text(json.dumps(binding))
                        (inventory / 'SHA256SUMS').write_text(f'{"0" * 64}  {deb.name}\n')
                        with self.assertRaisesRegex(RuntimeError, 'binary checksum mismatch'):
                            source_bundle.main([*args, '--output', str(output)])
                        (inventory / 'SHA256SUMS').write_text(f'{source_bundle.digest(deb)}  {deb.name}\n')
                        image.write_bytes(b'other image')
                        with self.assertRaisesRegex(RuntimeError, 'image accounting does not match'):
                            source_bundle.main([*args, '--output', str(output)])

    @unittest.skipUnless(shutil.which('dpkg-query') and shutil.which('dpkg-deb'), 'requires Debian package tools')
    def test_image_inventory_preserves_installed_metadata_and_matched_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            local = root / 'local'; local.mkdir()
            self.build_package(root, local / 'image-only.deb')
            self.retain_source(local / 'source', 'image-source', '1')
            database = root / 'dpkg'; database.mkdir()
            (database / 'status').write_text(
                (root / 'image-only/DEBIAN/control').read_text() + 'Status: install ok installed\n')
            image = root / 'image'; image.write_bytes(b'image')
            inventory = root / 'inventory'
            with mock.patch.object(source_bundle.subprocess, 'run', wraps=subprocess.run) as run:
                source_bundle.main([
                    '--inventory-dpkg', str(database), '--inventory-profile', 'core',
                    '--inventory-image', str(image), '--inventory-output', str(inventory),
                    '--inventory-snapshot', '20261001T000000Z', '--package-dir', str(local)])
                self.assertFalse(any(call.args[0][0] == 'apt-get' for call in run.call_args_list))
            self.assertEqual((inventory / 'components.tsv').read_text(),
                             'image-only\t1+b2\tamd64\timage-source\t1\t'
                             'legacy-static (= 2), shared-static (= 4)\tmodern-static (= 3), shared-static (= 4)\n')
            self.assertIsNotNone(source_bundle.retained_dsc(inventory, 'image-source', '1'))
            self.assertEqual(json.loads((inventory / 'image.json').read_text())['sha256'], source_bundle.digest(image))
            self.assertEqual((inventory / 'SHA256SUMS').read_text(),
                             f'{source_bundle.digest(local / "image-only.deb")}  image-only.deb\n')

    @unittest.skipUnless(shutil.which('dpkg-deb') and shutil.which('dpkg-query'), 'requires Debian tools')
    def test_image_inventory_reuses_only_verified_cached_binaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            deb = root / 'image-only_1+b2_amd64.deb'
            self.build_package(root, deb)
            database = root / 'database'; database.mkdir()
            (database / 'status').write_text(
                (root / 'image-only/DEBIAN/control').read_text() + 'Status: install ok installed\n')
            image = root / 'image'; image.write_bytes(b'image')
            downloads = root / 'downloads'
            original_output = subprocess.check_output
            original_run = subprocess.run
            transfers = []
            list_directories = []

            def apt_output(command, **kwargs):
                if command[0] == 'apt-get':
                    self.assertIn('--print-uris', command)
                    return (f"'https://deb.debian.org/debian/{deb.name}' {deb.name} "
                            f'{deb.stat().st_size} SHA256:{source_bundle.digest(deb)}\n')
                return original_output(command, **kwargs)

            def apt_run(command, **kwargs):
                if command[0] != 'apt-get':
                    return original_run(command, **kwargs)
                if 'update' in command:
                    lists = Path(next(arg.split('=', 1)[1] for arg in command
                                      if arg.startswith('Dir::State::lists=')))
                    self.assertFalse(lists.is_relative_to(downloads), 'signed indexes must not come from the binary cache')
                    list_directories.append(lists)
                if 'download' in command:
                    transfers.append(command)
                    shutil.copy2(deb, Path(kwargs['cwd']) / deb.name)
                return subprocess.CompletedProcess(command, 0)

            with mock.patch.dict(os.environ, NEX_DOWNLOADS=str(downloads)), \
                    mock.patch.object(source_bundle.subprocess, 'check_output', side_effect=apt_output), \
                    mock.patch.object(source_bundle.subprocess, 'run', side_effect=apt_run):
                for number in range(3):
                    inventory = root / f'inventory-{number}'
                    if number == 2:
                        cached = next(downloads.rglob(deb.name))
                        cached.write_bytes(b'\0' * cached.stat().st_size)
                        (cached.parent / 'unrelated.deb').write_bytes(b'not in this image')
                    source_bundle.main([
                        '--inventory-dpkg', str(database), '--inventory-profile', 'core',
                        '--inventory-image', str(image), '--inventory-output', str(inventory),
                        '--inventory-snapshot', '20261001T000000Z'])
                    self.assertEqual(source_bundle.digest(inventory / deb.name), source_bundle.digest(deb))
                    self.assertEqual([p.name for p in inventory.glob('*.deb')], [deb.name])
                    self.assertEqual(len(transfers), 1 if number < 2 else 2)
                self.assertEqual(len(set(list_directories)), 3)
                self.assertTrue(all(not path.exists() for path in list_directories))

    def test_binary_cache_rejects_incomplete_or_malformed_apt_resolution(self):
        row = "'https://deb.debian.org/package.deb' package.deb 5 SHA256:" + '0' * 64 + '\n'
        for metadata in ('', row + row, row.replace('package.deb 5', '../package.deb 5'),
                         row.replace('SHA256:', 'MD5Sum:'), row.replace(' 5 ', ' invalid ')):
            with self.subTest(metadata=metadata), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                output = root / 'output'; output.mkdir()
                with mock.patch.object(source_bundle.subprocess, 'check_output', return_value=metadata), \
                        mock.patch.object(source_bundle.subprocess, 'run') as download, \
                        self.assertRaises(RuntimeError):
                    source_bundle.download_binaries(['apt-get'], ['package:amd64=1'], output, root / 'cache')
                download.assert_not_called()
                self.assertEqual(list(output.iterdir()), [])

    def test_binary_cache_checks_the_download_before_retaining_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference = root / 'reference'; reference.write_bytes(b'exact')
            output = root / 'output'; output.mkdir()
            metadata = ("'https://deb.debian.org/package.deb' package.deb 5 SHA256:"
                        + source_bundle.digest(reference) + '\n')

            def bad_download(command, **kwargs):
                (Path(kwargs['cwd']) / 'package.deb').write_bytes(b'wrong')

            with mock.patch.object(source_bundle.subprocess, 'check_output', return_value=metadata), \
                    mock.patch.object(source_bundle.subprocess, 'run', side_effect=bad_download), \
                    self.assertRaisesRegex(RuntimeError, 'binary cache checksum mismatch'):
                source_bundle.download_binaries(['apt-get'], ['package:amd64=1'], output, root / 'cache')
            self.assertEqual(list(output.iterdir()), [])

    @unittest.skipUnless(all(shutil.which(tool) for tool in ('apt-get', 'dpkg-deb', 'dpkg-scanpackages')),
                         'requires Debian package tools')
    def test_binary_cache_with_native_apt_downloads_once_and_repairs_corruption(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / 'repository'; repository.mkdir()
            deb = repository / 'image-only_1+b2_amd64.deb'
            self.build_package(root, deb)
            packages = subprocess.check_output(['dpkg-scanpackages', '.', '/dev/null'], cwd=repository)
            (repository / 'Packages').write_bytes(packages)
            requests = []

            class Handler(http.server.SimpleHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    requests.append(self.path)
                    super().do_GET()

            server = http.server.ThreadingHTTPServer(
                ('127.0.0.1', 0), functools.partial(Handler, directory=str(repository)))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                sources = root / 'sources.list'
                # This disposable fixture tests APT's binary hashes, not release signing.
                sources.write_text(f'deb [trusted=yes] http://127.0.0.1:{server.server_port} ./\n')
                (root / 'lists/partial').mkdir(parents=True)
                apt = ['apt-get', '-o', f'Dir::Etc::sourcelist={sources}',
                       '-o', 'Dir::Etc::sourceparts=-', '-o', f'Dir::State::lists={root / "lists"}',
                       '-o', 'Dir::Cache::pkgcache=', '-o', 'Dir::Cache::srcpkgcache=',
                       '-o', 'Acquire::Languages=none']
                subprocess.run([*apt, 'update'], check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE)
                cache = root / 'cache'
                for number in range(4):
                    output = root / f'output-{number}'; output.mkdir()
                    if number == 2:
                        damaged = bytearray((cache / deb.name).read_bytes())
                        damaged[-1] ^= 1
                        (cache / deb.name).write_bytes(damaged)
                    elif number == 3:
                        (cache / deb.name).unlink()
                        (cache / deb.name).symlink_to(deb)
                    source_bundle.download_binaries(apt, ['image-only:amd64=1+b2'], output, cache)
                    self.assertEqual(source_bundle.digest(output / deb.name), source_bundle.digest(deb))
                    self.assertFalse((cache / deb.name).is_symlink())
                    self.assertEqual(sum(path.endswith('.deb') for path in requests),
                                     [1, 1, 2, 3][number])
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    @unittest.skipUnless(shutil.which('dpkg-deb') and shutil.which('dpkg-query'), 'requires Debian tools')
    def test_image_accounting_refuses_truncated_inventory_and_stale_checksum_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            local = root / 'packages'; local.mkdir()
            database = root / 'database'; database.mkdir()
            status = []
            for package in ('first', 'second'):
                self.build_package(root, local / f'{package}.deb', package)
                status.append((root / package / 'DEBIAN/control').read_text() + 'Status: install ok installed\n')
            (database / 'status').write_text('\n'.join(status))
            tree = root / 'tree'
            image = tree / 'nex/image/root.erofs'; image.parent.mkdir(parents=True)
            image.write_bytes(b'image')
            inventory = root / 'inventory'
            source_bundle.main([
                '--inventory-dpkg', str(database), '--inventory-profile', 'core',
                '--inventory-image', str(image), '--inventory-output', str(inventory),
                '--inventory-snapshot', '20261001T000000Z', '--package-dir', str(local)])
            self.assertEqual(len(source_bundle.components_for_tree(tree, image_dirs=[inventory])[1]), 2)
            (inventory / 'second.deb').unlink()
            rows = (inventory / 'components.tsv').read_text().splitlines()
            (inventory / 'components.tsv').write_text(rows[0] + '\n')
            with self.assertRaisesRegex(RuntimeError, 'inventory checksum mismatch'):
                source_bundle.components_for_tree(tree, image_dirs=[inventory])
            # A rewritten inventory binding must still refuse a removed checksum-listed binary.
            identity = json.loads((inventory / 'image.json').read_text())
            identity['components_sha256'] = source_bundle.digest(inventory / 'components.tsv')
            (inventory / 'image.json').write_text(json.dumps(identity))
            with self.assertRaisesRegex(RuntimeError, 'binary checksum mismatch'):
                source_bundle.components_for_tree(tree, image_dirs=[inventory])
            valid = f'{source_bundle.digest(inventory / "first.deb")}  first.deb\n'
            for invalid in ('', valid + valid):
                (inventory / 'SHA256SUMS').write_text(invalid)
                with self.subTest(checksums=invalid), self.assertRaisesRegex(RuntimeError, 'binary checksum mismatch'):
                    source_bundle.components_for_tree(tree, image_dirs=[inventory])
            (inventory / 'SHA256SUMS').write_text(valid)
            self.assertEqual(len(source_bundle.components_for_tree(tree, image_dirs=[inventory])[1]), 1)

    @unittest.skipUnless(shutil.which('dpkg-deb') and shutil.which('dpkg-query'), 'requires Debian tools')
    def test_image_inventory_preserves_folded_static_source_fields(self):
        for field in ('Built-Using', 'Static-Built-Using'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                local = root / 'packages'; local.mkdir()
                database = root / 'database'; database.mkdir()
                status = []
                for package in ('folded', 'ordinary'):
                    deb = local / f'{package}.deb'
                    self.build_package(root, deb, package)
                    control = root / package / 'DEBIAN/control'
                    if package == 'folded':
                        prefix = 'legacy' if field == 'Built-Using' else 'modern'
                        control.write_text(control.read_text().replace(
                            f'{field}: {prefix}-static (= {2 if prefix == "legacy" else 3}), shared-static (= 4)',
                            f'{field}: {prefix}-static (= {2 if prefix == "legacy" else 3}),\n shared-static (= 4)'))
                        subprocess.run(['dpkg-deb', '--build', str(control.parent.parent), str(deb)],
                                       check=True, stdout=subprocess.DEVNULL)
                    status.append(control.read_text() + 'Status: install ok installed\n')
                (database / 'status').write_text('\n'.join(status))
                tree = root / 'tree'
                image = tree / 'nex/image/root.erofs'; image.parent.mkdir(parents=True)
                image.write_bytes(b'image')
                inventory = root / 'inventory'
                source_bundle.main([
                    '--inventory-dpkg', str(database), '--inventory-profile', 'core',
                    '--inventory-image', str(image), '--inventory-output', str(inventory),
                    '--inventory-snapshot', '20261001T000000Z', '--package-dir', str(local)])
                _, rows = source_bundle.components_for_tree(tree, image_dirs=[inventory])
                self.assertEqual([row['package'] for row in rows], ['folded', 'ordinary'])
                for row in rows:
                    self.assertEqual(row['built_using'], source_bundle.static_sources(
                        'legacy-static (= 2), shared-static (= 4)'))
                    self.assertEqual(row['static_built_using'], source_bundle.static_sources(
                        'modern-static (= 3), shared-static (= 4)'))

    def test_static_source_metadata_rejects_non_exact_or_malformed_versions(self):
        for field in ('sample', 'sample (>= 1)', 'sample (= 1) trailing', 'sample (= 1),'):
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, 'invalid static source identity'):
                source_bundle.static_sources(field)

    def test_images_without_accounting_are_refused(self):
        for relative in ('nex/image/root.erofs', 'nex/payload/example/controller-system.img'):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as temporary:
                tree = Path(temporary)
                image = tree / relative; image.parent.mkdir(parents=True)
                image.write_bytes(b'image')
                with self.assertRaisesRegex(RuntimeError, 'image accounting'):
                    source_bundle.components_for_tree(tree)

    def test_bin_nmu_source_name_without_version_uses_source_version(self):
        self.assertEqual(source_bundle.source_name_version('libnfs', '5.0.2-1+b2'), ('libnfs', '5.0.2-1'))

    def setUp(self):
        # dpkg-deb rejects 0700 control dirs; do not inherit a private umask from other tests.
        self.addCleanup(os.umask, os.umask(0o022))

    def test_source_downloads_are_batched_without_extraction(self):
        with mock.patch.object(source_bundle.subprocess, 'run') as run:
            source_bundle.fetch_sources([('one', '1'), ('two', '2')], Path('/tmp'), None, batch_size=1)
        self.assertEqual(sorted(call.args[0][-3:] for call in run.call_args_list),
                         [['source', '--download-only', 'one=1'], ['source', '--download-only', 'two=2']])
        # A name that is also an installed binary must not be resolved through that binary's version.
        self.assertTrue(all('APT::Get::Only-Source=true' in call.args[0] for call in run.call_args_list))

    def test_versions_of_one_source_share_a_batch_so_parallel_downloads_never_share_a_file(self):
        with mock.patch.object(source_bundle.subprocess, 'run') as run:
            source_bundle.fetch_sources([('a', '1-1'), ('a', '1-2'), ('b', '1')], Path('/tmp'), None, batch_size=1)
        self.assertEqual(sorted(call.args[0][call.args[0].index('--download-only') + 1:] for call in run.call_args_list),
                         [['a=1-1', 'a=1-2'], ['b=1']])

    def test_retained_source_requires_dsc_identity_and_complete_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = root / 'sample_1.orig.tar.gz'
            artifact.write_bytes(b'source')
            dsc = root / 'sample_1.dsc'
            dsc.write_text(
                'Source: sample\nVersion: 1\nChecksums-Sha256:\n'
                f' {source_bundle.digest(artifact)} {artifact.stat().st_size} {artifact.name}\n'
                '-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG v2\n')
            self.assertEqual(source_bundle.retained_dsc(root, 'sample', '1'), dsc)
            artifact.write_bytes(b'tampered')
            self.assertIsNone(source_bundle.retained_dsc(root, 'sample', '1'))

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'requires dpkg-deb')
    def test_matched_libvirt_source_input_covers_its_custom_binary_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'third-party/libvirt/source'; source.mkdir(parents=True)
            notices = root / 'third-party/libvirt/notices'; notices.mkdir()
            tarball = source / 'libvirt_1+nex1.orig.tar.xz'; tarball.write_bytes(b'upstream source')
            dsc = source / 'libvirt_1+nex1.dsc'
            dsc.write_text(
                'Source: libvirt\nVersion: 1+nex1\nChecksums-Sha256:\n'
                f' {source_bundle.digest(tarball)} {tarball.stat().st_size} {tarball.name}\n')
            (notices / 'libvirt-copyright').write_text('Debian source notice')
            control = root / 'control'; (control / 'DEBIAN').mkdir(parents=True)
            (control / 'DEBIAN' / 'control').write_text(
                'Package: libvirt0\nVersion: 1+nex1\nArchitecture: amd64\n'
                'Source: libvirt (1+nex1)\nMaintainer: test\nDescription: test\n')
            iso, tree, output = root / 'base.iso', root / 'tree', root / 'source.tar.gz'
            iso.write_bytes(b'iso'); (tree / 'nex/repo').mkdir(parents=True)
            subprocess.run(['dpkg-deb', '--build', str(control), str(tree / 'nex/repo/libvirt0_1+nex1_amd64.deb')],
                           check=True, stdout=subprocess.DEVNULL)
            with mock.patch.object(source_bundle, 'update_sources'), \
                    mock.patch.object(source_bundle, 'fetch_sources') as fetch:
                source_bundle.main([
                    '--version', '0.3.2', '--iso', str(iso), '--tree', str(tree),
                    '--source-input', str(root / 'third-party/libvirt'), '--output', str(output),
                ])
            fetch.assert_not_called()
            with source_bundle.tarfile.open(output) as archive:
                names = set(archive.getnames())
            self.assertIn('nex-iso-source/provided-sources/libvirt/source/libvirt_1+nex1.dsc', names)
            self.assertIn('nex-iso-source/provided-sources/libvirt/source/libvirt_1+nex1.orig.tar.xz', names)
            self.assertIn('nex-iso-source/provided-sources/libvirt/notices/libvirt-copyright', names)

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'requires dpkg-deb')
    def test_external_layer_binary_closure_retains_exact_source_and_notices(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layer = root / 'nex-cluster-debian'; layer.mkdir()
            tree = root / 'iso-tree'; tree.mkdir()
            iso = root / 'test.iso'; iso.write_bytes(b'iso')
            output = root / 'source.tar.gz'
            control = root / 'control'; (control / 'DEBIAN').mkdir(parents=True)
            (control / 'DEBIAN/control').write_text(
                'Package: sanlock\nVersion: 4.0.0-1+b2\nArchitecture: amd64\n'
                'Source: sanlock (4.0.0-1)\nMaintainer: test\nDescription: test\n')
            notice = control / 'usr/share/doc/sanlock/copyright'
            notice.parent.mkdir(parents=True); notice.write_text('sanlock licence notice')
            deb = layer / 'sanlock.deb'
            subprocess.run(['dpkg-deb', '--build', str(control), str(deb)], check=True, stdout=subprocess.DEVNULL)
            tarball = layer / 'sanlock_4.0.0.orig.tar.gz'; tarball.write_bytes(b'upstream source')
            (layer / 'sanlock_4.0.0-1.dsc').write_text(
                'Source: sanlock\nVersion: 4.0.0-1\nChecksums-Sha256:\n'
                f' {source_bundle.digest(tarball)} {tarball.stat().st_size} {tarball.name}\n')
            (layer / 'layer.packages').write_text('sanlock\t4.0.0-1+b2\tamd64\n')
            (layer / 'SHA256SUMS').write_text(f'{source_bundle.digest(deb)}  ./{deb.name}\n')
            layer_identity = {'id': 'nex-cluster', 'sha256': 'a' * 64, 'requires_base': 'test-1'}
            (layer / 'layer.json').write_text(json.dumps(layer_identity))
            args = ['--version', '1', '--iso', str(iso), '--tree', str(tree),
                    '--component-dir', str(layer), '--source-input', str(layer)]
            with mock.patch.object(source_bundle, 'update_sources'), mock.patch.object(source_bundle, 'fetch_sources') as fetch:
                source_bundle.main([*args, '--output', str(output)])
                fetch.assert_not_called()
                with source_bundle.tarfile.open(output) as archive:
                    data = json.load(archive.extractfile('nex-iso-source/COMPONENTS.json'))
                    self.assertEqual(archive.extractfile('nex-iso-source/notices/sanlock_4.0.0-1+b2.copyright').read(),
                                     b'sanlock licence notice')
                self.assertEqual(data['components'][0]['source_version'], '4.0.0-1')
                self.assertEqual(data['components'][0]['sha256'], source_bundle.digest(deb))
                self.assertEqual(data['layers'], [layer_identity])
                manifest = root / 'compliance.json'
                source_bundle.main([*args, '--source-bundle', str(output), '--compliance-manifest', str(manifest)])
                self.assertEqual(json.loads(manifest.read_text())['layers'], [layer_identity])
                (layer / 'layer.packages').write_text('sanlock\t4.0.0-1+b2\tamd64\nmissing\t1\tamd64\n')
                with self.assertRaisesRegex(RuntimeError, 'does not match installed packages'):
                    source_bundle.main([*args, '--output', str(output)])
                (layer / 'layer.packages').write_text('sanlock\t4.0.0-1+b2\tamd64\n')
                (layer / 'SHA256SUMS').write_text(f'{"0" * 64}  ./{deb.name}\n')
                with self.assertRaisesRegex(RuntimeError, 'binary checksum mismatch'):
                    source_bundle.main([*args, '--output', str(output)])
                (layer / 'SHA256SUMS').write_text(f'{source_bundle.digest(deb)}  ./{deb.name}\n')
                tarball.write_bytes(b'wrong source')
                with self.assertRaisesRegex(RuntimeError, 'incomplete retained sources'):
                    source_bundle.main([*args, '--output', str(output)])

    def test_missing_external_binary_closure_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(RuntimeError, 'no binary packages'):
                source_bundle.components_for_tree(root, [root / 'missing'])

    def test_deb_member_handles_large_trailing_content_after_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / 'package'
            (package / 'DEBIAN').mkdir(parents=True)
            (package / 'usr/share/nex/appliance').mkdir(parents=True)
            (package / 'usr/share/nex/appliance/components.tsv').write_text('header\n')
            (package / 'usr/share/nex/appliance/trailing').write_bytes(b'x' * 1024 * 1024)
            deb = root / 'nex-controller.deb'
            (package / 'DEBIAN/control').write_text(
                'Package: nex-controller\nVersion: 1\nArchitecture: all\nDescription: test\n')
            subprocess.run(['dpkg-deb', '--build', str(package), str(deb)], check=True,
                           stdout=subprocess.DEVNULL)
            self.assertEqual(source_bundle.deb_member(
                deb, '/usr/share/nex/appliance/components.tsv'), b'header\n')

    def test_installer_gui_sources_use_the_persistent_download_directory(self):
        gui = (ROOT / 'installer/build-gui.sh').read_text()
        self.assertIn('source_cache=${NEX_DOWNLOADS:-/work/.cache/nex-iso}/gui-source', gui)
        self.assertIn('(cd "$source_cache" && apt-get "${apt_snapshot[@]}" source --download-only', gui)
        self.assertIn('cp "$source_cache/cdebconf_0.280.dsc" "$source_cache/cdebconf_0.280.tar.xz" "$cache/"', gui)

    def test_source_field_keeps_the_exact_source_version(self):
        self.assertEqual(source_bundle.source_name_version('edk2 (2025.02-8+deb13u1)', 'ignored'), ('edk2', '2025.02-8+deb13u1'))
        self.assertEqual(source_bundle.source_name_version('libnfs', '5.0.2-1+b2'), ('libnfs', '5.0.2-1'))
        self.assertEqual(source_bundle.source_name_version('', '1'), (None, None))
        self.assertEqual(source_bundle.source_name_version('', '1+b2', 'example'), ('example', '1'))

    def test_archive_contains_all_retained_files_under_one_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'input'
            root.mkdir()
            (root / 'notice').write_text('notice')
            archive = Path(temporary) / 'bundle.tar.gz'
            source_bundle.archive_directory(root, archive)
            self.assertTrue(archive.is_file())
            with source_bundle.tarfile.open(archive) as retained:
                self.assertTrue(all((m.uid, m.gid, m.uname, m.gname) == (0, 0, '', '')
                                    for m in retained.getmembers()))

    def test_staged_virtio_win_requires_retained_fedora_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / 'tree'
            repo = tree / 'nex' / 'repo'
            payload = tree / 'nex' / 'payload' / ('0' * 64)
            payload.mkdir(parents=True)
            (payload / 'virtio-win.iso.gz').write_bytes(b'compressed')
            repo.mkdir(parents=True)
            control = root / 'control'
            (control / 'DEBIAN').mkdir(parents=True)
            (control / 'DEBIAN' / 'control').write_text(
                'Package: sample\nVersion: 1\nArchitecture: all\nMaintainer: test\nDescription: test\n')
            subprocess.run(['dpkg-deb', '--build', str(control), str(repo / 'sample_1_all.deb')],
                           check=True, stdout=subprocess.DEVNULL)
            iso = root / 'base.iso'
            iso.write_bytes(b'base')
            out = root / 'source.tar.gz'
            with mock.patch.object(source_bundle, 'update_sources'), \
                    mock.patch.object(source_bundle, 'fetch_sources'), \
                    mock.patch.object(source_bundle, 'retained_dsc', return_value=root / 'fake.dsc'):
                with self.assertRaisesRegex(RuntimeError, 'without retained Fedora corresponding source'):
                    source_bundle.main([
                        '--version', '0.3.2', '--iso', str(iso), '--tree', str(tree),
                        '--output', str(out),
                    ])

    def test_compressed_virtio_win_uses_external_complete_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree, retained = root / 'tree', root / 'virtio-win-retained-source'
            repo = tree / 'nex' / 'repo'; repo.mkdir(parents=True)
            payload = tree / 'nex' / 'payload' / ('0' * 64); payload.mkdir(parents=True)
            (payload / 'virtio-win.iso.gz').write_bytes(b'compressed')
            third_party = tree / 'nex' / 'third-party' / 'virtio-win' / 'source'
            third_party.mkdir(parents=True)
            (third_party / 'virtio-win-0.1.302-1.src.rpm').write_bytes(b'rpm')
            (third_party.parent / 'NOTICE').write_text('notice')
            source = retained / 'source'; source.mkdir(parents=True)
            for name in ('virtio-win-prewhql-0.1-302-sources.zip',
                         'mingw-qemu-ga-win-110.2.3-2.el10.src.rpm',
                         'spice-vdagent-win-0.10.0-5-sources.zip',
                         'spice-qxl-wddm-dod-0.21-2-sources.zip',
                         'virtio-win-guest-tools-installer-0.1.302.tar.gz',
                         'winfsp-master-sources.zip'):
                (source / name).write_bytes(name.encode())
            (source / 'mingw-qemu-ga-win').mkdir()
            control = root / 'control'; (control / 'DEBIAN').mkdir(parents=True)
            (control / 'DEBIAN' / 'control').write_text(
                'Package: sample\nVersion: 1\nArchitecture: all\nMaintainer: test\nDescription: test\n')
            subprocess.run(['dpkg-deb', '--build', str(control), str(repo / 'sample_1_all.deb')],
                           check=True, stdout=subprocess.DEVNULL)
            iso, out = root / 'base.iso', root / 'source.tar.gz'; iso.write_bytes(b'base')
            with mock.patch.object(source_bundle, 'update_sources'), \
                    mock.patch.object(source_bundle, 'fetch_sources'), \
                    mock.patch.object(source_bundle, 'retained_dsc', return_value=root / 'fake.dsc'):
                source_bundle.main([
                    '--version', '0.3.2', '--iso', str(iso), '--tree', str(tree),
                    '--source-input', str(retained),
                    '--source-input', str(tree / 'nex' / 'third-party'), '--output', str(out),
                ])
            with source_bundle.tarfile.open(out) as archive:
                self.assertIn('nex-iso-source/provided-sources/virtio-win-retained-source/source/winfsp-master-sources.zip',
                              archive.getnames())

    def test_source_cache_is_fetched_into_and_copied_from(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree, cache = root / 'tree', root / 'cache'
            repo = tree / 'nex' / 'repo'; repo.mkdir(parents=True)
            control = root / 'control'; (control / 'DEBIAN').mkdir(parents=True)
            (control / 'DEBIAN' / 'control').write_text(
                'Package: sample\nVersion: 1\nArchitecture: all\nMaintainer: test\nDescription: test\n')
            subprocess.run(['dpkg-deb', '--build', str(control), str(repo / 'sample_1_all.deb')],
                           check=True, stdout=subprocess.DEVNULL)
            iso, out = root / 'base.iso', root / 'source.tar.gz'; iso.write_bytes(b'base')

            def fake_fetch(sources, destination, apt_sources, batch_size=25):
                self.assertEqual(destination, cache)
                stale = cache / 'stale_0.orig.tar.gz'; stale.write_bytes(b'left over from an older pin')
                for source, version in sources:
                    tarball = cache / f'{source}_{version}.orig.tar.gz'; tarball.write_bytes(b'src')
                    (cache / f'{source}_{version}.dsc').write_text(
                        f'Source: {source}\nVersion: {version}\nChecksums-Sha256:\n'
                        f' {source_bundle.digest(tarball)} 3 {tarball.name}\n')

            with mock.patch.object(source_bundle, 'update_sources'), \
                    mock.patch.object(source_bundle, 'fetch_sources', side_effect=fake_fetch):
                source_bundle.main([
                    '--version', '0.3.2', '--iso', str(iso), '--tree', str(tree),
                    '--source-cache', str(cache), '--output', str(out),
                ])
            with source_bundle.tarfile.open(out) as archive:
                names = archive.getnames()
            self.assertIn('nex-iso-source/debian-sources/sample_1.dsc', names)
            self.assertIn('nex-iso-source/debian-sources/sample_1.orig.tar.gz', names)
            self.assertNotIn('nex-iso-source/debian-sources/stale_0.orig.tar.gz', names)

    def test_iso_build_exports_complete_release_evidence(self):
        build = (ROOT / 'installer/build.sh').read_text()
        self.assertIn('snapshot.debian.org/archive/debian/', build)
        self.assertIn('scripts/build-source-bundle.py', build)
        self.assertIn('nex-core-${file_version}-source.tar.gz', build)
        self.assertIn('nex-core-${file_version}-compliance-manifest.json', build)
        self.assertIn('--source-input "$stage/nex/third-party"', build)
        self.assertIn('ARTWORK-LICENSE.md', build)
        self.assertIn('stage_virtio_win', build)
        self.assertIn('virtio-win-0.1.302-1.src.rpm', build)
        self.assertIn('virtio-win corresponding source RPM missing', build)
        self.assertIn('virtio-win.iso.gz', build)
        self.assertNotIn('refusing to publish virtio-win.iso without complete corresponding-source and legal accounting', build)
        # Pin binaries and sources to the same snapshots so every binary has matching source.
        self.assertIn('snapshot-sources.list', build)
        self.assertIn('20260920T000000Z', build)
        self.assertIn('export NEX_SNAPSHOT_SOURCES=', build)
        gui = (ROOT / 'installer/build-gui.sh').read_text()
        self.assertIn('NEX_SNAPSHOT_SOURCES', gui)
        self.assertIn('apt-get "${apt_snapshot[@]}" source --download-only cdebconf=0.280', gui)
        for package in ('dahdi-firmware-nonfree', 'atmel-firmware', 'bluez-firmware',
                        'firmware-sof-signed', 'firmware-b43-installer',
                        'firmware-b43legacy-installer'):
            self.assertIn(package, build)

    def test_compliance_manifest_binds_final_iso_and_source_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree, control = root / 'tree', root / 'control'
            repo = tree / 'nex' / 'repo'; repo.mkdir(parents=True); (control / 'DEBIAN').mkdir(parents=True)
            (control / 'DEBIAN' / 'control').write_text('Package: sample\nVersion: 1\nArchitecture: all\nMaintainer: test\nDescription: test\n')
            deb = repo / 'sample_1_all.deb'
            subprocess.run(['dpkg-deb', '--build', str(control), str(deb)], check=True, stdout=subprocess.DEVNULL)
            iso, base, source = root / 'nex.iso', root / 'base-source.tar', root / 'nex-source.tar.gz'
            iso.write_bytes(b'final'); base.write_bytes(b'base')
            bundle = root / 'bundle'; bundle.mkdir(); source_bundle.archive_directory(bundle, source)
            manifest = root / 'manifest.json'
            source_bundle.main(['--version', '0.2.9', '--iso', str(iso), '--tree', str(tree),
                                '--source-bundle', str(source),
                                '--compliance-manifest', str(manifest)])
            result = json.loads(manifest.read_text())
            self.assertEqual(result['version'], '0.2.9')
            self.assertEqual(result['iso']['sha256'], source_bundle.digest(iso))
            self.assertEqual(result['source_bundle']['sha256'], source_bundle.digest(source))
            self.assertEqual(result['components'][0]['source_package'], 'sample')
            self.assertFalse(any('sample_1' in notice for notice in result['notices']))


if __name__ == '__main__':
    unittest.main()
