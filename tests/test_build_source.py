# SPDX-License-Identifier: AGPL-3.0-only
import base64
import hashlib
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _support import load_module

source = load_module('scripts/build-source.py')


class SourceArchiveTests(unittest.TestCase):
    def test_archive_metadata_does_not_retain_builder_identity(self):
        original = tarfile.TarFile.gettarinfo
        def private_metadata(archive, *args, **kwargs):
            info = original(archive, *args, **kwargs)
            info.uid, info.gid = 12345, 23456
            info.uname, info.gname = 'private-builder', 'private-group'
            info.pax_headers = {'uname': 'private-builder', 'gid': '23456'}
            return info
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'tree'
            target.mkdir()
            (target / 'LICENSE').write_text('retained notice')
            output = Path(directory) / 'source.tar.gz'
            with mock.patch.object(tarfile.TarFile, 'gettarinfo', private_metadata):
                source.write_archive(target, output)
            with tarfile.open(output) as archive:
                license_file = archive.extractfile('nex-source/LICENSE')
                assert license_file is not None
                self.assertEqual(license_file.read(), b'retained notice')
                for info in archive.getmembers():
                    self.assertEqual((info.uid, info.gid, info.uname, info.gname), (0, 0, '', ''))
                    self.assertFalse({'uid', 'gid', 'uname', 'gname'} & info.pax_headers.keys())

    def test_allowlist_excludes_runtime_installer_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root, target = Path(directory) / 'root', Path(directory) / 'out'
            for name in source.FILES + source.SCRIPTS + ('cmd/controller/main.go', 'internal/server.go', 'web/public/nex-symbol-small.svg',
                         'web/public/fonts/nunito/Nunito-latin.woff2', 'web/public/fonts/nunito/OFL.txt',
                         'web/public/fonts/atkinson-hyperlegible-mono/AtkinsonHyperlegibleMono-latin.woff2',
                         'web/public/fonts/atkinson-hyperlegible-mono/OFL.txt', 'web/public/fonts/nunito/Nunito-latin.ttf',
                         'internal/server.key', 'installer/private.go', '.env', '.cache/password',
                         'appliance/firstboot.py', 'appliance/build-controller-bundle.sh', 'appliance/signing.key',
                         'packaging/controller-bundle/install.sh', 'packaging/controller-bundle/nex-controller.service',
                         'packaging/controller-bundle/nex-controller-update.path',
                         'packaging/core-local/build.py', 'packaging/core-local/nex-root-auth.c',
                         'packaging/core-local/nex-core-local.pam', 'packaging/core-local/qemu-vnc-lossy', 'docs/api/local-openapi.json',
                         'image/controller/mkosi.conf', 'image/mkosi.extra/etc/nex/x.conf', 'image/initrd/usr/lib/systemd/system/x.service',
                         'image/zfs-builder/Dockerfile', 'image/zfs-signer/Dockerfile', 'image/mkosi.images/nex-gpu-reset/vendor-reset.pin',
                         'image/tools/Dockerfile', 'image/signing.key'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('source')
            source.copy_sources(root, target)
            self.assertTrue((target / 'cmd/controller/main.go').exists())
            self.assertTrue((target / 'web/public/nex-symbol-small.svg').exists())
            self.assertTrue((target / 'ARTWORK-LICENSE.md').exists())
            for name in ('web/public/fonts/nunito/Nunito-latin.woff2', 'web/public/fonts/nunito/OFL.txt',
                         'web/public/fonts/atkinson-hyperlegible-mono/AtkinsonHyperlegibleMono-latin.woff2',
                         'web/public/fonts/atkinson-hyperlegible-mono/OFL.txt'):
                self.assertTrue((target / name).exists(), name)
            self.assertFalse((target / 'web/public/fonts/nunito/Nunito-latin.ttf').exists())
            self.assertTrue((target / 'web/public/third-party-notices.txt').exists())
            self.assertTrue((target / 'CONTRIBUTING.md').exists())
            self.assertTrue((target / 'scripts/build-source-bundle.py').exists())
            self.assertTrue((target / 'scripts/prune-iso-packages.py').exists())
            self.assertTrue((target / 'scripts/build-controller-bundle.py').exists())
            for name in ('appliance/firstboot.py', 'appliance/build-controller-bundle.sh',
                         'packaging/controller-bundle/install.sh', 'packaging/controller-bundle/nex-controller.service',
                         'packaging/controller-bundle/nex-controller-update.path', 'packaging/core-local/build.py',
                         'packaging/core-local/nex-root-auth.c', 'packaging/core-local/nex-core-local.pam',
                         'packaging/core-local/qemu-vnc-lossy', 'docs/api/local-openapi.json',
                         'image/snapshot', 'image/mkosi.conf', 'image/build.sh', 'image/release.py', 'image/base.packages',
                         'image/packages.lock', 'image/denylist.txt', 'scripts/image-lock.py', 'scripts/update-publish.py',
                         'image/controller/mkosi.conf', 'image/mkosi.extra/etc/nex/x.conf',
                         'image/initrd/usr/lib/systemd/system/x.service', 'image/zfs-builder/Dockerfile', 'image/zfs-signer/Dockerfile',
                         'image/mkosi.images/nex-gpu-reset/vendor-reset.pin', 'scripts/build-vendor-reset-module.sh',
                         'image/tools/Dockerfile'):
                self.assertTrue((target / name).exists())
            for name in ('internal/server.key', 'installer/private.go', '.env', '.cache/password',
                         'appliance/signing.key', 'image/signing.key'):
                self.assertFalse((target / name).exists())
            (root / 'internal/leak.go').symlink_to(root / '.env')
            with self.assertRaises(ValueError):
                source.copy_sources(root, target)

    def test_image_unit_links_are_kept_and_escaping_links_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'root'
            for name in source.FILES + source.SCRIPTS + ('.env',):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('source')
            executable = root / 'image/build.sh'
            executable.chmod(0o777)
            units = root / 'image/mkosi.extra/usr/lib/systemd/system'
            (units / 'boot-complete.target.requires').mkdir(parents=True)
            (units / 'nex-boot-check.service').write_text('source')
            (units / 'nex-boot-check.service').chmod(0o666)
            (units / 'boot-complete.target.requires/nex-boot-check.service').symlink_to('../nex-boot-check.service')
            (units / 'boot.mount').symlink_to('/dev/null')
            target = Path(directory) / 'out'
            source.copy_sources(root, target)
            copied = target / 'image/mkosi.extra/usr/lib/systemd/system'
            self.assertEqual(os.readlink(copied / 'boot-complete.target.requires/nex-boot-check.service'),
                             '../nex-boot-check.service')
            self.assertEqual(os.readlink(copied / 'boot.mount'), '/dev/null')
            self.assertEqual((target / 'image/build.sh').stat().st_mode & 0o777, 0o755)
            self.assertEqual((copied / 'nex-boot-check.service').stat().st_mode & 0o777, 0o644)
            archive_path = Path(directory) / 'source.tar.gz'
            source.write_archive(target, archive_path)
            with tarfile.open(archive_path) as archive:
                for name, target_name in [('boot.mount', '/dev/null'),
                                          ('boot-complete.target.requires/nex-boot-check.service', '../nex-boot-check.service')]:
                    entry = archive.getmember('nex-source/image/mkosi.extra/usr/lib/systemd/system/' + name)
                    self.assertTrue(entry.issym())
                    self.assertEqual(entry.linkname, target_name)
                self.assertEqual(archive.getmember('nex-source/image/build.sh').mode & 0o777, 0o755)
                unit = archive.getmember('nex-source/image/mkosi.extra/usr/lib/systemd/system/nex-boot-check.service')
                self.assertEqual(unit.mode & 0o777, 0o644)
            (units / 'leak.service').symlink_to('../../../../../../.env')
            with self.assertRaises(ValueError):
                source.copy_sources(root, Path(directory) / 'again')

    def test_dependency_integrity(self):
        integrity = 'sha512-' + base64.b64encode(hashlib.sha512(b'package').digest()).decode()
        source.verify(b'package', integrity)
        with self.assertRaises(ValueError):
            source.verify(b'changed', integrity)

    def test_appliance_and_guest_os_inputs_are_retained(self):
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'source'
            source.copy_sources(root, target)
            for path in (root / 'web/public/guest-os').iterdir():
                if path.is_file():
                    name = path.relative_to(root)
                    self.assertEqual((target / name).read_bytes(), path.read_bytes())

    def test_application_runtime_delivery_is_retained(self):
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'source'
            source.copy_sources(root, target)
            for name in ('image/mkosi.extra/etc/docker/daemon.json',
                         'image/mkosi.extra/usr/lib/nex/nex-app-runc'):
                self.assertEqual((target / name).read_bytes(), (root / name).read_bytes())
            self.assertEqual((target / 'image/mkosi.extra/usr/lib/nex/nex-app-runc').stat().st_mode & 0o777, 0o755)

    def test_go_license_falls_back_when_goroot_lacks_one(self):
        with tempfile.TemporaryDirectory() as directory:
            goroot = Path(directory) / 'goroot'
            goroot.mkdir()
            system = Path(directory) / 'system-license'
            with self.assertRaises(RuntimeError):
                source.go_license_path(goroot, system_candidates=(system,))
            system.write_text('packaged go license')
            self.assertEqual(source.go_license_path(goroot, system_candidates=(system,)), system)
            (goroot / 'LICENSE').write_text('go license')
            self.assertEqual(source.go_license_path(goroot, system_candidates=(system,)), goroot / 'LICENSE')

    def test_go_license_override_env_wins(self):
        with tempfile.TemporaryDirectory() as directory:
            override = Path(directory) / 'override-license'
            override.write_text('override')
            with mock.patch.dict(os.environ, {'GO_LICENSE': str(override)}):
                self.assertEqual(source.go_license_path(Path(directory) / 'missing-goroot'), override)


class MaintainerScriptRetentionTests(unittest.TestCase):
    """Every packaging path a package builder installs must reach the source archive.

    Extensionless files under packaging/ are easy to miss: TREES only matches suffixes,
    so they must be listed in FILES. Missing them builds a fine archive and fails hours
    later inside the builder with "install: cannot stat ...".
    """

    def test_installed_maintainer_scripts_are_in_the_allowlist(self):
        root = Path(__file__).parents[1]
        referenced = set()
        for builder in root.glob('packaging/*/build-inside.sh'):
            for token in builder.read_text().split():
                token = token.strip('"\'')
                if token.startswith('packaging/') and (root / token).is_file():
                    referenced.add(token)
        self.assertTrue(referenced, 'no packaging paths found; the builders or this check moved')
        missing = sorted(p for p in referenced if p not in source.FILES and not self.covered_by_tree(p))
        self.assertEqual(missing, [], f'referenced by a package builder but absent from the source archive: {missing}')

    def test_package_delivery_sources_are_retained(self):
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'source'
            source.copy_sources(root, target)
            for path in ('image/mkosi.images/build-layer.sh',
                         'image/mkosi.images/snapshot.conf',
                         'packaging/libvirt/build-matched-libvirt.sh',
                         'packaging/libvirt/readonly-disk-apparmor.patch',
                         'packaging/libvirt/partial-backing-chain.patch',
                         'packaging/libvirt/qmp-json-depth.patch',
                         'packaging/libvirt/preserve-readonly-revert-media.patch',
                         'packaging/libvirt/unique-revert-overlay.patch',
                         'packaging/edk2/build-branded-ovmf.sh',
                         'packaging/edk2/Logo.bmp',
                         'tests/integration/ovmf_logo.py',
                         'tests/integration/libvirt_recovery_ci.py',
                         'tests/integration/recovery_s0.py',
                         'tests/integration/recovery_s0_consolidate.py',
                         'tests/integration/libvirt_readonly_policy.py',
                         'tests/test_libvirt_recovery_ci.py',
                         'packaging/core-local/nex-sensors.conf'):
                self.assertEqual((target / path).read_bytes(), (root / path).read_bytes())
            for name in ('serialized-snapshot-delete.patch', 'snapshot-delete-recovery.patch'):
                self.assertFalse((target / 'packaging/libvirt' / name).exists())

    @staticmethod
    def covered_by_tree(path):
        for tree, suffixes in source.TREES.items():
            if path.startswith(tree + '/') and Path(path).suffix in suffixes:
                return True
        return False


if __name__ == '__main__':
    unittest.main()
