# SPDX-License-Identifier: AGPL-3.0-only
import importlib.machinery
import importlib.util
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('controller_bundle', str(ROOT / 'scripts/build-controller-bundle.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
assert spec is not None
bundle = importlib.util.module_from_spec(spec)
loader.exec_module(bundle)


class ControllerBundleLicensingTests(unittest.TestCase):
    def test_archive_contains_installed_notice_and_exact_source_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            share = root / 'nex-controller/share'
            share.mkdir(parents=True)
            notice = root / 'copyright'
            notice.write_bytes(b'Exact Debian copyright\nLicense: MIT\n')
            metadata = 'installed\tmusl-dev\t1.2.5-1+b1\tamd64\tmusl\t1.2.5-1'
            with mock.patch.object(bundle.subprocess, 'check_output', return_value=metadata):
                bundle.stage_musl_notice(share, notice)
            archive = root / 'bundle.tar.gz'
            with tarfile.open(archive, 'w:gz') as output:
                output.add(root / 'nex-controller', arcname='nex-controller')
            with tarfile.open(archive) as output:
                copyright_file = output.extractfile('nex-controller/share/musl-copyright')
                package_file = output.extractfile('nex-controller/share/musl-package.txt')
                assert copyright_file is not None and package_file is not None
                self.assertEqual(copyright_file.read(), notice.read_bytes())
                package = package_file.read().decode('utf-8')
                self.assertEqual(dict(line.split(': ', 1) for line in package.splitlines()),
                                 {'Package': 'musl-dev', 'Version': '1.2.5-1+b1', 'Architecture': 'amd64',
                                  'Source': 'musl', 'Source-Version': '1.2.5-1'})

    def test_missing_or_empty_notice_and_incomplete_metadata_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            share = Path(tmp)
            notice = share / 'copyright'
            metadata = 'installed\tmusl-dev\t1.2.5-1\tamd64\tmusl\t1.2.5-1'
            with mock.patch.object(bundle.subprocess, 'check_output', return_value=metadata):
                with self.assertRaises(FileNotFoundError):
                    bundle.stage_musl_notice(share, notice)
                notice.write_bytes(b'')
                with self.assertRaises(RuntimeError):
                    bundle.stage_musl_notice(share, notice)
            notice.write_bytes(b'license')
            for bad in ('installed\tmusl-dev\t1\tamd64\tmusl\t',
                        'not-installed\tmusl-dev\t1\tamd64\tmusl\t1'):
                with self.subTest(metadata=bad), mock.patch.object(bundle.subprocess, 'check_output', return_value=bad):
                    with self.assertRaises(RuntimeError):
                        bundle.stage_musl_notice(share, notice)
            with mock.patch.object(bundle.subprocess, 'check_output', side_effect=subprocess.CalledProcessError(1, 'dpkg-query')):
                with self.assertRaises(subprocess.CalledProcessError):
                    bundle.stage_musl_notice(share, notice)
            self.assertFalse((share / 'musl-copyright').exists())
            self.assertFalse((share / 'musl-package.txt').exists())
