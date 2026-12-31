# SPDX-License-Identifier: AGPL-3.0-only
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _support import ROOT, load_module

VERSION = '2025.02-8+deb13u1+nex1'
logo_check = load_module('tests/integration/ovmf_logo.py')


@unittest.skipUnless(shutil.which('bash') and shutil.which('install'), 'bash and install are required')
class BrandedOVMFSourceTests(unittest.TestCase):
    def collect_sources(self, filenames):
        recipe = (ROOT / 'packaging/edk2/build-branded-ovmf.sh').read_text()
        collection = recipe.split('dpkg-buildpackage -S -us -uc\n', 1)[1].split('\ncase ', 1)[0]
        with tempfile.TemporaryDirectory(prefix='ovmf sources ') as directory:
            root = Path(directory)
            unpacked = root / 'unpacked'
            unpacked.mkdir()
            output = root / 'output'
            (output / 'source').mkdir(parents=True)
            for filename in filenames:
                (root / filename).write_text(filename)
            result = subprocess.run(
                ['bash', '-euc', collection], cwd=unpacked,
                env={**os.environ, 'local_version': VERSION, 'output': str(output)},
                capture_output=True, text=True,
            )
            retained = {path.name: path.read_text() for path in (output / 'source').iterdir()}
        return result, retained

    def test_retains_source_artifacts_from_parent_directory(self):
        for compression in ('xz', 'gz'):
            with self.subTest(compression=compression):
                filenames = [f'edk2_{VERSION}.dsc', f'edk2_{VERSION}.debian.tar.{compression}']
                result, retained = self.collect_sources(filenames)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(retained, {filename: filename for filename in filenames})

    def test_missing_source_descriptor_fails(self):
        result, retained = self.collect_sources([f'edk2_{VERSION}.debian.tar.xz'])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(retained, {})

    def test_missing_debian_archive_fails(self):
        result, retained = self.collect_sources([f'edk2_{VERSION}.dsc'])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(retained, {f'edk2_{VERSION}.dsc': f'edk2_{VERSION}.dsc'})


class OVMFLogoTests(unittest.TestCase):
    def test_qemu_holds_the_splash_while_collecting_screendumps(self):
        logo = logo_check.read_bmp(ROOT / 'packaging/edk2/Logo.bmp')
        pixels = bytes(channel for row in logo for pixel in row for channel in pixel)
        with tempfile.TemporaryDirectory() as directory:
            variables = Path(directory) / 'vars.fd'
            variables.write_bytes(b'fixture')
            arguments = ['ovmf_logo.py', '--code', 'code.fd', '--vars', str(variables),
                         '--logo', str(ROOT / 'packaging/edk2/Logo.bmp')]
            with mock.patch.object(sys, 'argv', arguments), \
                    mock.patch.object(logo_check.subprocess, 'Popen') as launch, \
                    mock.patch.object(logo_check, 'qmp'), \
                    mock.patch.object(logo_check, 'read_ppm', return_value=(len(logo[0]), len(logo), pixels)), \
                    mock.patch('builtins.print'):
                launch.return_value.poll.return_value = None
                logo_check.main()
            command = launch.call_args.args[0]
            self.assertIn('-boot', command)
            self.assertEqual(command[command.index('-boot') + 1], 'menu=on,splash-time=5000')
            launch.return_value.kill.assert_called_once_with()
            launch.return_value.wait.assert_called_once_with()

    def test_only_exact_centered_pixels_pass(self):
        logo = [[(255, 0, 0), (0, 255, 0)], [(0, 0, 255), (255, 255, 255)]]
        for left, top, expected in [(2, 1, True), (1, 1, False), (2, 0, False)]:
            with self.subTest(left=left, top=top):
                pixels = bytearray(6 * 4 * 3)
                for row_index, row in enumerate(logo):
                    start = ((top + row_index) * 6 + left) * 3
                    pixels[start:start + 6] = bytes(channel for pixel in row for channel in pixel)
                self.assertEqual(logo_check.logo_shown((6, 4, pixels), logo), expected)
                if expected:
                    pixels[(top * 6 + left) * 3] = 254
                    self.assertFalse(logo_check.logo_shown((6, 4, pixels), logo))
