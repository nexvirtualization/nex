# SPDX-License-Identifier: AGPL-3.0-only
"""Builder APT bootstrap must reject changed downloads before invoking dpkg."""
import hashlib
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILDERS = ('image/tools/Dockerfile', 'appliance/Dockerfile', 'packaging/core-local/Dockerfile')
PACKAGES = {
    'apt': ('36cf89438b23e8e573f051c1d1b75bb1e60930a1', '15c2030e0fb46580af4f1b4cc303f4bd26da781b004e99763bc9eff7cf8e19b8'),
    'libapt': ('f10f9c5f6525bb96bec57dbc3cdc6987af0832ac', '577eb8f489de419290102364892dbd13ca256297b61f96d61b114fd4ac18be41'),
}


class BuilderAPTTests(unittest.TestCase):
    def test_builders_and_image_profiles_use_the_same_snapshot_route(self):
        for name in BUILDERS:
            with self.subTest(builder=name):
                recipe = (ROOT / name).read_text()
                for archive in ('debian', 'debian-security'):
                    self.assertIn(f'snapshot-cloudflare.debian.org/archive/{archive}/$SNAPSHOT/', recipe)
                self.assertIn('Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg', recipe)
        image = (ROOT / 'image/build.sh').read_text()
        self.assertEqual(image.count('--mirror "https://snapshot-cloudflare.debian.org/archive/debian/$snapshot/"'), 2)
        self.assertIn('https://snapshot-cloudflare.debian.org/archive/debian-security/$snapshot/', image)

    def test_core_tools_do_not_request_snapshot_apt_utils(self):
        recipe = (ROOT / 'image/tools/Dockerfile').read_text()
        self.assertNotIn('apt-utils', recipe)
        self.assertIn('reprepro', recipe)

    def test_missing_snapshot_index_stops_each_builder(self):
        for name in BUILDERS:
            with self.subTest(builder=name):
                recipe = (ROOT / name).read_text()
                self.assertIn('apt-get -o APT::Update::Error-Mode=any update && apt-get install', recipe)

    @unittest.skipUnless(shutil.which('sh'), 'POSIX shell required')
    def test_snapshot_download_policy_is_written_for_each_builder(self):
        expected = {
            'Acquire::Check-Valid-Until': 'false',
            'Acquire::Retries': '8',
            'Acquire::http::Pipeline-Depth': '0',
            'Acquire::http::Dl-Limit': '1000',
        }
        for name in BUILDERS:
            with self.subTest(builder=name), tempfile.TemporaryDirectory() as temporary:
                recipe = (ROOT / name).read_text().replace('\\\n', '')
                # Only run the literal configuration writer, never the Docker RUN body.
                writer = re.search(r"&& (printf '%s\\n'\s+'(?:[^']*)'(?:\s+'[^']*')*) > /etc/apt/apt.conf.d/10snapshot", recipe)
                self.assertIsNotNone(writer)
                assert writer
                result = subprocess.run(['sh', '-c', writer.group(1) + ' > snapshot.conf'], cwd=temporary, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                policy = dict(re.findall(r'([^\s]+) "([^"\n]+)";', (Path(temporary) / 'snapshot.conf').read_text()))
                self.assertEqual(policy, expected)

    def test_fixed_debian_pair_is_verified_and_installed_before_network_apt(self):
        for name in BUILDERS:
            with self.subTest(builder=name):
                recipe = (ROOT / name).read_text().replace('\\\n', '')
                runs = re.findall(r'^RUN (.*)$', recipe, re.MULTILINE)
                self.assertTrue(runs)
                bootstrap = runs[0]
                self.assertNotIn('apt-get', bootstrap)
                for package, (file_hash, digest) in PACKAGES.items():
                    self.assertIn(f'ADD https://snapshot.debian.org/file/{file_hash} /tmp/{package}.deb', recipe)
                    self.assertIn(f'{digest}  /tmp/{package}.deb', bootstrap)
                self.assertIn('sha256sum -c -', bootstrap)
                self.assertIn('&& dpkg -i /tmp/libapt.deb /tmp/apt.deb', bootstrap)
                self.assertLess(recipe.index('dpkg -i'), recipe.index('apt-get '))

    @unittest.skipUnless(shutil.which('sh') and shutil.which('sha256sum'), 'POSIX shell and sha256sum required')
    def test_changed_download_never_reaches_package_installation(self):
        for name in BUILDERS:
            with self.subTest(builder=name), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary)
                recipe = (ROOT / name).read_text().replace('\\\n', '')
                match = re.search(r'^RUN (.*)$', recipe, re.MULTILINE)
                self.assertIsNotNone(match)
                assert match
                command = match.group(1)
                self.assertIn('sha256sum -c -', command)
                self.assertNotIn('apt-get', command)
                self.assertIn('dpkg -i /tmp/libapt.deb /tmp/apt.deb', command)
                # dpkg is a marker, never the workstation package manager.
                marker = work / 'installed'
                command = command.replace('dpkg -i /tmp/libapt.deb /tmp/apt.deb', 'touch installed')
                for package, (_, digest) in PACKAGES.items():
                    payload = package.encode()
                    (work / f'{package}.deb').write_bytes(payload)
                    command = command.replace(digest, hashlib.sha256(payload).hexdigest())
                    command = command.replace(f'/tmp/{package}.deb', package + '.deb')
                (work / 'apt.deb').write_bytes(b'changed download')
                result = subprocess.run(['sh', '-c', command], cwd=work, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(marker.exists())
                (work / 'apt.deb').write_bytes(b'apt')
                result = subprocess.run(['sh', '-c', command], cwd=work, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(marker.exists())


if __name__ == '__main__':
    unittest.main()
