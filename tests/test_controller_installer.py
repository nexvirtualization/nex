# SPDX-License-Identifier: AGPL-3.0-only
"""The Controller bundle installer against a fake root, a local download server and a systemctl shim."""
import functools
import hashlib
import http.server
import io
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

PACKAGING = Path(__file__).resolve().parents[1] / 'packaging' / 'controller-bundle'
INSTALLER = PACKAGING / 'install.sh'
VERSION = '0.5.0'
PASSWORD = 'correct horse battery staple'


def run_action(env, action, setup):
    # Exercise the installer's real actions without touching the host's systemd or filesystem.
    source = INSTALLER.read_text()
    hook = '''
  staged() { return 1; }
  trap '[ -z "$WORK" ] || rm -rf "$WORK"' EXIT
''' + setup + '\n  ' + action + '\n  return\n\n'
    assert source.count('  # Arguments\n') == 1
    source = source.replace('  # Arguments\n', hook + '  # Arguments\n', 1)
    return subprocess.run(['bash', '-c', source], env=env, capture_output=True, text=True, timeout=30)


def tool(name):
    return shutil.which(name) is not None


@unittest.skipUnless(sys.platform.startswith('linux') and all(tool(name) for name in ('openssl', 'curl', 'tar', 'timeout', 'sync')),
                     'the installer needs Linux, openssl, curl, tar, timeout and sync')
class ControllerInstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'root'
        self.root.mkdir()
        self.site = self.tmp / 'site'
        self.site.mkdir()
        shim = self.tmp / 'shim'
        shim.mkdir()
        self.calls = self.tmp / 'systemctl.log'
        self.seen_password = self.tmp / 'seen-password'
        (shim / 'systemctl').write_text(
            '#!/bin/sh\n'
            'echo "$@" >> "%s"\n'
            'f="%s/etc/nex-controller/admin-password"\n'
            'if [ -f "$f" ]; then stat -c %%a "$f" > "%s.mode"; cat "$f" > "%s"; fi\n' % (self.calls, self.root, self.seen_password, self.seen_password))
        (shim / 'systemctl').chmod(0o755)
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

        handler = functools.partial(Quiet, directory=str(self.site))
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = 'http://127.0.0.1:%d' % server.server_port
        self.env = dict(os.environ, NEX_INSTALL_ROOT=str(self.root), NEX_DOWNLOADS_URL=self.url + '/downloads',
                        PATH='%s:%s' % (shim, os.environ['PATH']))
        self.env.pop('TMPDIR', None)
        self.password_file = self.tmp / 'admin-password'
        self.password_file.write_text(PASSWORD + '\n')
        self.publish()

    def bundle(self, extra=()):
        stream = io.BytesIO()
        top = 'nex-controller-' + VERSION
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            def add(name, data, mode=0o644):
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), mode
                archive.addfile(info, io.BytesIO(data))
            for directory in ('', '/bin', '/lib', '/lib/systemd', '/share'):
                info = tarfile.TarInfo(top + directory)
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(info)
            add(top + '/VERSION', VERSION.encode() + b'\n')
            add(top + '/bin/nex-controller', b'#!/bin/sh\nexit 0\n', 0o644)
            add(top + '/share/trust.json', b'{}')
            add(top + '/lib/nex-controller-console', b'#!/usr/bin/env python3\n', 0o644)
            for unit in PACKAGING.glob('nex-controller*'):
                add(top + '/lib/systemd/' + unit.name, unit.read_bytes())
            for name, data in extra:
                add(name, data)
        return stream.getvalue()

    def publish(self, blob=None, channel='stable', sha256=None, size=None):
        blob = self.bundle() if blob is None else blob
        digest = hashlib.sha256(blob).hexdigest()
        (self.site / 'updates' / 'blobs').mkdir(parents=True, exist_ok=True)
        (self.site / 'updates' / 'blobs' / ('sha256-' + digest)).write_bytes(blob)
        pointer = {'format': 1, 'channel': channel, 'version': VERSION, 'sequence': 7, 'sha256': sha256 or digest,
                   'bytes': len(blob) if size is None else size, 'url': '%s/updates/blobs/sha256-%s' % (self.url, digest)}
        (self.site / 'downloads').mkdir(exist_ok=True)
        (self.site / 'downloads' / 'nex-controller.json').write_text(json.dumps(pointer))

    def run_installer(self, *args):
        return subprocess.run(['bash', str(INSTALLER), *args], env=self.env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)

    def install(self, *extra):
        return self.run_installer('--unattended', '--address', '192.0.2.10', '--port', '9443', '--admin-password-file', str(self.password_file), *extra)

    def mode(self, path):
        return stat.S_IMODE((self.root / path).stat().st_mode)

    def files(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*'))

    def assertNothingInstalled(self):
        for path in ('opt', 'etc', 'usr', 'var/lib'):
            self.assertFalse((self.root / path).exists(), path)
        self.assertFalse(self.calls.exists())

    def test_unattended_install_lays_out_files_with_the_contract_permissions(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.root / 'opt/nex-controller/releases' / VERSION
        self.assertEqual(os.readlink(self.root / 'opt/nex-controller/current'), 'releases/' + VERSION)
        self.assertEqual(self.mode('opt/nex-controller/releases/' + VERSION + '/bin/nex-controller'), 0o755)
        self.assertEqual(self.mode('opt/nex-controller/releases/' + VERSION), 0o755)
        helper = self.root / 'opt/nex-controller/update-helper/nex-controller'
        self.assertEqual(helper.read_bytes(), (release / 'bin/nex-controller').read_bytes())
        self.assertEqual(self.mode('opt/nex-controller/update-helper'), 0o755)
        self.assertEqual(self.mode('opt/nex-controller/update-helper/nex-controller'), 0o755)
        self.assertEqual((self.root / 'etc/nex-controller/install.conf').read_text(),
                         'method=bundle\nchannel=stable\nupdates_url=https://nexvirtualization.com/updates\nlisten=:9443\n')
        self.assertEqual(self.mode('etc/nex-controller/install.conf'), 0o644)
        self.assertEqual(self.mode('etc/nex-controller/tls.crt'), 0o644)
        self.assertEqual(self.mode('etc/nex-controller/tls.key'), 0o640)
        for unit in PACKAGING.glob('nex-controller*'):
            self.assertEqual((self.root / 'etc/systemd/system' / unit.name).read_bytes(), unit.read_bytes())
        self.assertEqual(os.readlink(self.root / 'usr/local/bin/nex-controller'), '/opt/nex-controller/current/lib/nex-controller-console')
        self.assertTrue((release / 'share/trust.json').is_file())
        # The first-administrator password existed 0640 with the units enabled, and is gone afterwards.
        self.assertEqual((self.seen_password.read_text(), (self.tmp / 'seen-password.mode').read_text().strip()), (PASSWORD, '640'))
        self.assertFalse((self.root / 'etc/nex-controller/admin-password').exists())
        # The no-downgrade floor starts at the pointer's sequence, root-only, in the format the helper reads; nothing is left unpacked.
        state = self.root / 'var/lib/nex-controller-update/state.json'
        self.assertEqual(json.loads(state.read_text()), {'installed_sequence': 7})
        self.assertEqual(self.mode('var/lib/nex-controller-update/state.json'), 0o600)
        self.assertEqual(sorted(p.name for p in (self.root / 'opt/nex-controller/releases').iterdir()), [VERSION])
        calls = self.calls.read_text()
        self.assertIn('daemon-reload', calls)
        self.assertIn('enable --now nex-controller.service nex-controller-update.path', calls)
        certificate = subprocess.run(['openssl', 'x509', '-in', str(self.root / 'etc/nex-controller/tls.crt'), '-noout', '-text', '-fingerprint', '-sha256'],
                                     capture_output=True, text=True).stdout
        self.assertIn('IP Address:192.0.2.10', certificate)
        self.assertIn('prime256v1', certificate)
        fingerprint = certificate.split('sha256 Fingerprint=')[1].split()[0]
        self.assertIn('https://192.0.2.10:9443/', result.stdout)
        self.assertIn(fingerprint, result.stdout)

    def test_initial_helper_copy_failure_can_be_retried_as_a_fresh_install(self):
        shim = self.tmp / 'shim/install'
        shim.write_text(
            '#!/bin/bash\n'
            'case "${!#}" in */.nex-controller.*) printf partial > "${!#}"; exit 1;; esac\n'
            'exec "%s" "$@"\n' % shutil.which('install'))
        shim.chmod(0o755)
        failed = self.install()
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse((self.root / 'opt/nex-controller/current').exists())
        self.assertFalse((self.root / 'opt/nex-controller/update-helper/nex-controller').exists())
        self.assertFalse(self.calls.exists())
        shim.unlink()
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'opt/nex-controller/update-helper/nex-controller').read_bytes(),
                         (self.root / 'opt/nex-controller/current/bin/nex-controller').read_bytes())
        self.assertTrue((self.root / 'etc/nex-controller/install.conf').is_file())
        self.assertIn('enable --now nex-controller.service nex-controller-update.path', self.calls.read_text())

    def test_a_checksum_or_size_mismatch_installs_nothing(self):
        blob = self.bundle()
        cases: list[tuple[str, dict[str, Any]]] = [('sha256', {'sha256': '0' * 64}), ('size', {'size': len(blob) + 1})]
        for label, kwargs in cases:
            with self.subTest(label):
                self.publish(blob, **kwargs)
                result = self.install()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('nothing was installed', result.stderr + result.stdout)
                self.assertNothingInstalled()

    def test_an_unsafe_bundle_or_the_wrong_channel_installs_nothing(self):
        self.publish(self.bundle(extra=[('nex-controller-%s/../../escape' % VERSION, b'x')]))
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unsafe path', result.stderr)
        self.assertNothingInstalled()
        self.publish(channel='dev')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('another channel', result.stderr)
        self.assertNothingInstalled()

    def test_dry_run_prints_every_action_and_changes_nothing(self):
        result = self.install('--dry-run')
        self.assertEqual(result.returncode, 0, result.stderr)
        for action in ('useradd', 'install.conf', 'tls.key', 'admin-password', 'enable --now', 'daemon-reload', 'current'):
            self.assertIn(action, result.stdout)
        self.assertEqual(self.files(), [])
        self.assertFalse(self.calls.exists())
        self.assertNotIn(PASSWORD, result.stdout + result.stderr)

    def test_uninstall_keeps_data_and_purge_removes_it(self):
        self.assertEqual(self.install().returncode, 0)
        data = self.root / 'var/lib/nex-controller'
        data.mkdir(parents=True)
        (data / 'controller.db').write_text('administrators')
        result = self.run_installer('--uninstall', '--unattended')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / 'opt/nex-controller').exists())
        self.assertFalse(list((self.root / 'etc/systemd/system').glob('nex-controller*')))
        self.assertFalse((self.root / 'usr/local/bin/nex-controller').is_symlink())
        self.assertEqual((data / 'controller.db').read_text(), 'administrators')
        self.assertTrue((self.root / 'etc/nex-controller/install.conf').is_file())
        self.assertEqual(self.run_installer('--purge', '--unattended').returncode, 1)  # --purge alone is not a request to delete
        self.assertTrue(data.exists())
        result = self.run_installer('--uninstall', '--purge', '--unattended')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(data.exists())
        self.assertFalse((self.root / 'etc/nex-controller').exists())

    def test_rerunning_on_an_installed_machine_reconfigures_without_touching_data_or_certificate(self):
        self.assertEqual(self.install().returncode, 0)
        data = self.root / 'var/lib/nex-controller'
        data.mkdir(parents=True)
        (data / 'controller.db').write_text('administrators')
        certificate = (self.root / 'etc/nex-controller/tls.crt').read_bytes()
        helper = self.root / 'opt/nex-controller/update-helper/nex-controller'
        helper.write_bytes(b'committed helper')
        result = self.run_installer('--unattended', '--port', '9444')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('listen=:9444\n', (self.root / 'etc/nex-controller/install.conf').read_text())
        self.assertIn('channel=stable\n', (self.root / 'etc/nex-controller/install.conf').read_text())
        self.assertEqual((self.root / 'etc/nex-controller/tls.crt').read_bytes(), certificate)
        self.assertEqual((data / 'controller.db').read_text(), 'administrators')
        self.assertEqual(helper.read_bytes(), b'committed helper')
        self.assertIn('restart nex-controller.service', self.calls.read_text())

    def test_reconfigure_seeds_a_missing_update_helper(self):
        self.assertEqual(self.install().returncode, 0)
        helper = self.root / 'opt/nex-controller/update-helper/nex-controller'
        helper.unlink()
        shim = self.tmp / 'shim/install'
        shim.write_text(
            '#!/bin/bash\n'
            'case "${!#}" in */.nex-controller.*) printf partial > "${!#}"; exit 1;; esac\n'
            'exec "%s" "$@"\n' % shutil.which('install'))
        shim.chmod(0o755)
        failed = self.run_installer('--unattended')
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse(helper.exists())
        self.assertEqual(list(helper.parent.iterdir()), [])
        shim.unlink()
        result = self.run_installer('--unattended')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(helper.read_bytes(), (self.root / 'opt/nex-controller/current/bin/nex-controller').read_bytes())
        self.assertEqual(self.mode('opt/nex-controller/update-helper/nex-controller'), 0o755)

    def test_reconfigure_deletes_a_password_file_left_by_an_unhealthy_first_start(self):
        self.assertEqual(self.install().returncode, 0)
        leftover = self.root / 'etc/nex-controller/admin-password'
        leftover.write_text(PASSWORD)
        result = self.run_installer('--unattended', '--port', '9444')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(leftover.exists())

    def test_update_request_is_owned_before_immediate_consumption(self):
        data = self.root / 'var/lib/nex-controller'
        state = self.root / 'var/lib/nex-controller-update'
        data.mkdir(parents=True)
        state.mkdir(parents=True)
        result = run_action(self.env, 'do_update', '''
  chown() {
    [ -f "$2" ] || return 1
    printf '%s %s\\n' "$1" "$2" >>"$ROOT/chown.log"
  }
  mv() {
    command mv "$@" || return
    case "${!#}" in
      */update-request.json)
        stat -c '%a' "${!#}" >"$ROOT/request-mode"
        cp "${!#}" "$ROOT/consumed-request"
        cp "${!#}" "$UPDATE_STATE/status.json"
        sed -i 's/"action":"apply"/"state":"succeeded"/' "$UPDATE_STATE/status.json"
        rm "${!#}"
        ;;
    esac
  }
  sleep() { :; }
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('The update finished.', result.stdout)
        self.assertEqual((self.root / 'request-mode').read_text().strip(), '600')
        self.assertEqual(json.loads((self.root / 'consumed-request').read_text())['action'], 'apply')
        ownership = (self.root / 'chown.log').read_text().splitlines()
        self.assertEqual(len(ownership), 1)
        self.assertIn('nex-controller:nex-controller ', ownership[0])
        self.assertNotEqual(ownership[0].split(' ', 1)[1], str(data / 'update-request.json'))

    def test_readiness_requires_the_installed_leaf_and_successful_http(self):
        etc = self.root / 'etc/nex-controller'
        helper = self.root / 'opt/nex-controller/update-helper/nex-controller'
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b'helper')
        etc.mkdir(parents=True)
        cert, key, other = etc / 'tls.crt', self.tmp / 'tls.key', self.tmp / 'other.crt'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '2', '-subj', '/CN=controller.example.test',
                        '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
        # Even another certificate for the same public key is not the installed leaf.
        subprocess.run(['openssl', 'req', '-x509', '-new', '-key', str(key), '-days', '2',
                        '-subj', '/CN=other.example.test', '-out', str(other)], check=True, capture_output=True)
        password = etc / 'admin-password'
        for served_cert, status, success in ((other, 200, False), (cert, 500, False), (cert, 200, True)):
            with self.subTest(cert=served_cert.name, status=status):
                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self, status=status):
                        self.send_response(status)
                        self.end_headers()

                    def log_message(self, format, *args):
                        pass

                server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(served_cert), str(key))
                server.socket = context.wrap_socket(server.socket, server_side=True)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                password.write_text(PASSWORD)
                (self.root / 'sleep.log').write_text('')
                env = dict(self.env, TEST_PORT=str(server.server_port))
                try:
                    result = run_action(env, 'do_reconfigure', '''
  PORT=$TEST_PORT
  ADDRESS=controller.example.test
  CHANNEL=stable
  TLS_MODE=keep
  chown() { :; }
  sleep() { echo "$1" >>"$ROOT/sleep.log"; SECONDS=$((SECONDS + $1)); }
''')
                finally:
                    server.shutdown()
                    server.server_close()
                self.assertEqual(result.returncode == 0, success, result.stderr)
                self.assertEqual(password.exists(), not success)
                if not success:
                    self.assertIn('did not answer within 2 minutes', result.stderr)
                    self.assertLessEqual(sum(map(int, (self.root / 'sleep.log').read_text().splitlines())), 120)

    def test_readiness_bounds_a_stalled_tls_connection(self):
        etc = self.root / 'etc/nex-controller'
        helper = self.root / 'opt/nex-controller/update-helper/nex-controller'
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b'helper')
        etc.mkdir(parents=True)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '2', '-subj', '/CN=controller.example.test',
                        '-keyout', str(self.tmp / 'tls.key'), '-out', str(etc / 'tls.crt')],
                       check=True, capture_output=True)
        password = etc / 'admin-password'
        password.write_text(PASSWORD)
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        release = threading.Event()

        def stall():
            with listener:
                connection, _ = listener.accept()
                with connection:
                    release.wait(20)

        thread = threading.Thread(target=stall, daemon=True)
        thread.start()
        started = time.monotonic()
        try:
            result = run_action(dict(self.env, TEST_PORT=str(listener.getsockname()[1])), 'do_reconfigure', '''
  PORT=$TEST_PORT
  ADDRESS=controller.example.test
  CHANNEL=stable
  TLS_MODE=keep
  chown() { :; }
  sleep() { SECONDS=$((SECONDS + 120)); }
''')
        finally:
            release.set()
            thread.join(timeout=5)
        self.assertLess(time.monotonic() - started, 15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('did not answer within 2 minutes', result.stderr)
        self.assertEqual(password.read_text(), PASSWORD)

    def test_invalid_answers_are_refused_before_anything_changes(self):
        cases = [('--port', '80'), ('--port', '65536'), ('--port', 'https'), ('--address', 'bad host!'),
                 ('--address', '999.1.1.1'), ('--address', '10.0.0'), ('--channel', 'beta'),
                 ('--tls-cert', str(self.tmp / 'missing.crt')), ('--downloads-url', 'http://203.0.113.5/downloads'),
                 ('--updates-url', 'ftp://updates.example.test')]
        for flag, value in cases:
            with self.subTest(flag + ' ' + value):
                base = ['--unattended', '--address', '192.0.2.10', '--port', '9443', '--admin-password-file', str(self.password_file)]
                index = base.index(flag) if flag in base else None
                if index is not None:
                    base[index + 1] = value
                else:
                    base += [flag, value]
                result = self.run_installer(*base)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr.startswith('Error:') or 'Error:' in result.stderr, result.stderr)
                self.assertNothingInstalled()

    def test_a_new_install_needs_a_valid_administrator_password(self):
        for contents in (None, '', 'two\nlines\n', 'x' * 1025):
            with self.subTest(repr(contents)[:20]):
                if contents is None:
                    args = ['--unattended', '--address', '192.0.2.10']
                else:
                    self.password_file.write_text(contents)
                    args = ['--unattended', '--address', '192.0.2.10', '--admin-password-file', str(self.password_file)]
                result = self.run_installer(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertNothingInstalled()

    def test_supplied_certificate_must_match_its_key_and_is_installed_as_given(self):
        crt, key, other = self.tmp / 'own.crt', self.tmp / 'own.key', self.tmp / 'other.key'
        for path, cert in ((key, crt), (other, self.tmp / 'other.crt')):
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2',
                            '-subj', '/CN=lab.example.test', '-keyout', str(path), '-out', str(cert)], check=True, capture_output=True)
        refused = self.install('--tls-cert', str(crt), '--tls-key', str(other))
        self.assertNotEqual(refused.returncode, 0)
        self.assertNothingInstalled()
        accepted = self.install('--tls-cert', str(crt), '--tls-key', str(key))
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual((self.root / 'etc/nex-controller/tls.crt').read_bytes(), crt.read_bytes())
        self.assertEqual((self.root / 'etc/nex-controller/tls.key').read_bytes(), key.read_bytes())
        self.assertEqual(self.mode('etc/nex-controller/tls.key'), 0o640)

    def test_distribution_is_named_from_os_release(self):
        (self.root / 'etc').mkdir()
        for release, manager in (('ID=ubuntu\nID_LIKE=debian', 'apt'), ('ID=rocky\nID_LIKE="rhel centos fedora"', ('dnf', 'yum')),
                                 ('ID="opensuse-leap"\nID_LIKE="suse opensuse"', 'zypper'), ('ID=arch', 'pacman'), ('ID=gentoo', 'unknown')):
            with self.subTest(release):
                (self.root / 'etc/os-release').write_text(release + '\n')
                result = self.install('--dry-run')
                self.assertEqual(result.returncode, 0, result.stderr)
                managers = (manager,) if isinstance(manager, str) else manager
                self.assertTrue(any('package manager: %s)' % m in result.stdout for m in managers), result.stdout)


if __name__ == '__main__':
    unittest.main()
