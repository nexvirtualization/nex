# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import http.server
import io
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from _support import ROOT, load_module


def module(name):
    return load_module(f'appliance/{name}.py', name)


class ApplianceTests(unittest.TestCase):
    def test_guest_enables_root_password_ssh(self):
        config = (ROOT / 'image/controller/mkosi.extra/etc/ssh/sshd_config.d/00-nex-controller.conf').read_text()
        self.assertIn('PermitRootLogin yes', config)
        self.assertIn('PasswordAuthentication yes', config)
        self.assertIn('ssh', (ROOT / 'image/controller/mkosi.postinst.chroot').read_text())

    def test_build_refuses_a_dirty_output_directory_before_any_container_runs(self):
        build = str(ROOT / 'appliance/build.py')
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / 'leftover').write_text('x')
            result = subprocess.run(['python3', build, '--version', '1', '--output', temporary, '--docker', 'false'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('output directory must be empty', result.stderr)

    def test_build_stages_every_file_the_dockerfile_copies(self):
        build = load_module('appliance/build.py', 'appliance_build')
        copied = [name for line in (ROOT / 'appliance/Dockerfile').read_text().splitlines()
                  if line.startswith('COPY ') for name in line.split()[1:-1]]
        self.assertTrue(copied)

        class Stop(Exception):
            pass

        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            fake_root = temporary / 'repo'
            (fake_root / 'dist').mkdir(parents=True)
            (fake_root / 'image').mkdir()
            (fake_root / 'image/snapshot').write_text('20300101T000000Z\n')
            with tarfile.open(fake_root / 'dist/nex-source.tar.gz', 'w:gz') as archive:
                for path in (ROOT / 'appliance').iterdir():
                    if path.is_file():
                        archive.add(path, arcname='nex-source/appliance/' + path.name)
            staged = []

            def fake_run(argv, **kwargs):
                if argv[1:2] == ['build']:
                    staged.extend(sorted(p.name for p in Path(argv[-1]).iterdir()))
                elif argv[1:2] == ['run']:
                    pairs = list(zip(argv, argv[1:]))
                    for pair in (('-v', 'nex-build-cache:/builder-cache'),
                                 ('-e', 'GOCACHE=/builder-cache/go-build'),
                                 ('-e', 'npm_config_cache=/builder-cache/npm')):
                        self.assertIn(pair, pairs)
                    raise Stop
                return subprocess.CompletedProcess(argv, 0)

            argv = ['build.py', '--version', '1', '--output', str(temporary / 'out'), '--docker', 'docker']
            with patch.object(build, 'ROOT', fake_root), patch.object(build.subprocess, 'run', fake_run), \
                    patch('sys.argv', argv), self.assertRaises(Stop):
                build.main()
            self.assertTrue(set(copied) | {'Dockerfile'} <= set(staged), staged)

    def test_controller_builder_is_pinned_like_the_core_builder(self):
        dockerfile = (ROOT / 'appliance/Dockerfile').read_text()
        self.assertRegex(dockerfile, r'(?m)^FROM debian:trixie-slim@sha256:[0-9a-f]{64}$')
        self.assertIn('snapshot-cloudflare.debian.org/archive/debian/$SNAPSHOT/', dockerfile)
        self.assertIn('test -n "$SNAPSHOT"', dockerfile)
        script = (ROOT / 'appliance/build-controller-payload.sh').read_text()
        go_build = next(line for line in script.splitlines() if line.startswith('go build'))
        self.assertIn('-trimpath', go_build)
        self.assertIn('-buildvcs=false', go_build)
        self.assertIn('-buildid=', go_build)

    def test_controller_builders_have_a_c_toolchain_and_enable_cgo(self):
        # The Controller links go-sqlite3; a CGO_ENABLED=0 build cannot open its database.
        packages = (ROOT / 'appliance/Dockerfile').read_text().split()
        self.assertIn('gcc', packages)
        self.assertIn('libc6-dev', packages)
        lines = (ROOT / 'appliance/build-controller-payload.sh').read_text().splitlines()
        export = lines.index('export CGO_ENABLED=1')
        go_build = next(i for i, line in enumerate(lines) if line.startswith('go build'))
        self.assertLess(export, go_build)

    def test_debian_builders_verify_supported_go_before_extracting(self):
        expected = '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91'
        for name in ('appliance/Dockerfile', 'packaging/core-local/Dockerfile'):
            with self.subTest(builder=name), tempfile.TemporaryDirectory() as temporary:
                dockerfile = (ROOT / name).read_text()
                self.assertIn('go1.27.5.linux-amd64.tar.gz', dockerfile)
                self.assertIn('GOTOOLCHAIN=local', dockerfile)
                self.assertNotIn('install -y --no-install-recommends golang-go', dockerfile)
                match = re.search(r'echo "[^"\n]+" \| sha256sum -c -', dockerfile)
                assert match is not None
                command = match.group(0)
                self.assertIn(expected, command)
                self.assertIn(command + ' && tar ', dockerfile)
                archive = Path(temporary) / 'go.tar.gz'
                archive.write_bytes(b'tampered download')
                result = subprocess.run(['/bin/sh', '-c', command.replace('/tmp/go.tar.gz', str(archive))], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                valid = command.replace(expected, hashlib.sha256(archive.read_bytes()).hexdigest()).replace('/tmp/go.tar.gz', str(archive))
                self.assertEqual(subprocess.run(['/bin/sh', '-c', valid], capture_output=True).returncode, 0)

    def test_payload_installs_public_guest_assets_readable_by_service_user(self):
        script = (ROOT / 'appliance/build-controller-payload.sh').read_text()
        self.assertIn('umask 022', script)
        self.assertIn('install -m 644 /build/ARTWORK-LICENSE.md "$t/usr/local/share/nex/ARTWORK-LICENSE.md"', script)
        self.assertIn('ARTWORK-LICENSE.md /output/', script)

    def test_payload_layout_runs_with_only_the_directories_it_creates(self):
        # The payload must create etc/systemd/system/ before installing the units.
        script = (ROOT / 'appliance/build-controller-payload.sh').read_text()
        layout = script[script.index('t=/output/payload'):]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for prefix in ('/build/', '/input/', '/output', '/usr/local/go/'):
                layout = layout.replace(prefix, str(root) + prefix)
            directories = set(re.findall(r'cp -r (\S+)', layout))
            for source in set(re.findall(re.escape(str(root)) + r'/(?:build|input|usr/local/go)/[\w./-]+', layout)):
                path = Path(source) / 'stub' if source in directories else Path(source)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('stub')
            module = root / 'build/vendor/example.com/module'
            (root / 'build/vendor').unlink()
            module.mkdir(parents=True)
            for name in ('LICENSE', 'NOTICE.txt', 'module.go'):
                (module / name).write_text('stub')
            (root / 'output').mkdir()
            result = subprocess.run(['bash', '-euo', 'pipefail', '-c', layout], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / 'output/payload/etc/systemd/system/nex-controller.service').is_file())
            self.assertEqual(sorted(p.name for p in (root / 'output/payload/usr/local/share/nex/go-modules').rglob('*') if p.is_file()),
                             ['LICENSE', 'NOTICE.txt'])

    def test_nothing_installed_carries_or_serves_the_source_archive(self):
        for name in ('appliance/build-controller-payload.sh', 'appliance/build-controller-bundle.sh', 'packaging/core-local/build-inside.sh'):
            uses = [line for line in (ROOT / name).read_text().splitlines()
                    if '/input/nex-source.tar.gz' in line and not line.startswith('#')]
            self.assertEqual(uses, ['tar -xzf /input/nex-source.tar.gz --strip-components=1'], name)
        for name in ('appliance/run-controller.sh', 'packaging/controller-bundle/nex-controller.service', 'packaging/core-local/core-local-setup'):
            self.assertNotIn('source-archive', (ROOT / name).read_text(), name)

    def test_firstboot_has_no_debian_cloud_final_ordering_cycle(self):
        # Debian13 cloud-final and cloud-init.target both run after multi-user.target.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            units = {'multi-user.target': '[Unit]\nDescription=Multi user\n',
                     'cloud-init.target': '[Unit]\nDescription=Cloud init\nAfter=multi-user.target\nWants=cloud-final.service\n',
                     'cloud-final.service': '[Unit]\nDescription=Cloud final\nAfter=multi-user.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n'}
            for name, content in units.items():
                (root / name).write_text(content)
            unit = (ROOT / 'appliance/nex-appliance-init.service').read_text()
            (root / 'nex-appliance-init.service').write_text(unit.replace('/usr/local/lib/nex/appliance-firstboot', '/usr/bin/true'))
            match = re.search(r'^WantedBy=(.+)$', unit, re.M)
            assert match is not None
            target = match.group(1)
            directory = root / (target + '.wants')
            directory.mkdir()
            (directory / 'nex-appliance-init.service').symlink_to(root / 'nex-appliance-init.service')
            result = subprocess.run(['systemd-analyze', 'verify', '--man=no', str(root / 'cloud-init.target'), str(root / 'multi-user.target')], env=dict(os.environ, SYSTEMD_UNIT_PATH=str(root) + ':/usr/lib/systemd/system', LC_ALL='C'), text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('ordering cycle', result.stderr.lower())

    def test_bootstrap_rejects_missing_and_multiline_password(self):
        firstboot = module('firstboot')
        valid = {'admin_password': 'long-secret-password', 'tls_certificate': '-----BEGIN CERTIFICATE-----', 'tls_private_key': '-----BEGIN PRIVATE KEY-----'}
        for password in ('a', 'é', ' 🔑 ', ' ', 'é' * 512):
            firstboot.validate(dict(valid, admin_password=password))
        for password in ('', '\ud800', 'é' * 513, 'long-secret-password\n', 'long-secret-password\r', 'long-secret-password\x00', 'x' * 1025, None):
            with self.assertRaises(ValueError):
                firstboot.validate(dict(valid, admin_password=password))
        with self.assertRaises(ValueError):
            firstboot.validate({})

    def test_provision_console_login_hashes_password_with_colons(self):
        firstboot = module('firstboot')
        password = 'part:with:colons'
        calls = []

        def run(command, check=False, input=None, **kwargs):
            calls.append((list(command), input))
            return MagicMock(returncode=0)

        def check_output(command, input=None, **kwargs):
            calls.append((list(command), input))
            self.assertEqual(command[:3], ['openssl', 'passwd', '-6'])
            self.assertEqual(input, password.encode())
            return b'$6$salt$hashed\n'

        with patch.object(firstboot.pwd, 'getpwnam', return_value=MagicMock()), \
                patch.object(firstboot.grp, 'getgrnam', return_value=MagicMock()), \
                patch.object(firstboot.subprocess, 'run', side_effect=run), \
                patch.object(firstboot.subprocess, 'check_output', side_effect=check_output):
            firstboot.provision_console_login(password)
        self.assertEqual(calls[0][0], ['usermod', '-aG', 'sudo', 'root'])
        self.assertEqual(calls[1][0], ['openssl', 'passwd', '-6', '-stdin'])
        self.assertEqual(calls[2][0], ['chpasswd', '-e'])
        self.assertEqual(calls[2][1], b'root:$6$salt$hashed\n')
        self.assertEqual(calls[3][0], ['passwd', '-u', 'root'])

    def test_firstboot_applies_console_login_from_bootstrap_password(self):
        firstboot = module('firstboot')
        self.addCleanup(os.umask, os.umask(0o022))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, state = root / 'etc/nex-controller', root / 'var/lib/nex-controller'
            config.mkdir(parents=True)
            state.mkdir(parents=True)
            (root / 'etc/cloud').mkdir()
            (root / 'usr/local/share/nex/dist').mkdir(parents=True)
            (root / 'run/cloud-init').mkdir(parents=True)
            bootstrap = {
                'admin_password': 'console-and-ui-secret',
                'tls_certificate': '-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----',
                'tls_private_key': '-----BEGIN PRIVATE KEY-----\nB\n-----END PRIVATE KEY-----',
            }
            (config / 'bootstrap.json').write_text(json.dumps(bootstrap))
            response = MagicMock()
            response.__enter__.return_value.status = 200
            service = MagicMock(pw_uid=42, pw_gid=42)
            with patch.object(firstboot, 'CONFIG', config), patch.object(firstboot, 'STATE', state), \
                    patch.object(firstboot, 'Path', side_effect=lambda name: root / str(name).lstrip('/')), \
                    patch.object(firstboot.pwd, 'getpwnam', return_value=service), \
                    patch.object(firstboot, 'provision_console_login') as console, \
                    patch.object(firstboot.subprocess, 'run'), \
                    patch.object(firstboot.shutil, 'rmtree'), \
                    patch.object(firstboot.ssl, 'create_default_context'), \
                    patch.object(firstboot.urllib.request, 'urlopen', return_value=response), \
                    patch.object(firstboot.os, 'chown'):
                firstboot.main()
            console.assert_called_once_with('console-and-ui-secret')
            self.assertFalse((config / 'bootstrap.json').exists())
            self.assertFalse((config / 'admin-password').exists())
            self.assertTrue((state / 'appliance-initialized').exists())

    def test_firstboot_resumes_after_bootstrap_cleanup_interruption(self):
        firstboot = module('firstboot')
        self.addCleanup(os.umask, os.umask(0o022))  # firstboot.main() sets a process-wide 077 umask
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, state = root / 'etc/nex-controller', root / 'var/lib/nex-controller'
            config.mkdir(parents=True)
            state.mkdir(parents=True)
            (root / 'etc/cloud').mkdir()
            (root / 'usr/local/share/nex/dist').mkdir(parents=True)
            (root / 'run/cloud-init').mkdir(parents=True)
            (root / 'run/cloud-init/instance-data-sensitive.json').write_text('private-bootstrap')
            for target in (config / 'tls.crt', config / 'tls.key', state / 'controller.db'):
                target.touch()
            original_rmtree = firstboot.shutil.rmtree
            response = MagicMock()
            response.__enter__.return_value.status = 200
            with patch.object(firstboot, 'CONFIG', config), patch.object(firstboot, 'STATE', state), patch.object(firstboot, 'Path', side_effect=lambda name: root / name.lstrip('/')), patch.object(firstboot.subprocess, 'run'), patch.object(firstboot.shutil, 'rmtree', side_effect=lambda name, **kwargs: original_rmtree(root / name.lstrip('/'), **kwargs)) as cleanup, patch.object(firstboot.ssl, 'create_default_context'), patch.object(firstboot.urllib.request, 'urlopen', return_value=response):
                delete = cleanup.side_effect
                cleanup.side_effect = PermissionError('simulated cleanup failure')
                with self.assertRaises(PermissionError):
                    firstboot.main()
                self.assertFalse((root / 'usr/local/share/nex/dist/appliance-ready.json').exists())
                cleanup.side_effect = delete
                firstboot.main()
            self.assertTrue((state / 'appliance-initialized').exists())
            self.assertEqual(json.loads((root / 'usr/local/share/nex/dist/appliance-ready.json').read_text()), {'bootstrap_version': 1, 'status': 'ready'})
            self.assertEqual((root / 'usr/local/share/nex/dist/appliance-ready.json').stat().st_mode & 0o777, 0o644)
            self.assertTrue((root / 'etc/cloud/cloud-init.disabled').exists())
            self.assertFalse((root / 'run/cloud-init').exists())

    def test_overwrite_refuses_inventory_pending_adoption_and_bootstrap(self):
        recovery = module('recovery')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state, config = root / 'state', root / 'config'
            state.mkdir()
            config.mkdir()
            with closing(sqlite3.connect(state / 'controller.db')) as database, database:
                for table in ('admins', 'sites', 'clusters', 'hosts', 'operations', 'appliance_bootstraps', 'appliances'):
                    database.execute('CREATE TABLE ' + table + '(id TEXT)')
                database.execute("INSERT INTO admins VALUES('initial-admin')")
            recovery.require_empty_controller(state, config)
            for table in ('sites', 'hosts', 'operations', 'appliance_bootstraps', 'appliances'):
                with closing(sqlite3.connect(state / 'controller.db')) as database, database:
                    database.execute('INSERT INTO ' + table + " VALUES('existing')")
                with self.assertRaises(ValueError):
                    recovery.require_empty_controller(state, config)
                with closing(sqlite3.connect(state / 'controller.db')) as database, database:
                    database.execute('DELETE FROM ' + table)
            (config / 'bootstrap.json').touch()
            with self.assertRaises(ValueError):
                recovery.require_empty_controller(state, config)

    def test_recovery_requires_complete_untampered_identity(self):
        recovery = module('recovery')
        for variation in ('complete', 'missing-ca', 'tampered'):
            contents = {name: b'private-content' for name in recovery.REQUIRED}
            if variation == 'missing-ca':
                del contents['var/lib/nex-controller/host-ca.pem']
            metadata = {'controller_sha256': 'version', 'files': {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}}
            if variation == 'tampered':
                contents['var/lib/nex-controller/controller.db'] = b'corrupted'
            contents['recovery.json'] = json.dumps(metadata).encode()
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for name, data in contents.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            stream.seek(0)
            with tarfile.open(fileobj=stream) as archive:
                if variation == 'complete':
                    recovery.verify_archive(archive, 'version')
                    with self.assertRaisesRegex(ValueError, 'mismatched Controller build'):
                        recovery.verify_archive(archive, 'another build')
                else:
                    with self.assertRaises(ValueError):
                        recovery.verify_archive(archive, 'version')

    def test_restore_reassigns_private_state_to_service_account(self):
        recovery = module('recovery')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'db').touch(mode=0o600)
            (root / 'keys').mkdir()
            (root / 'keys' / 'tls.key').touch(mode=0o600)
            with patch.object(recovery.os, 'chown') as chown:
                recovery.restore_ownership([root], 123, 456)
            self.assertEqual({call.args[0] for call in chown.call_args_list}, {root, *root.rglob('*')})
            self.assertTrue(all(call.args[1:] == (123, 456) for call in chown.call_args_list))
            self.assertTrue(all(path.stat().st_mode & 0o077 == 0 for path in [root, *root.rglob('*')]))

    def test_restore_rejects_traversal_links_and_unexpected_files(self):
        recovery = module('recovery')
        for name, kind in [('var/lib/nex-controller/db', tarfile.REGTYPE), ('../../etc/shadow', tarfile.REGTYPE), ('etc/shadow', tarfile.REGTYPE), ('var/lib/nex-controller/controller.lock', tarfile.REGTYPE), ('var/lib/nex-controller/link', tarfile.SYMTYPE)]:
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                info = tarfile.TarInfo(name)
                info.type = kind
                archive.addfile(info)
            stream.seek(0)
            with tarfile.open(fileobj=stream) as archive:
                if name == 'var/lib/nex-controller/db':
                    self.assertEqual(len(recovery.checked_members(archive)), 1)
                else:
                    with self.assertRaises(ValueError):
                        recovery.checked_members(archive)


class ControllerUpdateCommandTests(unittest.TestCase):
    """nex-controller against a stand-in Controller API: it logs in, asks, and follows the host's answer."""

    def serve(self, tasks, records, host_states, relayed_status=202):
        statuses = iter(host_states)

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def reply(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(data)))
                if self.path == '/api/v1/session':
                    self.send_header('Set-Cookie', '__Host-nex_session=token; Path=/; Secure')
                self.end_headers()
                self.wfile.write(data)

            def handle_request(self):
                body = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)) or b'null')
                records.append((self.command, self.path, body, self.headers.get('Cookie'), self.headers.get('X-CSRF-Token')))
                if self.path == '/api/v1/session':
                    self.reply(200 if body['password'] == 'secret-password' else 401, {'csrf_token': 'csrf-1'} if body['password'] == 'secret-password' else {'error': 'invalid credentials'})
                elif self.path.startswith('/api/v1/controller/updates/'):
                    self.reply(relayed_status, {'host_id': 'host-1', 'action': self.path.rsplit('/', 1)[1]} if relayed_status == 202 else {'error': 'no enrolled host is known to run the Controller appliance'})
                elif self.path == '/api/v1/operations':
                    self.reply(200, tasks)
                else:
                    state = next(statuses)
                    if state is None:
                        self.reply(503, {'error': 'restarting'})
                    elif state == 'expired':
                        self.reply(401, {'error': 'session expired or invalid'})
                    elif 'bundle' in state:
                        self.reply(200, state)
                    else:
                        self.reply(200, {'host_id': 'host-1', 'connection': 'fresh', 'supported': True, 'image': state})

            do_GET = do_POST = handle_request

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return 'http://127.0.0.1:%d' % server.server_port

    def run_command(self, url, *argv, password='secret-password', answer='yes'):
        update = module('controller-update')
        out, err = io.StringIO(), io.StringIO()
        with patch.object(update.time, 'sleep'), patch.object(update.getpass, 'getpass', return_value=password), \
                patch('builtins.input', return_value=answer), redirect_stdout(out), redirect_stderr(err):
            code = update.main(list(argv), url=url)
        return code, out.getvalue(), err.getvalue()

    def test_removed_apply_command_is_rejected_before_authentication(self):
        update = module('controller-update')
        with patch.object(update.getpass, 'getpass') as password, redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as stopped:
            update.main(['apply'])
        self.assertEqual(stopped.exception.code, 2)
        password.assert_not_called()

    def test_update_asks_the_controller_and_follows_the_hosts_swap_across_its_restart(self):
        records = []
        tasks = [{'request_id': 'other', 'kind': 'host-image-update', 'status': 'succeeded'},
                 {'request_id': 'req-update-0001', 'kind': 'host-image-update', 'status': 'succeeded'}]
        running = {'operation': {'id': 'req-update-0001', 'kind': 'controller', 'phase': 'swapping'}}
        finished = {'operation': {'id': 'req-update-0001', 'kind': 'controller', 'phase': 'committed', 'finished_at': '2026-10-11T01:00:00Z'}}
        url = self.serve(tasks, records, [{}, running, None, finished])
        code, out, err = self.run_command(url, 'update', '--request-id', 'req-update-0001')
        self.assertEqual((code, err), (0, ''))
        self.assertIn('Virtual machines keep running', out)
        self.assertIn('restart', out)
        self.assertIn('The Controller is restarting', out)
        self.assertIn('running its new image', out)
        login, ask = records[0], records[2]
        self.assertEqual(login[:3], ('POST', '/api/v1/session', {'username': 'root', 'password': 'secret-password'}))
        self.assertEqual(ask[:3], ('POST', '/api/v1/controller/updates/apply', {'request_id': 'req-update-0001'}))
        self.assertEqual(ask[3:], ('__Host-nex_session=token', 'csrf-1'))
        self.assertEqual([r[1] for r in records[1:2] + records[3:]], ['/api/v1/controller/updates', '/api/v1/operations'] + ['/api/v1/controller/updates'] * 3)

    def test_a_session_that_expired_while_waiting_is_replaced_by_a_new_login(self):
        records = []
        finished = {'operation': {'id': 'req-update-0004', 'kind': 'controller', 'phase': 'committed', 'finished_at': 'x'}}
        url = self.serve([{'request_id': 'req-update-0004', 'kind': 'host-image-update', 'status': 'succeeded'}], records, ['expired', {}, finished])
        code, out, err = self.run_command(url, 'update', '--yes', '--request-id', 'req-update-0004')
        self.assertEqual((code, err), (0, ''))
        self.assertEqual([r[1] for r in records].count('/api/v1/session'), 2)

    def test_update_generates_a_stable_request_id_and_reports_a_refusal(self):
        records = []
        url = self.serve([], records, [{}])
        update = module('controller-update')
        def refused(client, request_id, deadline):
            return {'status': 'failed', 'error': 'scope_unavailable: this host has no Controller appliance engine'}
        with patch.object(update, 'task', refused):
            out, err = io.StringIO(), io.StringIO()
            with patch.object(update.getpass, 'getpass', return_value='secret-password'), redirect_stdout(out), redirect_stderr(err):
                code = update.main(['update', '--yes', '--host', 'host-1'], url=url)
        self.assertEqual(code, 1)
        self.assertIn('scope_unavailable: this host has no Controller appliance engine', err.getvalue())
        body = records[2][2]
        self.assertRegex(body['request_id'], r'^controller-update-[0-9a-f]{16}$')
        self.assertEqual(body['host_id'], 'host-1')
        self.assertIn(body['request_id'], out.getvalue())

    def test_update_failure_of_the_swap_is_the_hosts_reported_error(self):
        records = []
        failed = {'operation': {'id': 'req-update-0002', 'kind': 'controller', 'phase': 'rolled_back', 'finished_at': 'x',
                                'error': {'code': 'controller_rolled_back', 'message': 'the new Controller did not become ready'}}}
        url = self.serve([{'request_id': 'req-update-0002', 'kind': 'host-image-update', 'status': 'needs_attention', 'error': 'still_running'}], records, [{}, failed])
        code, out, err = self.run_command(url, 'update', '--request-id', 'req-update-0002')
        self.assertEqual(code, 1)
        self.assertIn('controller_rolled_back: the new Controller did not become ready', err)

    def test_declining_the_confirmation_asks_nothing_and_a_wrong_password_stops(self):
        records = []
        url = self.serve([], records, [{}])
        code, out, err = self.run_command(url, 'update', answer='no')
        self.assertEqual((code, [r[1] for r in records]), (1, ['/api/v1/session', '/api/v1/controller/updates']))
        code, out, err = self.run_command(url, 'check', password='wrong-password')
        self.assertEqual(code, 1)
        self.assertIn('invalid credentials', err)
        self.assertEqual([r[1] for r in records][2:], ['/api/v1/session'])

    def test_status_and_check_print_the_hosts_own_report_and_a_missing_host_is_an_error(self):
        records = []
        state = {'channel': 'dev', 'available': {'label': '0.4.35', 'sequence': 9}, 'operation': {'id': 'req-update-0003', 'kind': 'controller', 'phase': 'committed'}}
        tasks = [{'request_id': 'req-check-0003', 'kind': 'host-image-update', 'status': 'succeeded'}]
        url = self.serve(tasks, records, [state, state, state])
        code, out, err = self.run_command(url, 'status')
        self.assertEqual(code, 0)
        self.assertIn('Controller host: host-1 (fresh)', out)
        self.assertIn('Newest release the host found: 0.4.35', out)
        code, out, err = self.run_command(url, 'check', '--request-id', 'req-check-0003')
        self.assertEqual(code, 0)
        self.assertIn('Newest release the host found: 0.4.35', out)
        self.assertEqual(records[-2][:2], ('GET', '/api/v1/operations'))
        unknown = self.serve([], [], [{}], relayed_status=404)
        code, out, err = self.run_command(unknown, 'check')
        self.assertEqual(code, 1)
        self.assertIn('no enrolled host is known to run the Controller appliance', err)

    def test_bundle_install_asks_the_controller_and_follows_the_helper_across_its_restart(self):
        records = []
        bundle = {'version': '0.5.0', 'channel': 'stable', 'available': {'version': '0.6.0', 'sequence': 42}, 'checked_at': 'x', 'operation': None}
        pending = dict(bundle, operation={'id': 'req-bundle-0001', 'action': 'apply', 'state': 'running'})
        done = dict(bundle, version='0.6.0', available=None, operation={'id': 'req-bundle-0001', 'action': 'apply', 'state': 'succeeded'})
        url = self.serve([], records, [{'mode': 'bundle', 'bundle': bundle}, {'mode': 'bundle', 'bundle': pending}, None, {'mode': 'bundle', 'bundle': done}])
        code, out, err = self.run_command(url, 'update', '--request-id', 'req-bundle-0001')
        self.assertEqual((code, err), (0, ''))
        self.assertIn('installs a new Controller release', out)
        self.assertIn('The Controller is restarting', out)
        self.assertIn('running its new release', out)
        self.assertEqual(records[2][:3], ('POST', '/api/v1/controller/updates/apply', {'request_id': 'req-bundle-0001'}))
        self.assertNotIn('/api/v1/operations', [r[1] for r in records])

    def test_bundle_status_and_a_rolled_back_update_are_reported(self):
        records = []
        bundle = {'version': '0.5.0', 'channel': 'dev', 'available': None, 'checked_at': None, 'operation': None}
        failed = dict(bundle, operation={'id': 'req-bundle-0002', 'action': 'apply', 'state': 'rolled_back', 'error': 'the new release did not become healthy'})
        url = self.serve([], records, [{'mode': 'bundle', 'bundle': bundle}, {'mode': 'bundle', 'bundle': bundle}, {'mode': 'bundle', 'bundle': failed}, {'mode': 'bundle', 'bundle': bundle}])
        code, out, err = self.run_command(url, 'status')
        self.assertEqual(code, 0)
        self.assertIn('Installed version: 0.5.0 (channel dev)', out)
        self.assertIn('Last checked: never', out)
        code, out, err = self.run_command(url, 'update', '--yes', '--request-id', 'req-bundle-0002')
        self.assertEqual(code, 1)
        self.assertIn('rolled back: the new release did not become healthy', err)
        code, out, err = self.run_command(url, 'update', '--host', 'host-1', '--yes')
        self.assertEqual(code, 1)
        self.assertIn('--host applies to the appliance', err)


if __name__ == '__main__':
    unittest.main()
