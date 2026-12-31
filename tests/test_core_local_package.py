# SPDX-License-Identifier: AGPL-3.0-only
"""Host package checks run without installing onto or mutating this workstation."""
import hashlib
import importlib.machinery
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('core_local_setup', str(ROOT / 'packaging/core-local/core-local-setup'))
spec = importlib.util.spec_from_loader(loader.name, loader)
assert spec is not None
setup = importlib.util.module_from_spec(spec)
loader.exec_module(setup)


class CoreLocalPackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        pinned = patch.object(setup, 'BUNDLED_CONTROLLER_DIGEST', Path(self.tmp.name) / 'missing')
        pinned.start()
        self.addCleanup(pinned.stop)

    def test_firstboot_keeps_tls_and_creates_no_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_path = Path
            def relocated(value, *rest):
                if str(value) == '/etc/motd.d':
                    return root / 'motd'
                if str(value) == '/etc/motd.d/50-nex-local':
                    return root / 'motd/50-nex-local'
                return real_path(value, *rest)
            with patch.object(setup, 'STATE', root / 'state'), patch.object(setup, 'ISSUE', root / 'issue/50-nex-local.issue'), patch.object(setup, 'Path', relocated), patch.object(setup, 'console_notice') as notice:
                setup.initialize({'address': '192.0.2.5'})
                self.assertIn('https://192.0.2.5:9443', notice.call_args.args[0])
                self.assertIn('Local web UI:', notice.call_args.args[0])
                self.assertEqual(notice.call_args.args[0], 'Local web UI: https://192.0.2.5:9443\n')
                self.assertEqual((root / 'motd/50-nex-local').read_text(), notice.call_args.args[0])
                self.assertNotIn('initial-password', notice.call_args.args[0])
                self.assertFalse((root / 'state/initial-password').exists())
                self.assertFalse((root / 'state/credentials.json').exists())
                self.assertEqual((root / 'state').stat().st_mode & 0o777, 0o700)
                cert = (root / 'state/tls.crt').read_bytes()
                setup.initialize({'address': '192.0.2.5'})
                self.assertEqual(cert, (root / 'state/tls.crt').read_bytes())
                details = subprocess.check_output(['openssl', 'x509', '-in', str(root / 'state/tls.crt'), '-noout', '-ext', 'subjectAltName'], text=True)
                self.assertIn('192.0.2.5', details)
                setup.initialize({'address': '192.0.2.6'})
                self.assertNotEqual(cert, (root / 'state/tls.crt').read_bytes())
                details = subprocess.check_output(['openssl', 'x509', '-in', str(root / 'state/tls.crt'), '-noout', '-ext', 'subjectAltName'], text=True)
                self.assertIn('192.0.2.6', details)
                self.assertFalse((root / 'state/initial-password').exists())
                self.assertFalse((root / 'state/credentials.json').exists())

    def test_console_notice_is_public_atomic_and_refreshes_getty(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(setup, 'ISSUE', Path(directory) / 'issue/50-nex-local.issue'), \
                patch.object(setup.subprocess, 'run') as run:
            setup.console_notice('Local web UI: https://192.0.2.5:9443\n')
            self.assertIn('https://192.0.2.5:9443', setup.ISSUE.read_text())
            self.assertEqual(setup.ISSUE.stat().st_mode & 0o777, 0o644)
            self.assertTrue(any('--reload' in call.args[0] for call in run.call_args_list))
            setup.console_notice('Local web UI: unavailable\n')
            self.assertNotIn('https://', setup.ISSUE.read_text())

    def test_failed_discovery_and_stop_clear_previous_console_url(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(setup, 'ISSUE', Path(directory) / 'issue/50-nex-local.issue'), \
                patch.object(setup, 'CONFIG', Path(directory) / 'missing-config'), \
                patch.object(setup, 'WAITING', Path(directory) / 'run-nex/waiting-for-address'), \
                patch.object(setup.subprocess, 'run'), \
                patch.object(setup.os, 'geteuid', return_value=0), \
                patch.object(setup.os, 'umask'), \
                patch.object(setup, 'discover', side_effect=ValueError('offline')):
            setup.console_notice('https://192.0.2.5:9443')
            with patch.object(sys, 'argv', ['core-local-setup', 'init']):
                with self.assertRaisesRegex(ValueError, 'offline'):
                    setup.main()
            self.assertNotIn('https://', setup.ISSUE.read_text())
            # No management address yet is a host still starting: nex-boot-check must not roll the image back for it.
            self.assertTrue(setup.WAITING.exists())
            with patch.object(sys, 'argv', ['core-local-setup', 'offline']):
                setup.main()
            self.assertIn('unavailable', setup.ISSUE.read_text())
            self.assertNotIn('https://', setup.ISSUE.read_text())
        service = (ROOT / 'packaging/core-local/nex-core-local.service').read_text()
        self.assertIn('ExecStopPost=/usr/lib/nex/core-local-setup offline', service)

    def test_configuration_rejects_wildcard_and_missing_storage_before_write(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(setup, 'CONFIG', Path(directory) / 'config'):
            for address in ['0.0.0.0', '::', '224.0.0.1', 'not an address']:
                with self.assertRaises(ValueError):
                    setup.configure(address, directory, 'br0')
            with self.assertRaises(ValueError):
                setup.configure('192.0.2.5', '/no-such-nex-test-storage', 'br0')
            self.assertFalse(setup.CONFIG.exists())

    def test_explicit_configuration_disables_automatic_address_selection(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(setup, 'CONFIG', Path(directory) / 'config'):
            setup.configure('192.0.2.5', directory, '', automatic=True)
            self.assertTrue(json.loads(setup.CONFIG.read_text())['automatic'])
            setup.configure('192.0.2.6', directory, '')
            self.assertFalse(json.loads(setup.CONFIG.read_text())['automatic'])
            self.assertEqual(setup.CONFIG.stat().st_mode & 0o777, 0o600)

    def test_controller_profile_digest_selects_the_two_disk_flags_and_survives_reconfiguration(self):
        digest = 'ab' * 32
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            config = state / 'config'
            with patch.object(setup, 'CONFIG', config), patch.object(setup, 'STATE', state), patch.object(setup, 'PAYLOAD', state / 'payload'):
                setup.configure('192.0.2.5', directory, '', controller_image_sha256=digest)
                setup.configure('192.0.2.6', directory, '', automatic=True)
                self.assertEqual(json.loads(config.read_text())['controller_image_sha256'], digest)
                with patch.object(setup.os, 'geteuid', return_value=0), patch.object(setup.os, 'umask'), \
                        patch.object(setup.os, 'execv') as execute, patch.object(sys, 'argv', ['core-local-setup', 'run']):
                    setup.main()
                    argv = execute.call_args.args[1]
                self.assertEqual(argv[argv.index('--controller-system-image') + 1], str(state / 'payload' / digest / 'controller-system.img'))
                self.assertEqual(argv[argv.index('--controller-system-image-sha256') + 1], digest)
                for single_disk in ('--image', '--manifest', '--signature', '--trusted-key'):
                    self.assertNotIn(single_disk, argv)
                with self.assertRaises(ValueError):
                    setup.configure('192.0.2.5', directory, '', controller_image_sha256='not-a-digest')
                setup.configure('192.0.2.5', directory, '', controller_image_sha256='')
                self.assertNotIn('controller_image_sha256', json.loads(config.read_text()))

    def test_unpinned_payload_is_not_trusted_by_its_directory_name(self):
        digest = 'cd' * 32
        with tempfile.TemporaryDirectory() as directory:
            payload = Path(directory) / 'payload'
            with patch.object(setup, 'PAYLOAD', payload):
                self.assertIsNone(setup.controller_system_image({}))
                (payload / digest).mkdir(parents=True)
                (payload / digest / 'controller-system.img').write_bytes(b'image')
                self.assertIsNone(setup.controller_system_image({}))
                self.assertEqual(setup.controller_system_image({'controller_image_sha256': digest}),
                                 (payload / digest / 'controller-system.img', digest))

    def test_bundled_controller_is_selected_on_first_boot_and_survives_core_update(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pin = root / 'controller-image.sha256'
            payload = root / 'payload'
            image = b'bundled Controller system image'
            digest = hashlib.sha256(image).hexdigest()
            (payload / digest).mkdir(parents=True)
            (payload / digest / 'controller-system.img').write_bytes(image)
            pin.write_text(digest + '\n')
            with patch.object(setup, 'BUNDLED_CONTROLLER_DIGEST', pin), \
                    patch.object(setup, 'PAYLOAD', payload), patch.object(setup, 'CONFIG', root / 'config'):
                self.assertEqual(setup.controller_system_image({}),
                                 (payload / digest / 'controller-system.img', digest))
                setup.configure('192.0.2.5', directory, '', automatic=True)
                self.assertEqual(json.loads(setup.CONFIG.read_text())['controller_image_sha256'], digest)
                # A newer Core image and an unrelated, newer payload must not change this host's selection.
                pin.write_text('ef' * 32 + '\n')
                (payload / ('ef' * 32)).mkdir()
                (payload / ('ef' * 32) / 'controller-system.img').write_bytes(b'other image')
                setup.configure('192.0.2.6', directory, '', automatic=True)
                config = json.loads(setup.CONFIG.read_text())
                self.assertEqual(setup.controller_system_image(config),
                                 (payload / digest / 'controller-system.img', digest))

    def test_explicit_controller_selection_overrides_pin_until_cleared(self):
        root = Path(self.tmp.name)
        pin = root / 'controller-image.sha256'
        bundled, explicit = 'ab' * 32, 'cd' * 32
        pin.write_text(bundled + '\n')
        with patch.object(setup, 'BUNDLED_CONTROLLER_DIGEST', pin), \
                patch.object(setup, 'PAYLOAD', root / 'payload'), patch.object(setup, 'CONFIG', root / 'config'):
            setup.configure('192.0.2.5', str(root), '', controller_image_sha256=explicit)
            config = json.loads(setup.CONFIG.read_text())
            self.assertEqual(config['controller_image_sha256'], explicit)
            self.assertEqual(setup.controller_system_image(config),
                             (root / 'payload' / explicit / 'controller-system.img', explicit))
            setup.configure('192.0.2.5', str(root), '', controller_image_sha256='')
            config = json.loads(setup.CONFIG.read_text())
            self.assertNotIn('controller_image_sha256', config)
            self.assertEqual(setup.controller_system_image(config),
                             (root / 'payload' / bundled / 'controller-system.img', bundled))

    def test_invalid_bundled_digest_never_selects_a_payload_or_writes_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pin = root / 'controller-image.sha256'
            with patch.object(setup, 'BUNDLED_CONTROLLER_DIGEST', pin), \
                    patch.object(setup, 'CONFIG', root / 'config'):
                for invalid in ('', '../payload', 'A' * 64, 'ab' * 32 + '\n' + 'cd' * 32):
                    with self.subTest(invalid=invalid):
                        pin.write_text(invalid)
                        with self.assertRaises(ValueError):
                            setup.configure('192.0.2.5', directory, '', automatic=True)
                        self.assertFalse(setup.CONFIG.exists())

    def test_recovery_command_reuses_configured_paths_and_forwards_private_request(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            config = state / 'config'
            config.write_text(json.dumps({'address': '192.0.2.5', 'storage': directory, 'bridge': 'br0'}))
            with patch.object(setup, 'CONFIG', config), patch.object(setup, 'STATE', state), \
                    patch.object(setup.os, 'geteuid', return_value=0), patch.object(setup.os, 'umask'), \
                    patch.object(setup.os, 'execv') as execute, \
                    patch.object(sys, 'argv', ['core-local-setup', 'prepare-recovery', '--request-file', '/root/recovery.json']):
                setup.main()
                program, argv = execute.call_args.args
                self.assertEqual(program, '/usr/lib/nex/nex-core-local')
                self.assertNotIn('--admin-password-file', argv)
                self.assertEqual(argv[argv.index('--prepare-recovery-file') + 1], '/root/recovery.json')
                self.assertEqual(argv[argv.index('--storage-dir') + 1], directory)
                self.assertEqual(argv[argv.index('--bridge') + 1], 'br0')
                self.assertEqual(argv[argv.index('--listen') + 1], '192.0.2.5:9443')

    def test_management_discovery_selects_default_interface_and_refuses_offline(self):
        routes = [{'dev': 'eth1'}]
        addresses = [{'ifname': 'eth0', 'addr_info': [{'scope': 'global', 'local': '192.0.2.9'}]},
                     {'ifname': 'eth1', 'addr_info': [{'scope': 'global', 'local': '192.0.2.5'}]}]
        with patch.object(setup.subprocess, 'check_output', side_effect=[json.dumps(routes), json.dumps(addresses)]):
            self.assertEqual(setup.discover(), ('192.0.2.5', ''))
        with patch.object(setup.subprocess, 'check_output', side_effect=['[]', json.dumps(addresses)]):
            with self.assertRaisesRegex(ValueError, 'root must run'):
                setup.discover()
        # A management bridge without a gateway still gives Core its address.
        bridged = [{'ifname': 'eth0', 'addr_info': [{'scope': 'global', 'local': '192.0.2.9'}]},
                   {'ifname': 'br0', 'addr_info': [{'scope': 'global', 'local': '192.0.2.10'}]}]
        with patch.object(setup.subprocess, 'check_output', side_effect=['[]', json.dumps(bridged)]), \
                patch.object(setup, 'is_bridge', side_effect=lambda name: name == 'br0'):
            self.assertEqual(setup.discover(), ('192.0.2.10', 'br0'))
        # libvirt's virbr0 is a bridge with an address, but it is never the management network.
        libvirt = [{'ifname': 'eth0', 'addr_info': [{'scope': 'global', 'local': '192.0.2.9'}]},
                   {'ifname': 'virbr0', 'addr_info': [{'scope': 'global', 'local': '192.0.2.129'}]},
                   {'ifname': 'br0', 'addr_info': []}]
        with patch.object(setup.subprocess, 'check_output', side_effect=['[]', json.dumps(libvirt)]), \
                patch.object(setup, 'is_bridge', return_value=True):
            with self.assertRaisesRegex(ValueError, 'root must run'):
                setup.discover()

    def test_rebind_restarts_only_when_the_discovered_address_changed(self):
        """Core asks for a rebind whenever br0's address differs from the listen address; an unchanged discovery must not restart."""
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'config'
            config.write_text(json.dumps({'address': '192.0.2.5', 'storage': directory, 'bridge': '', 'automatic': True}))
            with patch.object(setup, 'CONFIG', config), \
                    patch.object(setup.os, 'geteuid', return_value=0), patch.object(setup.os, 'umask'), \
                    patch.object(setup.subprocess, 'run') as run, \
                    patch.object(sys, 'argv', ['core-local-setup', 'rebind']):
                with patch.object(setup, 'discover', return_value=('192.0.2.5', '')):
                    setup.main()
                run.assert_not_called()
                with patch.object(setup, 'discover', return_value=('192.0.2.10', 'br0')):
                    setup.main()
                self.assertEqual(run.call_args.args[0][:2], ['systemctl', 'restart'])
                run.reset_mock()
                with patch.object(setup, 'discover', side_effect=ValueError('offline')):
                    setup.main()
                self.assertEqual(run.call_args.args[0][:2], ['systemctl', 'restart'])

    def test_core_package_delivers_identity_cli_with_matching_build_provenance(self):
        build = (ROOT / 'packaging/core-local/build-inside.sh').read_text()
        commands = '\n'.join(line for line in build.splitlines() if line.startswith((
            'go build ', 'install -m755 /build/nex-core-',
            'install -m644 /input/nex-source.tar.gz ',
            'cp LICENSE NOTICE ARTWORK-LICENSE.md docs/LICENSING.md ',
            'install -m644 /usr/local/go/LICENSE ', 'go version ', 'chmod -R a+rX ',
        )))
        commands = commands.replace('/build/', '"$workspace/build/"')
        commands = commands.replace('/input/', '"$workspace/input/"')
        commands = commands.replace('/usr/local/go/LICENSE', '"$workspace/go-LICENSE"')
        script = '''set -euo pipefail
workspace="$1"
pkg="$workspace/package"
export NEX_VERSION=0.0.0-test.1
mkdir -p "$workspace/build" "$pkg/usr/lib/nex" "$pkg/usr/share/nex/core-local" "$pkg/usr/share/doc/nex-core-local"
go() {
    local argument previous= output= target
    if [ "$1" = build ]; then
        for argument in "$@"; do
            if [ "$previous" = -o ]; then output="$argument"; fi
            previous="$argument"
        done
        for argument in "$@"; do
            case "$argument" in
                ./cmd/*)
                    target="$output"
                    if [ -d "$output" ]; then target="$output/${argument##*/}"; fi
                    printf '#!/bin/sh\\ncat <<\'BUILD_ARGUMENTS\'\\n' > "$target"
                    printf '%s\\n' "$@" >> "$target"
                    printf 'BUILD_ARGUMENTS\\n' >> "$target"
                    ;;
            esac
        done
    elif [ "$1" = version ]; then
        shift
        for argument in "$@"; do
            test -f "$argument"
            printf '%s: mock-go-version\\n' "${argument##*/}"
        done
    else
        return 1
    fi
}
''' + commands + '\nstat -c "%a" "$pkg/usr/lib/nex/"*\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'input').mkdir()
            source = root / 'input/nex-source.tar.gz'
            source.write_bytes(b'matching source fixture')
            (root / 'go-LICENSE').write_text('Go toolchain license fixture\n')
            result = subprocess.run(['bash', '-c', script, 'stage-core', root.as_posix()],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            package = root / 'package'
            for binary in ('nex-core-local', 'nex-core-agent'):
                executable = package / 'usr/lib/nex' / binary
                self.assertTrue(executable.is_file(), binary + ' must be installed')
                invocation = subprocess.run(['bash', executable.as_posix()],
                                            capture_output=True, text=True)
                self.assertEqual(invocation.returncode, 0, invocation.stderr)
                arguments = invocation.stdout.splitlines()
                self.assertEqual(arguments[:6], [
                    'build', '-mod=vendor', '-trimpath', '-buildvcs=false', '-ldflags',
                    '-buildid= -X github.com/nexvirtualization/nex/internal/version.Version=0.0.0-test.1',
                ])
                self.assertIn('./cmd/' + binary, arguments)
            self.assertEqual(result.stdout.splitlines(), ['755', '755'])
            documents = package / 'usr/share/doc/nex-core-local'
            self.assertEqual((documents / 'go-version.txt').read_text().splitlines(), [
                'nex-core-local: mock-go-version', 'nex-core-agent: mock-go-version',
            ])
            self.assertEqual((package / 'usr/share/nex/core-local/nex-source.tar.gz').read_bytes(), source.read_bytes())
            self.assertEqual((documents / 'go-LICENSE').read_bytes(), (root / 'go-LICENSE').read_bytes())
            for notice in ('LICENSE', 'NOTICE', 'ARTWORK-LICENSE.md', 'docs/LICENSING.md'):
                self.assertEqual((documents / Path(notice).name).read_bytes(), (ROOT / notice).read_bytes())

    def test_core_package_retains_compiled_go_notices(self):
        build = (ROOT / 'packaging/core-local/build-inside.sh').read_text()
        start = build.index('for file in \\\n    vendor/github.com/aws/aws-sdk-go-v2/LICENSE.txt')
        end = build.index('\ndone', start) + len('\ndone')
        klauspost = next(line for line in build.splitlines() if 'klauspost-compress-LICENSE' in line)
        copy_notices = 'set -euo pipefail\npkg="$1"\nmkdir -p "$pkg/usr/share/doc/nex-core-local"\n' + klauspost + '\n' + build[start:end]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(['go', 'mod', 'vendor', '-o', str(root / 'vendor')], cwd=ROOT, check=True)
            package = root / 'package'
            def run_copy():
                return subprocess.run(['bash', '-c', copy_notices, 'copy-notices', str(package)],
                                      cwd=root, capture_output=True, text=True)
            self.assertEqual(run_copy().returncode, 0)
            notices = package / 'usr/share/doc/nex-core-local/go-dependencies'
            self.assertEqual(len(list(notices.rglob('*LICENSE*'))) + len(list(notices.rglob('*NOTICE*'))), 20)
            self.assertTrue((notices / 'github.com/aws/aws-sdk-go-v2/NOTICE.txt').is_file())
            self.assertTrue((notices / 'github.com/aws/smithy-go/NOTICE').is_file())
            self.assertTrue((notices / 'github.com/aws/aws-sdk-go-v2/internal/sync/singleflight/LICENSE').is_file())
            self.assertTrue((notices / 'github.com/aws/smithy-go/internal/sync/singleflight/LICENSE').is_file())
            self.assertTrue((notices / 'golang.org/x/sys/LICENSE').is_file())
            self.assertTrue((package / 'usr/share/doc/nex-core-local/klauspost-compress-LICENSE').is_file())
            (root / 'vendor/github.com/aws/smithy-go/NOTICE').unlink()
            self.assertNotEqual(run_copy().returncode, 0)

    def test_depends_cover_what_core_runs(self):
        """The image must get every tool Core execs from this package's dependencies."""
        import re
        build = (ROOT / 'packaging/core-local/build-inside.sh').read_text()
        line = re.search(r'^Depends: (.*)$', build, re.M)
        assert line is not None, 'the package must declare Depends'
        depends = {field.strip().split()[0] for field in line.group(1).split(',')}
        vlan = (ROOT / 'internal/vmhost/vlan.go').read_text()
        management = (ROOT / 'internal/vmhost/management_network.go').read_text()
        hardware = (ROOT / 'internal/agent/hardware.go').read_text()
        # Each entry is (package, the thing in Core that needs it, where that thing is).
        required = [
            ('iproute2', '"ip", "link"', vlan),
            ('ifupdown', '"ifup"', management),
            ('bridge-utils', 'bridge_ports', vlan),
            ('bridge-utils', 'bridge_ports', management),
            ('vlan', 'vlan-raw-device', management),
            ('dmidecode', '"dmidecode", "-t", "memory"', hardware),
            ('pciutils', '"lspci", "-mm", "-nn", "-D"', hardware),
        ]
        for package, needed, source in required:
            with self.subTest(package=package, needs=needed):
                self.assertIn(needed, source, 'this check is stale: Core no longer uses ' + needed)
                self.assertIn(package, depends, needed + ' needs the ' + package + ' package at runtime')

    def test_embedded_agent_keeps_the_qemu_probe_identity_capability(self):
        """The embedded agent uses runuser during ISO storage registration."""
        service = (ROOT / 'packaging/core-local/nex-core-local.service').read_text()
        self.assertIn('AmbientCapabilities=CAP_SETUID', service)
        self.assertIn('NoNewPrivileges=yes', service)
        self.assertNotIn('RestrictSUIDSGID', service, 'it makes openat2 fail with ENOSYS')

    def test_local_service_creates_the_embedded_agent_state_directory_privately(self):
        """The local service must not leave its agent store at mode 0755."""
        service = (ROOT / 'packaging/core-local/nex-core-local.service').read_text()
        self.assertIn('StateDirectory=nex/core-local nex/agent', service)
        self.assertIn('StateDirectoryMode=0700', service)
        self.assertIn('UMask=0077', service)

    def test_local_service_restarts_after_a_clean_exit_for_the_network_rollback(self):
        """The embedded agent rolls a management-network change back only while it runs.

        Restart=on-failure would leave an exit 0 (or a signal reaped as success) with nothing
        armed during the rollback window; `systemctl stop`
        still stops a Restart=always unit.
        """
        service = (ROOT / 'packaging/core-local/nex-core-local.service').read_text()
        settings = dict(line.split('=', 1) for line in service.splitlines()
                        if '=' in line and not line.startswith('#'))
        self.assertEqual(settings.get('Restart'), 'always')


if __name__ == '__main__':
    unittest.main()
