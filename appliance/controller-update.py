#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Ask this Nex Controller to check for or install a Controller update.

This command only asks this Controller's API (loopback, administrator login). In the appliance the Controller relays the
request to its Core host, which replaces the Controller guest's system image with its own journaled swap and restores the
previous image if the new one does not become ready. In a Controller bundle install the Controller leaves the request for
the root update helper, which switches to the new release and rolls back if it does not become healthy. Nothing here has to
stay running for the update to finish.
"""
import argparse
import getpass
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

CONFIG = Path('/etc/nex-controller')
URL = 'https://127.0.0.1:8443'
# The console account and the Controller's bootstrap administrator share this name (see appliance/firstboot.py).
CONSOLE_USER = 'root'
POLL_SECONDS = 5
WARNING = """Applying this update replaces the Controller's system image.
The Controller is unavailable for a few minutes while it restarts, and this console session ends with it.
Virtual machines keep running. If the new image does not become ready, the host restores the previous image."""
BUNDLE_WARNING = """Applying this update installs a new Controller release.
The Controller is unavailable for a few minutes while it restarts, and this console session ends with it.
Virtual machines keep running. If the new release does not become healthy, the previous release is restored."""
BUNDLE_DONE = ('succeeded', 'failed', 'rolled_back')


class Failure(Exception):
    pass


class Client:
    def __init__(self, base, cafile, username, password):
        self.base, self.username, self.password = base.rstrip('/'), username, password
        self.cookie = self.csrf = None
        self.context = None
        if self.base.startswith('https:'):
            # The Controller's certificate is trusted by its own file; loopback has a different hostname.
            self.context = ssl.create_default_context(cafile=cafile)
            self.context.check_hostname = False

    def login(self):
        self.cookie = None
        self.csrf = self.call('POST', '/api/v1/session', {'username': self.username, 'password': self.password})['csrf_token']

    def call(self, method, path, body=None, retry=True):
        headers = {'Content-Type': 'application/json', 'Origin': self.base}
        if self.cookie:
            headers['Cookie'] = self.cookie
            headers['X-CSRF-Token'] = self.csrf
        data = None if body is None else json.dumps(body).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(self.base + path, data, headers, method=method), context=self.context, timeout=30) as response:
                for cookie in response.headers.get_all('Set-Cookie') or []:
                    self.cookie = cookie.split(';', 1)[0]
                return json.loads(response.read() or b'null')
        except urllib.error.HTTPError as error:
            with error:
                code, raw = error.code, error.read()
            if code == 401 and retry and path != '/api/v1/session':
                self.login()  # the session did not survive a restart, or idled out
                return self.call(method, path, body, retry=False)
            try:
                message = json.loads(raw)['error']
            except (ValueError, KeyError, TypeError):
                message = 'HTTP %d' % code
            raise Failure('%s (%s %s)' % (message, method, path)) from None


def describe(status):
    image = status.get('image')
    lines = ['Controller host: %s (%s)' % (status['host_id'], status['connection'])]
    if not status['supported'] or not image:
        lines.append('The host has not reported image update state; it may be older than this feature or not connected.')
        return lines
    if image.get('channel'):
        lines.append('Update channel: ' + image['channel'])
    available = image.get('available')
    lines.append('Newest release the host found: ' + (available['label'] if available else 'none reported'))
    operation = image.get('operation')
    if operation:
        lines.append('Latest update operation: %s %s, %s' % (operation['kind'], operation['id'], operation['phase'] if not operation.get('error') else 'failed'))
        if operation.get('error'):
            lines.append('  %s: %s' % (operation['error']['code'], operation['error']['message']))
    return lines


def describe_bundle(status):
    bundle = status['bundle']
    lines = ['Installed version: %s (channel %s)' % (bundle['version'], bundle['channel'])]
    available = bundle.get('available')
    lines.append('Newest release found: ' + (available['version'] if available else 'none'))
    lines.append('Last checked: ' + (bundle.get('checked_at') or 'never'))
    operation = bundle.get('operation')
    if operation:
        lines.append('Latest update operation: %s %s, %s' % (operation['action'], operation['id'], operation['state']))
        if operation.get('error'):
            lines.append('  ' + operation['error'])
    return lines


def task(client, request_id, deadline):
    """The Controller's task for the relayed request, once the host has answered it."""
    while True:
        for operation in client.call('GET', '/api/v1/operations'):
            if operation['request_id'] == request_id and operation['kind'] == 'host-image-update' and operation['status'] not in ('queued', 'dispatched'):
                return operation
        if time.monotonic() > deadline:
            raise Failure('the host has not answered yet; run "nex-controller status" later')
        time.sleep(POLL_SECONDS)


def follow(client, request_id, deadline):
    """The host's own record of the swap, read back through this Controller; it is unreachable while it restarts."""
    announced = False
    while time.monotonic() <= deadline:
        try:
            operation = (client.call('GET', '/api/v1/controller/updates').get('image') or {}).get('operation') or {}
            announced = False
        except (Failure, OSError):
            if not announced:
                print('The Controller is restarting; waiting for it...')
                announced = True
            operation = {}
        if operation.get('id') == request_id and operation.get('finished_at'):
            return operation
        time.sleep(POLL_SECONDS)
    raise Failure('the update is still running on the host; run "nex-controller status" later')


def follow_bundle(client, request_id, deadline):
    """The helper's own record of the request, read back through this Controller; it is unreachable while it restarts."""
    announced = False
    while time.monotonic() <= deadline:
        try:
            operation = client.call('GET', '/api/v1/controller/updates')['bundle'].get('operation') or {}
            announced = False
        except (Failure, OSError):
            if not announced:
                print('The Controller is restarting; waiting for it...')
                announced = True
            operation = {}
        if operation.get('id') == request_id and operation.get('state') in BUNDLE_DONE:
            return operation
        time.sleep(POLL_SECONDS)
    raise Failure('the update is still running; run "nex-controller status" later')


def run_bundle(args, client):
    if args.host:
        raise Failure('--host applies to the appliance; this Controller is a bundle install')
    request_id = args.request_id or '%s-%s' % ('controller-update', uuid.uuid4().hex[:16])
    deadline = time.monotonic() + args.timeout
    client.call('POST', '/api/v1/controller/updates/' + ('apply' if args.command == 'update' else 'check'), {'request_id': request_id})
    print('Asked the Controller to %s (request %s).' % (args.command, request_id))
    if args.command == 'update' and args.no_wait:
        print('Follow it with "nex-controller status" once the Controller is back.')
        return 0
    final = follow_bundle(client, request_id, deadline)
    if final['state'] != 'succeeded':
        print('The %s %s: %s' % (args.command, final['state'].replace('_', ' '), final.get('error') or final.get('detail') or 'no detail reported'), file=sys.stderr)
        if args.command == 'update':
            print('If the previous release was restored, nothing else is needed; otherwise repeat with --request-id %s.' % request_id, file=sys.stderr)
        return 1
    if args.command == 'check':
        print('\n'.join(describe_bundle(client.call('GET', '/api/v1/controller/updates'))))
    else:
        print('The Controller is running its new release.')
    return 0


def confirm(args, mode):
    print(BUNDLE_WARNING if mode == 'bundle' else WARNING)
    if not args.yes and input('Type "yes" to continue: ').strip() != 'yes':
        print('Nothing was changed.')
        return False
    return True


def run(args, client):
    client.login()
    status = client.call('GET', status_path(args))
    bundle = status.get('mode') == 'bundle'
    if args.command == 'status':
        print('\n'.join(describe_bundle(status) if bundle else describe(status)))
        return 0
    if args.command == 'update' and not confirm(args, status.get('mode')):
        return 1
    if bundle:
        return run_bundle(args, client)
    request_id = args.request_id or '%s-%s' % ('controller-update', uuid.uuid4().hex[:16])
    body = {'request_id': request_id}
    if args.host:
        body['host_id'] = args.host
    deadline = time.monotonic() + args.timeout
    action = 'apply' if args.command == 'update' else args.command
    accepted = client.call('POST', '/api/v1/controller/updates/' + action, body)
    print('Asked host %s to %s (request %s).' % (accepted['host_id'], args.command, request_id))
    result = task(client, request_id, deadline)
    if result['status'] == 'failed' or result['status'] == 'needs_attention' and args.command == 'check':
        print('The host did not accept the request: ' + result['error'], file=sys.stderr)
        return 1
    if args.command == 'check':
        print('The host checked its update channel; its report can take a few seconds to arrive.')
        print('\n'.join(describe(client.call('GET', status_path(args)))))
        return 0
    print('The host accepted the update and is replacing the Controller image.')
    if args.no_wait:
        print('Follow it with "nex-controller status" once the Controller is back.')
        return 0
    final = follow(client, request_id, deadline)
    if final.get('error'):
        print('The update failed: %(code)s: %(message)s' % final['error'], file=sys.stderr)
        print('If the host restored the previous image, nothing else is needed; otherwise repeat with --request-id %s.' % request_id, file=sys.stderr)
        return 1
    print('The Controller is running its new image.')
    return 0


def status_path(args):
    return '/api/v1/controller/updates' + ('?host_id=' + args.host if args.host else '')


def default_url():
    """A bundle install may listen on another port; install.conf is the root-owned record of it."""
    try:
        for line in (CONFIG / 'install.conf').read_text().splitlines():
            if line.startswith('listen='):
                return 'https://127.0.0.1:' + line.split('=', 1)[1].rsplit(':', 1)[1]
    except (OSError, IndexError):
        pass
    return URL


def main(argv=None, url=None):
    parser = argparse.ArgumentParser(prog='nex-controller', description=(__doc__ or '').split('\n\n')[0])
    parser.add_argument('command', choices=('check', 'update', 'status'), help='check: look for a release; update: install the Controller update; status: show the update record')
    parser.add_argument('--host', help='appliance only: host_id of the Core host that runs this Controller; needed only when more than one host reports a Controller appliance')
    parser.add_argument('--user', default=CONSOLE_USER, help='administrator name (default: %(default)s)')
    parser.add_argument('--request-id', help='update: repeat an earlier request to resume it instead of starting another')
    parser.add_argument('--no-wait', action='store_true', help='update: return once the update was accepted')
    parser.add_argument('--timeout', type=int, default=3600, help='seconds to wait (default: %(default)s)')
    parser.add_argument('--yes', action='store_true', help='update: do not ask for confirmation')
    args = parser.parse_args(argv)
    try:
        return run(args, Client(url or default_url(), str(CONFIG / 'tls.crt'), args.user, getpass.getpass('Controller administrator password for %s: ' % args.user)))
    except Failure as error:
        print('Error: %s' % error, file=sys.stderr)
        return 1
    except OSError as error:
        print('The Controller API is not reachable: %s' % error, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
