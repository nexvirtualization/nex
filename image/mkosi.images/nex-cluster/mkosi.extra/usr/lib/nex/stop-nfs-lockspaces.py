# SPDX-License-Identifier: AGPL-3.0-only
# sanlock ignores SIGTERM while it holds a lockspace, and its open lease file keeps an NFS
# repository from unmounting. Even after holders exit, resources can be releasing asynchronously.
# Never evict a holder: retry unused-only removal, then wait for the host lease to be released.
# Shutdown leaves every repository's lockspaces; a storage detach passes --root to leave one's.
# Exit status 2 means a lease is still held or still releasing at the deadline; 1 is any other failure.
import argparse
import errno
import os
import sys
import time

import sanlock  # pyright: ignore[reportMissingImports] -- only present on the host image

parser = argparse.ArgumentParser()
parser.add_argument("--root", help="leave only the lockspaces of the repository mounted here")
# Share one drain budget across repositories, leaving headroom in systemd's native 90-second stop.
parser.add_argument("--timeout", type=float, default=60)
arguments = parser.parse_args()
root = arguments.root.rstrip("/") + "/" if arguments.root else ""


def is_nex_nfs_lockspace(path):
    parent, base = os.path.split(path)
    return path.startswith(root) and os.path.basename(parent) == ".nex-sanlock" and (
        base == "lockspace" or base.startswith("lockspace-")
    )


drain_timeout = arguments.timeout
deadline = time.monotonic() + drain_timeout
try:
    spaces = sanlock.get_lockspaces()
except sanlock.SanlockException as error:
    # sanlock is not running, so it has joined nothing.
    if error.args[0] in (errno.ENOENT, errno.ECONNREFUSED):
        sys.exit(0)
    raise
pending = [(space, False) for space in spaces if is_nex_nfs_lockspace(space["path"])]
result = 0
while pending:
    retry = []
    for lockspace, leaving in pending:
        try:
            if not leaving:
                sanlock.rem_lockspace(lockspace["lockspace"], lockspace["host_id"], lockspace["path"],
                                      offset=lockspace["offset"], wait=False, unused=True)
                leaving = True
            if sanlock.inq_lockspace(lockspace["lockspace"], lockspace["host_id"], lockspace["path"],
                                     offset=lockspace["offset"], wait=False) is not False:
                retry.append((lockspace, leaving))
        except sanlock.SanlockException as error:
            if error.args[0] == errno.EBUSY:
                retry.append((lockspace, leaving))
            else:
                print(f"cannot leave sanlock lockspace {lockspace['path']}: {error}", file=sys.stderr)
                result = 1
    pending = retry
    if not pending:
        break
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        for lockspace, leaving in pending:
            reason = "release still pending" if leaving else "still busy"
            print(f"cannot leave sanlock lockspace {lockspace['path']}: "
                  f"{reason} after {drain_timeout:g} seconds", file=sys.stderr)
        result = result or 2
        break
    time.sleep(min(0.2, remaining))
sys.exit(result)
