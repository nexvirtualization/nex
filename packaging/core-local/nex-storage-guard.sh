#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Check storage before launch and bind a consumed start permit to the native writer.
set -eu

# qemu.d hooks receive: domain name, operation, sub-operation, extra argument.
[ "${3:-}" = begin ] || exit 0
export LC_ALL=C
case "${2:-}" in
    prepare) exec /usr/lib/nex/nex-core-local storage-guard --state-dir /var/lib/nex/agent ;;
    started) /usr/lib/nex/nex-core-local storage-guard --state-dir /var/lib/nex/agent --started-domain "$1" || : ;;
esac
