#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Entry point (run with --entrypoint) of the nex-appliance-builder container for the Controller bundle: the install form
# for any systemd Linux. Builds a fully static Controller against musl, the web UI, and
# packs them with the pinned update trust and the installer files into
# /output/nex-controller-<version>-linux-amd64.tar.gz. Inputs: /input/nex-source.tar.gz, /input/trust.json, NEX_VERSION.
set -euo pipefail
umask 022
trap 'chown -R "${OUTPUT_UID:?}:${OUTPUT_GID:?}" /output' EXIT
version=${NEX_VERSION:?}
case "$version" in
    [0-9]*) ;;
    *) echo "bundle version must start with a digit: $version" >&2; exit 1 ;;
esac
case "$version" in
    *[!A-Za-z0-9.+-]*) echo "bundle version has characters a payload file name cannot carry: $version" >&2; exit 1 ;;
esac
[ -s /input/trust.json ] || { echo '/input/trust.json is required: the bundle must carry its update trust' >&2; exit 1; }
mkdir /build
cd /build
tar -xzf /input/nex-source.tar.gz --strip-components=1
for lib in packaging/controller-bundle/nex-controller.service packaging/controller-bundle/nex-controller-update.path \
           packaging/controller-bundle/nex-controller-update.service packaging/controller-bundle/install.sh appliance/controller-update.py; do
    [ -f "$lib" ] || { echo "the source archive has no $lib; the bundle cannot be assembled" >&2; exit 1; }
done
# musl-gcc and a static external link leave no glibc or musl runtime dependency; go-sqlite3 is the only cgo user.
# netgo and osusergo keep name and user lookups out of libc, so the binary needs no NSS files from the host.
export CGO_ENABLED=1 CC=musl-gcc
go build -mod=vendor -trimpath -buildvcs=false -tags netgo,osusergo \
    -ldflags "-s -w -buildid= -linkmode external -extldflags '-static' -X github.com/nexvirtualization/nex/internal/version.Version=$version" \
    -o /build/nex-controller ./cmd/nex-controller
if ldd /build/nex-controller > /dev/null 2>&1; then
    echo 'nex-controller is not statically linked' >&2
    exit 1
fi
(cd web && npm ci && npm run typecheck && npm run build)
name=nex-controller-$version
t=/stage/$name
install -d "$t/bin" "$t/share" "$t/lib/systemd"
install -m 755 /build/nex-controller "$t/bin/nex-controller"
cp -r /build/web/dist "$t/share/dist"
cp -r /build/docs/api "$t/share/api"
install -m 644 /input/trust.json "$t/share/trust.json"
install -m 644 /build/LICENSE /build/NOTICE /build/ARTWORK-LICENSE.md "$t/share/"
install -m 644 /usr/local/go/LICENSE "$t/share/go-LICENSE"
install -d "$t/share/go-modules"
# Go module notices: the binary links these modules, so their license texts travel with it.
(cd /build/vendor && find . -type f \( -iname 'LICENSE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) -exec cp --parents -t "$t/share/go-modules" {} +)
python3 /build/scripts/build-controller-bundle.py --stage-musl-notice "$t/share"
install -m 644 /build/packaging/controller-bundle/nex-controller.service /build/packaging/controller-bundle/nex-controller-update.path \
    /build/packaging/controller-bundle/nex-controller-update.service "$t/lib/systemd/"
install -m 755 /build/packaging/controller-bundle/install.sh "$t/lib/install.sh"
install -m 755 /build/appliance/controller-update.py "$t/lib/nex-controller-console"
printf '%s\n' "$version" > "$t/VERSION"
chmod 644 "$t/VERSION"
find "$t" -type d -exec chmod 755 {} +
find "$t/share/dist" "$t/share/api" "$t/share/go-modules" -type f -exec chmod 644 {} +
tar -C /stage --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH:-0}" -cf - "$name" \
    | gzip -n -9 > "/output/$name-linux-amd64.tar.gz"
