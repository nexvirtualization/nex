#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Build one optional feature layer as a sysext erofs on top of a finished base build.
#
#   image/mkosi.images/build-layer.sh nex-gpu-reset|nex-cluster
#
# Needs image/out/base (image/build.sh base) and image/out/base-dpkg.tar. Output:
#   image/out/<layer>.raw          erofs sysext, bound to the base BUILD_ID
#   image/out/<layer>.raw.json     manifest fragment {id, kind, sha256, bytes, requires_base}
#   image/out/<layer>.finalize.json  what layer-finalize normalised
# Environment: NEX_IMAGE_OUT, NEX_MKOSI_CACHE, NEX_PACKAGE_DIRS (as image/build.sh), SOURCE_DATE_EPOCH,
# NEX_MODULE_KEY/NEX_MODULE_CERT (nex-gpu-reset; required). NEX_DEV_KEY=1 opts in to a throwaway lab-only key; without
# either the build fails. NEX_DOCKER (default docker) is the docker command, as in image/build.sh.
set -eu

layer=${1:?usage: build-layer.sh nex-gpu-reset|nex-cluster}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$(dirname "$here")")
out=${NEX_IMAGE_OUT:-$repo/image/out}
cache=${NEX_MKOSI_CACHE:-$out/cache}
[ -d "$here/$layer" ] || { echo "unknown layer $layer" >&2; exit 2; }
[ -d "$out/base" ] || { echo "no base build in $out/base: run image/build.sh base first" >&2; exit 1; }
out=$(cd "$out" && pwd)
mkdir -p "$cache"; cache=$(cd "$cache" && pwd)
snapshot=$(cat "$repo/image/snapshot")
sde=${SOURCE_DATE_EPOCH:-1790000000}

build_id=$(sed -n 's/^BUILD_ID=//p' "$out/base/usr/lib/os-release" | tr -d '"')
[ -n "$build_id" ] || { echo "base os-release has no BUILD_ID" >&2; exit 1; }

docker=${NEX_DOCKER:-docker}
pkgdirs=""; dockerargs=""; module_args=""
if [ "$layer" = nex-gpu-reset ]; then
    if [ -n "${NEX_MODULE_KEY:-}" ]; then keyflag=""; elif [ "${NEX_DEV_KEY:-0}" = 1 ]; then keyflag="--dev-key"; else
        echo "$layer needs NEX_MODULE_KEY/NEX_MODULE_CERT (NEX_DEV_KEY=1 opts in to a lab-only throwaway key)" >&2; exit 1
    fi
    # NEX_REUSE_MODULES=1 keeps an existing build for iteration; never set it for a reproducibility check.
    # shellcheck disable=SC2086
    if [ "${NEX_REUSE_MODULES:-0}" != 1 ] || [ ! -d "$out/vendor-reset-module" ]; then
        sh "$repo/scripts/build-vendor-reset-module.sh" --base-tree "$out/base" --out "$out/vendor-reset-module" $keyflag
    fi
    module_args="--module-tree /out/vendor-reset-module"
    pkgdirs="$pkgdirs --package-directory=/out/gpu-reset-deb"
fi

pkgs=$(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$here/$layer/layer.packages")
args=""
for p in $pkgs; do args="$args --package=$p"; done
IFS=:
for d in ${NEX_PACKAGE_DIRS:-}; do
    d=$(cd "$d" && pwd)
    dockerargs="$dockerargs -v $d:/pkgs$d:ro"
    pkgdirs="$pkgdirs --package-directory=/pkgs$d"
done
unset IFS

# NEX_TOOLS_IMAGE overrides the pinned image shared with image/build.sh.
# It must include reprepro so mkosi can turn --package-directory into a repository.
tools=${NEX_TOOLS_IMAGE:-nex-image-tools}
if [ -z "${NEX_TOOLS_IMAGE:-}" ]; then
    $docker build -q -t "$tools" --build-arg "SNAPSHOT=$snapshot" "$repo/image/tools" >/dev/null
fi
mkdir -p "$out/layers"
# shellcheck disable=SC2086
$docker run --rm --privileged ${NEX_DOCKER_CPUS:+--cpus $NEX_DOCKER_CPUS} ${NEX_DOCKER_MEMORY:+--memory $NEX_DOCKER_MEMORY} -v "$repo/image":/nex/image:ro -v "$repo/scripts":/nex/scripts:ro -v "$out":/out -v "$cache":/mkosi-cache $dockerargs \
    -e SOURCE_DATE_EPOCH="$sde" -e LAYER="$layer" -e BUILD_ID="$build_id" -e SNAPSHOT="$snapshot" \
    -e MKOSI_ARGS="$pkgdirs $args" -e MODULE_ARGS="$module_args" -w /out "$tools" sh -eu -c '
    # The dpkg database was removed from the base output; a copy of the tree with it restored is the
    # overlay lower, so apt knows what is already installed and installs only the layer delta.
    if [ "$LAYER" = nex-gpu-reset ]; then
        kver=$(ls /out/vendor-reset-module/usr/lib/modules)
        pin=/nex/image/mkosi.images/nex-gpu-reset/vendor-reset.pin
        vver=$(sed -n "s/^version=//p" $pin)+git$(sed -n "s/^commit=//p" $pin | cut -c1-12)+nex1
        rm -rf /out/gpu-reset-deb /out/gpu-reset-deb-root; mkdir -p /out/gpu-reset-deb /out/gpu-reset-deb-root/DEBIAN
        cp -a /out/vendor-reset-module/usr /out/gpu-reset-deb-root/usr
        cat > /out/gpu-reset-deb-root/DEBIAN/control <<EOT
Package: nex-vendor-reset-modules
Version: $vver
Architecture: amd64
Maintainer: Nex Core <nex@localhost>
Section: kernel
Priority: optional
Description: vendor-reset kernel module for $kver, built and signed by the Nex image build
 Built from the upstream source commit pinned in vendor-reset.pin against the base kernel; GPL-2.0.
EOT
        find /out/gpu-reset-deb-root -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
        dpkg-deb --root-owner-group -Zxz --build /out/gpu-reset-deb-root "/out/gpu-reset-deb/nex-vendor-reset-modules_${vver}_amd64.deb"
        rm -rf /out/gpu-reset-deb-root
    fi
    # root-owned leftovers of an earlier run can only be removed in here
    rm -rf /out/base-with-dpkg /out/layers/$LAYER
    cp -a --reflink=auto /out/base /out/base-with-dpkg
    if [ -f /out/base-dpkg.tar ]; then tar -xf /out/base-dpkg.tar -C /out/base-with-dpkg; fi
    test -f /out/base-with-dpkg/var/lib/dpkg/status
    # Pin the security archive to the snapshot exactly as image/build.sh does, with the same components as the main mirror.
    rm -rf /out/sandbox-layers
    mkdir -p /out/sandbox-layers/etc/apt/sources.list.d /out/sandbox-layers/etc/apt/preferences.d
    cat > /out/sandbox-layers/etc/apt/sources.list.d/nex-security.sources <<EOT
Types: deb deb-src
URIs: https://snapshot.debian.org/archive/debian-security/$SNAPSHOT/
Suites: trixie-security
Components: main contrib
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOT
    cp /nex/image/mkosi.images/snapshot.conf /out/sandbox-layers/etc/apt/preferences.d/nex-snapshot
    if [ "$LAYER" = nex-cluster ]; then
        # The retained binary closure is downloaded from the same snapshot the layer was built from.
        cat > /out/sandbox-layers/etc/apt/sources.list.d/nex-layer.sources <<EOT
Types: deb deb-src
URIs: https://snapshot.debian.org/archive/debian/$SNAPSHOT/
Suites: trixie trixie-updates
Components: main contrib
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOT
        rm -rf /out/nex-cluster-debian
        mkdir -p /out/nex-cluster-debian/lists/partial
        apt_layer="-o Acquire::Check-Valid-Until=false -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/out/sandbox-layers/etc/apt/sources.list.d -o Dir::Etc::preferencesparts=/out/sandbox-layers/etc/apt/preferences.d -o Dir::State::lists=/out/nex-cluster-debian/lists"
        apt-get $apt_layer update
        # mkosi drops the changed dpkg database from an overlay output, so copy it out of the build root.
        printf "#!/bin/sh\nset -eu\nrm -rf \"\$OUTPUTDIR/nex-cluster-dpkg\"\ncp -a \"\$BUILDROOT/var/lib/dpkg\" \"\$OUTPUTDIR/nex-cluster-dpkg\"\n" > /out/nex-cluster-postinst.sh
        chmod 755 /out/nex-cluster-postinst.sh
        MKOSI_ARGS="$MKOSI_ARGS --postinst-script=/out/nex-cluster-postinst.sh"
    fi
    # --package-cache-dir keeps the downloaded packages (--cache-dir only holds incremental images, which are not used); the
    # path is chosen here, in the container, where scripts/ci-docker.sh sets NEX_MKOSI_PACKAGE_CACHE.
    mkosi --directory /nex/image/mkosi.images/$LAYER --output-dir /out/layers --cache-dir /mkosi-cache \
        --package-cache-dir "${NEX_MKOSI_PACKAGE_CACHE:-/mkosi-cache/packages}" \
        --workspace-dir /out/work --base-tree=/out/base-with-dpkg \
        --mirror "https://snapshot.debian.org/archive/debian/$SNAPSHOT/" --sandbox-tree=/out/sandbox-layers \
        --force $MKOSI_ARGS build
    if [ "$LAYER" = nex-cluster ]; then
        # Retain the exact delta before finalization removes the package database.
        dpkg-query --admindir=/out/base-with-dpkg/var/lib/dpkg -W -f="\${Package}\t\${Version}\t\${Architecture}\n" | sort > /out/nex-cluster-debian/base.packages
        dpkg-query --admindir=/out/layers/nex-cluster-dpkg -W -f="\${Package}\t\${Version}\t\${Architecture}\n" | sort > /out/nex-cluster-debian/resolved.packages
        comm -13 /out/nex-cluster-debian/base.packages /out/nex-cluster-debian/resolved.packages > /out/nex-cluster-debian/layer.packages
        (
            cd /out/nex-cluster-debian
            set --
            [ -s layer.packages ] || { echo "cluster layer package closure is empty" >&2; exit 1; }
            while read -r package version architecture; do
                local_deb=
                if [ -d /pkgs ]; then
                    local_deb=$(find /pkgs -type f -name "${package}_${version}_${architecture}.deb" -print -quit)
                fi
                if [ -n "$local_deb" ]; then
                    cp "$local_deb" .
                    local_source=$(dirname "$local_deb")/source
                    [ -d "$local_source" ] || { echo "local package has no retained source: $package" >&2; exit 1; }
                    mkdir -p local-sources
                    cp -a "$local_source" "local-sources/$package"
                else
                    set -- "$@" "$package:$architecture=$version"
                fi
            done < layer.packages
            if [ "$#" -gt 0 ]; then
                # The helper of the source bundle keeps what it downloads for the next build and reuses a kept file only when
                # its SHA-256 is the one the signed index names. NEX_DOWNLOADS is set by scripts/ci-docker.sh.
                NEX_DOWNLOADS=${NEX_DOWNLOADS:-/mkosi-cache/downloads} python3 - "$apt_layer" "$@" <<"PY"
import os, runpy, shlex, sys
from pathlib import Path
download = runpy.run_path("/nex/scripts/build-source-bundle.py")["download_binaries"]
download(["apt-get", *shlex.split(sys.argv[1])], sys.argv[2:], Path.cwd(),
         Path(os.environ["NEX_DOWNLOADS"]) / "image-packages" / os.environ["SNAPSHOT"])
PY
            fi
            sha256sum ./*.deb > SHA256SUMS
        )
    fi
    if [ "$LAYER" = nex-cluster ]; then
        # The finalizer reads package versions from the dpkg database of the layer, which mkosi dropped.
        mkdir -p /out/layers/$LAYER/var/lib
        rm -rf /out/layers/$LAYER/var/lib/dpkg
        cp -a /out/layers/nex-cluster-dpkg /out/layers/$LAYER/var/lib/dpkg
    fi
    python3 /nex/scripts/layer-finalize.py --layer-tree /out/layers/$LAYER --base-tree /out/base-with-dpkg \
        --spec /nex/image/mkosi.images/$LAYER/layer.json --denylist /nex/image/denylist.txt --build-id "$BUILD_ID" --report /out/$LAYER.finalize.json $MODULE_ARGS
    rm -f /out/$LAYER.raw
    mkfs.erofs -zlzma,level=9 -C65536 -T "$SOURCE_DATE_EPOCH" -U 5e1ec7ed-0000-4000-8000-000000000004 \
        --all-root --quiet /out/$LAYER.raw /out/layers/$LAYER
    sum=$(sha256sum /out/$LAYER.raw | cut -d" " -f1)
    printf "{\"id\": \"%s\", \"kind\": \"layer\", \"sha256\": \"%s\", \"bytes\": %s, \"requires_base\": \"%s\"}\n" \
        "$LAYER" "$sum" "$(stat -c %s /out/$LAYER.raw)" "$BUILD_ID" > /out/$LAYER.raw.json
    if [ "$LAYER" = nex-cluster ]; then cp /out/$LAYER.raw.json /out/nex-cluster-debian/layer.json; fi
    rm -rf /out/base-with-dpkg /out/work /out/sandbox-layers
'
echo "layer $layer built for base $build_id: $out/$layer.raw"
