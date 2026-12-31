#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Build the Nex Core image inside the pinned Debian trixie tools container (any workstation
# distribution works; Docker or a compatible runtime is the only host requirement besides Go).
#
#   image/build.sh base      mkosi base tree -> image/out/base/, root.erofs, root.verity, roothash, boot/ kernel+initrd
#   image/build.sh release   UKI, ESP tree and manifest.json from the base build (layers are built by
#                            image/mkosi.images/build-layer.sh and are not part of this step)
#   image/build.sh all       base, then release
#   image/build.sh controller  the Controller guest (controller profile): image/controller/ tree, erofs+verity, UKI and the raw
#                            system disk in image/out/controller-release/. Needs NEX_CONTROLLER_PAYLOAD (appliance/build.py makes it).
#
# Environment (all optional):
#   NEX_LABEL, NEX_SEQUENCE   release label and monotonic sequence (default dev, 0)
#   SOURCE_DATE_EPOCH         build timestamp (default: SourceDateEpoch in mkosi.conf)
#   NEX_PACKAGE_DIRS          colon-separated directories of local .deb files (Nex libvirt and OVMF, nex-core-local)
#   NEX_UKI_KEY, NEX_UKI_CERT PEM paths on the host (both or neither); when both are set they are mounted read-only into
#                             the container, the UKI is signed and the shim chain is used
#   NEX_UPDATE_TRUST          trust.json (from scripts/update-publish.py) pinned into the verity root at
#                             /usr/share/nex/update/trust.json. Without it the image cannot verify any update.
#   NEX_UPDATE_DEFAULTS       updates.conf (channel=, base_url=) pinned at /usr/share/nex/update/updates.conf: the update
#                             source a host reads unless overridden by /etc/nex/updates.conf
#   NEX_CONTROLLER_IMAGE      Controller system image bundled with this Core build; its digest is pinned in the
#                             verity root for first deployment. Required when building with nex-core-local.
#   NEX_STATE_FORMAT          state_format this image reads (default 15), checked by nex-state-guard.service
#   NEX_MIN_STATE_FORMAT, NEX_MD_GENERATION, NEX_MD_FALLBACK_SAFE
#                             oldest state_format it can still read (default 0), md generation (default 0) and whether
#                             the previous image may boot over its md state (1/0, default 0); the same values the
#                             release is published with (scripts/update-publish.py), read back by nex
#   NEX_CONTROLLER_PAYLOAD    directory laid over the Controller guest root (the compiled Controller, UI, units; see
#                             appliance/build-controller-payload.sh); required by the controller step
#   NEX_IMAGE_OUT             output directory (default image/out)
#   NEX_MKOSI_CACHE           cache directory (default <out>/cache), mounted at /mkosi-cache: the packages mkosi downloads
#                             (packages/) and the pinned binaries of the source inventory (downloads/). scripts/ci-docker.sh
#                             points the container's NEX_MKOSI_PACKAGE_CACHE and NEX_DOWNLOADS at its durable volume instead.
#   NEX_DOCKER_CPUS, NEX_DOCKER_MEMORY   optional container caps (default: uncapped)
#   NEX_DOCKER              docker command (default docker); scripts/ci-docker.sh on a runner whose job runs in a container
set -eu
# Files this script creates get the same modes whatever the builder's umask is.
umask 022

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
while read -r link target; do
    [ -L "$here/$link" ] && [ "$(readlink "$here/$link")" = "$target" ] && [ -e "$here/$link" ] || {
        echo "image/build.sh: required source symlink $link -> $target is missing, flattened or invalid" >&2
        exit 1
    }
done <<'SOURCE_LINKS'
controller/mkosi.extra/etc/systemd/system/systemd-boot-random-seed.service /dev/null
initrd/usr/lib/systemd/system/initrd-fs.target.requires/nex-etc-overlay.service ../nex-etc-overlay.service
mkosi.extra/etc/systemd/system/boot.automount /dev/null
mkosi.extra/etc/systemd/system/boot.mount /dev/null
mkosi.extra/etc/systemd/system/efi.automount /dev/null
mkosi.extra/etc/systemd/system/efi.mount /dev/null
mkosi.extra/etc/systemd/system/libvirtd-tcp.socket /dev/null
mkosi.extra/etc/systemd/system/systemd-boot-random-seed.service /dev/null
mkosi.extra/etc/systemd/system/systemd-boot-update.service /dev/null
mkosi.extra/etc/systemd/system/systemd-networkd-wait-online.service /dev/null
mkosi.extra/etc/systemd/system/systemd-networkd.service /dev/null
mkosi.extra/etc/systemd/system/systemd-networkd.socket /dev/null
mkosi.extra/etc/systemd/system/systemd-remount-fs.service /dev/null
mkosi.extra/etc/systemd/system/zfs-import-scan.service /dev/null
mkosi.extra/etc/systemd/system/zfs-share.service /dev/null
mkosi.extra/usr/lib/systemd/system/boot-complete.target.requires/nex-boot-check.service ../nex-boot-check.service
mkosi.extra/usr/lib/systemd/system/sysinit.target.wants/nex-zfs-hostid.service ../nex-zfs-hostid.service
mkosi.extra/usr/lib/systemd/system/timers.target.wants/nex-zfs-scrub.timer ../nex-zfs-scrub.timer
mkosi.extra/usr/lib/systemd/system/timers.target.wants/nex-zfs-trim.timer ../nex-zfs-trim.timer
SOURCE_LINKS
out=${NEX_IMAGE_OUT:-$here/out}
cache=${NEX_MKOSI_CACHE:-$out/cache}
step=${1:-all}
mkdir -p "$out" "$cache"
out=$(cd "$out" && pwd)
cache=$(cd "$cache" && pwd)
snapshot=$(cat "$here/snapshot")

docker=${NEX_DOCKER:-docker}
$docker build -t nex-image-tools --build-arg "SNAPSHOT=$snapshot" "$here/tools"

# mkosi 25.3 always adds the live security archive; pin it to the same snapshot through a sandbox tree.
sandbox=$out/sandbox
rm -rf "$sandbox"
mkdir -p "$sandbox/etc/apt/sources.list.d" "$sandbox/etc/apt/preferences.d"
# mkosi 25.3 hard-codes the live deb.debian.org and security.debian.org archives; refuse their packages so
# only the snapshot (the Mirror and the source above) can supply anything.
cat > "$sandbox/etc/apt/preferences.d/nex-snapshot-only" <<EOT
Package: *
Pin: origin deb.debian.org
Pin-Priority: -1

Package: *
Pin: origin security.debian.org
Pin-Priority: -1
EOT
cat > "$sandbox/etc/apt/sources.list.d/nex-security.sources" <<EOT
Types: deb
URIs: https://snapshot-cloudflare.debian.org/archive/debian-security/$snapshot/
Suites: trixie-security
Components: main contrib non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOT

pkgdirs=""
dockerargs=""
containerdirs=""
inventorydirs=""
IFS=:
for d in ${NEX_PACKAGE_DIRS:-}; do
    [ -d "$d" ] || { echo "image/build.sh: package directory not found: $d" >&2; exit 1; }
    d=$(cd "$d" && pwd)
    dockerargs="$dockerargs -v $d:/pkgs$d:ro"
    pkgdirs="$pkgdirs --package-directory=/pkgs$d"
    containerdirs="$containerdirs${containerdirs:+:}/pkgs$d"
    inventorydirs="$inventorydirs --package-dir=/pkgs$d"
done
unset IFS

# Signing key and certificate: ukify runs in the container, so it gets them as mounts and reads the container paths.
ukikey=""
ukicert=""
if [ -n "${NEX_UKI_KEY:-}" ] || [ -n "${NEX_UKI_CERT:-}" ]; then
    [ -f "${NEX_UKI_KEY:-}" ] && [ -f "${NEX_UKI_CERT:-}" ] || { echo "image/build.sh: NEX_UKI_KEY and NEX_UKI_CERT must both name existing files" >&2; exit 1; }
    dockerargs="$dockerargs -v $(cd "$(dirname "$NEX_UKI_KEY")" && pwd)/$(basename "$NEX_UKI_KEY"):/uki/key.pem:ro"
    dockerargs="$dockerargs -v $(cd "$(dirname "$NEX_UKI_CERT")" && pwd)/$(basename "$NEX_UKI_CERT"):/uki/cert.pem:ro"
    ukikey=/uki/key.pem
    ukicert=/uki/cert.pem
fi

# The pinned update trust anchor lives in the verity root, so it can only change with a new image.
trustarg=""
if [ -n "${NEX_UPDATE_TRUST:-}" ]; then
    [ -f "$NEX_UPDATE_TRUST" ] || { echo "image/build.sh: NEX_UPDATE_TRUST not found: $NEX_UPDATE_TRUST" >&2; exit 1; }
    trust=$(cd "$(dirname "$NEX_UPDATE_TRUST")" && pwd)/$(basename "$NEX_UPDATE_TRUST")
    dockerargs="$dockerargs -v $trust:/trust.json:ro"
    trustarg="--extra-tree=/trust.json:/usr/share/nex/update/trust.json"
else
    echo "image/build.sh: NEX_UPDATE_TRUST is not set: this image carries no update trust and cannot verify or install updates" >&2
fi
# Give the update server and channel configuration a fixed mode regardless of the creator's umask.
defaultsarg=""
if [ -n "${NEX_UPDATE_DEFAULTS:-}" ]; then
    [ -f "$NEX_UPDATE_DEFAULTS" ] || { echo "image/build.sh: NEX_UPDATE_DEFAULTS not found: $NEX_UPDATE_DEFAULTS" >&2; exit 1; }
    install -m 0644 "$NEX_UPDATE_DEFAULTS" "$out/updates.conf"
    defaultsarg="--extra-tree=/out/updates.conf:/usr/share/nex/update/updates.conf"
fi

# Checked-out files keep the modes the builder's umask gave them; the image must not depend on that. mkosi.extra and
# mkosi.skeleton enter the root from a copy with canonical modes (directories 0755, files 0755 if executable, else 0644).
normalise_tree() {
    rm -rf "$2"
    cp -a "$1" "$2"
    find "$2" -type d -exec chmod 0755 {} +
    find "$2" -type f -perm /111 -exec chmod 0755 {} +
    find "$2" -type f ! -perm /111 -exec chmod 0644 {} +
}

run() {
    # The shell gives NEX_DOWNLOADS its place in /mkosi-cache unless scripts/ci-docker.sh named one: its -e flags exist only
    # in the container, so the default is chosen there.
    # shellcheck disable=SC2016,SC2086
    $docker run --rm --privileged ${NEX_DOCKER_CPUS:+--cpus $NEX_DOCKER_CPUS} ${NEX_DOCKER_MEMORY:+--memory $NEX_DOCKER_MEMORY} \
        -v "$repo/image":/nex/image:ro -v "$repo/scripts":/nex/scripts:ro -v "$out":/out -v "$cache":/mkosi-cache $dockerargs \
        -e NEX_LABEL="${NEX_LABEL:-dev}" -e NEX_SEQUENCE="${NEX_SEQUENCE:-0}" -e NEX_STATE_FORMAT="${NEX_STATE_FORMAT:-15}" \
        -e NEX_MIN_STATE_FORMAT="${NEX_MIN_STATE_FORMAT:-0}" -e NEX_MD_GENERATION="${NEX_MD_GENERATION:-0}" -e NEX_MD_FALLBACK_SAFE="${NEX_MD_FALLBACK_SAFE:-0}" \
        -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-}" \
        -e NEX_RELEASE="${NEX_RELEASE:-0}" -e NEX_MODULE_CERT_SHA256="${NEX_MODULE_CERT_SHA256:-}" \
        -e NEX_UKI_KEY="$ukikey" -e NEX_UKI_CERT="$ukicert" \
        -w /out nex-image-tools sh -c 'export NEX_DOWNLOADS=${NEX_DOWNLOADS:-/mkosi-cache/downloads}; exec "$@"' sh "$@"
}

# mkosi keeps the packages it downloads in --package-cache-dir; --cache-dir only holds incremental images, which these
# builds never use. The path is chosen in the container, like NEX_DOWNLOADS above.
run_mkosi() {
    # shellcheck disable=SC2016
    run sh -c 'exec mkosi --package-cache-dir "${NEX_MKOSI_PACKAGE_CACHE:-/mkosi-cache/packages}" "$@"' mkosi "$@"
}

base() {
    # The image carries the same static binary Core's slot writer and the installer use.
    (cd "$repo" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$out/nex-hostimage" ./cmd/nex-hostimage)
    (cd "$repo" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$out/nex" ./internal/nexupdate/cmd/nex)
    chmod 0755 "$out/nex-hostimage" "$out/nex"
    # Licence and notice files of every Go module linked into /usr/bin/nex and nex-hostimage, in module-path order.
    rm -rf "$out/nex-notices"
    (cd "$repo" && go list -deps -f '{{if and (not .Standard) .Module}}{{.Module.Path}} {{.Module.Dir}}{{end}}' ./cmd/nex-hostimage ./internal/nexupdate/cmd/nex | sort -u) |
    while read -r modpath moddir; do
        case "$modpath" in ""|github.com/nexvirtualization/nex) continue ;; esac
        found=0
        [ -n "$moddir" ] || moddir="$repo/vendor/$modpath"
        for f in "$moddir"/LICENSE* "$moddir"/NOTICE* "$moddir"/COPYING*; do
            [ -f "$f" ] || continue
            install -D -m644 "$f" "$out/nex-notices/$modpath/$(basename "$f")"
            found=1
        done
        [ "$found" = 1 ] || { echo "image/build.sh: no licence file in module $modpath" >&2; exit 1; }
    done
    pkgs=$(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$here/base.packages")
    args=""
    for p in $pkgs; do args="$args --package=$p"; done
    extra=""
    # Local Nex debs (matched libvirt, nex-core-local) are installed when supplied.
    if [ -n "$pkgdirs" ]; then
        extra="--package=nex-core-local"
        [ -s "${NEX_CONTROLLER_IMAGE:-}" ] || { echo "image/build.sh: a Core package build needs NEX_CONTROLLER_IMAGE before the root is composed" >&2; exit 1; }
        sha256sum "$NEX_CONTROLLER_IMAGE" | cut -d ' ' -f 1 > "$out/controller-image.sha256"
        extra="$extra --extra-tree=/out/controller-image.sha256:/usr/share/nex/core-local/controller-image.sha256"
    fi
    # OpenZFS modules for the locked kernel, packed as nex-zfs-modules (Provides: zfs-modules) so zfs-zed never
    # pulls zfs-dkms into the image.
    kver=$(sed -n 's/^linux-image-\([0-9][^[:space:]]*\)\t.*/\1/p' "$here/packages.lock" | sed -n 1p)
    [ -n "$kver" ] || { echo "image/build.sh: no pinned linux-image-<kver> row in image/packages.lock" >&2; exit 1; }
    zfs_lock=$(awk '$1 == "zfsutils-linux" {print $2; exit}' "$here/packages.lock")
    [ -n "$zfs_lock" ] || { echo "image/build.sh: no pinned zfsutils-linux row in image/packages.lock" >&2; exit 1; }
    if [ "${NEX_RELEASE:-0}" = 1 ] && [ "${NEX_REUSE_MODULES:-0}" = 1 ]; then
        echo "image/build.sh: NEX_REUSE_MODULES=1 is not allowed in release builds (NEX_RELEASE=1)" >&2
        exit 1
    fi
    if [ -n "${NEX_MODULE_KEY:-}" ] && [ -n "${NEX_MODULE_CERT:-}" ]; then
        zfs_keyflag=""
    elif [ "${NEX_DEV_KEY:-0}" = 1 ] && [ "${NEX_RELEASE:-0}" != 1 ]; then
        zfs_keyflag="--dev-key"
    else
        echo "image/build.sh: built-in ZFS modules need NEX_MODULE_KEY and NEX_MODULE_CERT (or NEX_DEV_KEY=1 for a lab-only throwaway key)" >&2
        exit 1
    fi
    if [ "${NEX_REUSE_MODULES:-0}" != 1 ] || [ ! -d "$out/zfs-modules/usr/lib/modules/$kver" ]; then
        # shellcheck disable=SC2086
        ZFS_DKMS_VERSION="$zfs_lock" "$repo/scripts/build-zfs-modules.sh" --kver "$kver" --out "$out/zfs-modules" $zfs_keyflag
    fi
    run sh -eu -c '
        sde=${SOURCE_DATE_EPOCH:-1790000000}
        zfs_lock=$1
        kver=$(ls /out/zfs-modules/usr/lib/modules | sed -n 1p)
        zver=$(sed -n "s/.*\"zfs_dkms\": \"\(.*\)\",/\1/p" /out/zfs-modules/usr/share/nex/layers/nex-zfs-modules.json)
        [ -n "$kver" ] && [ -n "$zver" ] || { echo "image/build.sh: missing kver or zfs_dkms metadata in /out/zfs-modules" >&2; exit 1; }
        [ "$zver" = "$zfs_lock" ] || { echo "image/build.sh: ZFS module version $zver does not match image/packages.lock zfsutils-linux $zfs_lock" >&2; exit 1; }
        rm -rf /out/zfs-deb /out/zfs-deb-root; mkdir -p /out/zfs-deb /out/zfs-deb-root/DEBIAN
        cp -a /out/zfs-modules/usr /out/zfs-deb-root/usr
        cat > /out/zfs-deb-root/DEBIAN/control <<EOT
Package: nex-zfs-modules
Source: zfs-linux ($zver)
Version: $zver+nex1
Architecture: amd64
Maintainer: Nex Core <nex@localhost>
Provides: zfs-modules
Section: kernel
Priority: optional
Description: OpenZFS kernel modules for $kver, built and signed by the Nex image build
 Built from the Debian zfs-linux source (zfs-dkms $zver) against the base kernel; CDDL-1.0.
EOT
        find /out/zfs-deb-root -exec touch -h -d "@$sde" {} +
        dpkg-deb --root-owner-group -Zxz --build /out/zfs-deb-root "/out/zfs-deb/nex-zfs-modules_${zver}+nex1_amd64.deb"
        rm -rf /out/zfs-deb-root
    ' _ "$zfs_lock"
    # The container runs as root, so the previous outputs are root-owned: remove them from inside it.
    run sh -c 'rm -rf /out/base /out/base.manifest /out/base.vmlinuz /out/base.initrd /out/base-dpkg.tar /out/base.dpkg-list /out/work'
    # shellcheck disable=SC2086
    # mkosi.images/ holds the optional layers (built by mkosi.images/build-layer.sh on top of this base). mkosi would
    # parse them as sub-images of the base, so the base is built from a config directory of links without them.
    conf=$out/baseconf
    rm -rf "$conf"
    mkdir -p "$conf"
    for f in mkosi.conf mkosi.finalize mkosi.postinst.chroot; do
        ln -s "/nex/image/$f" "$conf/$f"
    done
    for f in mkosi.extra mkosi.skeleton; do
        normalise_tree "$here/$f" "$conf/$f"
    done
    run_mkosi --directory /out/baseconf --output-dir /out --cache-dir /mkosi-cache --workspace-dir /out/work \
        --mirror "https://snapshot-cloudflare.debian.org/archive/debian/$snapshot/" \
        --sandbox-tree=/out/sandbox --extra-tree=/out/nex-hostimage:/usr/bin/nex-hostimage \
        --extra-tree=/out/nex:/usr/bin/nex --extra-tree=/out/nex-notices:/usr/share/doc/nex/go-dependencies $trustarg $defaultsarg \
        --force --package-directory=/out/zfs-deb $pkgdirs $args $extra build
    run /nex/image/release.py base
    # The denylist, the requested set and every snapshot package against the pinned closure. The Nex-built packages
    # (nex-core-local, the matched libvirt, ovmf, nex-zfs-modules) are compared by the full check in the release step.
    run python3 /nex/scripts/image-lock.py check --snapshot-only --debs "${containerdirs:+$containerdirs:}/out/zfs-deb" /out/base.dpkg-list
}

release() {
    # A release never packages a base signed with another module key: release.py checks the base tree
    # and the verity-checked root.erofs against this certificate.
    if [ "${NEX_RELEASE:-0}" = 1 ]; then
        [ -r "${NEX_MODULE_CERT:-}" ] || { echo "image/build.sh: release step with NEX_RELEASE=1 requires readable NEX_MODULE_CERT" >&2; exit 1; }
        NEX_MODULE_CERT_SHA256=$( { openssl x509 -in "$NEX_MODULE_CERT" -outform DER 2>/dev/null || cat "$NEX_MODULE_CERT"; } | sha256sum | cut -d' ' -f1 )
        export NEX_MODULE_CERT_SHA256
    fi
    # Each release rebuilds origin=nex packages, so the lock pins neither versions nor bytes.
    # Before update-publish.py signs the release, match each installed version to its .deb.
    # Without NEX_PACKAGE_DIRS those comparisons would fail, so warn and skip them.
    if [ -n "$containerdirs" ]; then
        run python3 /nex/scripts/image-lock.py check --debs "$containerdirs:/out/zfs-deb" /out/base.dpkg-list
    else
        echo "image/build.sh: NEX_PACKAGE_DIRS is not set: the Nex-built packages are not checked against image/packages.lock" >&2
    fi
    run /nex/image/release.py release
    run rm -rf /out/core-sources
    # shellcheck disable=SC2086
    run python3 /nex/scripts/build-source-bundle.py --inventory-dpkg /out/base-dpkg.tar \
        --inventory-profile core --inventory-image /out/release/root.erofs --inventory-output /out/core-sources \
        --inventory-snapshot "$snapshot" $inventorydirs --package-dir=/out/zfs-deb
}

controller() {
    [ -n "${NEX_CONTROLLER_PAYLOAD:-}" ] && [ -d "$NEX_CONTROLLER_PAYLOAD" ] || { echo "image/build.sh: the controller step needs NEX_CONTROLLER_PAYLOAD (a directory made by appliance/build-controller-payload.sh)" >&2; exit 1; }
    payload=$(cd "$NEX_CONTROLLER_PAYLOAD" && pwd)
    dockerargs="$dockerargs -v $payload:/payload:ro"
    pkgs=$(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$here/controller/controller.packages")
    args=""
    for p in $pkgs; do args="$args --package=$p"; done
    run sh -c 'rm -rf /out/controller /out/controller.manifest /out/controller.vmlinuz /out/controller.initrd /out/controller-release /out/work'
    # The profile is built from a config directory of links, like the host base (the layers below mkosi.images/ are not its sub-images).
    conf=$out/controllerconf
    rm -rf "$conf"
    mkdir -p "$conf"
    for f in mkosi.conf mkosi.postinst.chroot; do
        ln -s "/nex/image/controller/$f" "$conf/$f"
    done
    for f in mkosi.extra mkosi.skeleton; do
        normalise_tree "$here/controller/$f" "$conf/$f"
    done
    # shellcheck disable=SC2086
    run_mkosi --directory /out/controllerconf --output-dir /out --cache-dir /mkosi-cache --workspace-dir /out/work \
        --mirror "https://snapshot-cloudflare.debian.org/archive/debian/$snapshot/" \
        --sandbox-tree=/out/sandbox --extra-tree=/payload:/ \
        --force $args build
    run /nex/image/release.py controller
    run rm -rf /out/controller-sources
    run python3 /nex/scripts/build-source-bundle.py --inventory-dpkg /out/controller/var/lib/dpkg \
        --inventory-profile controller --inventory-image /out/controller-release/system.img \
        --inventory-output /out/controller-sources --inventory-snapshot "$snapshot"
}

case $step in
    base) base ;;
    release) release ;;
    all) base; release ;;
    controller) controller ;;
    *) echo "usage: image/build.sh base|release|all|controller" >&2; exit 2 ;;
esac
