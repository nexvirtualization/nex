#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build the matched libvirt package (recovery and nodedev shutdown safety fixes) and the Nex-branded
# guest firmware (Debian edk2 with the Nex boot logo). Build only.
#
#   scripts/build-release-packages.sh OUTPUT_DIR
#
# OUTPUT_DIR (repository-relative) receives one directory per package (libvirt/, edk2/) with its .deb files,
# source, notices and build records. Each build keeps a digest of everything it reads beside its output and is reused
# when the digest still matches. NEX_DOCKER selects the docker command (scripts/ci-docker.sh on a
# runner whose job runs in a container). NEX_DEBIAN_SOURCE_SNAPSHOT and
# NEX_DEBIAN_SECURITY_SOURCE_SNAPSHOT pin the Debian sources.
set -euo pipefail
cd "$(dirname "$0")/.."

output_root=${1:?usage: build-release-packages.sh OUTPUT_DIR}
docker_bin=${NEX_DOCKER:-docker}
source_snapshot=${NEX_DEBIAN_SOURCE_SNAPSHOT:-https://snapshot.debian.org/archive/debian/20260920T000000Z/}
security_snapshot=${NEX_DEBIAN_SECURITY_SOURCE_SNAPSHOT:-https://snapshot.debian.org/archive/debian-security/20261001T000000Z/}
snapshot_url_ok() {
    # Reject whitespace/control injection into sources.list; require an exact
    # immutable snapshot.debian.org archive stamp URL (trailing slash).
    [[ "$1" =~ ^https://snapshot\.debian\.org/archive/(debian|debian-security)/[0-9]{8}T[0-9]{6}Z/$ ]]
}
snapshot_url_ok "$source_snapshot" && snapshot_url_ok "$security_snapshot" || {
    echo 'NEX_DEBIAN_SOURCE_SNAPSHOT and NEX_DEBIAN_SECURITY_SOURCE_SNAPSHOT must be immutable https://snapshot.debian.org/archive/(debian|debian-security)/<stamp>/ URLs.' >&2
    exit 1
}
mkdir -p "$output_root"

# Digest of everything a build reads: its snapshot pins, then its recipe files.
inputs_digest() {
    { printf '%s\n' "$1"; shift; find "$@" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; } | sha256sum | cut -d' ' -f1
}

# build_package NAME RECIPE_DIR SCRIPT TEST LOCAL_VERSION DSC: run RECIPE_DIR/SCRIPT (with the regression TEST beside
# it) in the pinned builder, then verify the output's checksums, source descriptor DSC and local version.
build_package() {
    local name=$1 recipe_dir=$2 script=$3 test=$4 local_version=$5 dsc=$6
    local output=$output_root/$name digest
    [[ -f $test ]] || {
        echo "$name regression $test is missing" >&2
        exit 1
    }
    digest=$(inputs_digest "$source_snapshot $security_snapshot" "$recipe_dir" "$test")
    if [[ $(cat "$output.inputs" 2>/dev/null) == "$digest" ]]; then
        echo "reusing the $name build: its inputs are unchanged" >&2
    else
        rm -f "$output.inputs"
        mkdir -p "$output"
        (
            recipe=$(mktemp -d "$output_root/$name-recipe.XXXXXX")
            trap 'rm -rf "$recipe"' EXIT
            cp -a "$recipe_dir/." "$recipe/"
            cp "$test" "$recipe/"
            "$docker_bin" run --rm --init --platform linux/amd64 \
                -v nex-build-cache:/apt-cache \
                -v "$PWD/$recipe:/recipe:ro" -v "$PWD/$output:/output" \
                -e "NEX_DEBIAN_SOURCE_SNAPSHOT=$source_snapshot" \
                -e "NEX_DEBIAN_SECURITY_SOURCE_SNAPSHOT=$security_snapshot" \
                debian:trixie-slim@sha256:d7e12182ce18b85b93007c1dedf31f2d29e01ccf3182cc4017c709b6259bc132 \
                bash -euc 'find /output -mindepth 1 -delete; exec bash "$1"' bash "/recipe/$script" >&2
        )
    fi
    [[ -f $output/SHA256SUMS && -f $output/binary-packages.txt && -f $output/source/$dsc ]] || {
        echo "$name build is missing its verified source or binary manifest" >&2
        exit 1
    }
    (cd "$output" && sha256sum --check SHA256SUMS) >&2
    [[ $(grep -Fxc "local_version=$local_version" "$output/build-inputs.txt") == 1 ]] || {
        echo "$name build has an unexpected local version" >&2
        exit 1
    }
    printf '%s\n' "$digest" > "$output.inputs"
}

build_package libvirt packaging/libvirt build-matched-libvirt.sh tests/integration/libvirt_readonly_policy.py \
    11.3.0-3+deb13u3+nex5 libvirt_11.3.0-3+deb13u3+nex5.dsc
build_package edk2 packaging/edk2 build-branded-ovmf.sh tests/integration/ovmf_logo.py \
    2025.02-8+deb13u1+nex1 edk2_2025.02-8+deb13u1+nex1.dsc
