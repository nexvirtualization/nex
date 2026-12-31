#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build Debian Trixie's edk2 with the Nex logo as the guest firmware boot logo. Nothing else changes.
set -euo pipefail

readonly source_version=2025.02-8+deb13u1
readonly local_version="${source_version}+nex1"
readonly output=/output
readonly source_dir=/build/source
readonly unpacked=/build/edk2-${source_version}
readonly logo_path=/recipe/Logo.bmp
readonly source_snapshot=${NEX_DEBIAN_SOURCE_SNAPSHOT:-https://snapshot.debian.org/archive/debian/20260920T000000Z/}
readonly security_snapshot=${NEX_DEBIAN_SECURITY_SOURCE_SNAPSHOT:-https://snapshot.debian.org/archive/debian-security/20261001T000000Z/}
readonly built_utc="$(date -u +%FT%TZ)"
readonly recipe_sha256="$(cd /recipe && LC_ALL=C find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"

snapshot_url_ok() {
    [[ "$1" =~ ^https://snapshot\.debian\.org/archive/(debian|debian-security)/[0-9]{8}T[0-9]{6}Z/$ ]]
}
snapshot_url_ok "$source_snapshot" && snapshot_url_ok "$security_snapshot" || {
    echo 'NEX_DEBIAN_SOURCE_SNAPSHOT and NEX_DEBIAN_SECURITY_SOURCE_SNAPSHOT must be immutable https://snapshot.debian.org/archive/(debian|debian-security)/<stamp>/ URLs.' >&2
    exit 1
}

test -d "$output"
test -f "$logo_path"
install -d -m 0755 "$source_dir" "$output/source" "$output/notices" "$output/recipe"
cp -a /recipe/. "$output/recipe/"
install -d -m 0755 /apt-cache/partial
exec > >(tee "$output/build.log") 2>&1

# Shared with the libvirt recipe: serialize writers of the archive cache.
readonly apt_cache_lock=/apt-cache/recovery-libvirt-apt.lock

# Same CA bootstrap as packaging/libvirt/build-matched-libvirt.sh: the slim image lacks CA certificates, so fetch
# them from the pinned snapshots over plain HTTP (apt still verifies the signed indexes).
readonly -a apt_bootstrap=(
    -o Dir::Etc::sourcelist=/build/bootstrap-sources.list
    -o Dir::Etc::sourceparts=-
    -o Acquire::Check-Valid-Until=false
    -o Dir::Cache::archives=/apt-cache
    -o Dir::Cache::archives::partial=/apt-cache/partial
)
if ! test -s /etc/ssl/certs/ca-certificates.crt; then
    cat > /build/bootstrap-sources.list <<SOURCES
deb ${source_snapshot/https:/http:} trixie main
deb ${source_snapshot/https:/http:} trixie-updates main
deb ${security_snapshot/https:/http:} trixie-security main
SOURCES
    flock "$apt_cache_lock" apt-get "${apt_bootstrap[@]}" update
    flock "$apt_cache_lock" apt-get "${apt_bootstrap[@]}" install -y --no-install-recommends ca-certificates
fi
test -s /etc/ssl/certs/ca-certificates.crt

cat > /build/snapshot-sources.list <<SOURCES
deb ${source_snapshot} trixie main
deb ${source_snapshot} trixie-updates main
deb ${security_snapshot} trixie-security main
deb-src ${source_snapshot} trixie main
deb-src ${source_snapshot} trixie-updates main
deb-src ${security_snapshot} trixie-security main
SOURCES
readonly -a apt_snapshot=(
    -o Dir::Etc::sourcelist=/build/snapshot-sources.list
    -o Dir::Etc::sourceparts=-
    -o Acquire::Check-Valid-Until=false
    -o Dir::Cache::archives=/apt-cache
    -o Dir::Cache::archives::partial=/apt-cache/partial
)
flock "$apt_cache_lock" apt-get "${apt_snapshot[@]}" update
flock "$apt_cache_lock" apt-get "${apt_snapshot[@]}" install -y --no-install-recommends ca-certificates devscripts dpkg-dev fakeroot
flock "$apt_cache_lock" apt-get "${apt_snapshot[@]}" build-dep -y --no-install-recommends "edk2=${source_version}"

cd "$source_dir"
flock "$apt_cache_lock" apt-get "${apt_snapshot[@]}" source --download-only "edk2=${source_version}"
mapfile -t source_files < <(find . -maxdepth 1 -type f \( \
    -name "edk2_${source_version}.dsc" -o \
    -name 'edk2_2025.02.orig.*' -o \
    -name "edk2_${source_version}.debian.tar.*" \
\) -printf '%f\n' | sort)
[[ ${#source_files[@]} == 3 ]] || { echo 'unexpected Debian edk2 source artifact set' >&2; exit 1; }
for source in "${source_files[@]}"; do
    install -m 0644 "$source" "$output/source/$source"
done

dpkg-source -x "edk2_${source_version}.dsc" "$unpacked"
cd "$unpacked"
# The firmware draws MdeModulePkg/Logo/Logo.bmp at boot. Replace it from debian/ before the build, so the
# upstream tree stays untouched and the source package carries the logo as a declared binary.
install -m 0644 "$logo_path" debian/Logo.bmp
printf '%s\n' debian/Logo.bmp >> debian/source/include-binaries
grep -Fxq 'debian/setup-build-stamp:' debian/rules || { echo 'debian/rules has no setup-build-stamp target' >&2; exit 1; }
sed -i 's|^debian/setup-build-stamp:$|&\n\tcp debian/Logo.bmp MdeModulePkg/Logo/Logo.bmp|' debian/rules
[[ $(grep -Fxc $'\tcp debian/Logo.bmp MdeModulePkg/Logo/Logo.bmp' debian/rules) == 1 ]]

DEBFULLNAME='Nex packaging' DEBEMAIL='noreply@example.invalid' \
    dch --newversion "$local_version" --distribution trixie \
        'Use the Nex logo as the firmware boot logo.'
install -m 0644 debian/copyright "$output/notices/edk2-copyright"

# The source package comes first: the binary build overwrites the upstream logo in the tree, a change
# dpkg-source cannot represent.
dpkg-buildpackage -S -us -uc
for source in ../"edk2_${local_version}.dsc" ../"edk2_${local_version}.debian.tar."*; do
    test -f "$source"
    install -m 0644 "$source" "$output/source/$(basename "$source")"
done

case "${DEB_BUILD_OPTIONS:-}" in
    *nocheck*) echo 'DEB_BUILD_OPTIONS=nocheck is not allowed' >&2; exit 1 ;;
esac
DEB_BUILD_OPTIONS=parallel=4 dpkg-buildpackage -A -us -uc

# Nex Core installs only the x86-64 firmware; the other architectures' packages stay out of the image.
cd /build
ovmf_deb="ovmf_${local_version}_all.deb"
test -f "$ovmf_deb"
[[ $(dpkg-deb -f "$ovmf_deb" Version) == "$local_version" ]]
printf '%s %s %s\n' ovmf "$local_version" all > "$output/binary-packages.txt"
install -m 0644 "$ovmf_deb" "$output/$ovmf_deb"
for metadata in edk2_*_*.changes edk2_*_*.buildinfo; do
    test -f "$metadata" && install -m 0644 "$metadata" "$output/$(basename "$metadata")"
done

# A built package is not proof the logo is drawn: boot the packaged firmware and read the screen.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dpkg-deb -x "$output/$ovmf_deb" "$work/root"
python3 /recipe/ovmf_logo.py --logo "$logo_path" \
    --code "$work/root/usr/share/OVMF/OVMF_CODE_4M.fd" --vars "$work/root/usr/share/OVMF/OVMF_VARS_4M.fd"

printf '%s\n' \
    "source_package=edk2" \
    "source_version=${source_version}" \
    "local_version=${local_version}" \
    'change=local:debian/Logo.bmp' \
    "debian_snapshot=${source_snapshot}" \
    "debian_security_snapshot=${security_snapshot}" \
    "build_arch=$(dpkg --print-architecture)" \
    "built_utc=${built_utc}" \
    "recipe_sha256=${recipe_sha256}" > "$output/build-inputs.txt"

(cd "$output" && find . -type f ! -name SHA256SUMS ! -name build.log \
    -printf '%P\0' | sort -z | xargs -0 sha256sum > SHA256SUMS)
