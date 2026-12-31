#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Build, sign and stage the vendor-reset kernel module for the base image's kernel (nex-gpu-reset layer input).
#
#   scripts/build-vendor-reset-module.sh [--base-tree DIR] [--kver VERSION] [--out DIR] [--dev-key]
#
# vendor-reset (GPL-2.0, https://github.com/gnif/vendor-reset) resets AMD GPUs that cannot reset after a guest stops.
# It is not Debian software: the source is the commit pinned in image/mkosi.images/nex-gpu-reset/vendor-reset.pin.
# The compiler, kernel headers and git exist only in a pinned builder
# container (image/mkosi.images/nex-gpu-reset/vendor-reset-builder); nothing of them reaches a host or a slot.
# Output (default image/out/vendor-reset-module): usr/lib/modules/<kver>/updates/nex-gpu-reset/vendor-reset.ko[.xz],
# usr/share/nex/layers/nex-vendor-reset-modules.json (build record) and usr/share/doc/nex-vendor-reset-modules/copyright.
# <out>.source.tar is the exact pinned source, kept as the corresponding source. image/mkosi.images/build-layer.sh packs
# the tree as the nex-vendor-reset-modules .deb, so no other package is installed.
#
# Three containers: the fetch is the only step with network (git clone, checkout, and a check that HEAD is the pinned
# commit); the compile has no network and no key; a third, also without network, signs the finished module, so build
# code never sees the signing key.
#
# Inputs (environment, never committed):
#   NEX_APT_SOURCES    sources.list used inside the builder (default: public snapshot.debian.org URLs
#                      at NEX_SNAPSHOT, security snapshot included). A private mirror is supplied here.
#   NEX_SNAPSHOT       snapshot timestamp for the default sources (default: the contents of image/snapshot, the same pin
#                      image/build.sh and build-layer.sh use, so the headers are the base kernel's).
#   NEX_MODULE_KEY / NEX_MODULE_CERT   module signing key and DER or PEM certificate. Release builds
#                      (NEX_RELEASE=1) fail closed without them. --dev-key generates a throwaway pair
#                      under .cache/image-keys/ for lab use only.
#   SOURCE_DATE_EPOCH  fixed timestamp for the build (default 1790000000, same as image/build.sh).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
base_tree=$root/image/out/base
out=$root/image/out/vendor-reset-module
kver=
dev_key=0
while [ $# -gt 0 ]; do
  case $1 in
    --base-tree) base_tree=$2; shift 2 ;;
    --kver) kver=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --dev-key) dev_key=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$kver" ]; then
  # The module must match the base kernel exactly: read it from the tree the layer is built on.
  set -- "$base_tree"/usr/lib/modules/*/
  [ $# -eq 1 ] && [ -d "$1" ] || { echo "expected exactly one kernel under $base_tree/usr/lib/modules; pass --kver" >&2; exit 1; }
  kver=$(basename "$1")
fi

pin=$root/image/mkosi.images/nex-gpu-reset/vendor-reset.pin
repository=$(sed -n 's/^repository=//p' "$pin")
commit=$(sed -n 's/^commit=//p' "$pin")
[ -n "$repository" ] || { echo "no repository in $pin" >&2; exit 1; }
case $commit in *[!0-9a-f]*) commit= ;; esac
[ ${#commit} -eq 40 ] || { echo "$pin needs the full 40-character commit ID" >&2; exit 1; }

snapshot=${NEX_SNAPSHOT:-$(cat "$root/image/snapshot")}
[ -n "$snapshot" ] || { echo "no snapshot: image/snapshot is empty or unreadable and NEX_SNAPSHOT is unset" >&2; exit 1; }
sde=${SOURCE_DATE_EPOCH:-1790000000}
key=${NEX_MODULE_KEY:-}
cert=${NEX_MODULE_CERT:-}
if [ -z "$key" ] || [ -z "$cert" ]; then
  if [ "${NEX_RELEASE:-0}" = 1 ]; then
    echo "release build: NEX_MODULE_KEY and NEX_MODULE_CERT are required (no throwaway-key fallback)" >&2
    exit 1
  fi
  if [ "$dev_key" != 1 ]; then
    echo "no module signing key: set NEX_MODULE_KEY/NEX_MODULE_CERT or pass --dev-key for a lab-only key" >&2
    exit 1
  fi
  kd=$root/.cache/image-keys
  key=$kd/nex-module.key
  cert=$kd/nex-module.crt
  if [ ! -s "$key" ] || [ ! -s "$cert" ]; then
    mkdir -p "$kd"
    # A certificate with code-signing usage: the kernel's platform keyring (MOK) accepts it for modules.
    openssl req -new -x509 -newkey rsa:3072 -nodes -days 3650 -sha256 \
      -subj "/CN=Nex Core module signing (development only)/" \
      -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
      -addext "extendedKeyUsage=codeSigning" -addext "subjectKeyIdentifier=hash" \
      -keyout "$key" -out "$cert" >/dev/null 2>&1
    chmod 600 "$key"
    openssl x509 -in "$cert" -outform DER -out "$kd/nex-module.der"
  fi
fi
[ -r "$key" ] && [ -r "$cert" ] || { echo "module key or certificate not readable" >&2; exit 1; }
key=$(realpath -- "$key")
cert=$(realpath -- "$cert")

builddir=$root/image/mkosi.images/nex-gpu-reset/vendor-reset-builder
docker=${NEX_DOCKER:-docker}
mkdir -p "$root/.cache/image-builder"
# A private context per run: parallel runs must not rewrite each other's files.
ctx=$(mktemp -d "$root/.cache/image-builder/vendor-reset.XXXXXX")
trap 'rm -rf "$ctx"' EXIT
if [ -n "${NEX_APT_SOURCES:-}" ]; then
  cp "$NEX_APT_SOURCES" "$ctx/sources.list"
else
  {
    echo "deb https://snapshot.debian.org/archive/debian/$snapshot/ trixie main contrib"
    echo "deb https://snapshot.debian.org/archive/debian-security/$snapshot/ trixie-security main contrib"
  } > "$ctx/sources.list"
fi
cp "$builddir/Dockerfile" "$ctx/Dockerfile"
tag=nex-vendor-reset-builder:$(cat "$ctx/Dockerfile" "$ctx/sources.list" | sha256sum | cut -c1-16)-$(printf %s "$kver" | sha256sum | cut -c1-8)
$docker image inspect "$tag" >/dev/null 2>&1 || \
  $docker build -q -t "$tag" --build-arg "KVER=$kver" "$ctx" >/dev/null
builder_id=$($docker image inspect --format '{{.Id}}' "$tag")

rm -rf "$out" "$out.source.tar"
mkdir -p "$out"
out=$(cd "$out" && pwd -P)
stage=$out.stage
rm -rf "$stage"
mkdir -p "$stage"
stage=$(cd "$stage" && pwd -P)
trap 'rm -rf "$ctx" "$stage"' EXIT

# Only the fetch container has network access. It has no signing key and rejects
# any HEAD that differs from the pinned commit, keeping the source reproducible.
$docker run --rm -i -e "REPOSITORY=$repository" -e "COMMIT=$commit" -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
  -v "$stage":/stage "$tag" sh -eu <<'EOF'
git clone --quiet "$REPOSITORY" /tmp/vendor-reset
cd /tmp/vendor-reset
git checkout --quiet --detach "$COMMIT"
[ "$(git rev-parse HEAD)" = "$COMMIT" ] || { echo "fetched source is not the pinned commit $COMMIT" >&2; exit 1; }
mkdir /stage/src
git archive --format=tar HEAD > /stage/source.tar
tar -xf /stage/source.tar -C /stage/src
chown -R "$HOST_UID:$HOST_GID" /stage
EOF
mv "$stage/source.tar" "$out.source.tar"

# The compiler has neither network access nor the signing key.
$docker run --rm -i --network none -e "KVER=$kver" -e "SOURCE_DATE_EPOCH=$sde" -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
  -v "$stage":/stage "$tag" sh -eu <<'EOF'
export LC_ALL=C TZ=UTC KBUILD_BUILD_USER=nex KBUILD_BUILD_HOST=nex KBUILD_BUILD_TIMESTAMP="$(date -u -d "@$SOURCE_DATE_EPOCH")"
khdr=$(dpkg-query -W -f='${Version}' "linux-headers-$KVER")
# Module compression follows the kernel's own build config so one modprobe path serves base and layer.
if grep -q '^CONFIG_MODULE_COMPRESS_XZ=y' "/usr/src/linux-headers-$KVER/.config"; then EXT=.xz
elif grep -q '^CONFIG_MODULE_COMPRESS_ZSTD=y' "/usr/src/linux-headers-$KVER/.config"; then EXT=.zst
else EXT=; fi
# A fixed build path keeps the path out of the differences between two builds.
mkdir /build
cp -a /stage/src/. /build
# Upstream's Makefile builds M=$(PWD), the shell's directory, so run it from the source directory.
(cd /build && make KVER="$KVER" KDIR="/usr/src/linux-headers-$KVER") >/tmp/make.log 2>&1 || { cat /tmp/make.log >&2; exit 1; }
[ -f /build/vendor-reset.ko ] || { echo "make produced no vendor-reset.ko" >&2; exit 1; }
vermagic=$(modinfo -F vermagic /build/vendor-reset.ko)
case $vermagic in "$KVER "*) ;; *) echo "module is built for '$vermagic', not $KVER" >&2; exit 1 ;; esac
mkdir -p /stage/ko
cp /build/vendor-reset.ko /stage/ko/vendor-reset.ko
strip --strip-debug /stage/ko/vendor-reset.ko
printf 'khdr=%s\next=%s\n' "$khdr" "$EXT" > /stage/meta
chown -R "$HOST_UID:$HOST_GID" /stage
EOF

# Only the offline signing container sees the key. It uses the same pinned image.
$docker run --rm -i --network none -e "KVER=$kver" -e "SOURCE_DATE_EPOCH=$sde" -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
  -e "REPOSITORY=$repository" -e "COMMIT=$commit" -e "BUILDER_ID=$builder_id" \
  -v "$stage":/stage:ro -v "$out":/out -v "$key":/keys/module.key:ro -v "$cert":/keys/module.crt:ro "$tag" sh -eu <<'EOF'
export LC_ALL=C TZ=UTC
. /stage/meta
sign=$(find /usr/lib -name sign-file -path '*scripts*' | sed -n 1p)
[ -n "$sign" ] || { echo "sign-file not found in the kernel build tools" >&2; exit 1; }
dest=/out/usr/lib/modules/$KVER/updates/nex-gpu-reset
mkdir -p "$dest"
openssl x509 -in /keys/module.crt -outform DER -out /tmp/module.der 2>/dev/null || cp /keys/module.crt /tmp/module.der
fpr=$(openssl x509 -inform DER -in /tmp/module.der -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
cp /stage/ko/vendor-reset.ko /tmp/vendor-reset.ko
"$sign" sha256 /keys/module.key /tmp/module.der /tmp/vendor-reset.ko
case $ext in
  .xz) xz -9e --check=crc32 -T1 -c /tmp/vendor-reset.ko > "$dest/vendor-reset.ko.xz" ;;
  .zst) zstd -19 -q -c /tmp/vendor-reset.ko > "$dest/vendor-reset.ko.zst" ;;
  *) cp /tmp/vendor-reset.ko "$dest/vendor-reset.ko" ;;
esac
touch -d "@$SOURCE_DATE_EPOCH" "$dest"/*
# The module is GPL-2.0: carry the notice and the upstream licence text where Debian keeps a package's notices.
doc=/out/usr/share/doc/nex-vendor-reset-modules
mkdir -p "$doc"
{
  printf 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\nUpstream-Name: vendor-reset\nSource: %s\n' "$REPOSITORY"
  printf 'Comment: Not a Debian package. Built from upstream commit %s by scripts/build-vendor-reset-module.sh.\n' "$COMMIT"
  printf ' The exact source of that commit is retained with the Nex corresponding source.\n\n'
  printf 'Files: *\nCopyright: the vendor-reset authors, as stated in the source files\nLicense: GPL-2.0\n'
  sed -e 's/^$/./' -e 's/^/ /' /stage/src/LICENSE
} > "$doc/copyright"
touch -d "@$SOURCE_DATE_EPOCH" "$doc/copyright"
mkdir -p /out/usr/share/nex/layers
{
  printf '{\n  "kernel": "%s",\n  "kernel_headers": "%s",\n  "vendor_reset_repository": "%s",\n  "vendor_reset_commit": "%s",\n' "$KVER" "$khdr" "$REPOSITORY" "$COMMIT"
  printf '  "builder_image": "%s",\n  "module_key_sha256": "%s",\n  "modules": {\n' "$BUILDER_ID" "$fpr"
  for f in "$dest"/*; do
    printf '    "%s": "%s"\n' "$(basename "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
  done
  printf '  }\n}\n'
} > /out/usr/share/nex/layers/nex-vendor-reset-modules.json
chown -R "$HOST_UID:$HOST_GID" /out
EOF
echo "vendor-reset module for $kver staged in $out"
