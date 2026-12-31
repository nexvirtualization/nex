# Build tools for the Nex Core image: Debian 13 in a container so any workstation distribution works.
# Pinned twice: the base image by digest, product/build dependencies by the snapshot archive date (build.sh passes
# image/snapshot as SNAPSHOT). Nothing here reaches the live archive.
FROM debian:trixie-slim@sha256:a99cfc517144bc59b1978475ec53b46ecabec7e43635402ee5b77cc54cd1b20a
ARG SNAPSHOT
ENV DEBIAN_FRONTEND=noninteractive
# Debian APT 3.0.4 fixes delayed-download warning memory exhaustion (Debian #1111554).
# Bootstrap only the builders; the product packages remain pinned by image/snapshot.
ADD https://snapshot.debian.org/file/36cf89438b23e8e573f051c1d1b75bb1e60930a1 /tmp/apt.deb
ADD https://snapshot.debian.org/file/f10f9c5f6525bb96bec57dbc3cdc6987af0832ac /tmp/libapt.deb
RUN printf '%s\n' \
      '15c2030e0fb46580af4f1b4cc303f4bd26da781b004e99763bc9eff7cf8e19b8  /tmp/apt.deb' \
      '577eb8f489de419290102364892dbd13ca256297b61f96d61b114fd4ac18be41  /tmp/libapt.deb' \
    | sha256sum -c - \
    && dpkg -i /tmp/libapt.deb /tmp/apt.deb \
    && rm /tmp/apt.deb /tmp/libapt.deb
RUN test -n "$SNAPSHOT" \
    && rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* \
    && printf '%s\n' \
      'Types: deb' \
      "URIs: http://snapshot-cloudflare.debian.org/archive/debian/$SNAPSHOT/" \
      'Suites: trixie trixie-updates' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      '' \
      'Types: deb' \
      "URIs: http://snapshot-cloudflare.debian.org/archive/debian-security/$SNAPSHOT/" \
      'Suites: trixie-security' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      > /etc/apt/sources.list.d/snapshot.sources \
    && printf '%s\n' \
      'Acquire::Check-Valid-Until "false";' \
      'Acquire::Retries "8";' \
      'Acquire::http::Pipeline-Depth "0";' \
      'Acquire::http::Dl-Limit "1000";' > /etc/apt/apt.conf.d/10snapshot \
    && apt-get -o APT::Update::Error-Mode=any update && apt-get install -y --no-install-recommends \
      mkosi systemd systemd-ukify systemd-boot systemd-boot-efi-amd64-signed systemd-repart systemd-container \
      erofs-utils cryptsetup-bin sbsigntool python3-pefile python3-virt-firmware openssl \
      dosfstools mtools fdisk gdisk util-linux kmod \
      debian-archive-keyring ca-certificates curl xz-utils zstd cpio e2fsprogs \
      diffoscope-minimal bubblewrap dpkg-dev python3 \
      shim-signed shim-helpers-amd64-signed binutils qemu-utils udev mdadm reprepro \
    && rm -rf /var/lib/apt/lists/*
