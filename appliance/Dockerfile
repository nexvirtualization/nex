# SPDX-License-Identifier: AGPL-3.0-only
# Same pin as packaging/core-local/Dockerfile and image/tools/Dockerfile: the base image by digest, every package by the
# snapshot date appliance/build.py passes (image/snapshot). Without SNAPSHOT the build would reach the live archive, so it is required.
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
    && apt-get -o APT::Update::Error-Mode=any update && apt-get install -y --no-install-recommends gcc libc6-dev musl-tools python3 ca-certificates xz-utils && rm -rf /var/lib/apt/lists/*
# Pin the supported upstream compiler; C compilation still uses Debian gcc/libc.
RUN python3 -c 'import urllib.request; urllib.request.urlretrieve("https://go.dev/dl/go1.27.5.linux-amd64.tar.gz", "/tmp/go.tar.gz")' && echo "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91  /tmp/go.tar.gz" | sha256sum -c - && tar -C /usr/local -xzf /tmp/go.tar.gz && rm /tmp/go.tar.gz
# The web build's Node and npm: one upstream archive instead of Debian's npm, which drags in about 300 node-* packages.
RUN python3 -c 'import urllib.request; urllib.request.urlretrieve("https://nodejs.org/dist/v22.23.3/node-v22.23.3-linux-x64.tar.xz", "/tmp/node.tar.xz")' && echo "df450af89261115ef9f9e3830c3eeb2cc9213b63c720b1af623cb5dcbe2e02de  /tmp/node.tar.xz" | sha256sum -c - && tar -C /usr/local --strip-components=1 -xJf /tmp/node.tar.xz && rm /tmp/node.tar.xz
ENV PATH="/usr/local/go/bin:${PATH}" GOTOOLCHAIN=local
COPY build-controller-payload.sh /usr/local/bin/nex-appliance-controller-payload
COPY build-controller-bundle.sh /usr/local/bin/nex-controller-bundle
ENTRYPOINT ["/usr/local/bin/nex-appliance-controller-payload"]
