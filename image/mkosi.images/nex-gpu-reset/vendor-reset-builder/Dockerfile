# Pinned builder for the nex-gpu-reset kernel module.
# Compiler, headers and git exist only here, never on a host or in a slot.
# For reproducible builds, scripts/build-vendor-reset-module.sh passes KVER and
# copies sources.list into the build context (snapshot URLs or a private CI mirror).
ARG BUILDER_BASE=debian@sha256:d7e12182ce18b85b93007c1dedf31f2d29e01ccf3182cc4017c709b6259bc132
FROM ${BUILDER_BASE}
ARG KVER
COPY sources.list /etc/nex-builder-sources.list
COPY --from=buildpack-deps@sha256:ec9edf012b4f45d729dc43d00ad996edf8ab8f4c3c26f30e9787db7684307cbe /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C TZ=UTC
RUN set -eu; test -n "$KVER"; \
    rm -f /etc/apt/sources.list.d/debian.sources; \
    cp /etc/nex-builder-sources.list /etc/apt/sources.list; \
    printf 'Acquire::Retries "5";\nAcquire::Check-Valid-Until "false";\nAcquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";\nAPT::Install-Recommends "false";\n' > /etc/apt/apt.conf.d/99nex; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates build-essential git kmod xz-utils zstd openssl \
      "linux-headers-${KVER}"; \
    rm -rf /var/lib/apt/lists/*
