#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker resolves bind mounts on the host. A CI container's workspace path can
# mount an empty directory there, so map it to NEX_HOST_WORKSPACE and reject other
# absolute paths. Set NEX_HOST_WORKSPACE="$PWD" when the paths already match.
#
# The nex-build-cache volume keeps Go, npm, mkosi and pinned ISO downloads across jobs.
# Set NEX_SOURCE_CACHE to a persistent host path to keep Debian source archives
# across Docker prunes or host rebuilds.
# NEX_DOWNLOADS and NEX_MKOSI_PACKAGE_CACHE overrides name in-container paths;
# unlike workspace bind mounts, these paths are not translated from the host.
set -eu
workspace=${GITHUB_WORKSPACE:-$PWD}
host=${NEX_HOST_WORKSPACE:?set NEX_HOST_WORKSPACE to the workspace path on the Docker host}
args=()
while (($#)); do
    case $1 in
        run)
            if ((${#args[@]} == 0)); then
                args+=(run -v nex-build-cache:/cache -e GOCACHE=/cache/go-build -e GOMODCACHE=/cache/go-mod
                       -e npm_config_cache=/cache/npm -e "NEX_DOWNLOADS=${NEX_DOWNLOADS:-/cache/downloads}"
                       -e "NEX_MKOSI_PACKAGE_CACHE=${NEX_MKOSI_PACKAGE_CACHE:-/cache/mkosi-packages}")
                if [[ -n ${NEX_SOURCE_CACHE:-} ]]; then
                    args+=(-v "$NEX_SOURCE_CACHE:/cache/downloads/sources")
                fi
            else
                args+=("$1")
            fi ;;
        -v|--volume)
            spec=$2
            shift
            if [[ $spec == "$workspace" || $spec == "$workspace"/* || $spec == "$workspace":* ]]; then
                spec=$host${spec#"$workspace"}
            elif [[ $spec == /* ]]; then
                echo "ci-docker: refusing to mount $spec: only paths under $workspace exist on the Docker host" >&2
                exit 1
            fi
            args+=(-v "$spec") ;;
        *) args+=("$1") ;;
    esac
    shift
done
exec docker "${args[@]}"
