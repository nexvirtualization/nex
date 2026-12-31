#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -f
LC_ALL=C
export LC_ALL
result=0
deadline=$(( $(date +%s) + 30 ))

# blkdeactivate skips hidden sanlock LVs. Stop each live VG while its lockspace
# still exists: native stop-all alone releases leases without removing those LVs.
if spaces=$(lvmlockctl --info --dump); then
    groups=
    while IFS= read -r line; do
        record= type= vg=
        for field in $line; do
            case "$field" in
                info=*) record=${field#info=} ;;
                lm_type=*) type=${field#lm_type=} ;;
                vg_name=*) vg=${field#vg_name=} ;;
            esac
        done
        [ "$record" = ls ] && [ "$type" = sanlock ] || continue
        case "$vg" in
            ''|.|..|-*|*[!a-zA-Z0-9+_.-]*)
                printf '%s\n' 'Invalid VG name in active sanlock lockspace' >&2
                [ "$result" -ne 0 ] || result=1
                continue
                ;;
        esac
        if [ "${#vg}" -gt 127 ]; then
            printf '%s\n' 'Invalid VG name in active sanlock lockspace' >&2
            [ "$result" -ne 0 ] || result=1
            continue
        fi
        groups="$groups $vg"
    done <<EOF
$spaces
EOF

    # A killed guest can hold an LV open briefly. Give each VG a turn before
    # retrying busy ones, keeping the whole deactivation phase within 30 s.
    ready=
    pending=$groups
    while [ -n "$pending" ] && [ "$(date +%s)" -lt "$deadline" ]; do
        set -- $pending
        pending=
        for vg do
            remaining=$(( deadline - $(date +%s) ))
            budget=$(( remaining / $# ))
            [ "$budget" -gt 0 ] || budget=1
            [ "$budget" -le 3 ] || budget=3
            [ "$budget" -le "$remaining" ] || budget=$remaining
            if [ "$budget" -le 0 ] || ! timeout --signal=KILL "${budget}s" vgchange -an -- "$vg" </dev/null >/dev/null 2>&1; then
                pending="$pending $vg"
            else
                ready="$ready $vg"
            fi
            shift
        done
        [ -z "$pending" ] || [ "$(date +%s)" -ge "$deadline" ] || sleep 1
    done
    # Release deactivated VGs before trying ones that may still be busy.
    for vg in $ready $pending; do
        vgchange --lockstop -- "$vg" </dev/null || {
            error=$?
            [ "$result" -ne 0 ] || result=$error
        }
    done
else
    result=$?
fi

# Preserve native coverage, even after enumeration or individual VG failures.
lvmlockctl --stop-lockspaces --wait 1 || {
    error=$?
    [ "$result" -ne 0 ] || result=$error
}
exit "$result"
