#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Source trees of the build set (decision D-11). Infrastructure, not test
# logic: it runs where the multi-ap/ieee1905 and multi-ap/map-agent clones
# are, and leaves plain trees for harness/build-lab.sh. It changes no
# branch of either clone.
#
# Usage: make-src.sh <ieee1905-clone> <map-agent-clone> <libdpp-clone> <out>
#
#   <out>/up/ieee1905        ieee1905 devel 50e1c97, as published
#   <out>/up/map-agent       map-agent devel 1b58074, as published
#   <out>/fixed/ieee1905     ieee1905 50e1c97 with every branch of I1905_FIX
#                            merged in a temporary clone
#   <out>/fixed/map-agent    map-agent 1b58074 with every branch of
#                            MAPA_FIX merged the same way
#   <out>/libdpp             multi-ap/libdpp devel c59e005, which the CI of
#                            map-agent builds for EASYMESH_VERSION > 2
#
# I1905_FIX and MAPA_FIX in the environment replace the branch lists, so
# that a tree can carry one fix branch alone (an empty list keeps the
# tree as published). A conflict stops the script. <out>/SOURCES lists
# the commits and the tree of each.
set -e
[ $# -eq 4 ] || { sed -n '6,22p' "$0"; exit 2; }
I1905=$(cd "$1" && pwd); MAPA=$(cd "$2" && pwd); DPP=$(cd "$3" && pwd); OUT=$4
DPP_BASE=c59e005
I1905_BASE=50e1c97
MAPA_BASE=1b58074
I1905_FIX=${I1905_FIX-"aob/agent-request-tlvs aob/wsc-m2-padding"}
MAPA_FIX=${MAPA_FIX-"aob/steer-request aob/channel-select-resp aob/topology-ssid aob/beacon-query-element aob/assoc-ctrl-file aob/dpp-gas-comeback aob/qos-rule-limit"}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
rm -rf "$OUT/up" "$OUT/fixed" "$OUT/libdpp"
mkdir -p "$OUT/up/ieee1905" "$OUT/up/map-agent" "$OUT/fixed/ieee1905" "$OUT/fixed/map-agent" "$OUT/libdpp"
: > "$TMP/SOURCES"
tree() { # <name> <repo> <base> <branches>
    local name=$1 repo=$2 base=$3 fixes=$4 b
    git -C "$repo" archive "$base" | tar -x -C "$OUT/up/$name"
    git clone -q "$repo" "$TMP/$name"
    git -C "$TMP/$name" checkout -q --detach "$base"
    for b in $fixes; do
        git -C "$TMP/$name" -c user.name=map-agent-ts \
            -c user.email=map-agent-ts@localhost \
            merge -q --no-edit "origin/$b"
    done
    git -C "$TMP/$name" archive HEAD | tar -x -C "$OUT/fixed/$name"
    {
        echo "up    $name $(git -C "$repo" rev-parse "$base") tree $(git -C "$repo" rev-parse "$base^{tree}")"
        for b in $fixes; do
            echo "fix   $name $b $(git -C "$repo" rev-parse "$b")"
        done
        echo "fixed $name tree $(git -C "$TMP/$name" rev-parse "HEAD^{tree}")"
    } >> "$TMP/SOURCES"
}
tree ieee1905 "$I1905" "$I1905_BASE" "$I1905_FIX"
tree map-agent "$MAPA" "$MAPA_BASE" "$MAPA_FIX"
git -C "$DPP" archive "$DPP_BASE" | tar -x -C "$OUT/libdpp"
echo "up    libdpp $(git -C "$DPP" rev-parse "$DPP_BASE") tree $(git -C "$DPP" rev-parse "$DPP_BASE^{tree}")" >> "$TMP/SOURCES"
cp "$TMP/SOURCES" "$OUT/SOURCES"
cat "$OUT/SOURCES"
