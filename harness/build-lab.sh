#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Images of map-agent-ts (decision D-11). Infrastructure, not test logic:
# it runs once on the host of the IUT agent before the suite, and the
# deployment/install_manifest test checks what it left.
#
# Usage: build-lab.sh <src>
#
#   <src>  the output of harness/make-src.sh: up/{ieee1905,map-agent},
#          fixed/{ieee1905,map-agent} and libdpp
#
# Base: MAPA_TS_BUILDER (default aob-mapc-builder:22.04), the builder stage
# of gitlab-ci/Dockerfile of map-controller: Ubuntu 22.04 with json-c,
# libubox, uci, ubus, libeasy, libwifi and the rest of the IOPSYS
# libraries. map-agent has no Dockerfile of its own; its CI builds on the
# same stage. Each image gets libdpp, ieee1905 and map-agent built with
# the feature flags of gitlab-ci of map-agent (EASYMESH_VERSION=6, DPP,
# dynamic controller sync, island prevention):
#
#   MAPA_TS_IMAGE:vuln-plain   upstream, the flags of the CI
#   MAPA_TS_IMAGE:vuln-asan    upstream, ASan and UBSan
#   MAPA_TS_IMAGE:fixed-plain  fix branches, the flags of the CI
#   MAPA_TS_IMAGE:fixed-asan   fix branches, ASan and UBSan
#
# and the lab files of harness/lab: the UCI files of ieee1905, mapagent
# and wireless, the Wi-Fi state of the stand-in of wifimngr and its
# source, which the image builds (decision D-18).
set -e
[ $# -eq 1 ] || { sed -n '9,13p' "$0"; exit 2; }
SRC=$(realpath "$1")
LAB=$(cd "$(dirname "$0")/lab" && pwd)
BUILDER=${MAPA_TS_BUILDER:-aob-mapc-builder:22.04}
IMAGE=${MAPA_TS_IMAGE:-aob-mapa-ts}

CI="-DEASYMESH_VERSION=6"
I1905_DEFS="-DHAS_WIFI -DHAS_UBUS -DEXTENSION_ALLOWED -DDYNAMIC_CNTLR_SYNC_CONFIG"
MAPA_DEFS="-I/usr/include/libnl3 -Wno-deprecated-declarations \
-DAGENT_ISLAND_PREVENTION -DAGENT_DYNAMIC_CNTLR \
-DAGENT_SYNC_DYNAMIC_CNTLR_CONFIG -DUSE_LIBDPP -DUNASSOC_STA_CONT_MONITOR"
# decision D-15: ecc_key_print() of libeasy prints a string with no NUL
# when the agent makes its DPP key at start. The suppression keeps ASan
# reports for every other caller of the printf interceptors.
SUPP="interceptor_via_fun:ecc_key_print"
# FORTIFY off under ASan, as in map-controller-ts
SAN="-Wno-error -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -g -O1 \
-fsanitize=address,undefined -fno-omit-frame-pointer"

build_image() {    # <tree> <asan|plain> <tag>
    local tree=$1 san=$2 tag=$3 cflags="" ldflags="" name
    if [ "$san" = asan ]; then
        cflags=$SAN
        ldflags="-fsanitize=address,undefined"
    fi
    name="map-agent-ts-build-$tag"
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --name "$name" --log-driver none --cpus 2 \
        -v "$tree/ieee1905:/src/ieee1905:ro" \
        -v "$tree/map-agent:/src/map-agent:ro" \
        -v "$SRC/libdpp:/src/libdpp:ro" -v "$LAB:/src/lab:ro" \
        "$BUILDER" bash -ec "
        # the suite adds the netdevs of the radios with ip (D-18)
        command -v ip >/dev/null || {
            apt-get update -qq && apt-get install -y -qq iproute2 >/dev/null
        }
        rm -rf /tmp/d /tmp/i /tmp/a
        cp -r /src/libdpp /tmp/d
        cp -r /src/ieee1905 /tmp/i && cp -r /src/map-agent /tmp/a
        # the Makefiles add -Werror after CFLAGS: a warning of the
        # sanitizer build must not stop it
        grep -rl -- -Werror --include=Makefile /tmp/d/lib /tmp/i/src /tmp/a/src |
            xargs -r sed -i 's/-Werror//'
        cd /tmp/d/lib
        CFLAGS='$cflags' LDFLAGS='$ldflags' make -j2
        cp -a libdpp*.so* /usr/lib
        cp dpputils.h dpp_api.h dpp_sm.h json_helper.h timer.h utf8.h /usr/include
        cd /tmp/i/src
        # one job: with two, the tests of the map extension can link
        # against a libmaputil.so that is still being written
        CFLAGS='$cflags $I1905_DEFS $CI' LDFLAGS='$ldflags' make
        CFLAGS='$cflags $I1905_DEFS $CI' LDFLAGS='$ldflags' make install
        cd /tmp/a/src
        CFLAGS='$cflags $MAPA_DEFS $CI' LDFLAGS='$ldflags' make -j2 mapagent
        install -m 755 mapagent /usr/sbin/mapagent
        mkdir -p /etc/config /var/run/ubus /etc/multiap \
            /etc/map-agent-ts/wifi /usr/lib/map-agent-ts
        install -m 644 /src/lab/ieee1905 /src/lab/mapagent /src/lab/wireless \
            /etc/config/
        install -m 644 /src/lab/wifi/*.json /etc/map-agent-ts/wifi/
        gcc -O1 -o /usr/lib/map-agent-ts/fakewifi /src/lab/fakewifi.c \
            -lubus -lubox -lblobmsg_json -ljson-c
        echo '$SUPP' > /etc/map-agent-ts/asan.supp
        chmod 644 /etc/map-agent-ts/asan.supp
        rm -rf /tmp/d /tmp/i /tmp/a"
    docker commit -c 'CMD ["sleep", "infinity"]' "$name" "$IMAGE:$tag" \
        >/dev/null
    docker rm "$name" >/dev/null
    echo "built $IMAGE:$tag"
}

# MAPA_TS_ONLY=vuln or fixed rebuilds the images of one build only
if [ "${MAPA_TS_ONLY:-vuln}" = vuln ]; then
    build_image "$SRC/up" plain vuln-plain
    build_image "$SRC/up" asan  vuln-asan
fi
if [ "${MAPA_TS_ONLY:-fixed}" = fixed ]; then
    build_image "$SRC/fixed" plain fixed-plain
    build_image "$SRC/fixed" asan  fixed-asan
fi
docker images "$IMAGE"
