/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A Topology Response with an SSID longer than 32 bytes
 *
 * handle_topology_response() copies the SSID of each BSS of an AP
 * Operational BSS TLV into a buffer of 33 bytes with the length that the TLV
 * gives (F-6). The test says hello and sends a Topology Response whose one
 * BSS has an SSID of @p ssid_len bytes:
 * - 32: the longest SSID of IEEE 802.11 (control);
 * - 255: 222 bytes past the buffer.
 *
 * The agent must not write past the buffer, stay up and answer a ubus
 * status call. Target reached (D-10): the handler started.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "request/topology_ssid"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapa_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    mapa_ts_ctx     ctx = { .factory = NULL };
    mapa_ts_frames  fr = MAPA_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];
    unsigned int    ssid_len;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(ssid_len);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Send a Topology Response with an SSID of %u bytes", ssid_len);
    mapa_ts_topo_resp(&fr, ctx.al_mac, peer, ssid_len, ctx.mid++);
    reached = mapa_ts_request(&ctx, &fr, "handle_topology_response");

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
