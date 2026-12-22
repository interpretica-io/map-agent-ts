/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A Beacon Metrics Query with more element IDs than the agent keeps
 *
 * agent_add_sta_bcn_req() copies the element IDs of a Beacon Metrics
 * Query into a queue entry of 128 bytes with the count that the query
 * gives (F-7). The test says hello and sends a query for an associated STA
 * with @p n_elem element IDs:
 * - 128: the entry holds every ID (control);
 * - 255: 127 bytes past the entry.
 *
 * The agent must not write past the entry, stay up and answer a ubus
 * status call. Target reached (D-10): handle_beacon_metrics_query()
 * started.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "request/beacon_elements"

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
    unsigned int    n_elem;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n_elem);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Send a Beacon Metrics Query with %u element IDs", n_elem);
    mapa_ts_bcn_query(&fr, ctx.al_mac, peer, n_elem, ctx.mid++);
    reached = mapa_ts_request(&ctx, &fr, "handle_beacon_metrics_query");

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
