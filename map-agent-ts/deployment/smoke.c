/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the agent finds a controller, the typical use
 *
 * An agent that starts searches for a controller with AP-Autoconfiguration
 * Searches. The test answers as a controller of profile 3 (D-17): the
 * agent must take it, send its M1 for the radio of the Wi-Fi state, read
 * that state from the stand-in of wifimngr, and still answer a ubus
 * status call. The M1 must hold what a registrar needs for the M2.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/smoke"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapa_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    mapa_ts_ctx     ctx = { .factory = NULL };
    te_dbuf         m1 = TE_DBUF_INIT(0);
    te_dbuf         m2 = TE_DBUF_INIT(0);
    mapa_ts_seen    calls;
    uint8_t         peer[6];
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("The agent reads the Wi-Fi state from the stand-in");
    mapa_ts_seen_read(&ctx.w, MAPA_TS_L_WIFI_CALL, 2000, &calls);
    RING("calls to the Wi-Fi stand-in: %u, first '%s'", calls.n, calls.first);
    if (calls.n == 0)
        TEST_VERDICT("the agent did not call the Wi-Fi stand-in");

    TEST_STEP("A controller answers the Search of the agent");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));
    if (mapa_ts_become_cntlr(&ctx, peer, &m1) != 0)
        TEST_VERDICT("the agent did not take a controller or sent no M1");

    TEST_STEP("A registrar can answer the M1");
    if (mapa_ts_wsc_m2(m1.ptr, m1.len, 0x10, 1, &m2) != 0)
        TEST_VERDICT("the M1 of the agent lacks what a registrar needs");

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&m1);
    te_dbuf_free(&m2);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
