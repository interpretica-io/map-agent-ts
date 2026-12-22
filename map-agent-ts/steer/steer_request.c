/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Client Steering Requests with a STA count the agent does not expect
 *
 * The Client Steering Request handler of the agent (F-1 to F-4) keeps an
 * error response per STA in an array of MAX_STA entries, adds STAs of an
 * opportunity request to a list of fixed size, and for an unknown source
 * BSS reads the STA list of a request that has none. The test says hello
 * and sends one request of @p shape with @p n_sta STAs:
 * - unknown_bss, 0: a source BSS the agent does not have and no STA;
 * - mandate, 32 or 200: the BSS of the agent and STAs it does not have;
 * - opportunity, 32 or 200: the BSS and its two associated STAs in turn.
 *
 * 32 STAs fit every array (control). The agent must not write past an
 * array or read a STA list that is not there, stay up and answer a ubus
 * status call. Target reached (D-10): handle_sta_steer_request() started.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "steer/steer_request"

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
    const char     *shape;
    unsigned int    n_sta;
    mapa_ts_steer   st = MAPA_TS_STEER_UNKNOWN_BSS;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(shape);
    TEST_GET_UINT_PARAM(n_sta);

    if (strcmp(shape, "unknown_bss") == 0)
        st = MAPA_TS_STEER_UNKNOWN_BSS;
    else if (strcmp(shape, "mandate") == 0)
        st = MAPA_TS_STEER_MANDATE;
    else if (strcmp(shape, "opportunity") == 0)
        st = MAPA_TS_STEER_OPPORTUNITY;
    else
        TEST_FAIL("unknown shape '%s'", shape);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Send a Client Steering Request (%s) with %u STAs", shape,
              n_sta);
    mapa_ts_steer_req(&fr, ctx.al_mac, peer, st, n_sta, ctx.mid++);
    reached = mapa_ts_request(&ctx, &fr, "handle_sta_steer_request");

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
