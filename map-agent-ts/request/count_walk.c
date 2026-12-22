/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Requests whose TLV declares more entries than it holds
 *
 * ieee1905 has no CMDU validator for seven requests that the agent
 * handles, and their TLV checkers count less than the TLV holds or are
 * stubs (F-11 to F-17). The handlers walk each TLV with the counts it
 * declares. The test says hello (and becomes the controller of the agent
 * for the MLD requests, which the agent takes only from its controller,
 * D-17), then sends the request @p walk whose TLV declares @p count entries
 * and holds none:
 * - 0, or 1 for ap_mld: the count matches the TLV (control);
 * - 255: the count claims entries past the TLV.
 *
 * The agent must not read past the TLV, stay up and answer a ubus status
 * call. Target reached (D-10): the handler of the request started.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "request/count_walk"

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
    const char     *walk;
    unsigned int    count;
    int             wk = -1;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(walk);
    TEST_GET_UINT_PARAM(count);

    wk = mapa_ts_walk_parse(walk);
    if (wk < 0)
        TEST_FAIL("unknown walk '%s'", walk);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    if (mapa_ts_walk_cntlr(wk))
    {
        TEST_STEP("Become the controller of the agent");
        if (mapa_ts_become_cntlr(&ctx, peer, NULL) != 0)
            TEST_VERDICT("the agent did not take the attacker as its "
                         "controller");
        te_motivated_msleep(2000, "let the agent finish the autoconfig");
    }

    TEST_STEP("Send %s with a count of %u", walk, count);
    mapa_ts_walk_req(&fr, ctx.al_mac, peer, wk, count, ctx.mid++);
    reached = mapa_ts_request(&ctx, &fr, mapa_ts_walk_handler(wk));

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
