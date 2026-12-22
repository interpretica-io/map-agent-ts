/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Restricted STAs that the agent reads back at start
 *
 * The agent saves the STAs that Client Association Control Requests block
 * to /etc/multiap/assoc_ctrl.json and reads them back at start into an
 * array of 32 entries, with no bound (F-8). The test says hello, sends
 * @p n_req requests that each block 32 new STAs, then restarts the agent
 * as a reboot does:
 * - 1: 32 entries fill the array (control);
 * - 2: 64 entries, 32 past the array.
 *
 * The restarted agent must not write past the array, come up and answer a
 * ubus status call. Target reached (D-10): the agent handled each request
 * before the restart.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "assoc/assoc_file"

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
    unsigned int    n_req;
    unsigned int    i;
    te_errno        rs;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n_req);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Send %u requests that block %u STAs each", n_req,
              MAPA_TS_ASSOC_MAX);
    reached = true;
    for (i = 0; i < n_req; i++)
    {
        mapa_ts_assoc_ctrl(&fr, ctx.al_mac, peer, i, ctx.mid++);
        reached = mapa_ts_request(&ctx, &fr,
                                  "handle_sta_assoc_control_request") &&
                  reached;
        mapa_ts_frames_free(&fr);
        te_motivated_msleep(1000, "let the agent save the STAs");
    }

    TEST_STEP("Restart the agent");
    rs = mapa_ts_agent_restart(&ctx);
    RING("restart of the agent: %r", rs);

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
