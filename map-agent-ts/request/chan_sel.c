/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A Channel Selection Request with more TLVs than the agent answers
 *
 * handle_channel_sel_request() keeps one response per Channel Preference
 * TLV in an array of MAX_RADIO (20) entries (F-5). The test says hello and
 * sends a Channel Selection Request with @p n_tlv Channel Preference TLVs,
 * each for a radio the agent does not have:
 * - 20: the array holds every response (control);
 * - 21: one response past the array.
 *
 * The agent must not write past the array, stay up and answer a ubus
 * status call. Target reached (D-10): the handler started.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "request/chan_sel"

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
    unsigned int    n_tlv;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n_tlv);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Send a Channel Selection Request with %u TLVs", n_tlv);
    mapa_ts_chan_sel(&fr, ctx.al_mac, peer, n_tlv, ctx.mid++);
    reached = mapa_ts_request(&ctx, &fr, "handle_channel_sel_request");

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
