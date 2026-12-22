/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A proxied GAS frame one byte past a whole number of fragments
 *
 * The agent splits a proxied DPP GAS frame for an enrollee into comeback
 * fragments. dpp_send_gas_comeback_responses() takes the last fragment as len % FRAG_SIZE, so a
 * frame whose payload is a whole number of fragments gives a last fragment
 * of 0 bytes, and the loop never ends (F-9). The test says hello, makes the
 * stand-in of wifimngr report a DPP Presence Announcement of an enrollee
 * (D-16), then sends a Proxied Encap DPP with a GAS Initial Response of
 * @p frame_len bytes for it:
 * - 1018: a payload that is not a whole number of fragments (control);
 * - 1019: a payload of two whole fragments.
 *
 * The agent must answer a ubus status call after the frame. Target reached
 * (D-10): handle_proxied_encap_dpp() started. The CPU time of the agent
 * over the check goes to a chart.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "dpp/gas_comeback"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapa_ts.h"

int
main(int argc, char **argv)
{
    static const uint8_t enrollee[6] = MAPA_TS_ENROLLEE;
    const char     *build;
    const char     *san;
    mapa_ts_ctx     ctx = { .factory = NULL };
    mapa_ts_frames  fr = MAPA_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];
    unsigned int    frame_len;
    unsigned long   t0 = 0;
    unsigned long   t1 = 0;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(frame_len);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("An enrollee announces itself to the agent");
    CHECK_RC(mapa_ts_plant_chirp(&ctx));
    te_motivated_msleep(1000, "let the agent add the enrollee");

    TEST_STEP("Send a GAS Initial Response of %u bytes for it", frame_len);
    mapa_ts_dpp_gas(&fr, ctx.al_mac, peer, enrollee, frame_len, ctx.mid++);
    reached = mapa_ts_request(&ctx, &fr, "handle_proxied_encap_dpp");
    (void)mapa_ts_cpu_ticks(&ctx, "mapagent", &t0);
    te_motivated_msleep(5000, "measure the CPU time of the agent");
    (void)mapa_ts_cpu_ticks(&ctx, "mapagent", &t1);
    RING("CPU time of the agent over 5 s: %lu ticks", t1 - t0);
    mapa_ts_chart("mapa-dpp", "cpu_ticks", "CPU ticks of mapagent in 5 s",
                  (double)(t1 - t0));

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
