/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief More Service Prioritization rules than the agent reports it supports
 *
 * The agent reports in its Profile-2 AP Capability TLV that it supports
 * 255 prioritization rules, and qos_add_dscp_rule() adds every rule of a
 * Service Prioritization Request with a new id to a list with no limit
 * (F-18): a neighbour grows the memory of the agent at will. The test says
 * hello and sends @p n requests, each with a new rule:
 * - 255: as many rules as the agent reports (control);
 * - 300: 45 rules more.
 *
 * The agent must add no more than 255 rules, stay up and answer a ubus
 * status call. Target reached (D-10): the handler started. The count of
 * added rules goes to a chart.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "qos/rule_limit"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapa_ts.h"

#define QOS_REPORTED_MAX    255
#define SPR_GAP_US          2000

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
    unsigned int    n;
    unsigned int    i;
    mapa_ts_seen    added;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Send %u Service Prioritization Requests", n);
    for (i = 0; i < n; i++)
        mapa_ts_spr(&fr, ctx.al_mac, peer, 0x1000 + i, ctx.mid++);
    CHECK_RC(mapa_ts_send(&ctx, &fr, SPR_GAP_US));
    reached = mapa_ts_wait_text(&ctx.a, MAPA_TS_L_ENTER,
                                "handle_service_prioritization_request",
                                5000);
    te_motivated_msleep(3000, "let the agent handle every request");
    mapa_ts_seen_read(&ctx.a, MAPA_TS_L_QOS_ADD, 2000, &added);
    RING("rules added: %u of %u", added.n, n);
    mapa_ts_chart("mapa-qos", "rules_added", "QoS rules the agent added",
                  added.n);
    if (added.n > QOS_REPORTED_MAX)
    {
        TEST_ARTIFACT("the agent added %u rules, it reports %u", added.n,
                      QOS_REPORTED_MAX);
        TEST_VERDICT("the agent adds more QoS rules than it reports it "
                     "supports");
    }

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
