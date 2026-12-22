/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A Client Association Event of a neighbour for an associated STA
 *
 * handle_topology_notification() takes a Client Association Event of any
 * neighbour as true: when the STA of the event is associated with a BSS of
 * the agent, the agent disconnects it (F-19). A neighbour that is not the
 * controller disconnects any STA of the agent this way. The test says
 * hello and sends a Topology Notification whose event says that @p sta
 * joined a BSS of the neighbour:
 * - unknown: a STA the agent does not have (control);
 * - assoc: STA1, associated with the BSS of the agent.
 *
 * The agent must not disconnect the STA on the word of a neighbour, stay up
 * and answer a ubus status call. Target reached (D-10): the handler
 * started. The stand-in of wifimngr logs each disconnect call.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "topology/client_event"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapa_ts.h"

int
main(int argc, char **argv)
{
    static const uint8_t sta1[6] = MAPA_TS_STA1;
    static const uint8_t other[6] = { 0x02, 0x12, 0x34, 0x56, 0x78, 0x9a };
    const char     *build;
    const char     *san;
    mapa_ts_ctx     ctx = { .factory = NULL };
    mapa_ts_frames  fr = MAPA_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];
    const char     *sta;
    bool            dis;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(sta);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Send a Client Association Event for the %s STA", sta);
    mapa_ts_topo_notif(&fr, ctx.al_mac, peer,
                       strcmp(sta, "assoc") == 0 ? sta1 : other, ctx.mid++);
    reached = mapa_ts_request(&ctx, &fr, "handle_topology_notification");
    dis = mapa_ts_wait_text(&ctx.w, MAPA_TS_L_WIFI_CALL, "disconnect", 5000);
    if (dis)
        TEST_ARTIFACT("the agent called disconnect of the Wi-Fi stand-in");

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (dis)
        TEST_VERDICT("the agent disconnects a STA on a Client Association "
                     "Event of a neighbour");
    TEST_SUCCESS;

cleanup:
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
