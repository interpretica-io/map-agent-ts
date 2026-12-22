/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief An M2 whose Encrypted Settings end in a padding byte past the plaintext
 *
 * wsc_process_m2() of ieee1905, which the agent runs for the M2 of its
 * controller, takes the last byte of the decrypted Encrypted Settings as
 * the padding length and subtracts it from the plaintext length with no
 * check (F-10). The test says hello, becomes the controller of the agent
 * (D-17), takes the M1 of the agent and answers with an M2 whose Encrypted
 * Settings decrypt to one block that ends in @p pad:
 * - 16: a padding of the whole block, which the agent refuses as "Invalid
 *   AP settings" (control);
 * - 255: a padding past the block.
 *
 * The agent must not read outside the plaintext, stay up and answer a ubus
 * status call. Target reached (D-10): handle_ap_autoconfig_wsc() found the
 * radio of the M2.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "wsc/m2_padding"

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
    unsigned int    pad;
    te_dbuf         m1 = TE_DBUF_INIT(0);
    te_dbuf         m2 = TE_DBUF_INIT(0);
    mapa_ts_seen    bad;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(pad);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A neighbour says hello");
    mapa_ts_new_peer(&ctx, peer);
    CHECK_RC(mapa_ts_hello(&ctx, peer));

    TEST_STEP("Become the controller of the agent and take its M1");
    if (mapa_ts_become_cntlr(&ctx, peer, &m1) != 0)
        TEST_VERDICT("the agent did not take the attacker as its controller "
                     "or sent no M1");

    TEST_STEP("Answer with an M2 whose padding byte is %u", pad);
    CHECK_RC(mapa_ts_wsc_m2(m1.ptr, m1.len, (uint8_t)pad, 1, &m2));
    mapa_ts_m2(&fr, ctx.al_mac, peer, &m2, ctx.mid++);
    CHECK_RC(mapa_ts_send(&ctx, &fr, 0));
    reached = mapa_ts_wait_line(&ctx.a, MAPA_TS_L_M2, 5000);
    mapa_ts_seen_read(&ctx.a, MAPA_TS_L_M2_BAD, 2000, &bad);
    RING("Invalid AP settings: %u lines", bad.n);

    TEST_STEP("Check the DUT");
    if (mapa_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&m1);
    te_dbuf_free(&m2);
    mapa_ts_frames_free(&fr);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
