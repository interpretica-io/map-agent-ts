/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief map-agent-ts suite prologue
 *
 * Check the agent topology: the IUT role (runs Docker, the DUT) and the
 * ATT role (sends 1905 frames from the host side of the DUT's bridge)
 * resolve to running agents, both as root. Check that Docker answers on
 * the IUT agent and make the DUT network (decision D-5). Log the topology.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "prologue"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "mapa_ts.h"

int
main(int argc, char **argv)
{
    mapa_ts_ctx         ctx = { .factory = NULL };
    tapi_container_opt opt = tapi_container_default_opt;
    tarpc_uid_t        iut_uid;
    tarpc_uid_t        att_uid;

    TEST_START;
    TEST_STEP("Resolve the agents by role");
    CHECK_RC(mapa_ts_ctx_init(&ctx, "vuln", "plain"));

    TEST_STEP("Check who each agent runs as");
    iut_uid = rpc_geteuid(ctx.iut);
    att_uid = rpc_geteuid(ctx.att);
    TEST_ARTIFACT("topology: IUT -> %s (euid %u, runs Docker and the DUT "
                  "container); ATT -> %s (euid %u, sends 1905 frames on %s); "
                  "both local; image %s",
                  ctx.iut_ta, (unsigned)iut_uid, ctx.att_ta,
                  (unsigned)att_uid, ctx.link, ctx.image);
    if (iut_uid != 0)
        TEST_FAIL("the IUT agent must run as root to drive Docker");
    if (att_uid != 0)
        TEST_FAIL("the ATT agent must run as root to open a packet socket");

    TEST_STEP("Check that Docker answers on the IUT agent");
    if (!tapi_container_available(ctx.factory, &opt, 30000))
        TEST_FAIL("Docker does not answer on %s: no test can start the DUT",
                  ctx.iut_ta);

    TEST_STEP("Make the DUT network " MAPA_TS_NET);
    CHECK_RC(mapa_ts_net_ensure(&ctx));
    TEST_SUCCESS;

cleanup:
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
