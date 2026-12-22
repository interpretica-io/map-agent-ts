/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief map-agent-ts suite epilogue
 *
 * Remove the DUT network made by the prologue (decision D-5). Each test
 * removes its own DUT container.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "mapa_ts.h"

int
main(int argc, char **argv)
{
    mapa_ts_ctx ctx = { .factory = NULL };

    TEST_START;
    TEST_STEP("Remove the DUT network " MAPA_TS_NET);
    CHECK_RC(mapa_ts_ctx_init(&ctx, "vuln", "plain"));
    CHECK_RC(mapa_ts_net_remove(&ctx));
    TEST_SUCCESS;

cleanup:
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
