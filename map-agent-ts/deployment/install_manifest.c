/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: what the image of a build holds
 *
 * harness/build-lab.sh installs ieee1905 with its own make install and the
 * mapagent binary into one image per build, plus the UCI files of the lab
 * and the stand-in of wifimngr with its Wi-Fi state (decisions D-11,
 * D-18). The test runs the image of
 * the build, copies every manifest entry out with tsf-container and checks
 * it with tapi_fs on the IUT agent: present, a regular file, executable
 * where it must be, not writable by group or others. A known-bad control
 * entry that the image must not have is copied the same way and must be
 * reported missing, or the check itself is broken.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/install_manifest"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "tapi_fs.h"
#include "mapa_ts.h"

#define CMD_TIMEOUT_MS  30000

typedef struct manifest_entry {
    const char *path;
    bool        exec;
} manifest_entry;

static const manifest_entry manifest[] = {
    { "/usr/sbin/ubusd", true },
    { "/usr/sbin/ieee1905d", true },
    { "/usr/sbin/mapagent", true },
    { "/usr/lib/map-agent-ts/fakewifi", true },
    { "/usr/lib/libieee1905.so", false },
    { "/usr/lib/libdpp.so", false },
    { "/usr/lib/ieee1905/map.so", false },
    { "/usr/lib/ieee1905/topology.so", false },
    { "/etc/config/ieee1905", false },
    { "/etc/config/mapagent", false },
    { "/etc/config/wireless", false },
    { "/etc/map-agent-ts/wifi/wifi.radio.test5.status.json", false },
    { "/etc/map-agent-ts/wifi/wifi.ap.test5.status.json", false },
    { "/etc/map-agent-ts/wifi/wifi.ap.test5.stations.json", false },
    { "/etc/map-agent-ts/wifi/wifi.ap.test5.assoclist.json", false },
};

/* Known-bad control: no image has it. */
static const char *control = "/usr/sbin/map-agent-ts-not-installed";

static void
check_entry(mapa_ts_ctx *ctx, const char *path, bool exec,
            tapi_kernel_issues *issues)
{
    tapi_fs_entry e;
    const char   *base = strrchr(path, '/') + 1;
    char          copy[512];
    te_errno      rc;

    memset(&e, 0, sizeof(e));
    te_snprintf(copy, sizeof(copy), "/tmp/map-agent-ts.%s-%s.%s",
                ctx->build, ctx->san, base);
    rc = tapi_container_copy_out(ctx->dut, path, copy, CMD_TIMEOUT_MS);
    if (rc != 0)
    {
        tapi_kernel_issues_add(issues, "deploy.missing", path,
                               "%s is not in %s", path, ctx->image);
        return;
    }
    rc = tapi_fs_stat(ctx->factory, copy, &e);
    if (rc != 0)
        TEST_FAIL("cannot stat the copy %s on the IUT agent: %r", copy, rc);
    RING("%s mode %o uid %u size %llu", path, e.mode, e.uid,
         (unsigned long long)e.size);
    if (TAPI_FS_TYPE(e.mode) != TAPI_FS_TYPE_REG)
        tapi_kernel_issues_add(issues, "deploy.type", path, "mode %o",
                               e.mode);
    if (exec && (e.mode & 0111) == 0)
        tapi_kernel_issues_add(issues, "deploy.not-executable", path,
                               "mode %o", e.mode);
    if ((e.mode & 0022) != 0)
        tapi_kernel_issues_add(issues, "deploy.writable", path, "mode %o",
                               e.mode);
    tapi_fs_entry_free(&e);
}

int
main(int argc, char **argv)
{
    const char         *build;
    const char         *san;
    mapa_ts_ctx         ctx = { .factory = NULL };
    tapi_kernel_issues  issues;
    tapi_kernel_issues  ctl;
    te_string           verdict = TE_STRING_INIT;
    size_t              i;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    tapi_kernel_issues_init(&issues);
    tapi_kernel_issues_init(&ctl);

    CHECK_RC(mapa_ts_ctx_init(&ctx, build, san));
    if (mapa_ts_dut_run(&ctx) != 0)
        TEST_VERDICT("the image of the build does not run");

    TEST_STEP("Known-bad control: an entry that no image has");
    check_entry(&ctx, control, true, &ctl);
    if (tapi_kernel_issues_count(&ctl) != 1)
        TEST_FAIL("the control entry %s was not reported missing: the "
                  "check is broken", control);

    TEST_STEP("Check the manifest in %s", ctx.image);
    for (i = 0; i < TE_ARRAY_LEN(manifest); i++)
        check_entry(&ctx, manifest[i].path, manifest[i].exec, &issues);

    tapi_kernel_issues_log(&issues);
    if (tapi_kernel_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);
    TEST_SUCCESS;

cleanup:
    te_string_free(&verdict);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    mapa_ts_ctx_fini(&ctx);
    TEST_END;
}
