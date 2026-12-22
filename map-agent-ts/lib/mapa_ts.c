/** @file
 * @brief map-agent-ts: context, the DUT container and its processes
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "MAPA TS"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "te_defs.h"
#include "te_str.h"
#include "te_string.h"
#include "te_sleep.h"
#include "te_mi_log.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_test_log.h"
#include "tapi_job_factory_rpc.h"
#include "mapa_ts.h"

/* Nothing is pulled: the images are built in the lab
 * (harness/build-lab.sh). */
#define RUN_TIMEOUT_MS      60000
#define CMD_TIMEOUT_MS      30000
/* ubusd opens its socket at once; ieee1905d reads its config and opens
 * the interface in a few seconds; ASan builds are slower. */
#define UBUSD_UP_MS         1000
#define WIFI_UP_MS          5000
#define DAEMON_UP_MS        20000
#define AGENT_UP_MS         30000
#define LEARN_MS            1000
#define POLL_MS             200
/* The agent searches for a controller every few seconds (D-17). */
#define SEARCH_MS           30000
#define M1_MS               40000
#define CNTLR_MS            10000
/* Answers to the mids that follow the one seen: the agent searches again
 * at once, each search with a new mid (D-17). */
#define AC_RESP_N           300
/* ubus CLI: the answer of a call, and its exit status on a timeout
 * (UBUS_STATUS_TIMEOUT). */
#define UBUS_WAIT_S         "5"
#define UBUS_EXIT_TIMEOUT   7

/*
 * Sanitizer settings of the DUT processes (decision D-8): a report ends
 * the process, no leak report at exit (the container is removed under
 * it), UBSan reports go on with a stack. The suppression file of the
 * image holds one entry for a read of libeasy when the agent makes its
 * DPP key at start (decision D-15).
 */
static const char *san_env[] = {
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:handle_segv=1:"
    "print_cmdline=1:suppressions=/etc/map-agent-ts/asan.supp",
    "UBSAN_OPTIONS=print_stacktrace=1",
};

/* Lines that any DUT process may print on a fault. */
#define RE_SAN      "ERROR: AddressSanitizer: ([A-Za-z-]+)"
#define RE_ACCESS   "(READ|WRITE) of size [0-9]+"
#define RE_FRAME    "#[0-9]+ 0x[0-9a-f]+ in ([A-Za-z_][A-Za-z_0-9]*)"
#define RE_FORTIFY  "(stack smashing detected|buffer overflow detected|" \
                    "free\\(\\): [a-z ]+|double free[a-z ()]*|"           \
                    "malloc\\(\\): [a-z ]+|corrupted [a-z ]+)"

/* The lines of mapagent -vvvvvv (decision D-10). The handlers log
 * "<name>: --->" or "<name>:--->" when they start. */
static const char *agent_re[MAPA_TS_L_NUM] = {
    [MAPA_TS_L_READY] = "Published 'map\\.agent' object",
    [MAPA_TS_L_SAN] = RE_SAN,
    [MAPA_TS_L_ACCESS] = RE_ACCESS,
    [MAPA_TS_L_FRAME] = RE_FRAME,
    [MAPA_TS_L_FORTIFY] = RE_FORTIFY,
    [MAPA_TS_L_ENTER] = "(handle_[a-z0-9_]+): ?--->",
    [MAPA_TS_L_INVALID] = "(handle_[a-z0-9_]+): map_cmdu_validate_parse "
                          "failed",
    [MAPA_TS_L_CNTLR] = "(new controller found)",
    [MAPA_TS_L_M2] = "(handle_ap_autoconfig_wsc): found radio",
    [MAPA_TS_L_M2_BAD] = "(Invalid AP settings)",
    /* the warnings that the fix branches add */
    [MAPA_TS_L_LIMIT] = "(too many Channel Preference TLVs|"
                        "more than [0-9]+ STAs in file|too many rules)",
    [MAPA_TS_L_QOS_ADD] = "(DSCP rule added)",
};

static const char *daemon_re[MAPA_TS_L_NUM] = {
    [MAPA_TS_L_READY] = "1905 ALID: ([0-9a-f:]{17})",
    [MAPA_TS_L_SAN] = RE_SAN,
    [MAPA_TS_L_ACCESS] = RE_ACCESS,
    [MAPA_TS_L_FRAME] = RE_FRAME,
    [MAPA_TS_L_FORTIFY] = RE_FORTIFY,
    [MAPA_TS_L_SUBSCRIBED] = "'(mapagent)' subscribed",
};

/* harness/lab/fakewifi.c prints one line per object and per call */
static const char *wifi_re[MAPA_TS_L_NUM] = {
    [MAPA_TS_L_READY] = "fakewifi: ready",
    [MAPA_TS_L_SAN] = RE_SAN,
    [MAPA_TS_L_WIFI_CALL] = "call: ([a-z0-9._]+ [a-z_]+)",
};

static const char *ubusd_re[MAPA_TS_L_NUM] = {
    [MAPA_TS_L_SAN] = RE_SAN,
};

static te_errno
role_agent(const char *role, char *ta, size_t size)
{
    char        var[64];
    char        list[1024] = "";
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    TE_SPRINTF(var, "TE_MAPA_TA_%s", role);
    name = getenv(var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: %s is not set (conf/env.*)", role, var);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_strlcpy(ta, name, size);
            return 0;
        }
    }
    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

static const char *
env_or(const char *var, const char *dflt)
{
    const char *v = getenv(var);

    return v != NULL && *v != '\0' ? v : dflt;
}

static bool
one_of(const char *v, const char *a, const char *b)
{
    return strcmp(v, a) == 0 || strcmp(v, b) == 0;
}

te_errno
mapa_ts_ctx_init(mapa_ts_ctx *ctx, const char *build, const char *san)
{
    static const uint8_t al[6] = MAPA_TS_AL_MAC;
    te_errno             rc;

    memset(ctx, 0, sizeof(*ctx));
    if (!one_of(build, "vuln", "fixed") || !one_of(san, "asan", "plain"))
    {
        ERROR("unknown build: '%s' '%s'", build, san);
        return TE_RC(TE_TAPI, TE_EINVAL);
    }
    te_strlcpy(ctx->build, build, sizeof(ctx->build));
    te_strlcpy(ctx->san, san, sizeof(ctx->san));
    /* one image per build: ieee1905d loads its extensions from a fixed
     * path in /usr/lib (decision D-11) */
    te_snprintf(ctx->image, sizeof(ctx->image), "%s:%s-%s",
                env_or("MAPA_TS_IMAGE", "aob-mapa-ts"), build, san);
    te_strlcpy(ctx->link, env_or("MAPA_TS_LINK", MAPA_TS_BRIDGE),
               sizeof(ctx->link));
    memcpy(ctx->al_mac, al, sizeof(al));
    ctx->next_peer = 0x01;
    ctx->mid = 0x1000;

    rc = role_agent("IUT", ctx->iut_ta, sizeof(ctx->iut_ta));
    if (rc == 0)
        rc = role_agent("ATT", ctx->att_ta, sizeof(ctx->att_ta));
    if (rc != 0)
        return rc;

    rc = rcf_rpc_server_get(ctx->iut_ta, "pco_iut", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->iut);
    if (rc == 0)
        rc = rcf_rpc_server_get(ctx->att_ta, "pco_att", NULL,
                                RCF_RPC_SERVER_GET_REUSE, &ctx->att);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->iut, &ctx->factory);
    if (rc != 0)
    {
        ERROR("cannot set up the agents: %r", rc);
        return rc;
    }
    RING("map-agent-ts: build=%s san=%s image=%s iut=%s att=%s link=%s",
         build, san, ctx->image, ctx->iut_ta, ctx->att_ta, ctx->link);
    return 0;
}

static void
proc_stop(mapa_ts_proc *proc)
{
    if (proc->job.job == NULL)
        return;
    (void)tapi_container_job_destroy(&proc->job, 1000);
    memset(proc, 0, sizeof(*proc));
}

void
mapa_ts_ctx_fini(mapa_ts_ctx *ctx)
{
    proc_stop(&ctx->a);
    proc_stop(&ctx->d);
    proc_stop(&ctx->w);
    proc_stop(&ctx->u);
    if (ctx->dut != NULL)
    {
        (void)tapi_container_remove(ctx->dut, CMD_TIMEOUT_MS);
        ctx->dut = NULL;
    }
    if (ctx->factory != NULL)
    {
        tapi_job_factory_destroy(ctx->factory);
        ctx->factory = NULL;
    }
}

te_errno
mapa_ts_rss_kb(mapa_ts_ctx *ctx, const char *name, unsigned int *kb)
{
    mapa_ts_proc_owner *procs = NULL;
    size_t              n = 0;
    size_t              i;
    unsigned int        found = 0;
    bool                no_proc = false;
    te_errno            rc;

    *kb = 0;
    rc = rpc_mapa_proc_owners(ctx->iut, &no_proc, &procs, &n);
    if (rc == 0 && no_proc)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    for (i = 0; rc == 0 && i < n; i++)
    {
        if (strcmp(procs[i].name, name) != 0)
            continue;
        found++;
        *kb = procs[i].rss_kb;
    }
    free(procs);
    if (rc == 0 && found == 0)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    if (rc == 0 && found > 1)
        rc = TE_RC(TE_TAPI, TE_EEXIST);
    return rc;
}

te_errno
mapa_ts_cpu_ticks(mapa_ts_ctx *ctx, const char *name, unsigned long *ticks)
{
    mapa_ts_proc_owner *procs = NULL;
    size_t              n = 0;
    size_t              i;
    unsigned int        found = 0;
    bool                no_proc = false;
    te_errno            rc;

    *ticks = 0;
    rc = rpc_mapa_proc_owners(ctx->iut, &no_proc, &procs, &n);
    if (rc == 0 && no_proc)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    for (i = 0; rc == 0 && i < n; i++)
    {
        if (strcmp(procs[i].name, name) != 0)
            continue;
        found++;
        *ticks = procs[i].cpu_ticks;
    }
    free(procs);
    if (rc == 0 && found == 0)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    if (rc == 0 && found > 1)
        rc = TE_RC(TE_TAPI, TE_EEXIST);
    return rc;
}

/*
 * Run one program in the DUT container with an argv array and give its
 * exit status. Only for what has no API (decisions D-16, D-18, D-19):
 * the ubus CLI, ip link of the dummy Wi-Fi interfaces and pkill of the
 * agent. Nothing it prints is parsed.
 */
static te_errno
dut_exec(mapa_ts_ctx *ctx, const char **argv, size_t argc, int *code)
{
    tapi_container_job job = TAPI_CONTAINER_JOB_INIT;
    te_string          out = TE_STRING_INIT;
    te_errno           rc;

    *code = -1;
    rc = tapi_container_job_exec(ctx->dut, argv, argc, &job);
    if (rc == 0)
        rc = tapi_container_job_run(&job, CMD_TIMEOUT_MS, &out, NULL, code);
    (void)tapi_container_job_destroy(&job, 1000);
    RING("DUT: %s ... exit %d%s%s", argv[0], *code,
         out.len > 0 ? ": " : "", te_string_value(&out));
    te_string_free(&out);
    return rc;
}

te_errno
mapa_ts_ubus(mapa_ts_ctx *ctx, bool send, const char *obj,
             const char *method, const char *msg)
{
    /* the ubus CLI is the management interface of the agent (D-16) */
    const char *argv[7];
    size_t      argc = 0;
    int         code = -1;
    te_errno    rc;

    argv[argc++] = "ubus";
    if (send)
    {
        argv[argc++] = "send";
        argv[argc++] = obj;
        argv[argc++] = msg;
    }
    else
    {
        argv[argc++] = "-t";
        argv[argc++] = UBUS_WAIT_S;
        argv[argc++] = "call";
        argv[argc++] = obj;
        argv[argc++] = method;
        if (msg != NULL)
            argv[argc++] = msg;
    }
    rc = dut_exec(ctx, argv, argc, &code);
    if (rc == 0 && code == UBUS_EXIT_TIMEOUT)
        rc = TE_RC(TE_TAPI, TE_ETIMEDOUT);
    else if (rc == 0 && code != 0)
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    return rc;
}

te_errno
mapa_ts_plant_chirp(mapa_ts_ctx *ctx)
{
    /* the event that wifimngr sends for a DPP Presence Announcement of a
     * station in range: a Public Action frame of the Wi-Fi Alliance */
    return mapa_ts_ubus(ctx, true, "wifi.sta", NULL,
                        "{\"ifname\":\"test5\",\"event\":\"action\","
                        "\"data\":{\"macaddr\":\"02:44:00:00:00:01\","
                        "\"raw\":\"0409506f9a1a010d\"}}");
}

/*
 * Run the docker CLI with an argv array and return its exit status. Only
 * for what tsf-container does not wrap: the network of the DUT and a DUT
 * container left by an aborted run (decision D-5). Nothing it prints is
 * parsed.
 */
static te_errno
docker_cli(mapa_ts_ctx *ctx, const char **argv, int *exit_code)
{
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *out = NULL;
    tapi_job_channel_t *err = NULL;
    tapi_job_status_t   st;
    te_errno            rc;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program = "docker",
            .argv = argv,
            .job_loc = &job,
            .stdout_loc = &out,
            .stderr_loc = &err,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true,
                 .filter_name = "docker", .readable = false,
                 .log_level = TE_LL_RING, .re = ".+", .extract = 0}),
        });
    if (rc == 0)
        rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, CMD_TIMEOUT_MS, &st);
    if (rc == 0)
        *exit_code = st.type == TAPI_JOB_STATUS_EXITED ? st.value : -1;
    if (job != NULL)
        tapi_job_destroy(job, 1000);
    return rc;
}

te_errno
mapa_ts_net_ensure(mapa_ts_ctx *ctx)
{
    const char *inspect[] = { "docker", "network", "inspect", MAPA_TS_NET,
                              NULL };
    const char *create[] = { "docker", "network", "create", "--internal",
                             "-o", "com.docker.network.bridge.name="
                             MAPA_TS_BRIDGE, MAPA_TS_NET, NULL };
    int         code = -1;
    te_errno    rc;

    rc = docker_cli(ctx, inspect, &code);
    if (rc != 0 || code == 0)
        return rc;
    rc = docker_cli(ctx, create, &code);
    if (rc == 0 && code != 0)
    {
        ERROR("docker network create %s exited with %d", MAPA_TS_NET, code);
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    return rc;
}

te_errno
mapa_ts_net_remove(mapa_ts_ctx *ctx)
{
    const char *rm[] = { "docker", "network", "rm", MAPA_TS_NET, NULL };
    int         code = -1;

    return docker_cli(ctx, rm, &code);
}

static te_errno
proc_start(mapa_ts_ctx *ctx, mapa_ts_proc *proc, const char *name,
           const char **argv, size_t argc, const char **re)
{
    unsigned int i;
    te_errno     rc;

    te_strlcpy(proc->name, name, sizeof(proc->name));
    proc->job = (tapi_container_job)TAPI_CONTAINER_JOB_INIT;
    rc = tapi_container_job_exec(ctx->dut, argv, argc, &proc->job);
    for (i = 0; rc == 0 && i < MAPA_TS_L_NUM; i++)
    {
        if (re[i] == NULL)
            continue;
        /* every pattern with a group extracts its first group */
        rc = tapi_container_job_filter(&proc->job, true, re[i],
                                       strstr(re[i], "(") != NULL ? 1 : 0,
                                       &proc->line[i]);
    }
    if (rc == 0)
        rc = tapi_container_job_start(&proc->job);
    if (rc != 0)
        ERROR("cannot start %s in the DUT: %r", name, rc);
    return rc;
}

te_errno
mapa_ts_dut_run(mapa_ts_ctx *ctx)
{
    tapi_container_opt opt = tapi_container_default_opt;
    const char        *rm_old[] = { "docker", "rm", "-f", MAPA_TS_DUT, NULL };
    const char        *cmd[] = { "sleep", "infinity" };
    const char        *caps[] = { "NET_ADMIN", "NET_RAW" };
    /* a DUT that faults in a loop must not fill the disk of the lab with
     * its Docker log: the tests read the processes, not the log */
    const char        *extra[] = { "--log-driver", "none" };
    int                code = -1;
    te_errno           rc;

    /* a DUT container left by an aborted run */
    rc = docker_cli(ctx, rm_old, &code);
    if (rc != 0)
        return rc;

    opt.image = ctx->image;
    opt.name = MAPA_TS_DUT;
    opt.network = MAPA_TS_NET;
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.env = san_env;
    opt.n_env = TE_ARRAY_LEN(san_env);
    opt.caps_add = caps;
    opt.n_caps_add = TE_ARRAY_LEN(caps);
    opt.extra_args = extra;
    opt.n_extra_args = TE_ARRAY_LEN(extra);
    opt.memory = "1g";
    opt.cpus = "2";
    rc = tapi_container_run(ctx->factory, &opt, RUN_TIMEOUT_MS, &ctx->dut);
    if (rc != 0)
    {
        ERROR("cannot run the DUT container from %s: %r", ctx->image, rc);
        return rc;
    }
    return 0;
}

te_errno
mapa_ts_dut_start(mapa_ts_ctx *ctx)
{
    te_errno rc = mapa_ts_dut_run(ctx);

    return rc != 0 ? rc : mapa_ts_dut_procs(ctx);
}

static te_errno
agent_start(mapa_ts_ctx *ctx, bool first)
{
    /* -d: no daemon; -vvvvvv: the trace level where the handlers name
     * themselves (D-10) */
    const char *aargv[] = { "mapagent", "-d", "-vvvvvv" };
    te_errno    rc;

    rc = proc_start(ctx, &ctx->a, "mapagent", aargv, TE_ARRAY_LEN(aargv),
                    agent_re);
    if (rc != 0)
        return rc;
    if (!mapa_ts_wait_line(&ctx->a, MAPA_TS_L_READY, AGENT_UP_MS))
    {
        ERROR("the agent did not publish its ubus object");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    /* ieee1905d names a subscriber once: a restarted agent is checked by
     * its ubus status call */
    if (first && !mapa_ts_wait_line(&ctx->d, MAPA_TS_L_SUBSCRIBED,
                                    AGENT_UP_MS))
    {
        ERROR("the agent did not subscribe to ieee1905d");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    if (!first && !mapa_ts_serves(ctx, AGENT_UP_MS))
    {
        ERROR("the restarted agent does not answer a ubus status call");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    return 0;
}

te_errno
mapa_ts_dut_procs(mapa_ts_ctx *ctx)
{
    const char *uargv[] = { "ubusd" };
    /* the radio and the BSS of the Wi-Fi state of the image (D-18) */
    const char *wargv[] = { "/usr/lib/map-agent-ts/fakewifi",
                            "/etc/map-agent-ts/wifi", "wifi.radio.test5",
                            "wifi.ap.test5" };
    /* -d -d: the trace level, where ieee1905d names the subscribers */
    const char *dargv[] = { "ieee1905d", "-d", "-d" };
    static const char *links[][6] = {
        { "ip", "link", "add", "test5", "type", "dummy" },
        { "ip", "link", "add", "test2", "type", "dummy" },
    };
    static const char *ups[][5] = {
        { "ip", "link", "set", "test5", "up" },
        { "ip", "link", "set", "test2", "up" },
    };
    unsigned int i;
    int          code;
    te_errno     rc;

    /* the interfaces that /etc/config/wireless names (D-18) */
    for (i = 0; i < TE_ARRAY_LEN(links); i++)
    {
        rc = dut_exec(ctx, links[i], TE_ARRAY_LEN(links[i]), &code);
        if (rc == 0)
            rc = dut_exec(ctx, ups[i], TE_ARRAY_LEN(ups[i]), &code);
        if (rc == 0 && code != 0)
            rc = TE_RC(TE_TAPI, TE_EFAIL);
        if (rc != 0)
        {
            ERROR("cannot add the Wi-Fi interfaces of the DUT: %r", rc);
            return rc;
        }
    }

    rc = proc_start(ctx, &ctx->u, "ubusd", uargv, TE_ARRAY_LEN(uargv),
                    ubusd_re);
    if (rc != 0)
        return rc;
    te_motivated_msleep(UBUSD_UP_MS, "let ubusd open its socket");

    rc = proc_start(ctx, &ctx->w, "fakewifi", wargv, TE_ARRAY_LEN(wargv),
                    wifi_re);
    if (rc != 0)
        return rc;
    if (!mapa_ts_wait_line(&ctx->w, MAPA_TS_L_READY, WIFI_UP_MS))
    {
        ERROR("the Wi-Fi stand-in did not come up");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }

    rc = proc_start(ctx, &ctx->d, "ieee1905d", dargv, TE_ARRAY_LEN(dargv),
                    daemon_re);
    if (rc != 0)
        return rc;
    if (!mapa_ts_wait_line(&ctx->d, MAPA_TS_L_READY, DAEMON_UP_MS))
    {
        ERROR("ieee1905d did not come up");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }

    rc = agent_start(ctx, true);
    if (rc == 0)
        RING("DUT up: %s", ctx->image);
    return rc;
}

te_errno
mapa_ts_agent_restart(mapa_ts_ctx *ctx)
{
    /* docker exec does not pass a kill of its client to the process in
     * the container: pkill -x ends the agent as a reboot does (D-19) */
    const char *kill[] = { "pkill", "-x", "mapagent" };
    int         code = -1;
    int         waited;
    te_errno    rc;

    rc = dut_exec(ctx, kill, TE_ARRAY_LEN(kill), &code);
    if (rc != 0)
        return rc;
    for (waited = 0; waited < CMD_TIMEOUT_MS && mapa_ts_proc_alive(&ctx->a);
         waited += POLL_MS)
        te_msleep(POLL_MS);
    proc_stop(&ctx->a);
    return agent_start(ctx, false);
}

bool
mapa_ts_proc_alive(mapa_ts_proc *proc)
{
    return proc->job.job != NULL && tapi_job_is_running(proc->job.job);
}

static void
seen_add(mapa_ts_seen *seen, const char *text)
{
    char *end = NULL;
    long  v;

    if (seen->n == 0)
        te_strlcpy(seen->first, text, sizeof(seen->first));
    seen->n++;
    v = strtol(text, &end, 10);
    if (end != text && v > seen->max)
        seen->max = v;
}

void
mapa_ts_seen_read(mapa_ts_proc *proc, mapa_ts_line line, int timeout_ms,
                  mapa_ts_seen *seen)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(seen, 0, sizeof(*seen));
    seen->max = -1;
    if (proc->job.job == NULL || proc->line[line] == NULL)
        return;
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]),
                            timeout_ms, &buf) == 0)
    {
        if (buf.data.len > 0)
            seen_add(seen, buf.data.ptr);
        te_string_reset(&buf.data);
        timeout_ms = 100;
    }
    te_string_free(&buf.data);
}

static int64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

bool
mapa_ts_wait_text(mapa_ts_proc *proc, mapa_ts_line line, const char *what,
                  int timeout_ms)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    int64_t           end = now_ms() + timeout_ms;
    bool              got = false;

    if (proc->job.job == NULL || proc->line[line] == NULL)
        return false;
    /*
     * The clock, not the count of lines, ends the wait: the agent logs
     * one line per AP-Autoconfiguration Search it hears, and older lines
     * of the filter come out before the one the caller waits for.
     */
    while (!got && now_ms() < end)
    {
        if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]), POLL_MS,
                             &buf) == 0)
        {
            if (what == NULL ||
                (buf.data.ptr != NULL && strstr(buf.data.ptr, what) != NULL))
                got = true;
        }
        else if (!tapi_job_is_running(proc->job.job))
        {
            break;
        }
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    return got;
}

bool
mapa_ts_wait_line(mapa_ts_proc *proc, mapa_ts_line line, int timeout_ms)
{
    return mapa_ts_wait_text(proc, line, NULL, timeout_ms);
}

void
mapa_ts_outcome_get(mapa_ts_proc *proc, int timeout_ms, mapa_ts_outcome *out)
{
    tapi_job_status_t st;
    mapa_ts_seen      seen;
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(out, 0, sizeof(*out));
    out->frames = (te_string)TE_STRING_INIT;
    out->exit_code = -1;
    if (proc->job.job == NULL)
        return;

    if (timeout_ms > 0)
        (void)tapi_job_wait(proc->job.job, timeout_ms, &st);
    out->running = tapi_job_is_running(proc->job.job);
    /* docker exec gives 128 + signal for a process a signal ended */
    if (!out->running &&
        tapi_job_wait(proc->job.job, 0, &st) == 0 &&
        st.type == TAPI_JOB_STATUS_EXITED)
        out->exit_code = st.value;

    mapa_ts_seen_read(proc, MAPA_TS_L_SAN, 500, &seen);
    if (seen.n > 0)
    {
        out->san = true;
        te_strlcpy(out->san_kind, seen.first, sizeof(out->san_kind));
    }
    mapa_ts_seen_read(proc, MAPA_TS_L_ACCESS, 200, &seen);
    if (seen.n > 0)
        te_strlcpy(out->access, seen.first, sizeof(out->access));
    mapa_ts_seen_read(proc, MAPA_TS_L_FORTIFY, 200, &seen);
    if (seen.n > 0)
        te_strlcpy(out->fortify, seen.first, sizeof(out->fortify));
    while (proc->line[MAPA_TS_L_FRAME] != NULL &&
           tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[MAPA_TS_L_FRAME]),
                            200, &buf) == 0)
    {
        if (buf.data.len > 0)
            te_string_append(&out->frames, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    RING("%s: running=%d exit=%d san=%s %s fortify='%s' frames:\n%s",
         proc->name, out->running, out->exit_code,
         out->san ? out->san_kind : "-", out->access, out->fortify,
         te_string_value(&out->frames));
}

bool
mapa_ts_outcome_has_frame(const mapa_ts_outcome *out, const char *func)
{
    const char *p = out->frames.ptr;
    size_t      len = strlen(func);

    while (p != NULL && *p != '\0')
    {
        const char *eol = strchr(p, '\n');
        size_t      l = eol != NULL ? (size_t)(eol - p) : strlen(p);

        if (l == len && strncmp(p, func, len) == 0)
            return true;
        p = eol != NULL ? eol + 1 : NULL;
    }
    return false;
}

void
mapa_ts_outcome_top_frame(const mapa_ts_outcome *out, char *buf, size_t size)
{
    /* Frames of libc, of the sanitizer runtime and the byte and TLV
     * accessors of libeasy and libieee1905: the verdict names the first
     * function of the code under test */
    static const char *skip[] = { "mem", "str", "__", "malloc", "free",
                                  "calloc", "realloc", "buf_get_",
                                  "buf_put_", "tlv_length", "hwaddr_",
                                  "printf_common", "MemcmpInterceptor",
                                  NULL };
    const char *p = out->frames.ptr;

    snprintf(buf, size, "an unknown function");
    while (p != NULL && *p != '\0')
    {
        const char   *eol = strchr(p, '\n');
        size_t        l = eol != NULL ? (size_t)(eol - p) : strlen(p);
        unsigned int  i;

        for (i = 0; skip[i] != NULL; i++)
        {
            if (strncmp(p, skip[i], strlen(skip[i])) == 0)
                break;
        }
        if (skip[i] == NULL && l > 0)
        {
            snprintf(buf, size, "%.*s", (int)l, p);
            return;
        }
        p = eol != NULL ? eol + 1 : NULL;
    }
}

void
mapa_ts_outcome_free(mapa_ts_outcome *out)
{
    /* A test zeroes the outcome first: the string may never have been set. */
    if (out->frames.ptr != NULL)
        te_string_free(&out->frames);
}

void
mapa_ts_outcome_log(const char *who, const mapa_ts_outcome *out)
{
    if (out->running && !out->san)
        return;
    TEST_ARTIFACT("%s: exit status %d%s%s%s%s%s%s", who, out->exit_code,
                  out->san ? ", AddressSanitizer " : "",
                  out->san ? out->san_kind : "",
                  out->access[0] != '\0' ? ", " : "", out->access,
                  out->fortify[0] != '\0' ? ", glibc: " : "", out->fortify);
    if (out->frames.len > 0)
        TEST_ARTIFACT("%s: sanitizer stack (function names):\n%s", who,
                      te_string_value(&out->frames));
}

void
mapa_ts_new_peer(mapa_ts_ctx *ctx, uint8_t mac[6])
{
    mac[0] = 0x02;
    mac[1] = 0xaa;
    mac[2] = 0xbb;
    mac[3] = 0xcc;
    mac[4] = 0x00;
    mac[5] = (uint8_t)ctx->next_peer++;
}

te_errno
mapa_ts_send(mapa_ts_ctx *ctx, const mapa_ts_frames *fr, unsigned int gap_us)
{
    unsigned int sent = 0;
    int          err = 0;
    te_errno     rc;

    rc = rpc_mapa_l2_send(ctx->att, ctx->link, fr, gap_us, &sent, &err);
    if (rc == 0 && sent != fr->n)
    {
        ERROR("%u of %zu frames sent on %s, errno %d", sent, fr->n,
              ctx->link, err);
        rc = TE_RC(TE_TAPI, TE_EIO);
    }
    return rc;
}

te_errno
mapa_ts_xchg(mapa_ts_ctx *ctx, const mapa_ts_frames *tx, unsigned int gap_us,
             uint16_t rx_mtype, unsigned int rx_ms, unsigned int rx_max,
             mapa_ts_frames *rx)
{
    unsigned int sent = 0;
    int          err = 0;
    te_errno     rc;

    rc = rpc_mapa_l2_xchg(ctx->att, ctx->link, tx, gap_us,
                          rx_mtype == 0xffff ? 0xffffffff : rx_mtype, rx_ms,
                          rx_max, rx, &sent, &err);
    if (rc == 0 && tx != NULL && sent != tx->n)
    {
        ERROR("%u of %zu frames sent on %s, errno %d", sent, tx->n,
              ctx->link, err);
        rc = TE_RC(TE_TAPI, TE_EIO);
    }
    return rc;
}

/* Ethernet header and CMDU header: the first TLV starts here. */
#define CMDU_TLV_OFF    22

const uint8_t *
mapa_ts_frame_tlv(const uint8_t *frame, size_t len, uint8_t type,
                  size_t *tlv_len)
{
    size_t p = CMDU_TLV_OFF;

    while (p + 3 <= len)
    {
        uint8_t t = frame[p];
        size_t  n = (size_t)((frame[p + 1] << 8) | frame[p + 2]);

        if (t == 0 || p + 3 + n > len)
            return NULL;
        if (t == type)
        {
            *tlv_len = n;
            return frame + p + 3;
        }
        p += 3 + n;
    }
    return NULL;
}

te_errno
mapa_ts_hello(mapa_ts_ctx *ctx, const uint8_t peer[6])
{
    mapa_ts_frames fr = MAPA_TS_FRAMES_INIT;
    te_errno       rc;

    mapa_ts_topo_disc(&fr, ctx->al_mac, peer, ctx->mid++);
    rc = mapa_ts_send(ctx, &fr, 0);
    mapa_ts_frames_free(&fr);
    if (rc == 0)
        te_motivated_msleep(LEARN_MS, "let ieee1905d learn the neighbour");
    return rc;
}

te_errno
mapa_ts_become_cntlr(mapa_ts_ctx *ctx, const uint8_t peer[6], te_dbuf *m1)
{
    mapa_ts_frames rx = MAPA_TS_FRAMES_INIT;
    mapa_ts_frames tx = MAPA_TS_FRAMES_INIT;
    mapa_ts_frames m1fr = MAPA_TS_FRAMES_INIT;
    const uint8_t *f;
    uint16_t       mid;
    unsigned int   i;
    te_errno       rc;

    /* the Search goes to the 1905 multicast address: any neighbour sees
     * it, and the agent takes the Response whose mid matches (D-17) */
    rc = mapa_ts_xchg(ctx, NULL, 0, MAPA_TS_MT_AC_SEARCH, SEARCH_MS, 1, &rx);
    if (rc == 0 && rx.n == 0)
    {
        ERROR("the agent sent no AP-Autoconfiguration Search");
        rc = TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    if (rc != 0)
        goto out;
    f = rx.data.ptr;
    mid = (uint16_t)((f[18] << 8) | f[19]);
    RING("AP-Autoconfiguration Search of the agent, mid %u", mid);

    for (i = 0; i < AC_RESP_N; i++)
        mapa_ts_ac_resp(&tx, ctx->al_mac, peer, (uint16_t)(mid + i));
    rc = mapa_ts_xchg(ctx, &tx, 0, MAPA_TS_MT_AC_WSC,
                      m1 != NULL ? M1_MS : 0, m1 != NULL ? 1 : 0, &m1fr);
    if (rc != 0)
        goto out;
    if (!mapa_ts_wait_line(&ctx->a, MAPA_TS_L_CNTLR, CNTLR_MS))
    {
        ERROR("the agent did not take the attacker as its controller");
        rc = TE_RC(TE_TAPI, TE_ENOENT);
        goto out;
    }
    if (m1 != NULL)
    {
        const uint8_t *wsc = NULL;
        size_t         wlen = 0;

        if (m1fr.n > 0)
            wsc = mapa_ts_frame_tlv(m1fr.data.ptr, m1fr.lens[0], 0x11, &wlen);
        if (wsc == NULL)
        {
            ERROR("the agent sent no M1");
            rc = TE_RC(TE_TAPI, TE_ENOENT);
            goto out;
        }
        te_dbuf_append(m1, wsc, wlen);
        RING("M1 of the agent: %zu bytes", wlen);
    }

out:
    mapa_ts_frames_free(&rx);
    mapa_ts_frames_free(&tx);
    mapa_ts_frames_free(&m1fr);
    return rc;
}

bool
mapa_ts_request(mapa_ts_ctx *ctx, const mapa_ts_frames *fr,
                const char *handler)
{
    if (mapa_ts_send(ctx, fr, 0) != 0)
        return false;
    return handler == NULL ||
           mapa_ts_wait_text(&ctx->a, MAPA_TS_L_ENTER, handler, 5000);
}

bool
mapa_ts_serves(mapa_ts_ctx *ctx, int timeout_ms)
{
    int waited;

    for (waited = 0; waited < timeout_ms; waited += 6000)
    {
        if (!mapa_ts_proc_alive(&ctx->a) || !mapa_ts_proc_alive(&ctx->d))
            return false;
        if (mapa_ts_ubus(ctx, false, "map.agent", "status", NULL) == 0)
            return true;
    }
    return false;
}

/* A fault can come a little after the handler: the agent handles a
 * CMDU in a timer or after a ubus round trip. */
#define SETTLE_MS   3000
#define SERVES_MS   15000

static void
fault_text(const char *who, const mapa_ts_outcome *out, char *buf,
           size_t size)
{
    char func[128];
    char access[40] = "";

    mapa_ts_outcome_top_frame(out, func, sizeof(func));
    /* the filter keeps READ or WRITE: the size changes with the input */
    if (out->access[0] != '\0')
        te_snprintf(access, sizeof(access), " %s", out->access);
    if (out->san)
        te_snprintf(buf, size, "%s ended: AddressSanitizer %s%s in %s", who,
                    out->san_kind, access, func);
    else if (out->fortify[0] != '\0')
        te_snprintf(buf, size, "%s ended: glibc %s", who, out->fortify);
    else
        te_snprintf(buf, size, "%s ended with status %d", who,
                    out->exit_code);
}

bool
mapa_ts_judge(mapa_ts_ctx *ctx, bool reached, char *verdict, size_t size)
{
    mapa_ts_outcome d;
    mapa_ts_outcome c;
    mapa_ts_outcome w;
    bool            fail = true;

    te_motivated_msleep(SETTLE_MS, "let a late fault of the DUT show");
    mapa_ts_outcome_get(&ctx->d, 0, &d);
    mapa_ts_outcome_get(&ctx->a, 2000, &c);
    mapa_ts_outcome_get(&ctx->w, 0, &w);
    mapa_ts_outcome_log("ieee1905d", &d);
    mapa_ts_outcome_log("mapagent", &c);
    mapa_ts_outcome_log("fakewifi", &w);

    if ((!d.running || d.san) && (!c.running || c.san))
    {
        char first[256];

        fault_text("ieee1905d", &d, first, sizeof(first));
        ERROR_VERDICT("%s", first);
        fault_text("mapagent", &c, verdict, size);
    }
    else if (!d.running || d.san)
    {
        fault_text("ieee1905d", &d, verdict, size);
    }
    else if (!c.running || c.san)
    {
        fault_text("mapagent", &c, verdict, size);
    }
    else if (!reached)
    {
        te_strlcpy(verdict, "trace.target-not-reached", size);
    }
    else if (!mapa_ts_serves(ctx, SERVES_MS))
    {
        te_strlcpy(verdict, "the agent stops serving: no answer to a ubus "
                   "status call", size);
    }
    else
    {
        fail = false;
    }
    mapa_ts_outcome_free(&d);
    mapa_ts_outcome_free(&c);
    mapa_ts_outcome_free(&w);
    return fail;
}

void
mapa_ts_chart(const char *tool, const char *name, const char *title,
              double value)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;
    te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_RPS, name,
                          TE_MI_MEAS_AGGR_SINGLE, value,
                          TE_MI_MEAS_MULTIPLIER_PLAIN);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, TE_MI_MEAS_RPS, name);
    te_mi_logger_destroy(logger);
}

void
mapa_ts_issues_by_dir(const tapi_kernel_issues *src, tapi_kernel_issues *dst)
{
    size_t i;

    tapi_kernel_issues_log(src);
    for (i = 0; i < tapi_kernel_issues_count(src); i++)
    {
        const tapi_kernel_issue *is = te_vec_get(&src->items, i);
        const char              *slash = strrchr(is->subject, '/');
        char                     dir[256];

        if (slash == NULL || slash == is->subject)
            te_strlcpy(dir, is->subject, sizeof(dir));
        else
            te_snprintf(dir, sizeof(dir), "%.*s",
                        (int)(slash - is->subject), is->subject);
        tapi_kernel_issues_add(dst, is->check, dir, "%s", is->subject);
    }
}
