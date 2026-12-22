/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief map-agent-ts: client side of the suite's agent RPC
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "MAPA TS RPC"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "te_errno.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_rpc_internal.h"
#include "tarpc.h"
#include "mapa_ts.h"

/* A frame and its gap take far less than this; the margin is for the RPC
 * itself. */
#define RPC_BASE_MS     10000

te_errno
rpc_mapa_l2_send(rcf_rpc_server *rpcs, const char *ifname,
                const mapa_ts_frames *fr, unsigned int gap_us,
                unsigned int *sent, int *err)
{
    tarpc_mapa_l2_send_in  in;
    tarpc_mapa_l2_send_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.ifname = (char *)ifname;
    in.data.data_val = fr->data.ptr;
    in.data.data_len = fr->data.len;
    in.lens.lens_val = (tarpc_uint *)fr->lens;
    in.lens.lens_len = fr->n;
    in.gap_us = gap_us;

    rpcs->timeout = RPC_BASE_MS + (fr->n * (gap_us + 100)) / 1000;
    rcf_rpc_call(rpcs, "mapa_l2_send", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(mapa_l2_send, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, mapa_l2_send, "%s, %zu frames, %zu bytes, gap %u us",
                 "%r sent=%u err=%d", ifname, fr->n, fr->data.len, gap_us,
                 out.retval, out.sent, out.err);
    *sent = out.sent;
    *err = out.err;
    RETVAL_TE_ERRNO(mapa_l2_send, out.retval);
}

te_errno
rpc_mapa_l2_xchg(rcf_rpc_server *rpcs, const char *ifname,
                 const mapa_ts_frames *tx, unsigned int gap_us,
                 uint16_t rx_mtype, unsigned int rx_timeout_ms,
                 unsigned int rx_max, mapa_ts_frames *rx,
                 unsigned int *sent, int *err)
{
    tarpc_mapa_l2_xchg_in  in;
    tarpc_mapa_l2_xchg_out out;
    size_t                 off = 0;
    size_t                 i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.ifname = (char *)ifname;
    if (tx != NULL)
    {
        in.data.data_val = tx->data.ptr;
        in.data.data_len = tx->data.len;
        in.lens.lens_val = (tarpc_uint *)tx->lens;
        in.lens.lens_len = tx->n;
    }
    in.gap_us = gap_us;
    in.rx_mtype = rx_mtype;
    in.rx_timeout_ms = rx_timeout_ms;
    in.rx_max = rx_max;

    rpcs->timeout = RPC_BASE_MS + rx_timeout_ms +
                    (tx == NULL ? 0 : (tx->n * (gap_us + 100)) / 1000);
    rcf_rpc_call(rpcs, "mapa_l2_xchg", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(mapa_l2_xchg, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, mapa_l2_xchg, "%s, %zu frames out, type 0x%04x in",
                 "%r sent=%u err=%d frames in=%u", ifname,
                 tx == NULL ? (size_t)0 : tx->n, rx_mtype, out.retval,
                 out.sent, out.err, out.rx_lens.rx_lens_len);
    *sent = out.sent;
    *err = out.err;
    for (i = 0; i < out.rx_lens.rx_lens_len; i++)
    {
        size_t len = out.rx_lens.rx_lens_val[i];

        if (off + len > out.rx_data.rx_data_len)
            break;
        mapa_ts_frames_add(rx, out.rx_data.rx_data_val + off, len);
        off += len;
    }
    RETVAL_TE_ERRNO(mapa_l2_xchg, out.retval);
}

te_errno
rpc_mapa_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                    mapa_ts_proc_owner **procs, size_t *n)
{
    tarpc_mapa_proc_owners_in  in;
    tarpc_mapa_proc_owners_out out;
    mapa_ts_proc_owner        *res = NULL;
    size_t                    i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));

    rcf_rpc_call(rpcs, "mapa_proc_owners", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(mapa_proc_owners, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, mapa_proc_owners, "", "%r no_proc=%d n=%u",
                 out.retval, out.no_proc, out.procs.procs_len);

    *no_proc = out.no_proc;
    *n = 0;
    if (out.procs.procs_len > 0)
    {
        res = calloc(out.procs.procs_len, sizeof(*res));
        if (res == NULL)
            return TE_RC(TE_TAPI, TE_ENOMEM);
        for (i = 0; i < out.procs.procs_len; i++)
        {
            const tarpc_mapa_proc_entry *e = &out.procs.procs_val[i];

            res[i].pid = e->pid;
            res[i].ruid = e->ruid;
            res[i].euid = e->euid;
            res[i].suid = e->suid;
            res[i].fsuid = e->fsuid;
            res[i].rss_kb = e->rss_kb;
            res[i].cpu_ticks = e->cpu_ticks;
            te_strlcpy(res[i].name, e->name != NULL ? e->name : "",
                       sizeof(res[i].name));
        }
        *n = out.procs.procs_len;
    }
    *procs = res;
    RETVAL_TE_ERRNO(mapa_proc_owners, out.retval);
}
