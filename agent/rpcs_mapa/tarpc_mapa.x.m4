/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief RPC of the map-agent-ts agent library
 *
 * Add this file to the rpcxdr definitions of the engine platform and of the
 * agent platform (see conf/builder.conf).
 */

/* mapa_l2_send(): send whole Ethernet frames on an interface through a
 * packet socket, in order, waiting gap_us between two frames. The frames
 * are concatenated in data; lens[i] is the length of frame i. */
struct tarpc_mapa_l2_send_in {
    struct tarpc_in_arg common;

    string          ifname<>;
    uint8_t         data<>;
    tarpc_uint      lens<>;
    tarpc_uint      gap_us;
};

struct tarpc_mapa_l2_send_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_uint      sent;       /* frames the socket took */
    tarpc_int       err;        /* errno of the first failed call, or 0 */
};

/* mapa_l2_xchg(): open a packet socket for 1905 frames on an interface,
 * send whole Ethernet frames as mapa_l2_send() does, then keep the
 * frames of 1905 message type rx_mtype that other hosts send on the
 * segment (the socket takes the interface to promiscuous mode), until
 * rx_max frames came or rx_timeout_ms passed. The socket opens before the
 * first frame goes out, so an answer of the DUT is never missed. */
struct tarpc_mapa_l2_xchg_in {
    struct tarpc_in_arg common;
    string          ifname<>;
    uint8_t         data<>;
    tarpc_uint      lens<>;
    tarpc_uint      gap_us;
    tarpc_uint      rx_mtype;
    tarpc_uint      rx_timeout_ms;
    tarpc_uint      rx_max;
};

struct tarpc_mapa_l2_xchg_out {
    struct tarpc_out_arg common;
    tarpc_int       retval;
    tarpc_uint      sent;
    tarpc_int       err;
    uint8_t         rx_data<>;  /* the frames, back to back */
    tarpc_uint      rx_lens<>;
};

/* mapa_proc_owners(): the UIDs and the resident memory of every
 * process, from /proc. */
struct tarpc_mapa_proc_entry {
    tarpc_int       pid;
    tarpc_uint      ruid;
    tarpc_uint      euid;
    tarpc_uint      suid;
    tarpc_uint      fsuid;
    tarpc_uint      rss_kb;     /* VmRSS, 0 for a kernel thread */
    uint64_t        cpu_ticks;  /* utime + stime of /proc/<pid>/stat */
    string          name<>;
};

struct tarpc_mapa_proc_owners_in {
    struct tarpc_in_arg common;
};

struct tarpc_mapa_proc_owners_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_bool      no_proc;    /* the agent has no /proc */
    struct tarpc_mapa_proc_entry procs<>;
};

program mapa
{
    version ver0
    {
        RPC_DEF(mapa_l2_send)
        RPC_DEF(mapa_l2_xchg)
        RPC_DEF(mapa_proc_owners)
    } = 1;
} = 58;
