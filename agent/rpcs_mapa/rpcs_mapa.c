/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief map-agent-ts agent RPC library
 *
 * The RPCs of tarpc_mapa.x.m4. They run in the RPC server of a Test Agent:
 *
 * - mapa_l2_send sends whole Ethernet frames through a packet socket, as
 *   any host on the LAN segment can. The engine builds the frames
 *   (lib/mapa_ts_wire.c); the agent only moves them, in order and with the
 *   gap the test asks for.
 * - mapa_l2_xchg sends frames the same way and keeps the 1905 frames of
 *   one message type that the DUT sends back: the attacker reads the
 *   AP-Autoconfiguration Search and the M1 of the agent, as any host on
 *   the segment can.
 * - mapa_proc_owners reads the UIDs of every process from /proc, for the
 *   host-baseline group.
 */
#define TE_LGR_USER "RPC MAPA"

#include "te_config.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

#include "te_defs.h"
#include "te_errno.h"
#include "rpc_server.h"
#include "agentlib.h"

/* An Ethernet frame without FCS; the suite sends nothing larger. */
#define L2_MAX_FRAME    1518
#define L2_MIN_FRAME    14

static void
sleep_us(unsigned int us)
{
    struct timespec ts = { .tv_sec = us / 1000000,
                           .tv_nsec = (long)(us % 1000000) * 1000 };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static te_errno
mapa_l2_send(const char *ifname, const uint8_t *data, size_t data_len,
            const tarpc_uint *lens, size_t n, unsigned int gap_us,
            tarpc_mapa_l2_send_out *out)
{
    struct sockaddr_ll sll;
    unsigned int       ifindex;
    size_t             off = 0;
    size_t             i;
    int                s;

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0)
        return TE_OS_RC(TE_RPC, errno);

    s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s < 0)
        return TE_OS_RC(TE_RPC, errno);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    if (bind(s, (struct sockaddr *)&sll, sizeof(sll)) != 0)
    {
        te_errno rc = TE_OS_RC(TE_RPC, errno);

        close(s);
        return rc;
    }

    for (i = 0; i < n; i++)
    {
        size_t len = lens[i];

        if (len < L2_MIN_FRAME || len > L2_MAX_FRAME ||
            off + len > data_len)
        {
            close(s);
            return TE_RC(TE_RPC, TE_EINVAL);
        }
        if (send(s, data + off, len, 0) != (ssize_t)len)
        {
            if (out->err == 0)
                out->err = errno;
            break;
        }
        out->sent++;
        off += len;
        if (gap_us > 0 && i + 1 < n)
            sleep_us(gap_us);
    }
    close(s);
    return 0;
}

TARPC_FUNC_STATIC(mapa_l2_send, {},
{
    MAKE_CALL(out->retval = func(in->ifname, in->data.data_val,
                                 in->data.data_len, in->lens.lens_val,
                                 in->lens.lens_len, in->gap_us, out));
    out->common.errno_changed = false;
})

#define ETH_P_1905      0x893a
/* Ethernet header, then the CMDU header: version, reserved, type. */
#define MTYPE_OFF       16

static long
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static te_errno
rx_keep(tarpc_mapa_l2_xchg_out *out, const uint8_t *frame, size_t len)
{
    uint8_t    *nd;
    tarpc_uint *nl;
    size_t      dlen = out->rx_data.rx_data_len;
    size_t      n = out->rx_lens.rx_lens_len;

    nd = realloc(out->rx_data.rx_data_val, dlen + len);
    if (nd == NULL)
        return TE_RC(TE_RPC, TE_ENOMEM);
    out->rx_data.rx_data_val = nd;
    nl = realloc(out->rx_lens.rx_lens_val, (n + 1) * sizeof(*nl));
    if (nl == NULL)
        return TE_RC(TE_RPC, TE_ENOMEM);
    out->rx_lens.rx_lens_val = nl;
    memcpy(nd + dlen, frame, len);
    nl[n] = len;
    out->rx_data.rx_data_len = dlen + len;
    out->rx_lens.rx_lens_len = n + 1;
    return 0;
}

static te_errno
mapa_l2_xchg(tarpc_mapa_l2_xchg_in *in, tarpc_mapa_l2_xchg_out *out)
{
    struct sockaddr_ll sll;
    struct packet_mreq mr;
    unsigned int       ifindex;
    size_t             off = 0;
    size_t             i;
    long               end;
    int                s;
    te_errno           rc = 0;

    ifindex = if_nametoindex(in->ifname);
    if (ifindex == 0)
        return TE_OS_RC(TE_RPC, errno);

    s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_1905));
    if (s < 0)
        return TE_OS_RC(TE_RPC, errno);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_1905);
    sll.sll_ifindex = ifindex;
    memset(&mr, 0, sizeof(mr));
    mr.mr_ifindex = ifindex;
    /* the agent sends to the MAC of the peer it learned, which is not the
     * MAC of the interface: without promiscuous mode the bridge does not
     * pass such frames up */
    mr.mr_type = PACKET_MR_PROMISC;
    if (bind(s, (struct sockaddr *)&sll, sizeof(sll)) != 0 ||
        setsockopt(s, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr,
                   sizeof(mr)) != 0)
    {
        rc = TE_OS_RC(TE_RPC, errno);
        close(s);
        return rc;
    }

    for (i = 0; i < in->lens.lens_len; i++)
    {
        size_t len = in->lens.lens_val[i];

        if (len < L2_MIN_FRAME || len > L2_MAX_FRAME ||
            off + len > in->data.data_len)
        {
            close(s);
            return TE_RC(TE_RPC, TE_EINVAL);
        }
        if (send(s, in->data.data_val + off, len, 0) != (ssize_t)len)
        {
            if (out->err == 0)
                out->err = errno;
            break;
        }
        out->sent++;
        off += len;
        if (in->gap_us > 0 && i + 1 < in->lens.lens_len)
            sleep_us(in->gap_us);
    }

    end = now_ms() + in->rx_timeout_ms;
    while (rc == 0 && out->rx_lens.rx_lens_len < in->rx_max)
    {
        struct pollfd      pfd = { .fd = s, .events = POLLIN };
        struct sockaddr_ll from;
        socklen_t          flen = sizeof(from);
        uint8_t            frame[L2_MAX_FRAME];
        long               left = end - now_ms();
        ssize_t            len;

        if (left <= 0)
            break;
        if (poll(&pfd, 1, (int)left) <= 0)
            continue;
        len = recvfrom(s, frame, sizeof(frame), 0, (struct sockaddr *)&from,
                       &flen);
        if (len < MTYPE_OFF + 2)
            continue;
        /* the frames this socket and the other attacker frames sent */
        if (from.sll_pkttype == PACKET_OUTGOING)
            continue;
        if (in->rx_mtype != 0xffffffff &&
            ((frame[MTYPE_OFF] << 8) | frame[MTYPE_OFF + 1]) != in->rx_mtype)
            continue;
        rc = rx_keep(out, frame, len);
    }
    close(s);
    return rc;
}

TARPC_FUNC_STATIC(mapa_l2_xchg, {},
{
    MAKE_CALL(out->retval = func(in, out));
    out->common.errno_changed = false;
})

/* Read the Name:, Uid: and VmRSS: lines of /proc/<pid>/status. */
static bool
read_status(const char *pid_dir, tarpc_mapa_proc_entry *e)
{
    char  path[288];
    char  line[256];
    FILE *f;
    bool  have_uid = false;

    snprintf(path, sizeof(path), "/proc/%s/status", pid_dir);
    f = fopen(path, "r");
    if (f == NULL)
        return false;
    while (fgets(line, sizeof(line), f) != NULL)
    {
        if (strncmp(line, "Name:", 5) == 0)
        {
            char *s = line + 5;
            char *end;

            while (*s == ' ' || *s == '\t')
                s++;
            end = s + strcspn(s, "\n");
            *end = '\0';
            free(e->name);
            e->name = strdup(s);
        }
        else if (strncmp(line, "VmRSS:", 6) == 0)
        {
            unsigned int kb;

            if (sscanf(line + 6, "%u", &kb) == 1)
                e->rss_kb = kb;
        }
        else if (strncmp(line, "Uid:", 4) == 0)
        {
            unsigned int r, eu, s, fs;

            if (sscanf(line + 4, "%u %u %u %u", &r, &eu, &s, &fs) == 4)
            {
                e->ruid = r;
                e->euid = eu;
                e->suid = s;
                e->fsuid = fs;
                have_uid = true;
            }
        }
    }
    fclose(f);

    /* utime and stime: fields 14 and 15, after the ")" of the name */
    snprintf(path, sizeof(path), "/proc/%s/stat", pid_dir);
    f = fopen(path, "r");
    if (f != NULL)
    {
        if (fgets(line, sizeof(line), f) != NULL)
        {
            char              *p = strrchr(line, ')');
            unsigned long long ut;
            unsigned long long st;

            if (p != NULL &&
                sscanf(p + 1, " %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u "
                       "%llu %llu", &ut, &st) == 2)
                e->cpu_ticks = ut + st;
        }
        fclose(f);
    }
    return have_uid && e->name != NULL;
}

static te_errno
mapa_proc_owners(tarpc_mapa_proc_owners_out *out)
{
    tarpc_mapa_proc_entry *procs = NULL;
    size_t                n = 0;
    size_t                cap = 0;
    struct dirent        *de;
    DIR                  *d;

    d = opendir("/proc");
    if (d == NULL)
    {
        out->no_proc = true;
        return 0;
    }
    while ((de = readdir(d)) != NULL)
    {
        tarpc_mapa_proc_entry e;
        const char          *c;

        for (c = de->d_name; *c != '\0' && isdigit((unsigned char)*c); c++)
            ;
        if (*c != '\0' || de->d_name[0] == '\0')
            continue;

        memset(&e, 0, sizeof(e));
        e.pid = atoi(de->d_name);
        /* a process that exits during the walk is not an error */
        if (!read_status(de->d_name, &e))
        {
            free(e.name);
            continue;
        }
        if (n == cap)
        {
            size_t                ncap = cap == 0 ? 256 : cap * 2;
            tarpc_mapa_proc_entry *np = realloc(procs, ncap * sizeof(*np));

            if (np == NULL)
            {
                free(e.name);
                closedir(d);
                out->procs.procs_val = procs;
                out->procs.procs_len = n;
                return TE_RC(TE_RPC, TE_ENOMEM);
            }
            procs = np;
            cap = ncap;
        }
        procs[n++] = e;
    }
    closedir(d);
    out->procs.procs_val = procs;
    out->procs.procs_len = n;
    return 0;
}

TARPC_FUNC_STATIC(mapa_proc_owners, {},
{
    UNUSED(in);
    MAKE_CALL(out->retval = func(out));
    out->common.errno_changed = false;
})
