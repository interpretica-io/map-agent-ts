/** @file
 * @brief map-agent-ts: IEEE 1905.1 frames and the CMDUs of the tests
 *
 * Pure logic on the engine: no I/O. The attacker agent only sends what
 * these functions build (decision D-6). Field layouts follow the EasyMesh
 * TLV structs of ieee1905 (src/extensions/map/easymesh.h, 1905_tlvs.h).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "MAPA TS WIRE"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "logger_api.h"
#include "mapa_ts.h"

#define ETHERTYPE_1905      0x893a
/* CMDU flags. */
#define CMDU_F_LAST         0x80
#define CMDU_F_RELAY        0x40
/* 1905 and EasyMesh TLV types. */
#define TLV_EOM             0x00
#define TLV_AL_MAC          0x01
#define TLV_MAC             0x02
#define TLV_DEVICE_INFO     0x03
#define TLV_BRIDGE_CAPS     0x04
#define TLV_SEARCHED_ROLE   0x0d
#define TLV_FREQ_BAND       0x0e
#define TLV_WSC             0x11
#define TLV_DEVICE_IDENT    0x15
#define TLV_IPV4            0x17
#define TLV_IPV6            0x18
#define TLV_PROFILE_VERSION 0x1a
#define TLV_SUPP_SERVICE    0x80
#define TLV_SRCH_SERVICE    0x81
#define TLV_OP_BSS          0x83
#define TLV_ASSOC_CLIENTS   0x84
#define TLV_RADIO_BASIC_CAP 0x85
#define TLV_CLIENT_INFO     0x90
#define TLV_CLIENT_CAP      0x91
#define TLV_AP_CAP          0xa1
#define TLV_ERROR_CODE      0xa3
#define TLV_SCAN_CAP        0xa5
#define TLV_CAC_CAP         0xb2
#define TLV_PROFILE         0xb3
#define TLV_PROFILE2_AP_CAP 0xb4
#define TLV_BSS_CFG_REPORT  0xb7
#define TLV_RADIO_ADV_CAP   0xbe
#define TLV_METRIC_INTERVAL 0xc5
#define TLV_AP_HE_CAP       0x88
#define TLV_SUPP_ROLE       0x0f
#define TLV_SUPP_BAND       0x10
#define TLV_AP_RADIO_ID     0x82
#define TLV_CHAN_PREF       0x8b
#define TLV_CLIENT_EVENT    0x92
#define TLV_UNASSOC_QUERY   0x97
#define TLV_BCN_QUERY       0x99
#define TLV_STEER_REQ       0x9b
#define TLV_ASSOC_CTRL      0x9d
#define TLV_CAC_REQ         0xad
#define TLV_SPR             0xb9
#define TLV_DSCP_TABLE      0xba
#define TLV_ENCAP_DPP       0xcd
#define TLV_AP_MLD_CFG      0xe0
#define TLV_BSTA_MLD_CFG    0xe1
/* WSC attributes (WSC 2.0.7, table 28). */
#define WSC_AUTH_FLAGS      0x1004
#define WSC_ENC_FLAGS       0x1010
#define WSC_NONCE_E         0x101a
#define WSC_MAC             0x1020
#define WSC_MSG_TYPE        0x1022
#define WSC_PUB_KEY         0x1032
#define WSC_RF_BANDS        0x103c
#define WSC_UUID_E          0x1047
#define WSC_VERSION         0x104a
#define WSC_M1              0x04

static void
put16(te_dbuf *b, uint16_t v)
{
    uint8_t x[2] = { (uint8_t)(v >> 8), (uint8_t)v };

    te_dbuf_append(b, x, sizeof(x));
}

static void
put8(te_dbuf *b, uint8_t v)
{
    te_dbuf_append(b, &v, 1);
}

static void
put_n(te_dbuf *b, uint8_t v, size_t n)
{
    while (n-- > 0)
        put8(b, v);
}

void
mapa_ts_frames_add(mapa_ts_frames *fr, const uint8_t *frame, size_t len)
{
    if (fr->n == fr->cap)
    {
        fr->cap = fr->cap == 0 ? 64 : fr->cap * 2;
        fr->lens = realloc(fr->lens, fr->cap * sizeof(*fr->lens));
        if (fr->lens == NULL)
            TE_FATAL_ERROR("out of memory");
    }
    fr->lens[fr->n++] = len;
    te_dbuf_append(&fr->data, frame, len);
}

void
mapa_ts_frames_free(mapa_ts_frames *fr)
{
    te_dbuf_free(&fr->data);
    free(fr->lens);
    memset(fr, 0, sizeof(*fr));
}

void
mapa_ts_tlv(te_dbuf *b, uint8_t type, const void *val, size_t len)
{
    put8(b, type);
    put16(b, (uint16_t)len);
    if (len > 0)
        te_dbuf_append(b, val, len);
}

void
mapa_ts_raw(mapa_ts_frames *fr, const uint8_t dst[6], const uint8_t src[6],
            uint16_t mtype, uint16_t mid, uint8_t fid, uint8_t flags,
            const void *body, size_t len)
{
    te_dbuf f = TE_DBUF_INIT(0);

    te_dbuf_append(&f, dst, 6);
    te_dbuf_append(&f, src, 6);
    put16(&f, ETHERTYPE_1905);
    put8(&f, 0);                /* message version */
    put8(&f, 0);                /* reserved */
    put16(&f, mtype);
    put16(&f, mid);
    put8(&f, fid);
    put8(&f, flags);
    if (len > 0)
        te_dbuf_append(&f, body, len);
    mapa_ts_frames_add(fr, f.ptr, f.len);
    te_dbuf_free(&f);
}

void
mapa_ts_cmdu(mapa_ts_frames *fr, const uint8_t dst[6], const uint8_t src[6],
             uint16_t mtype, uint16_t mid, bool relay, const te_dbuf *tlvs)
{
    size_t  off = 0;
    uint8_t fid = 0;

    do {
        size_t  chunk = tlvs->len - off;
        uint8_t flags = relay ? CMDU_F_RELAY : 0;

        if (chunk > MAPA_TS_FRAG_PAYLOAD)
            chunk = MAPA_TS_FRAG_PAYLOAD;
        if (off + chunk == tlvs->len)
            flags |= CMDU_F_LAST;
        mapa_ts_raw(fr, dst, src, mtype, mid, fid, flags, tlvs->ptr + off,
                    chunk);
        off += chunk;
        fid++;
    } while (off < tlvs->len);
}

static void
cmdu_end(mapa_ts_frames *fr, const uint8_t dst[6], const uint8_t src[6],
         uint16_t mtype, uint16_t mid, bool relay, te_dbuf *t)
{
    mapa_ts_tlv(t, TLV_EOM, NULL, 0);
    mapa_ts_cmdu(fr, dst, src, mtype, mid, relay, t);
    te_dbuf_free(t);
}

void
mapa_ts_topo_disc(mapa_ts_frames *fr, const uint8_t dst[6],
                  const uint8_t peer[6], uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);

    mapa_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    mapa_ts_tlv(&t, TLV_MAC, peer, 6);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_TOPO_DISC, mid, false, &t);
}

static void
put_mac(te_dbuf *b, const uint8_t mac[6])
{
    te_dbuf_append(b, mac, 6);
}

static void
put32(te_dbuf *b, uint32_t v)
{
    put16(b, (uint16_t)(v >> 16));
    put16(b, (uint16_t)v);
}

/* The test makes up STA i as 02:77:00:00:<i>, never associated. */
static void
unknown_sta(uint8_t mac[6], unsigned int i)
{
    static const uint8_t base[6] = { 0x02, 0x77, 0x00, 0x00, 0x00, 0x00 };

    memcpy(mac, base, 6);
    mac[4] = (uint8_t)(i >> 8);
    mac[5] = (uint8_t)i;
}

static const uint8_t mapa_bss[6] = MAPA_TS_BSSID;
static const uint8_t mapa_radio[6] = MAPA_TS_RADIO;
static const uint8_t mapa_sta[2][6] = { MAPA_TS_STA1, MAPA_TS_STA2 };
static const uint8_t other_bss[6] = { 0x02, 0xee, 0xee, 0x00, 0x00, 0x02 };

/* Target BSS of a steering: a BSS of another agent, op class 81, ch 6. */
static void
steer_target(te_dbuf *b)
{
    put_mac(b, other_bss);
    put8(b, 81);
    put8(b, 6);
}

void
mapa_ts_steer_req(mapa_ts_frames *fr, const uint8_t dst[6],
                  const uint8_t peer[6], mapa_ts_steer shape,
                  unsigned int n_sta, uint16_t mid)
{
    static const uint8_t unknown_bss[6] = { 0x02, 0xee, 0xee, 0x00, 0x00,
                                            0x01 };
    te_dbuf      t = TE_DBUF_INIT(0);
    te_dbuf      v = TE_DBUF_INIT(0);
    uint8_t      mac[6];
    unsigned int i;

    put_mac(&v, shape == MAPA_TS_STEER_UNKNOWN_BSS ? unknown_bss : mapa_bss);
    put8(&v, shape == MAPA_TS_STEER_OPPORTUNITY ? 0x00 : 0x80);
    put16(&v, shape == MAPA_TS_STEER_UNKNOWN_BSS ? 0 : 30);
    put16(&v, 0);                       /* BTM disassociation timer */
    put8(&v, (uint8_t)n_sta);
    for (i = 0; i < n_sta; i++)
    {
        if (shape == MAPA_TS_STEER_OPPORTUNITY)
        {
            put_mac(&v, mapa_sta[i % 2]);
        }
        else
        {
            unknown_sta(mac, i);
            put_mac(&v, mac);
        }
    }
    put8(&v, 1);
    steer_target(&v);
    mapa_ts_tlv(&t, TLV_STEER_REQ, v.ptr, v.len);
    te_dbuf_free(&v);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_STEER_REQ, mid, false, &t);
}

void
mapa_ts_chan_sel(mapa_ts_frames *fr, const uint8_t dst[6],
                 const uint8_t peer[6], unsigned int n_tlv, uint16_t mid)
{
    te_dbuf      t = TE_DBUF_INIT(0);
    uint8_t      v[7] = { 0x02, 0xcc, 0xdd, 0x00, 0x00, 0x00, 0 };
    unsigned int i;

    /* a radio the agent does not have and no op class: the agent answers
     * "preferences changed" for it */
    for (i = 0; i < n_tlv; i++)
    {
        v[4] = (uint8_t)(i >> 8);
        v[5] = (uint8_t)i;
        mapa_ts_tlv(&t, TLV_CHAN_PREF, v, sizeof(v));
    }
    cmdu_end(fr, dst, peer, MAPA_TS_MT_CHAN_SEL_REQ, mid, false, &t);
}

void
mapa_ts_topo_resp(mapa_ts_frames *fr, const uint8_t dst[6],
                  const uint8_t peer[6], unsigned int ssid_len, uint16_t mid)
{
    static const uint8_t radio[6] = { 0x02, 0xee, 0xee, 0x00, 0x01, 0x00 };
    static const uint8_t profile = 2;
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    /* Device Information: the AL MAC and no local interface */
    put_mac(&v, peer);
    put8(&v, 0);
    mapa_ts_tlv(&t, TLV_DEVICE_INFO, v.ptr, v.len);
    te_dbuf_reset(&v);
    /* AP Operational BSS: one radio with one BSS of an SSID of ssid_len */
    put8(&v, 1);
    put_mac(&v, radio);
    put8(&v, 1);
    put_mac(&v, other_bss);
    put8(&v, (uint8_t)ssid_len);
    put_n(&v, 'A', ssid_len);
    mapa_ts_tlv(&t, TLV_OP_BSS, v.ptr, v.len);
    te_dbuf_free(&v);
    mapa_ts_tlv(&t, TLV_PROFILE, &profile, 1);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_TOPO_RESP, mid, false, &t);
}

/* Beacon Metrics Query of STA1: channel 255 and one AP Channel Report of
 * op class 128 with 16 channels (Length counts the op class). */
static void
bcn_query_head(te_dbuf *v, unsigned int n_report)
{
    unsigned int i;

    put_mac(v, mapa_sta[0]);
    put8(v, 128);
    put8(v, 255);
    put_n(v, 0xff, 6);                  /* wildcard BSSID */
    put8(v, 0);                         /* reporting detail */
    put8(v, 0);                         /* SSID length */
    put8(v, (uint8_t)n_report);
    put8(v, 17);
    put8(v, 128);
    for (i = 0; i < 16; i++)
        put8(v, (uint8_t)(36 + i));
}

void
mapa_ts_bcn_query(mapa_ts_frames *fr, const uint8_t dst[6],
                  const uint8_t peer[6], unsigned int n_elem, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    bcn_query_head(&v, 1);
    put8(&v, (uint8_t)n_elem);
    put_n(&v, 0x41, n_elem);            /* element IDs */
    mapa_ts_tlv(&t, TLV_BCN_QUERY, v.ptr, v.len);
    te_dbuf_free(&v);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_BCN_QUERY, mid, false, &t);
}

void
mapa_ts_assoc_ctrl(mapa_ts_frames *fr, const uint8_t dst[6],
                   const uint8_t peer[6], unsigned int req, uint16_t mid)
{
    te_dbuf      t = TE_DBUF_INIT(0);
    te_dbuf      v = TE_DBUF_INIT(0);
    uint8_t      mac[6] = { 0x02, 0x66, 0x00, 0x00, 0x00, 0x00 };
    unsigned int i;

    put_mac(&v, mapa_bss);
    put8(&v, 0x03);                     /* block for good */
    put16(&v, 3600);                    /* validity period */
    put8(&v, MAPA_TS_ASSOC_MAX);
    mac[3] = (uint8_t)req;
    for (i = 0; i < MAPA_TS_ASSOC_MAX; i++)
    {
        mac[5] = (uint8_t)i;
        put_mac(&v, mac);
    }
    mapa_ts_tlv(&t, TLV_ASSOC_CTRL, v.ptr, v.len);
    te_dbuf_free(&v);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_ASSOC_CTRL, mid, false, &t);
}

void
mapa_ts_spr(mapa_ts_frames *fr, const uint8_t dst[6], const uint8_t peer[6],
            uint32_t rule_id, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    put32(&v, rule_id);
    put8(&v, 0x80);                     /* add */
    put8(&v, 0x01);                     /* precedence */
    put8(&v, 0x08);                     /* output: the DSCP mapping table */
    put8(&v, 0x01);                     /* always match */
    mapa_ts_tlv(&t, TLV_SPR, v.ptr, v.len);
    te_dbuf_reset(&v);
    put_n(&v, 0, 64);
    mapa_ts_tlv(&t, TLV_DSCP_TABLE, v.ptr, v.len);
    te_dbuf_free(&v);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_SPR, mid, false, &t);
}

void
mapa_ts_topo_notif(mapa_ts_frames *fr, const uint8_t dst[6],
                   const uint8_t peer[6], const uint8_t sta[6], uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    mapa_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    /* Client Association Event: sta joined a BSS of another agent */
    put_mac(&v, sta);
    put_mac(&v, other_bss);
    put8(&v, 0x80);
    mapa_ts_tlv(&t, TLV_CLIENT_EVENT, v.ptr, v.len);
    te_dbuf_free(&v);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_TOPO_NOTIF, mid, false, &t);
}

void
mapa_ts_dpp_gas(mapa_ts_frames *fr, const uint8_t dst[6],
                const uint8_t peer[6], const uint8_t enrollee[6],
                unsigned int frame_len, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    put8(&v, 0x80);                     /* enrollee MAC present */
    put_mac(&v, enrollee);
    put8(&v, 0xff);                     /* GAS frame */
    put16(&v, (uint16_t)frame_len);
    /* Public Action, GAS Initial Response */
    put8(&v, 0x04);
    put8(&v, 0x0b);
    put8(&v, 0x01);
    put_n(&v, 0, frame_len - 3);
    mapa_ts_tlv(&t, TLV_ENCAP_DPP, v.ptr, v.len);
    te_dbuf_free(&v);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_PROXIED_DPP, mid, false, &t);
}

void
mapa_ts_ac_resp(mapa_ts_frames *fr, const uint8_t dst[6],
                const uint8_t peer[6], uint16_t mid)
{
    static const uint8_t role_registrar = 0x00;
    static const uint8_t band_5 = 0x01;
    static const uint8_t svc_ctrl[2] = { 1, 0x00 };
    static const uint8_t profile = 3;
    te_dbuf t = TE_DBUF_INIT(0);

    mapa_ts_tlv(&t, TLV_SUPP_ROLE, &role_registrar, 1);
    mapa_ts_tlv(&t, TLV_SUPP_BAND, &band_5, 1);
    mapa_ts_tlv(&t, TLV_SUPP_SERVICE, svc_ctrl, sizeof(svc_ctrl));
    mapa_ts_tlv(&t, TLV_PROFILE, &profile, 1);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_AC_RESP, mid, false, &t);
}

void
mapa_ts_m2(mapa_ts_frames *fr, const uint8_t dst[6], const uint8_t peer[6],
           const te_dbuf *m2, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);

    mapa_ts_tlv(&t, TLV_AP_RADIO_ID, mapa_radio, 6);
    mapa_ts_tlv(&t, TLV_WSC, m2->ptr, m2->len);
    cmdu_end(fr, dst, peer, MAPA_TS_MT_AC_WSC, mid, false, &t);
}

/* ---- TLVs that the agent walks by their counts ---- */

static const struct {
    const char *name;
    uint16_t    mtype;
    const char *handler;
    bool        cntlr;
} walk_info[MAPA_TS_WALK_NUM] = {
    [MAPA_TS_WALK_UNASSOC] = { "unassoc", MAPA_TS_MT_UNASSOC_QUERY,
                               "handle_unassoc_sta_link_metrics_query",
                               false },
    [MAPA_TS_WALK_CAC] = { "cac", MAPA_TS_MT_CAC_REQ, "handle_cac_request",
                           false },
    [MAPA_TS_WALK_CHAN_PREF] = { "chan_pref", MAPA_TS_MT_CHAN_SEL_REQ,
                                 "handle_channel_sel_request", false },
    [MAPA_TS_WALK_BCN_REPORT] = { "bcn_report", MAPA_TS_MT_BCN_QUERY,
                                  "handle_beacon_metrics_query", false },
    [MAPA_TS_WALK_STEER_TARGET] = { "steer_target", MAPA_TS_MT_STEER_REQ,
                                    "handle_sta_steer_request", false },
    [MAPA_TS_WALK_AP_MLD] = { "ap_mld", MAPA_TS_MT_AP_MLD_CFG,
                              "handle_ap_mld_config_request", true },
    [MAPA_TS_WALK_BSTA_MLD] = { "bsta_mld", MAPA_TS_MT_BSTA_MLD_CFG,
                                "handle_bsta_mld_config_request", true },
};

int
mapa_ts_walk_parse(const char *name)
{
    int i;

    for (i = 0; i < MAPA_TS_WALK_NUM; i++)
    {
        if (strcmp(walk_info[i].name, name) == 0)
            return i;
    }
    return -1;
}

const char *
mapa_ts_walk_handler(mapa_ts_walk walk)
{
    return walk_info[walk].handler;
}

bool
mapa_ts_walk_cntlr(mapa_ts_walk walk)
{
    return walk_info[walk].cntlr;
}

void
mapa_ts_walk_req(mapa_ts_frames *fr, const uint8_t dst[6],
                 const uint8_t peer[6], mapa_ts_walk walk,
                 unsigned int count, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);
    uint8_t type = 0;

    /* each TLV declares count entries and holds none of them */
    switch (walk)
    {
        case MAPA_TS_WALK_UNASSOC:
            type = TLV_UNASSOC_QUERY;
            put8(&v, 128);              /* op class */
            put8(&v, (uint8_t)count);   /* channels */
            break;

        case MAPA_TS_WALK_CAC:
            type = TLV_CAC_REQ;
            put8(&v, (uint8_t)count);   /* radios */
            break;

        case MAPA_TS_WALK_CHAN_PREF:
            type = TLV_CHAN_PREF;
            put_mac(&v, mapa_radio);
            put8(&v, (uint8_t)count);   /* op classes */
            break;

        case MAPA_TS_WALK_BCN_REPORT:
            type = TLV_BCN_QUERY;
            put_mac(&v, mapa_sta[0]);
            put8(&v, 128);
            put8(&v, 255);
            put_n(&v, 0xff, 6);
            put8(&v, 0);                /* reporting detail */
            put8(&v, 0);                /* SSID length */
            put8(&v, (uint8_t)count);   /* AP Channel Reports */
            /* one report of length 255 that holds 2 bytes */
            put8(&v, 255);
            put8(&v, 128);
            put8(&v, 36);
            break;

        case MAPA_TS_WALK_STEER_TARGET:
            type = TLV_STEER_REQ;
            put_mac(&v, mapa_bss);
            put8(&v, 0x80);
            put16(&v, 30);
            put16(&v, 0);
            put8(&v, 0);                /* all STAs of the BSS */
            put8(&v, (uint8_t)count);   /* target BSSs */
            break;

        case MAPA_TS_WALK_AP_MLD:
            type = TLV_AP_MLD_CFG;
            put8(&v, (uint8_t)count);   /* AP MLDs */
            put8(&v, 0);                /* no AP MLD MAC, no SSID */
            break;

        case MAPA_TS_WALK_BSTA_MLD:
            type = TLV_BSTA_MLD_CFG;
            put8(&v, 0);                /* no MAC is valid */
            put_n(&v, 0, 12);           /* bSTA MLD and AP MLD MACs */
            put8(&v, 0x80);             /* STR */
            put_n(&v, 0, 17);
            put8(&v, (uint8_t)count);   /* affiliated bSTAs */
            break;

        default:
            TE_FATAL_ERROR("unknown walk %d", walk);
    }
    mapa_ts_tlv(&t, type, v.ptr, v.len);
    te_dbuf_free(&v);
    cmdu_end(fr, dst, peer, walk_info[walk].mtype, mid, false, &t);
}
