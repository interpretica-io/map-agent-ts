/** @file
 * @brief map-agent-ts: helpers shared by the tests
 *
 * Three parts:
 *
 * - the context: the Test Agents by role, the build under test and the
 *   DUT container with its four processes, ubusd, the Wi-Fi stand-in,
 *   ieee1905d and mapagent (tsf-container, decision D-2);
 * - the wire: IEEE 1905.1 frames and the CMDUs of the tests, built on the
 *   engine (pure logic, no I/O), see mapa_ts_wire.c;
 * - the RPCs of agent/rpcs_mapa, see mapa_ts_rpc.c.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef __MAPA_TS_H__
#define __MAPA_TS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "te_errno.h"
#include "te_dbuf.h"
#include "te_string.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_container.h"
#include "tapi_container_job.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** AL MAC of ieee1905d in the DUT (harness/lab/ieee1905). */
#define MAPA_TS_AL_MAC      { 0xaa, 0xaa, 0xaa, 0x20, 0x20, 0x20 }
/**
 * The Wi-Fi state that the stand-in of wifimngr reports (harness/lab/wifi):
 * one 5 GHz radio, one BSS and two associated stations.
 */
#define MAPA_TS_RADIO       { 0x02, 0x00, 0x00, 0x00, 0x05, 0x00 }
#define MAPA_TS_BSSID       { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff }
#define MAPA_TS_STA1        { 0x50, 0x80, 0x70, 0x60, 0x50, 0x40 }
#define MAPA_TS_STA2        { 0x50, 0x31, 0x32, 0x33, 0x34, 0x35 }
/** The station of a DPP Presence Announcement the test plants. */
#define MAPA_TS_ENROLLEE    { 0x02, 0x44, 0x00, 0x00, 0x00, 0x01 }
/** STAs of one Client Association Control Request. */
#define MAPA_TS_ASSOC_MAX   32
/** Docker network of the DUT and the host side of its bridge (D-4). */
#define MAPA_TS_NET         "map-agent-ts"
#define MAPA_TS_BRIDGE      "mapats0"
/** Name of the DUT container. */
#define MAPA_TS_DUT         "map-agent-ts-dut"

/** 1905 message types. */
#define MAPA_TS_MT_TOPO_DISC     0x0000
#define MAPA_TS_MT_TOPO_NOTIF    0x0001
#define MAPA_TS_MT_TOPO_RESP     0x0003
#define MAPA_TS_MT_AC_SEARCH     0x0007
#define MAPA_TS_MT_AC_RESP       0x0008
#define MAPA_TS_MT_AC_WSC        0x0009
#define MAPA_TS_MT_ACK           0x8000
#define MAPA_TS_MT_CHAN_SEL_REQ  0x8006
#define MAPA_TS_MT_UNASSOC_QUERY 0x800f
#define MAPA_TS_MT_BCN_QUERY     0x8011
#define MAPA_TS_MT_STEER_REQ     0x8014
#define MAPA_TS_MT_ASSOC_CTRL    0x8016
#define MAPA_TS_MT_CAC_REQ       0x8020
#define MAPA_TS_MT_SPR           0x8023
#define MAPA_TS_MT_PROXIED_DPP   0x8029
#define MAPA_TS_MT_AP_MLD_CFG    0x8044
#define MAPA_TS_MT_BSTA_MLD_CFG  0x8046

/** Largest CMDU payload in one frame: 1500 - 8 bytes of CMDU header. */
#define MAPA_TS_FRAG_PAYLOAD    1492

/** Lines of the DUT processes the tests read (decision D-10). */
typedef enum mapa_ts_line {
    MAPA_TS_L_READY = 0,    /**< agent: its ubus object is up;
                                 daemon: ALID known; wifi: objects up */
    MAPA_TS_L_SAN,          /**< "ERROR: AddressSanitizer: <kind>" */
    MAPA_TS_L_ACCESS,       /**< "READ|WRITE of size N" */
    MAPA_TS_L_FRAME,        /**< function name of a sanitizer stack frame */
    MAPA_TS_L_FORTIFY,      /**< glibc: stack smashing or a buffer abort */
    MAPA_TS_L_ENTER,        /**< agent: a CMDU handler started */
    MAPA_TS_L_INVALID,      /**< agent: map_cmdu_validate_parse refused */
    MAPA_TS_L_CNTLR,        /**< agent: it took a controller */
    MAPA_TS_L_M2,           /**< agent: it handles an M2 */
    MAPA_TS_L_M2_BAD,       /**< agent: "Invalid AP settings" */
    MAPA_TS_L_LIMIT,        /**< agent: a warning of a fix branch that a
                                 count went past its array */
    MAPA_TS_L_QOS_ADD,      /**< agent: a QoS rule added */
    MAPA_TS_L_WIFI_CALL,    /**< wifi: a method call ("<object> <method>") */
    MAPA_TS_L_SUBSCRIBED,   /**< daemon: the agent subscribed */
    MAPA_TS_L_NUM
} mapa_ts_line;

/** A process in the DUT container. */
typedef struct mapa_ts_proc {
    tapi_container_job   job;
    tapi_job_channel_t  *line[MAPA_TS_L_NUM];
    char                 name[64];
} mapa_ts_proc;

/** What the lines of one kind said since they were last read. */
typedef struct mapa_ts_seen {
    unsigned int n;         /**< lines */
    long         max;       /**< largest number in them, or -1 */
    char         first[128];/**< the first one */
} mapa_ts_seen;

/** How a DUT process ended up after a test. */
typedef struct mapa_ts_outcome {
    bool        running;
    int         exit_code;      /**< exit status when not running, or -1 */
    bool        san;            /**< a sanitizer report */
    char        san_kind[64];
    char        access[32];     /**< "READ", "WRITE" or "" */
    char        fortify[64];    /**< glibc abort message or "" */
    te_string   frames;         /**< function names, one per line */
} mapa_ts_outcome;

/** Test context. */
typedef struct mapa_ts_ctx {
    char                iut_ta[64];     /**< runs Docker, as root */
    char                att_ta[64];     /**< sends frames, as root */
    rcf_rpc_server     *iut;
    rcf_rpc_server     *att;
    tapi_job_factory_t *factory;        /**< jobs on the IUT agent */
    char                build[8];       /**< "vuln" or "fixed" */
    char                san[8];         /**< "asan" or "plain" */
    char                image[160];     /**< the image of the build */
    char                link[32];       /**< interface of the attacker */
    tapi_container     *dut;
    mapa_ts_proc        u;              /**< ubusd */
    mapa_ts_proc        w;              /**< the stand-in of wifimngr */
    mapa_ts_proc        d;              /**< ieee1905d */
    mapa_ts_proc        a;              /**< mapagent */
    uint8_t             al_mac[6];
    unsigned int        next_peer;      /**< peers made up by the test */
    uint16_t            mid;            /**< next 1905 message id */
} mapa_ts_ctx;

/**
 * Resolve the agents by role (TE_MAPA_TA_IUT, TE_MAPA_TA_ATT), create the
 * RPC servers and the job factory, and select the build.
 *
 * @param ctx       Context to fill.
 * @param build     "vuln" (upstream devel) or "fixed" (the fix branches).
 * @param san       "asan" or "plain".
 */
extern te_errno mapa_ts_ctx_init(mapa_ts_ctx *ctx, const char *build,
                                 const char *san);

/** Stop the processes, remove the DUT container, free the factory. */
extern void mapa_ts_ctx_fini(mapa_ts_ctx *ctx);

/** Create the internal Docker network of the DUT when it is missing. */
extern te_errno mapa_ts_net_ensure(mapa_ts_ctx *ctx);

/** Remove the network (epilogue). */
extern te_errno mapa_ts_net_remove(mapa_ts_ctx *ctx);

/**
 * Run the DUT container of the build and start ubusd, the stand-in of
 * wifimngr, ieee1905d and mapagent in it, in the order of the IOPSYS init
 * scripts. Returns when the agent has subscribed to ieee1905d.
 */
extern te_errno mapa_ts_dut_start(mapa_ts_ctx *ctx);

/**
 * Run the DUT container of the build without its processes (deployment),
 * for a test that checks the image before it starts anything.
 */
extern te_errno mapa_ts_dut_run(mapa_ts_ctx *ctx);

/** Start the DUT processes in the DUT container. */
extern te_errno mapa_ts_dut_procs(mapa_ts_ctx *ctx);

/**
 * Stop mapagent and start it again in the same container, as a reboot of
 * the device does: the files the agent wrote stay.
 */
extern te_errno mapa_ts_agent_restart(mapa_ts_ctx *ctx);

/** Read and count the lines of one kind that came within the timeout. */
extern void mapa_ts_seen_read(mapa_ts_proc *proc, mapa_ts_line line,
                              int timeout_ms, mapa_ts_seen *seen);

/** Wait for one line of a kind; false when the process ends first. */
extern bool mapa_ts_wait_line(mapa_ts_proc *proc, mapa_ts_line line,
                              int timeout_ms);

/**
 * Wait for a line of a kind whose extracted text contains @p what.
 * Lines of the kind that do not contain it are dropped.
 */
extern bool mapa_ts_wait_text(mapa_ts_proc *proc, mapa_ts_line line,
                              const char *what, int timeout_ms);

/** Whether the process still runs. */
extern bool mapa_ts_proc_alive(mapa_ts_proc *proc);

/** Collect how a process ended up: status, sanitizer report, stack. */
extern void mapa_ts_outcome_get(mapa_ts_proc *proc, int timeout_ms,
                                mapa_ts_outcome *out);

/** Whether the sanitizer stack has a frame of @p func. */
extern bool mapa_ts_outcome_has_frame(const mapa_ts_outcome *out,
                                      const char *func);

/** The first frame of the stack that belongs to the DUT code. */
extern void mapa_ts_outcome_top_frame(const mapa_ts_outcome *out, char *buf,
                                      size_t size);

extern void mapa_ts_outcome_free(mapa_ts_outcome *out);

/** Artifacts of a process that ended: status, report, stack. */
extern void mapa_ts_outcome_log(const char *who, const mapa_ts_outcome *out);

/** A locally administered MAC for a peer the test makes up. */
extern void mapa_ts_new_peer(mapa_ts_ctx *ctx, uint8_t mac[6]);

/* ------------------------------------------------------------------ */
/* The wire (mapa_ts_wire.c)                                           */
/* ------------------------------------------------------------------ */

/** Whole Ethernet frames, back to back, with their lengths. */
typedef struct mapa_ts_frames {
    te_dbuf     data;
    uint32_t   *lens;
    size_t      n;
    size_t      cap;
} mapa_ts_frames;

#define MAPA_TS_FRAMES_INIT { .data = TE_DBUF_INIT(0) }

extern void mapa_ts_frames_free(mapa_ts_frames *fr);

/** Append a TLV: type, 16-bit length, value. */
extern void mapa_ts_tlv(te_dbuf *b, uint8_t type, const void *val,
                        size_t len);

/**
 * Frames of one CMDU. @p tlvs must end with End of Message. The CMDU is
 * split in fragments of MAPA_TS_FRAG_PAYLOAD bytes when it is longer.
 *
 * @param relay     Set the relay indicator (multicast CMDUs).
 */
extern void mapa_ts_cmdu(mapa_ts_frames *fr, const uint8_t dst[6],
                         const uint8_t src[6], uint16_t mtype, uint16_t mid,
                         bool relay, const te_dbuf *tlvs);

/** One frame with the CMDU header fields as given and a raw body. */
extern void mapa_ts_raw(mapa_ts_frames *fr, const uint8_t dst[6],
                        const uint8_t src[6], uint16_t mtype, uint16_t mid,
                        uint8_t fid, uint8_t flags, const void *body,
                        size_t len);

/** Topology Discovery of @p peer to @p dst: ieee1905d learns a
 * neighbour. */
extern void mapa_ts_topo_disc(mapa_ts_frames *fr, const uint8_t dst[6],
                              const uint8_t peer[6], uint16_t mid);

/** Add one whole Ethernet frame. */
extern void mapa_ts_frames_add(mapa_ts_frames *fr, const uint8_t *frame,
                               size_t len);

/** Shapes of a Client Steering Request. */
typedef enum mapa_ts_steer {
    MAPA_TS_STEER_UNKNOWN_BSS = 0,  /**< a source BSS the agent does not
                                         have, a mandate, n unknown STAs */
    MAPA_TS_STEER_MANDATE,          /**< its BSS, a mandate, n unknown STAs */
    MAPA_TS_STEER_OPPORTUNITY,      /**< its BSS, an opportunity, n STAs
                                         taken in turn from its two
                                         associated STAs */
} mapa_ts_steer;

/** Client Steering Request with one target BSS. */
extern void mapa_ts_steer_req(mapa_ts_frames *fr, const uint8_t dst[6],
                              const uint8_t peer[6], mapa_ts_steer shape,
                              unsigned int n_sta, uint16_t mid);

/**
 * Channel Selection Request with @p n_tlv Channel Preference TLVs, each
 * for a radio the agent does not have.
 */
extern void mapa_ts_chan_sel(mapa_ts_frames *fr, const uint8_t dst[6],
                             const uint8_t peer[6], unsigned int n_tlv,
                             uint16_t mid);

/**
 * Topology Response of @p peer whose AP Operational BSS TLV has one BSS
 * with an SSID of @p ssid_len bytes.
 */
extern void mapa_ts_topo_resp(mapa_ts_frames *fr, const uint8_t dst[6],
                              const uint8_t peer[6], unsigned int ssid_len,
                              uint16_t mid);

/**
 * Beacon Metrics Query for STA1 with one AP Channel Report and
 * @p n_elem element IDs.
 */
extern void mapa_ts_bcn_query(mapa_ts_frames *fr, const uint8_t dst[6],
                              const uint8_t peer[6], unsigned int n_elem,
                              uint16_t mid);

/**
 * Client Association Control Request that blocks MAPA_TS_ASSOC_MAX new
 * STAs on the BSS for good. @p req makes the STAs differ per request.
 */
extern void mapa_ts_assoc_ctrl(mapa_ts_frames *fr, const uint8_t dst[6],
                               const uint8_t peer[6], unsigned int req,
                               uint16_t mid);

/**
 * Service Prioritization Request that adds the rule @p rule_id, with a
 * DSCP Mapping Table.
 */
extern void mapa_ts_spr(mapa_ts_frames *fr, const uint8_t dst[6],
                        const uint8_t peer[6], uint32_t rule_id,
                        uint16_t mid);

/**
 * Topology Notification of @p peer with a Client Association Event: @p sta
 * joined a BSS of @p peer.
 */
extern void mapa_ts_topo_notif(mapa_ts_frames *fr, const uint8_t dst[6],
                               const uint8_t peer[6], const uint8_t sta[6],
                               uint16_t mid);

/**
 * Proxied Encap DPP for @p enrollee with a GAS Initial Response frame of
 * @p frame_len bytes.
 */
extern void mapa_ts_dpp_gas(mapa_ts_frames *fr, const uint8_t dst[6],
                            const uint8_t peer[6], const uint8_t enrollee[6],
                            unsigned int frame_len, uint16_t mid);

/** AP-Autoconfiguration Response of a controller with profile 3. */
extern void mapa_ts_ac_resp(mapa_ts_frames *fr, const uint8_t dst[6],
                            const uint8_t peer[6], uint16_t mid);

/** AP-Autoconfiguration WSC with the M2 @p m2 for the radio of the DUT. */
extern void mapa_ts_m2(mapa_ts_frames *fr, const uint8_t dst[6],
                       const uint8_t peer[6], const te_dbuf *m2,
                       uint16_t mid);

/** Requests whose TLV the agent walks by a count of the TLV. */
typedef enum mapa_ts_walk {
    MAPA_TS_WALK_UNASSOC = 0,   /**< Unassociated STA Link Metrics Query,
                                     channels */
    MAPA_TS_WALK_CAC,           /**< CAC Request, radios */
    MAPA_TS_WALK_CHAN_PREF,     /**< Channel Selection Request, op classes
                                     of a Channel Preference TLV */
    MAPA_TS_WALK_BCN_REPORT,    /**< Beacon Metrics Query, AP Channel
                                     Reports */
    MAPA_TS_WALK_STEER_TARGET,  /**< Client Steering Request, target BSSs */
    MAPA_TS_WALK_AP_MLD,        /**< AP MLD Configuration Request, MLDs */
    MAPA_TS_WALK_BSTA_MLD,      /**< bSTA MLD Configuration Request,
                                     affiliated bSTAs */
    MAPA_TS_WALK_NUM
} mapa_ts_walk;

extern int mapa_ts_walk_parse(const char *name);

/** Name of the handler of the agent for @p walk (D-10). */
extern const char *mapa_ts_walk_handler(mapa_ts_walk walk);

/** Whether the agent handles @p walk only from its controller. */
extern bool mapa_ts_walk_cntlr(mapa_ts_walk walk);

/**
 * Request @p walk whose TLV declares @p count entries and holds none.
 */
extern void mapa_ts_walk_req(mapa_ts_frames *fr, const uint8_t dst[6],
                             const uint8_t peer[6], mapa_ts_walk walk,
                             unsigned int count, uint16_t mid);

/* ------------------------------------------------------------------ */
/* WSC (mapa_ts_wsc.c)                                                 */
/* ------------------------------------------------------------------ */

/**
 * Build the M2 of a registrar for the M1 @p m1 of the agent: DH group 5,
 * the key derivation of WSC 2.0.7, an Encrypted Settings attribute of
 * @p n_blocks AES blocks whose plaintext ends in the padding byte @p pad,
 * and the Authenticator over M1 and M2. Pure logic on the engine.
 *
 * @return 0, TE_EPROTO when the M1 has no Enrollee Nonce, MAC or Public
 *         Key, or TE_EFAIL when OpenSSL fails.
 */
extern te_errno mapa_ts_wsc_m2(const uint8_t *m1, size_t m1_len,
                               uint8_t pad, unsigned int n_blocks,
                               te_dbuf *m2);

/* ------------------------------------------------------------------ */
/* Sending and the steps every test takes (mapa_ts.c)                  */
/* ------------------------------------------------------------------ */

/** Send the frames from the attacker agent, @p gap_us apart. */
extern te_errno mapa_ts_send(mapa_ts_ctx *ctx, const mapa_ts_frames *fr,
                             unsigned int gap_us);

/**
 * Send the frames from the attacker agent, then keep the 1905 frames of
 * type @p rx_mtype that the DUT sends within @p rx_ms (0xffff: any type).
 */
extern te_errno mapa_ts_xchg(mapa_ts_ctx *ctx, const mapa_ts_frames *tx,
                             unsigned int gap_us, uint16_t rx_mtype,
                             unsigned int rx_ms, unsigned int rx_max,
                             mapa_ts_frames *rx);

/** The TLV @p type of a CMDU frame, or NULL. */
extern const uint8_t *mapa_ts_frame_tlv(const uint8_t *frame, size_t len,
                                        uint8_t type, size_t *tlv_len);

/**
 * Topology Discovery of @p peer to the agent: ieee1905d learns the
 * neighbour and the agent handles the requests of @p peer.
 */
extern te_errno mapa_ts_hello(mapa_ts_ctx *ctx, const uint8_t peer[6]);

/**
 * Become the controller of the agent: catch its AP-Autoconfiguration
 * Search and answer it as a controller (decision D-17). The agent then
 * sends its M1.
 *
 * @param m1    Where to keep the WSC TLV of the first M1 that the agent
 *              sends, or NULL.
 *
 * @return 0 when the agent took @p peer as its controller (and sent an
 *         M1, when @p m1 is given).
 */
extern te_errno mapa_ts_become_cntlr(mapa_ts_ctx *ctx, const uint8_t peer[6],
                                     te_dbuf *m1);

/**
 * Send one request of @p peer and wait for the line that its handler
 * started.
 *
 * @param handler   Handler name that the agent logs (D-10), or NULL.
 *
 * @return whether the line came.
 */
extern bool mapa_ts_request(mapa_ts_ctx *ctx, const mapa_ts_frames *fr,
                            const char *handler);

/**
 * Whether the DUT still serves: the agent answers a ubus status call
 * within @p timeout_ms.
 */
extern bool mapa_ts_serves(mapa_ts_ctx *ctx, int timeout_ms);

/**
 * Judge how the DUT ended up after an attack. It reads how ieee1905d and
 * the agent ended up, names a fault by its sanitizer kind, the access and
 * the first DUT function of the stack, and checks that the agent still
 * serves.
 *
 * @param reached   The test saw the line that proves the frame reached
 *                  the code under test. When it is false and nothing
 *                  ended, the verdict is trace.target-not-reached.
 * @param verdict   The verdict to fail the test with.
 *
 * @return true when the test must fail with @p verdict.
 */
extern bool mapa_ts_judge(mapa_ts_ctx *ctx, bool reached, char *verdict,
                          size_t size);

/**
 * Call @p method of the ubus object @p obj in the DUT with the ubus CLI
 * (decision D-16). With @p send, send the event @p obj with the message
 * @p msg instead.
 *
 * @return 0, TE_ETIMEDOUT when no answer came, or the error of the run.
 */
extern te_errno mapa_ts_ubus(mapa_ts_ctx *ctx, bool send, const char *obj,
                             const char *method, const char *msg);

/** Plant the DPP Presence Announcement of MAPA_TS_ENROLLEE (D-16). */
extern te_errno mapa_ts_plant_chirp(mapa_ts_ctx *ctx);

/**
 * CPU time of the one process named @p name on the IUT agent, in clock
 * ticks (utime + stime).
 */
extern te_errno mapa_ts_cpu_ticks(mapa_ts_ctx *ctx, const char *name,
                                  unsigned long *ticks);

/**
 * Resident memory of the one process named @p name on the IUT agent (the
 * DUT container shares the process table of the host).
 *
 * @return 0, TE_ENOENT when no such process runs, TE_EEXIST when more
 *         than one runs, or the error of the RPC.
 */
extern te_errno mapa_ts_rss_kb(mapa_ts_ctx *ctx, const char *name,
                               unsigned int *kb);

/* ------------------------------------------------------------------ */
/* RPCs of agent/rpcs_mapa (mapa_ts_rpc.c)                             */
/* ------------------------------------------------------------------ */

extern te_errno rpc_mapa_l2_send(rcf_rpc_server *rpcs, const char *ifname,
                                 const mapa_ts_frames *fr,
                                 unsigned int gap_us, unsigned int *sent,
                                 int *err);

extern te_errno rpc_mapa_l2_xchg(rcf_rpc_server *rpcs, const char *ifname,
                                 const mapa_ts_frames *tx,
                                 unsigned int gap_us, uint16_t rx_mtype,
                                 unsigned int rx_timeout_ms,
                                 unsigned int rx_max, mapa_ts_frames *rx,
                                 unsigned int *sent, int *err);

typedef struct mapa_ts_proc_owner {
    int          pid;
    unsigned int ruid;
    unsigned int euid;
    unsigned int suid;
    unsigned int fsuid;
    unsigned int rss_kb;    /**< VmRSS, 0 for a kernel thread */
    unsigned long cpu_ticks;/**< utime + stime */
    char         name[64];
} mapa_ts_proc_owner;

extern te_errno rpc_mapa_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                                     mapa_ts_proc_owner **procs, size_t *n);

/* ------------------------------------------------------------------ */
/* Reporting                                                           */
/* ------------------------------------------------------------------ */

/** One value on a line graph of the MI log. */
extern void mapa_ts_chart(const char *tool, const char *name,
                          const char *title, double value);

/** Group issues by directory (host-baseline). */
extern void mapa_ts_issues_by_dir(const tapi_kernel_issues *src,
                                  tapi_kernel_issues *dst);

#ifdef __cplusplus
}
#endif
#endif /* __MAPA_TS_H__ */
