/* Core of the patient node, without radio and clock. */
#ifndef ACM_NODE_H_
#define ACM_NODE_H_

#include <stddef.h>
#include <stdint.h>
#include "acm_ctx.h"
#include "acm_decide.h"
#include "acm_baseline.h"
#include "acm_kdf.h"
#include "acm_store.h"
#include "acm_frame.h"

#define ACM_NODE_OK        0
#define ACM_NODE_ENOPROV   1   /* no valid stored key schedule: not provisioned */
#define ACM_NODE_ESTORE    2   /* flash store error: the node does not transmit */
#define ACM_NODE_EINIT     3   /* invalid configuration (ctx or decide) */
#define ACM_NODE_EHYP      4   /* a hypo */
#define ACM_NODE_FRAME_MAX 128

#define ACM_NODE_KIND_WAVE  0
#define ACM_NODE_KIND_VITAL 1
#define ACM_NODE_KIND_ALARM 2

/* record replay */
typedef int16_t (*acm_node_sample_t)(void *arg, uint32_t s);
typedef void (*acm_node_vital_t)(void *arg, uint32_t sec, uint16_t out[3]);

typedef struct {
  const uint8_t *ms;
  size_t ms_len;
  const uint8_t *salt;
  size_t salt_len;
  uint8_t id_s[ACM_FRAME_ID_LEN];
  acm_ctx_cfg_t ctx;
  acm_decide_cfg_t dec;
  uint16_t qrep[3];
  uint32_t store_k;                 /* epochs reserved per flash write */
  uint8_t tight_budget;             /* 1: midway between the cheapest rank-1 and rank-2 configs */
  uint32_t sweep_t0_ms, sweep_t1_ms;
  uint16_t sweep_frames;            /* 0: no sweep */
  uint32_t alert_min_ms;            /* node-side ALERT acceptance rate limit */
  int64_t e0_rx_dpj, eb_rx_dpj;     /* received-frame radio model, 0.1 pJ */
  uint32_t e_r_nj, e_st_nj, e_er_nj; /* ratchet, record write, page erase */
  uint32_t n_rk[3];                 /* key-ratchet period, frames per epoch, rows 0 1 2 */
  uint8_t esc_ratchet;              /* 1: ratchet at every rise of c or theta */
  uint8_t floor_off;                /* 1: WAVE decision with r_min = 1 (E8 ablation, 5.2a6c) */
  uint8_t policy;                   /* acm_pol_t of the WAVE class */
  uint16_t ws_alpha_permille;       /* Weighted-Sum alpha x 1000 */
  acm_node_sample_t wave_fn;        /* NULL: synthetic samples (sample index, E0) */
  acm_node_vital_t vital_fn;        /* NULL: constant vitals 16, 98, 72 (E0) */
  void *src_arg;                    /* argument of wave_fn and vital_fn */
  int64_t eovh_dpj;                 /* fixed application-side cost of one sent frame, 0.1 pJ, * in the battery and in E_pkt */
} acm_node_cfg_t;

typedef struct {
  uint8_t kind, p, b, n, c, th, sweep;
  uint8_t sw;                       /* acm_switch_t of the decision (WAVE), 0 otherwise */
  uint32_t epoch;
  uint16_t seq;
  uint8_t len;
  uint32_t t_ms;
  uint32_t s0;                      /* WAVE: index of the first sample (counted from boot) */
} acm_node_tx_t;

typedef struct {
  long frames, wave, vital, alarm, sweep, viol, seal_err, eseq, epochs, store_writes;
  long sw_forced, sw_vol, sw_fs, rx_ok, rx_hb, rx_alert, rx_alert_drop, rx_fail, rx_stale;
  long rx_frames, erases;
  long rk_esc, rk_per;              /* ratchets at an escalation, periodic ratchets (N_rk) */
} acm_node_stats_t;

typedef void (*acm_node_send_t)(void *arg, const uint8_t *frame, size_t len,
                                const acm_node_tx_t *info);

typedef struct {
  acm_node_cfg_t cfg;
  acm_ctx_t ctx;
  acm_decide_t dec;
  acm_kdf_t ks;
  acm_store_t store;
  acm_frame_tx_t tx;
  acm_frame_rx_t rx;
  uint32_t t0_ms;                   /* boot time: sample 0 */
  uint32_t s;                       /* samples taken into the buffer since boot */
  uint32_t count;                   /* samples buffered, not yet sent */
  uint32_t b_cur;                   /* current batch target (0 before the first decision) */
  uint32_t next_vital;              /* index of the next VITAL second */
  uint8_t cur_p;                    /* profile of the last WAVE frame (0: none) */
  uint8_t prev_c, prev_th;
  uint8_t halted;
  int budget_ok;
  int64_t budget_nw;
  uint32_t boot_epoch;
  uint16_t d_net_ms;
  uint32_t sweep_i;
  uint32_t t_alert_ms;
  uint8_t alert_seen;
  uint8_t mission;                  /* 1 after acm_node_mission_start: budget from eq. 3 */
  uint8_t static_idx;               /* configuration of a static policy */
  uint8_t pol_started;              /* a static policy has made its first decision */
  acm_wsum_t ws;                    /* state of the Weighted-Sum policy */
  int64_t e_acc128;                 /* energy not yet moved to the battery, 1/128 of 0.1 pJ */
  acm_node_stats_t st;
} acm_node_t;

/* provisioning step: store (epoch 0, PRK_0 = Extract(salt, MS)) */
int acm_node_provision(acm_node_t *n, const acm_node_cfg_t *cfg);
/* boot: see above; n->boot_epoch = first epoch used after this boot */
int acm_node_boot(acm_node_t *n, const acm_node_cfg_t *cfg, uint32_t now_ms);
/* time (ms, same clock as now_ms) at which the next WAVE frame is due */
uint32_t acm_node_due_ms(const acm_node_t *n);
/* forms every frame due at now_ms (WAVE, VITAL, ALARM); asn = TSCH ASN (5 bytes) */
void acm_node_tick(acm_node_t *n, uint32_t now_ms, uint8_t asn_ms1b, uint32_t asn_ls4b,
                   uint16_t etx128, acm_node_send_t send, void *arg);
/* downlink frame received; returns the acm_frame code */
int acm_node_downlink(acm_node_t *n, uint32_t now_ms, const uint8_t *frame, size_t len);
void acm_node_set_budget(acm_node_t *n, int64_t p_budget_nw);
/* start of the mission */
int acm_node_mission_start(acm_node_t *n, uint32_t now_ms, int64_t e_init_nj, uint32_t t_mis_ms);

#endif /* ACM_NODE_H_ */
