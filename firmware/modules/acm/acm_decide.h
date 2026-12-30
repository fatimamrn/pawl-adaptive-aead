/* Algorithm 1: choice of the profile and the batch size. */
#ifndef ACM_DECIDE_H_
#define ACM_DECIDE_H_

#include <stdint.h>
#include "acm_profiles.h"

#define ACM_DEC_NB_MAX       4
#define ACM_DEC_NCFG_MAX     (5 * ACM_DEC_NB_MAX)
#define ACM_DEC_NONE         0xFFu
#define ACM_DEC_Q_INF        0xFFFFu
#define ACM_DEC_Q_ENERGY_INF 512u    /* ETX 4 = MRHOF MAX_LINK_METRIC */
#define ACM_DEC_F_MAX        10000u      /* bounds that keep every comparison exact in int64 */
#define ACM_DEC_B_MAX        64u
#define ACM_DEC_E128_MAX     ((int64_t)1 << 46)
#define ACM_DEC_EOVH_MAX     10000000000LL   /* 1 mJ in 0.1 pJ */

typedef struct {
  /* class WAVE */
  uint16_t f_hz;                 /* sampling frequency f_k */
  uint8_t s_k, h_app;            /* bytes per sample, application header bytes */
  uint8_t nb;                    /* number of batch sizes, 1..ACM_DEC_NB_MAX */
  uint8_t b_set[ACM_DEC_NB_MAX]; /* batch sizes, increasing */
  uint32_t dmax_us;              /* deadline D_k^max */
  /* frame and radio model */
  uint8_t h_hdr_fcs;             /* measured MAC + 6LoWPAN + UDP headers incl. FCS (41) */
  int64_t e0_dpj;                /* E0, 0.1 pJ */
  int64_t eb_dpj;                /* eB per byte, 0.1 pJ */
  uint32_t p_base_nw, p_fix_nw;
  uint32_t cap_mcps;             /* capacity C reserved for the flow, millicells per second */
  uint32_t t_sf_us;              /* slotframe period used by the flow */
  uint8_t hops;
  uint32_t f_cpu_hz;             /* 72 000 000 */
  /* switching */
  uint32_t t_h_ms, t_dw_ms;
  uint16_t delta_permille;       /* delta x 1000, < 1000 */
} acm_decide_cfg_t;

typedef struct {
  uint8_t p, b, rank, n, L, l_ok, cap_ok;
  int64_t ecpu_dpj, eframe_dpj;
  uint32_t tcpu_us, base_us;
} acm_dec_item_t;

typedef struct {
  acm_decide_cfg_t cfg;
  uint8_t ncfg;
  acm_dec_item_t item[ACM_DEC_NCFG_MAX];
  uint8_t cur;                   /* index of a_cur, ACM_DEC_NONE before the first decision */
  uint32_t t_last_ms;
  uint8_t cand;
  uint32_t t_cand_ms;
  /* per-q_rep cache */
  uint8_t c_valid;
  uint16_t c_q;
  int64_t c_e128[ACM_DEC_NCFG_MAX];     /* acm_decide_e128(item, c_q) */
  int64_t c_need_nw[ACM_DEC_NCFG_MAX];  /* ceil(f x 128 E_pkt / (b x 1280000)) */
  uint8_t c_d_ok[ACM_DEC_NCFG_MAX];     /* acm_decide_d_us(item, c_q) <= dmax_us */
  int64_t eovh_dpj;              /* E_ovh set by acm_decide_set_eovh, 0.1 pJ */
} acm_decide_t;

typedef enum {
  ACM_SW_NONE = 0,
  ACM_SW_INITIAL = 1,
  ACM_SW_FORCED = 2,
  ACM_SW_VOLUNTARY = 3,
  ACM_SW_FAILSAFE = 4            /* F empty, a_cur no longer meets the floor */
} acm_switch_t;

typedef struct {
  uint8_t idx;                   /* configuration used for the next packet */
  uint8_t star;                  /* a* (ACM_DEC_NONE if F empty) */
  acm_switch_t sw;
  uint8_t f_empty, b_empty;
  uint8_t error;                 /* 1: no configuration meets floor, L and capacity */
} acm_decision_t;

/* 0 ok; negative = invalid configuration (-3 */
int acm_decide_init(acm_decide_t *d, const acm_decide_cfg_t *cfg,
                    const uint16_t q_levels_rep[3]);
acm_decision_t acm_decide_step(acm_decide_t *d, uint8_t r_min, uint16_t q_rep,
                               int budget_ok, int64_t p_budget_nw, uint32_t now_ms);

int acm_decide_set_eovh(acm_decide_t *d, int64_t eovh_dpj);

/* helpers (also used for P_fix and by the tests) */
int64_t acm_decide_e128(const acm_dec_item_t *it, uint16_t q_rep);   /* 128 x E_pkt, 0.1 pJ */
uint64_t acm_decide_d_us(const acm_decide_t *d, const acm_dec_item_t *it, uint16_t q_rep);
int acm_decide_in_f(const acm_decide_t *d, uint8_t i, uint8_t r_min, uint16_t q_rep);
int acm_decide_afford(const acm_decide_t *d, uint8_t i, uint16_t q_rep, int budget_ok,
                      int64_t p_budget_nw);
/* 1 if J(i) < J(j) (strictly), exact */
int acm_decide_j_less(const acm_decide_t *d, uint8_t i, uint8_t j, uint16_t q_rep);

#endif /* ACM_DECIDE_H_ */
