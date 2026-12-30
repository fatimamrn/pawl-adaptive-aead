/* Context: clinical, threat and link levels, virtual battery. */
#ifndef ACM_CTX_H_
#define ACM_CTX_H_

#include <stdint.h>

/* ---------------------------------------------------------------- hysteresis */
typedef enum { ACM_HYST_NONE = 0,
               ACM_HYST_UP = 1,
               ACM_HYST_DOWN = 2 } acm_hyst_event_t;

typedef struct {
  uint8_t level;        /* filtered level, 0..nlevels-1 */
  uint8_t nlevels;
  uint32_t hold_ms;     /* minimum time at a level before a one-level descent */
  uint32_t t_change_ms; /* time of the last level change (or of init) */
} acm_hyst_t;

void acm_hyst_init(acm_hyst_t *h, uint8_t nlevels, uint8_t initial_level,
                   uint32_t hold_ms, uint32_t now_ms);
acm_hyst_event_t acm_hyst_step(acm_hyst_t *h, uint8_t raw_level, int raw_lower,
                               uint32_t now_ms);

/* ---------------------------------------------------------------- NEWS2 */
uint8_t acm_news2_score_rr(uint16_t rr_per_min);
uint8_t acm_news2_score_spo2_scale1(uint16_t spo2_percent);
uint8_t acm_news2_score_pulse(uint16_t pulse_per_min);
/* Partial-score level: 2 if sum >= 7; 1 if sum in * {5, 6} or any single score is 3; else 0. */
uint8_t acm_news2_level(uint8_t s_rr, uint8_t s_spo2, uint8_t s_pulse);

/* ---------------------------------------------------------------- running median */
#define ACM_MEDWIN_MAX 63
typedef struct {
  uint16_t buf[ACM_MEDWIN_MAX];
  uint8_t size;   /* configured window length (odd, 1..ACM_MEDWIN_MAX) */
  uint8_t count;  /* samples stored, <= size */
  uint8_t head;   /* next write index */
} acm_medwin_t;

int acm_medwin_init(acm_medwin_t *m, uint8_t size);   /* 0 ok, -1 bad size */
void acm_medwin_push(acm_medwin_t *m, uint16_t v);
/* Lower median of the stored samples (exact median when count is odd); * returns 0 if empty. */
uint16_t acm_medwin_median(const acm_medwin_t *m);

/* ---------------------------------------------------------------- ETX levels */
#define ACM_Q_LEVELS         4          /* 0..2 usable link levels, 3 = no usable parent */
#define ACM_Q_REP_INFEASIBLE 0xFFFFu
/* Raw (memoryless) level: number of up thresholds strictly exceeded. */
uint8_t acm_q_raw_level(uint16_t etx128, const uint16_t up[ACM_Q_LEVELS - 1]);

/* ---------------------------------------------------------------- virtual battery */
typedef enum {
  ACM_BUDGET_OK = 0,
  ACM_BUDGET_EXHAUSTED = 1,  /* e <= e_res: budget reported as 0 */
  ACM_BUDGET_MISSION_END = 2 /* t >= T_mis: budget undefined, reported as 0 */
} acm_budget_status_t;

typedef struct {
  int64_t e_nj;          /* remaining energy */
  int64_t e_res_nj;      /* reserve e_res */
  uint32_t p_base_nw;    /* background power P_base, <= 1e9 nW */
  uint32_t t0_ms;        /* mission start */
  uint32_t t_mis_ms;     /* mission duration T_mis */
  uint32_t t_last_ms;    /* last time the background term was charged */
  uint32_t rem;          /* remainder of p_base_nw * dt_ms / 1000, in pJ, < 1000 */
  int64_t e_dyn_nj;      /* total debited by packets and receptions (dynamic part) */
} acm_vbatt_t;

int acm_vbatt_init(acm_vbatt_t *b, int64_t e_init_nj, int64_t e_res_nj,
                   uint32_t p_base_nw, uint32_t t_mis_ms, uint32_t now_ms);
void acm_vbatt_advance(acm_vbatt_t *b, uint32_t now_ms);   /* charges P_base * dt */
void acm_vbatt_debit(acm_vbatt_t *b, uint32_t e_nj);       /* E_pkt or E_rx */
/* Guide eq. 3 after acm_vbatt_advance(b, now_ms): floor((e - e_res) / (T_mis - t)) in nW. */
acm_budget_status_t acm_vbatt_budget_nw(const acm_vbatt_t *b, uint32_t now_ms,
                                        int64_t *p_budget_nw);

/* ---------------------------------------------------------------- full context */
#define ACM_THETA_LOC_RING 8

typedef struct {
  /* criticality */
  uint8_t medwin_size;                 /* odd, e.g. 31 samples at 1 Hz */
  uint32_t h_c_ms;
  /* link quality */
  uint16_t q_up[ACM_Q_LEVELS - 1];     /* etx128 up thresholds, increasing */
  uint16_t q_down[ACM_Q_LEVELS - 1];   /* etx128 down thresholds, q_down[j] < q_up[j] */
  uint32_t h_q_ms;
  /* threat */
  uint32_t h_theta_ms;
  uint32_t t_hb_ms;                    /* heartbeat period T_hb */
  uint32_t w_theta_ms;                 /* local failure window W_theta */
  uint8_t n_loc1, n_loc2;              /* failures in window for theta_loc = 1 / 2 */
} acm_ctx_cfg_t;

typedef struct {
  acm_ctx_cfg_t cfg;
  acm_medwin_t med_rr, med_spo2, med_pulse;
  acm_hyst_t c, q, theta;
  uint8_t c_raw, q_raw, theta_raw;
  uint16_t etx128;
  uint8_t theta_gw;
  uint8_t hb_seen;
  uint32_t t_hb_last_ms;
  uint32_t loc_ring[ACM_THETA_LOC_RING];
  uint8_t loc_count;                   /* events stored, <= ACM_THETA_LOC_RING */
  uint8_t loc_head;
  uint8_t theta2_entered;              /* set when filtered theta rises to 2 (ratchet) */
  acm_vbatt_t batt;
} acm_ctx_t;

int acm_ctx_cfg_check(const acm_ctx_cfg_t *cfg);   /* 0 ok, negative = which check */
/* Fail-safe start */
int acm_ctx_init(acm_ctx_t *x, const acm_ctx_cfg_t *cfg, int64_t e_init_nj,
                 int64_t e_res_nj, uint32_t p_base_nw, uint32_t t_mis_ms,
                 uint32_t now_ms);

/* Inputs (any order, any time) */
void acm_ctx_push_vitals(acm_ctx_t *x, uint16_t rr, uint16_t spo2, uint16_t pulse);
void acm_ctx_set_c_raw(acm_ctx_t *x, uint8_t c_raw);  /* external source (MIT-BIH) */
void acm_ctx_set_etx(acm_ctx_t *x, uint16_t etx128);  /* 0xFFFF = no preferred parent */
void acm_ctx_on_gw_msg(acm_ctx_t *x, uint32_t now_ms, uint8_t theta_gw, int is_heartbeat);
void acm_ctx_on_local_failure(acm_ctx_t *x, uint32_t now_ms);

/* Raw threat sources at now_ms */
uint8_t acm_ctx_theta_hb(const acm_ctx_t *x, uint32_t now_ms);
uint8_t acm_ctx_theta_loc(const acm_ctx_t *x, uint32_t now_ms);

/* Re-evaluate all filtered levels */
uint8_t acm_ctx_update(acm_ctx_t *x, uint32_t now_ms);
/* Conservative ETX used for latency (A3): upper threshold of the level. */
uint16_t acm_ctx_q_rep(const acm_ctx_t *x);

#endif /* ACM_CTX_H_ */
