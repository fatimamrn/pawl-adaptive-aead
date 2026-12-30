/* Context: clinical, threat and link levels, virtual battery. */
#include "acm_ctx.h"

/* ---------------------------------------------------------------- hysteresis */
void
acm_hyst_init(acm_hyst_t *h, uint8_t nlevels, uint8_t initial_level,
              uint32_t hold_ms, uint32_t now_ms)
{
  h->nlevels = nlevels;
  h->level = (initial_level < nlevels) ? initial_level : (uint8_t)(nlevels - 1u);
  h->hold_ms = hold_ms;
  h->t_change_ms = now_ms;
}

acm_hyst_event_t
acm_hyst_step(acm_hyst_t *h, uint8_t raw_level, int raw_lower, uint32_t now_ms)
{
  if(raw_level >= h->nlevels) {
    raw_level = (uint8_t)(h->nlevels - 1u);
  }
  if(raw_level > h->level) {               /* escalation: immediate */
    h->level = raw_level;
    h->t_change_ms = now_ms;
    return ACM_HYST_UP;
  }
  if(raw_lower && h->level > 0u
     && (uint32_t)(now_ms - h->t_change_ms) >= h->hold_ms) {
    h->level--;                             /* one level only */
    h->t_change_ms = now_ms;
    return ACM_HYST_DOWN;
  }
  return ACM_HYST_NONE;
}

/* ---------------------------------------------------------------- NEWS2 (RCP 2017) */
uint8_t
acm_news2_score_rr(uint16_t v)
{
  if(v <= 8u) { return 3; }
  if(v <= 11u) { return 1; }
  if(v <= 20u) { return 0; }
  if(v <= 24u) { return 2; }
  return 3;
}

uint8_t
acm_news2_score_spo2_scale1(uint16_t v)
{
  if(v <= 91u) { return 3; }
  if(v <= 93u) { return 2; }
  if(v <= 95u) { return 1; }
  return 0;
}

uint8_t
acm_news2_score_pulse(uint16_t v)
{
  if(v <= 40u) { return 3; }
  if(v <= 50u) { return 1; }
  if(v <= 90u) { return 0; }
  if(v <= 110u) { return 1; }
  if(v <= 130u) { return 2; }
  return 3;
}

uint8_t
acm_news2_level(uint8_t s_rr, uint8_t s_spo2, uint8_t s_pulse)
{
  unsigned sum = (unsigned)s_rr + s_spo2 + s_pulse;
  if(sum >= 7u) { return 2; }
  if(sum >= 5u || s_rr == 3u || s_spo2 == 3u || s_pulse == 3u) { return 1; }
  return 0;
}

/* ---------------------------------------------------------------- running median */
int
acm_medwin_init(acm_medwin_t *m, uint8_t size)
{
  if(size == 0u || size > ACM_MEDWIN_MAX || (size % 2u) == 0u) {
    return -1;
  }
  m->size = size;
  m->count = 0;
  m->head = 0;
  return 0;
}

void
acm_medwin_push(acm_medwin_t *m, uint16_t v)
{
  m->buf[m->head] = v;
  m->head = (uint8_t)((m->head + 1u) % m->size);
  if(m->count < m->size) {
    m->count++;
  }
}

uint16_t
acm_medwin_median(const acm_medwin_t *m)
{
  uint16_t s[ACM_MEDWIN_MAX];
  uint8_t i, j, n = m->count;
  if(n == 0u) {
    return 0;
  }
  /* The stored samples are buf[0..count-1] (ring order is irrelevant here). */
  for(i = 0; i < n; i++) {
    uint16_t v = m->buf[i];
    j = i;
    while(j > 0u && s[j - 1u] > v) {     /* insertion sort, n <= 63 */
      s[j] = s[j - 1u];
      j--;
    }
    s[j] = v;
  }
  return s[(n - 1u) / 2u];                /* lower median */
}

/* ---------------------------------------------------------------- ETX levels */
uint8_t
acm_q_raw_level(uint16_t etx128, const uint16_t up[ACM_Q_LEVELS - 1])
{
  uint8_t l = 0, j;
  for(j = 0; j < ACM_Q_LEVELS - 1; j++) {
    if(etx128 > up[j]) {
      l = (uint8_t)(j + 1u);
    }
  }
  return l;
}

/* ---------------------------------------------------------------- virtual battery */
#define ACM_E_MAX_NJ ((int64_t)9000000000000000LL)   /* 9 MJ: keeps x1000 in int64 */
#define ACM_P_MAX_NW 1000000000u                      /* 1 W: keeps P*dt in uint64 */

int
acm_vbatt_init(acm_vbatt_t *b, int64_t e_init_nj, int64_t e_res_nj,
               uint32_t p_base_nw, uint32_t t_mis_ms, uint32_t now_ms)
{
  if(e_init_nj <= 0 || e_init_nj > ACM_E_MAX_NJ || e_res_nj < 0 || e_res_nj > e_init_nj
     || p_base_nw > ACM_P_MAX_NW || t_mis_ms == 0u || t_mis_ms >= 0x80000000u) {
    return -1;
  }
  b->e_nj = e_init_nj;
  b->e_res_nj = e_res_nj;
  b->p_base_nw = p_base_nw;
  b->t0_ms = now_ms;
  b->t_mis_ms = t_mis_ms;
  b->t_last_ms = now_ms;
  b->rem = 0;
  b->e_dyn_nj = 0;
  return 0;
}

void
acm_vbatt_advance(acm_vbatt_t *b, uint32_t now_ms)
{
  uint32_t dt = (uint32_t)(now_ms - b->t_last_ms);
  uint64_t acc = (uint64_t)b->p_base_nw * dt + b->rem;   /* pJ */
  b->e_nj -= (int64_t)(acc / 1000u);
  b->rem = (uint32_t)(acc % 1000u);
  b->t_last_ms = now_ms;
}

void
acm_vbatt_debit(acm_vbatt_t *b, uint32_t e_nj)
{
  b->e_nj -= (int64_t)e_nj;
  b->e_dyn_nj += (int64_t)e_nj;
}

acm_budget_status_t
acm_vbatt_budget_nw(const acm_vbatt_t *b, uint32_t now_ms, int64_t *p_budget_nw)
{
  uint32_t elapsed = (uint32_t)(now_ms - b->t0_ms);
  int64_t num;
  *p_budget_nw = 0;
  if(elapsed >= b->t_mis_ms) {
    return ACM_BUDGET_MISSION_END;
  }
  num = b->e_nj - b->e_res_nj;
  if(num <= 0) {
    return ACM_BUDGET_EXHAUSTED;
  }
  /* nJ / ms = uW; x1000 -> nW. num <= 9e15, so num * 1000 < 2^63. */
  *p_budget_nw = (num * 1000) / (int64_t)(b->t_mis_ms - elapsed);
  return ACM_BUDGET_OK;
}

/* ---------------------------------------------------------------- full context */
int
acm_ctx_cfg_check(const acm_ctx_cfg_t *c)
{
  int j;
  if(c->medwin_size == 0u || c->medwin_size > ACM_MEDWIN_MAX || (c->medwin_size % 2u) == 0u) {
    return -1;
  }
  for(j = 0; j < ACM_Q_LEVELS - 1; j++) {
    if(c->q_down[j] >= c->q_up[j]) { return -2; }
    if(j > 0 && (c->q_up[j] <= c->q_up[j - 1] || c->q_down[j] <= c->q_down[j - 1])) {
      return -3;
    }
  }
  if(c->q_up[ACM_Q_LEVELS - 2] >= ACM_Q_REP_INFEASIBLE) { return -4; }
  if(c->n_loc1 == 0u || c->n_loc2 < c->n_loc1 || c->n_loc2 > ACM_THETA_LOC_RING) {
    return -5;
  }
  if(c->h_c_ms >= 0x80000000u || c->h_q_ms >= 0x80000000u || c->h_theta_ms >= 0x80000000u
     || c->w_theta_ms >= 0x80000000u || c->t_hb_ms == 0u || c->t_hb_ms >= 0x40000000u) {
    return -6;
  }
  return 0;
}

int
acm_ctx_init(acm_ctx_t *x, const acm_ctx_cfg_t *cfg, int64_t e_init_nj,
             int64_t e_res_nj, uint32_t p_base_nw, uint32_t t_mis_ms, uint32_t now_ms)
{
  if(acm_ctx_cfg_check(cfg) != 0) {
    return -1;
  }
  x->cfg = *cfg;
  (void)acm_medwin_init(&x->med_rr, cfg->medwin_size);
  (void)acm_medwin_init(&x->med_spo2, cfg->medwin_size);
  (void)acm_medwin_init(&x->med_pulse, cfg->medwin_size);
  x->c_raw = 1;                           /* fail-safe: criticality unknown -> 1 */
  x->etx128 = ACM_Q_REP_INFEASIBLE;        /* no preferred parent yet */
  x->q_raw = ACM_Q_LEVELS - 1;
  x->theta_gw = 0;
  x->hb_seen = 0;                          /* fail-safe: no heartbeat yet -> theta_hb = 1 */
  x->t_hb_last_ms = now_ms;
  x->loc_count = 0;
  x->loc_head = 0;
  x->theta_raw = 1;
  x->theta2_entered = 0;
  /* Start at the raw levels: c 1 (unknown), q infeasible, theta 1 (no heartbeat). */
  acm_hyst_init(&x->c, 3, 1, cfg->h_c_ms, now_ms);
  acm_hyst_init(&x->q, ACM_Q_LEVELS, ACM_Q_LEVELS - 1, cfg->h_q_ms, now_ms);
  acm_hyst_init(&x->theta, 3, 1, cfg->h_theta_ms, now_ms);
  return acm_vbatt_init(&x->batt, e_init_nj, e_res_nj, p_base_nw, t_mis_ms, now_ms);
}

void
acm_ctx_push_vitals(acm_ctx_t *x, uint16_t rr, uint16_t spo2, uint16_t pulse)
{
  acm_medwin_push(&x->med_rr, rr);
  acm_medwin_push(&x->med_spo2, spo2);
  acm_medwin_push(&x->med_pulse, pulse);
  x->c_raw = acm_news2_level(acm_news2_score_rr(acm_medwin_median(&x->med_rr)),
                             acm_news2_score_spo2_scale1(acm_medwin_median(&x->med_spo2)),
                             acm_news2_score_pulse(acm_medwin_median(&x->med_pulse)));
}

void
acm_ctx_set_c_raw(acm_ctx_t *x, uint8_t c_raw)
{
  x->c_raw = (c_raw > 2u) ? 2u : c_raw;
}

void
acm_ctx_set_etx(acm_ctx_t *x, uint16_t etx128)
{
  x->etx128 = etx128;
}

void
acm_ctx_on_gw_msg(acm_ctx_t *x, uint32_t now_ms, uint8_t theta_gw, int is_heartbeat)
{
  x->theta_gw = (theta_gw > 2u) ? 2u : theta_gw;
  if(is_heartbeat) {
    x->hb_seen = 1;
    x->t_hb_last_ms = now_ms;
  }
}

void
acm_ctx_on_local_failure(acm_ctx_t *x, uint32_t now_ms)
{
  x->loc_ring[x->loc_head] = now_ms;
  x->loc_head = (uint8_t)((x->loc_head + 1u) % ACM_THETA_LOC_RING);
  if(x->loc_count < ACM_THETA_LOC_RING) {
    x->loc_count++;
  }
}

uint8_t
acm_ctx_theta_hb(const acm_ctx_t *x, uint32_t now_ms)
{
  if(!x->hb_seen) {
    return 1;
  }
  return ((uint32_t)(now_ms - x->t_hb_last_ms) > 2u * x->cfg.t_hb_ms) ? 1u : 0u;
}

uint8_t
acm_ctx_theta_loc(const acm_ctx_t *x, uint32_t now_ms)
{
  uint8_t i, n = 0;
  for(i = 0; i < x->loc_count; i++) {
    if((uint32_t)(now_ms - x->loc_ring[i]) < x->cfg.w_theta_ms) {
      n++;
    }
  }
  if(n >= x->cfg.n_loc2) { return 2; }
  if(n >= x->cfg.n_loc1) { return 1; }
  return 0;
}

uint8_t
acm_ctx_update(acm_ctx_t *x, uint32_t now_ms)
{
  uint8_t ev = 0, hb, loc, lq;
  int q_lower;

  if(acm_hyst_step(&x->c, x->c_raw, x->c_raw < x->c.level, now_ms) == ACM_HYST_UP) {
    ev |= 1u;
  }

  x->q_raw = acm_q_raw_level(x->etx128, x->cfg.q_up);
  lq = x->q.level;
  q_lower = (lq > 0u) && (x->etx128 <= x->cfg.q_down[lq - 1u]);
  if(acm_hyst_step(&x->q, x->q_raw, q_lower, now_ms) == ACM_HYST_UP) {
    ev |= 2u;
  }

  hb = acm_ctx_theta_hb(x, now_ms);
  loc = acm_ctx_theta_loc(x, now_ms);
  x->theta_raw = x->theta_gw;
  if(loc > x->theta_raw) { x->theta_raw = loc; }
  if(hb > x->theta_raw) { x->theta_raw = hb; }
  if(acm_hyst_step(&x->theta, x->theta_raw, x->theta_raw < x->theta.level, now_ms)
     == ACM_HYST_UP) {
    ev |= 4u;
    if(x->theta.level == 2u) {
      x->theta2_entered = 1;
    }
  }

  acm_vbatt_advance(&x->batt, now_ms);
  return ev;
}

uint16_t
acm_ctx_q_rep(const acm_ctx_t *x)
{
  if(x->q.level >= ACM_Q_LEVELS - 1) {
    return ACM_Q_REP_INFEASIBLE;
  }
  return x->cfg.q_up[x->q.level];
}
