/* Algorithm 1: choice of the profile and the batch size. */
#include "acm_decide.h"

#define D_INF ((uint64_t)UINT64_MAX)

static uint32_t
ceil_div_u64(uint64_t a, uint64_t b)
{
  return (uint32_t)((a + b - 1u) / b);
}

int64_t
acm_decide_e128(const acm_dec_item_t *it, uint16_t q_rep)
{
  int64_t q = (q_rep == ACM_DEC_Q_INF) ? (int64_t)ACM_DEC_Q_ENERGY_INF : (int64_t)q_rep;
  return it->ecpu_dpj * 128 + q * it->eframe_dpj;
}

uint64_t
acm_decide_d_us(const acm_decide_t *d, const acm_dec_item_t *it, uint16_t q_rep)
{
  uint64_t dnet;
  if(q_rep == ACM_DEC_Q_INF) {
    return D_INF;
  }
  dnet = ((uint64_t)d->cfg.hops * q_rep * d->cfg.t_sf_us + 127u) / 128u;
  return (uint64_t)it->base_us + it->tcpu_us + dnet;
}

/* allowed by the floor, the frame size and the cell capacity */
static int
in_g(const acm_decide_t *d, uint8_t i, uint8_t r_min)
{
  const acm_dec_item_t *it = &d->item[i];
  return it->rank >= r_min && it->l_ok && it->cap_ok;
}

/* meets the deadline */
static int
d_ok(const acm_decide_t *d, uint8_t i, uint16_t q_rep)
{
  return acm_decide_d_us(d, &d->item[i], q_rep) <= d->cfg.dmax_us;
}

int
acm_decide_in_f(const acm_decide_t *d, uint8_t i, uint8_t r_min, uint16_t q_rep)
{
  return in_g(d, i, r_min) && d_ok(d, i, q_rep);
}

/* power needed by the configuration */
static int64_t
need_nw(const acm_decide_t *d, uint8_t i, int64_t e128)
{
  int64_t lhs = (int64_t)d->cfg.f_hz * e128;
  int64_t den = (int64_t)d->item[i].b * 1280000;
  return (lhs + den - 1) / den;
}

static int
afford_need(const acm_decide_t *d, int64_t need, int budget_ok, int64_t p_budget_nw)
{
  int64_t room = p_budget_nw - (int64_t)d->cfg.p_base_nw - (int64_t)d->cfg.p_fix_nw;
  if(!budget_ok || room < 0) {
    return 0;
  }
  return need <= room;
}

/* fits in the power left by the battery */
int
acm_decide_afford(const acm_decide_t *d, uint8_t i, uint16_t q_rep, int budget_ok,
                  int64_t p_budget_nw)
{
  return afford_need(d, need_nw(d, i, acm_decide_e128(&d->item[i], q_rep)), budget_ok,
                     p_budget_nw);
}

/* J(i) < J(j) with J = E_pkt / (8 b s_k): e_i b_j < e_j b_i (exact) */
static int
j_less_e(const acm_decide_t *d, uint8_t i, int64_t e_i, uint8_t j, int64_t e_j)
{
  return e_i * d->item[j].b < e_j * d->item[i].b;
}

int
acm_decide_j_less(const acm_decide_t *d, uint8_t i, uint8_t j, uint16_t q_rep)
{
  return j_less_e(d, i, acm_decide_e128(&d->item[i], q_rep), j,
                  acm_decide_e128(&d->item[j], q_rep));
}

/* cached forms, valid after refresh(d, q_rep) */
static int
jl(const acm_decide_t *d, uint8_t i, uint8_t j)
{
  return j_less_e(d, i, d->c_e128[i], j, d->c_e128[j]);
}

static int
in_f_c(const acm_decide_t *d, uint8_t i, uint8_t r_min)
{
  return in_g(d, i, r_min) && d->c_d_ok[i];
}

static int
afford_c(const acm_decide_t *d, uint8_t i, int budget_ok, int64_t p_budget_nw)
{
  return afford_need(d, d->c_need_nw[i], budget_ok, p_budget_nw);
}

static void
refresh(acm_decide_t *d, uint16_t q_rep)
{
  uint8_t i;
  if(d->c_valid && d->c_q == q_rep) {
    return;
  }
  for(i = 0; i < d->ncfg; i++) {
    d->c_e128[i] = acm_decide_e128(&d->item[i], q_rep);
    d->c_need_nw[i] = need_nw(d, i, d->c_e128[i]);
    d->c_d_ok[i] = (uint8_t)d_ok(d, i, q_rep);
  }
  d->c_q = q_rep;
  d->c_valid = 1;
}

/* J(a) <= (1 - delta) J(cur) */
static int
j_gain(const acm_decide_t *d, uint8_t a, uint8_t cur)
{
  return d->c_e128[a] * d->item[cur].b * 1000
         <= d->c_e128[cur] * d->item[a].b
                * (int64_t)(1000u - d->cfg.delta_permille);
}

int
acm_decide_init(acm_decide_t *d, const acm_decide_cfg_t *cfg, const uint16_t q_levels_rep[3])
{
  uint8_t p, k, i, r, ql;
  const acm_decide_cfg_t *c = cfg;
  if(c->f_hz == 0u || c->f_hz > ACM_DEC_F_MAX || c->s_k == 0u || c->nb == 0u || c->nb > ACM_DEC_NB_MAX
     || c->f_cpu_hz == 0u || c->delta_permille >= 1000u || c->hops == 0u
     || c->t_h_ms >= 0x80000000u || c->t_dw_ms >= 0x80000000u) {
    return -1;
  }
  for(k = 0; k < c->nb; k++) {
    if(c->b_set[k] == 0u || c->b_set[k] > ACM_DEC_B_MAX
       || (k > 0 && c->b_set[k] <= c->b_set[k - 1])) {
      return -2;
    }
  }
  d->cfg = *c;
  d->ncfg = 0;
  for(p = 1; p <= 5; p++) {
    const acm_profile_t *pr = &acm_profiles[p - 1];
    for(k = 0; k < c->nb; k++) {
      acm_dec_item_t *it = &d->item[d->ncfg++];
      uint32_t n = (uint32_t)c->b_set[k] * c->s_k + c->h_app;
      uint32_t L = (uint32_t)c->h_hdr_fcs + pr->overhead + n;
      it->p = p;
      it->b = c->b_set[k];
      it->rank = pr->rank;
      it->l_ok = (uint8_t)(L <= 127u && n <= ACM_PROF_NMAX);
      it->n = (uint8_t)(n > 255u ? 255u : n);
      it->L = (uint8_t)(L > 255u ? 255u : L);
      it->cap_ok = (uint8_t)((uint64_t)c->f_hz * 1000u <= (uint64_t)c->cap_mcps * it->b);
      if(it->l_ok) {
        uint32_t cyc = pr->cycles[ACM_PROF_OP_E][n];
        it->ecpu_dpj = (int64_t)cyc * pr->e_dpj_per_cycle[ACM_PROF_OP_E];
        it->tcpu_us = ceil_div_u64((uint64_t)cyc * 1000000u, c->f_cpu_hz);
      } else {
        it->ecpu_dpj = 0;
        it->tcpu_us = 0;
      }
      it->eframe_dpj = c->e0_dpj + c->eb_dpj * (int64_t)(L + 6u);
      it->base_us = ceil_div_u64((uint64_t)(it->b - 1u) * 1000000u, c->f_hz);
      /* model sanity and overflow bounds (exact comparisons need 128 E_pkt <= 2^46) */
      if(it->l_ok && (it->eframe_dpj <= 0 || it->ecpu_dpj < 0 || acm_decide_e128(it, ACM_DEC_Q_INF) > ACM_DEC_E128_MAX)) {
        return -3;
      }
    }
  }
  d->cur = ACM_DEC_NONE;
  d->cand = ACM_DEC_NONE;
  d->t_last_ms = 0;
  d->t_cand_ms = 0;
  d->c_valid = 0;
  d->c_q = 0;
  d->eovh_dpj = 0;
  /* deployment check: for every floor r in {1, 2} and usable q level, F is not empty */
  for(r = 1; r <= 2; r++) {
    for(ql = 0; ql < 3; ql++) {
      int ok = 0;
      for(i = 0; i < d->ncfg; i++) {
        ok |= acm_decide_in_f(d, i, r, q_levels_rep[ql]);
      }
      if(!ok) {
        return 1 + (int)(r - 1u) * 3 + (int)ql;
      }
    }
  }
  return 0;
}

int
acm_decide_set_eovh(acm_decide_t *d, int64_t eovh_dpj)
{
  uint8_t i;
  if(eovh_dpj < 0 || eovh_dpj > ACM_DEC_EOVH_MAX || d->eovh_dpj != 0) {
    return -1;
  }
  for(i = 0; i < d->ncfg; i++) {             /* bound first: nothing changes on a refusal */
    acm_dec_item_t it = d->item[i];
    it.ecpu_dpj += eovh_dpj;
    if(d->item[i].l_ok && acm_decide_e128(&it, ACM_DEC_Q_INF) > ACM_DEC_E128_MAX) {
      return -1;
    }
  }
  for(i = 0; i < d->ncfg; i++) {
    if(d->item[i].l_ok) {
      d->item[i].ecpu_dpj += eovh_dpj;
    }
  }
  d->eovh_dpj = eovh_dpj;
  d->c_valid = 0;                            /* the cached q-terms hold the old E_pkt */
  return 0;
}

static uint8_t
select_star(const acm_decide_t *d, uint8_t r_min, int budget_ok,
            int64_t p_budget_nw, uint8_t *b_empty)
{
  uint8_t i, best = ACM_DEC_NONE, cheap = ACM_DEC_NONE;
  for(i = 0; i < d->ncfg; i++) {
    if(!in_f_c(d, i, r_min)) {
      continue;
    }
    if(cheap == ACM_DEC_NONE || jl(d, i, cheap)) {
      cheap = i;
    }
    if(afford_c(d, i, budget_ok, p_budget_nw)) {
      if(best == ACM_DEC_NONE || d->item[i].rank > d->item[best].rank
         || (d->item[i].rank == d->item[best].rank && jl(d, i, best))) {
        best = i;
      }
    }
  }
  *b_empty = (uint8_t)(best == ACM_DEC_NONE);
  return (best != ACM_DEC_NONE) ? best : cheap;
}

static int
improves(const acm_decide_t *d, uint8_t a, uint8_t cur, int budget_ok,
         int64_t p_budget_nw)
{
  int aff_a, aff_c;
  if(a == cur) {
    return 0;
  }
  aff_a = afford_c(d, a, budget_ok, p_budget_nw);
  aff_c = afford_c(d, cur, budget_ok, p_budget_nw);
  if(d->item[a].rank > d->item[cur].rank && aff_a) {
    return 1;                                            /* (i) */
  }
  if(!aff_c && aff_a) {
    return 1;                                            /* (ii) */
  }
  if((d->item[a].rank == d->item[cur].rank || !aff_c) && j_gain(d, a, cur)) {
    return 1;                                            /* (iii) */
  }
  return 0;
}

acm_decision_t
acm_decide_step(acm_decide_t *d, uint8_t r_min, uint16_t q_rep, int budget_ok,
                int64_t p_budget_nw, uint32_t now_ms)
{
  acm_decision_t res;
  uint8_t i;
  res.sw = ACM_SW_NONE;
  res.error = 0;
  refresh(d, q_rep);
  res.star = select_star(d, r_min, budget_ok, p_budget_nw, &res.b_empty);
  res.f_empty = (uint8_t)(res.star == ACM_DEC_NONE);

  if(res.f_empty) {
    res.b_empty = 1;
    if(d->cur == ACM_DEC_NONE || !in_g(d, d->cur, r_min)) {
      uint8_t best = ACM_DEC_NONE;
      for(i = 0; i < d->ncfg; i++) {
        if(!in_g(d, i, r_min)) {
          continue;
        }
        if(best == ACM_DEC_NONE) {
          best = i;
        } else {
          uint64_t di = acm_decide_d_us(d, &d->item[i], q_rep);
          uint64_t db = acm_decide_d_us(d, &d->item[best], q_rep);
          if(di < db || (di == db && jl(d, i, best))) {
            best = i;
          }
        }
      }
      if(best == ACM_DEC_NONE) {
        res.error = 1;                      /* prevented by the deployment check */
      } else {
        res.sw = (d->cur == ACM_DEC_NONE) ? ACM_SW_INITIAL : ACM_SW_FAILSAFE;
        d->cur = best;
        d->t_last_ms = now_ms;
      }
    }
    d->cand = ACM_DEC_NONE;
    res.idx = d->cur;
    return res;
  }

  if(d->cur == ACM_DEC_NONE || !acm_decide_in_f(d, d->cur, r_min, q_rep)) {
    res.sw = (d->cur == ACM_DEC_NONE) ? ACM_SW_INITIAL : ACM_SW_FORCED;
    d->cur = res.star;
    d->t_last_ms = now_ms;
    d->cand = ACM_DEC_NONE;
    res.idx = d->cur;
    return res;
  }

  if(improves(d, res.star, d->cur, budget_ok, p_budget_nw)) {
    if(d->cand != res.star) {
      d->cand = res.star;
      d->t_cand_ms = now_ms;
    }
    if((uint32_t)(now_ms - d->t_cand_ms) >= d->cfg.t_h_ms
       && (uint32_t)(now_ms - d->t_last_ms) >= d->cfg.t_dw_ms) {
      res.sw = ACM_SW_VOLUNTARY;
      d->cur = res.star;
      d->t_last_ms = now_ms;
      d->cand = ACM_DEC_NONE;
    }
  } else {
    d->cand = ACM_DEC_NONE;
  }
  res.idx = d->cur;
  return res;
}
