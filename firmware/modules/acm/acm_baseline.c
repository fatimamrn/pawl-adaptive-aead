/* Policies compared with PAWL. */
#include "acm_baseline.h"
#include "acm_policy.h"

int64_t
acm_baseline_pdyn_nw(const acm_decide_t *d, uint8_t i, uint16_t q_rep)
{
  int64_t lhs = (int64_t)d->cfg.f_hz * acm_decide_e128(&d->item[i], q_rep);
  int64_t den = (int64_t)d->item[i].b * 1280000;
  return (lhs + den - 1) / den;
}

static int
usable(const acm_decide_t *d, uint8_t i)
{
  return d->item[i].l_ok && d->item[i].cap_ok;
}

static int
d_ok(const acm_decide_t *d, uint8_t i, uint16_t q_rep)
{
  return acm_decide_d_us(d, &d->item[i], q_rep) <= d->cfg.dmax_us;
}

/* static rank policies: extreme rank (highest if hi), then largest b, then lowest J at q */
static uint8_t
pick_rank(const acm_decide_t *d, int hi, uint16_t q)
{
  uint8_t i, best = ACM_DEC_NONE;
  for(i = 0; i < d->ncfg; i++) {
    const acm_dec_item_t *it = &d->item[i];
    const acm_dec_item_t *bt;
    if(!usable(d, i)) {
      continue;
    }
    if(best == ACM_DEC_NONE) {
      best = i;
      continue;
    }
    bt = &d->item[best];
    if(it->rank != bt->rank) {
      if(hi ? it->rank > bt->rank : it->rank < bt->rank) {
        best = i;
      }
    } else if(it->b != bt->b) {
      if(it->b > bt->b) {
        best = i;
      }
    } else if(acm_decide_j_less(d, i, best, q)) {
      best = i;
    }
  }
  return best;
}

uint8_t
acm_baseline_static(const acm_decide_t *d, acm_pol_t pol, const uint16_t qrep[3])
{
  uint8_t i, c, th, rmax = 0, best = ACM_DEC_NONE;
  if(pol == ACM_POL_STATIC_MAX) {
    return pick_rank(d, 1, qrep[0]);
  }
  if(pol == ACM_POL_STATIC_LIGHT) {
    return pick_rank(d, 0, qrep[0]);
  }
  if(pol != ACM_POL_STATIC_BEST) {
    return ACM_DEC_NONE;
  }
  for(c = 0; c <= 2u; c++) {                /* highest WAVE floor of the table */
    for(th = 0; th <= 2u; th++) {
      uint8_t r = acm_policy_rmin(ACM_CLASS_WAVE, c, th);
      rmax = r > rmax ? r : rmax;
    }
  }
  for(i = 0; i < d->ncfg; i++) {
    if(!usable(d, i) || d->item[i].rank < rmax || !d_ok(d, i, qrep[0]) || !d_ok(d, i, qrep[1])
       || !d_ok(d, i, qrep[2])) {
      continue;
    }
    if(best == ACM_DEC_NONE || acm_decide_j_less(d, i, best, qrep[0])) {
      best = i;
    }
  }
  return best;
}

int
acm_baseline_budget_levels(const acm_decide_t *d, uint16_t q_rep, int64_t out[3])
{
  int64_t need[4] = { -1, -1, -1, -1 };
  uint8_t i, r;
  for(i = 0; i < d->ncfg; i++) {
    int64_t p;
    r = d->item[i].rank;
    if(r < 1u || r > 3u || !usable(d, i) || !d_ok(d, i, q_rep)) {
      continue;
    }
    p = acm_baseline_pdyn_nw(d, i, q_rep);
    if(need[r] < 0 || p < need[r]) {
      need[r] = p;
    }
  }
  if(need[1] < 0 || need[2] < 0 || need[3] < 0) {
    return -1;
  }
  out[0] = (need[1] + need[2]) / 2;
  out[1] = (need[2] + need[3]) / 2;
  out[2] = need[3] + (need[3] - need[2]) / 2;
  return 0;
}

int
acm_wsum_init(acm_wsum_t *w, uint16_t alpha_permille)
{
  if(alpha_permille > 1000u) {
    return -1;
  }
  w->cur = ACM_DEC_NONE;
  w->cand = ACM_DEC_NONE;
  w->t_last_ms = 0;
  w->t_cand_ms = 0;
  w->alpha_permille = alpha_permille;
  return 0;
}

/* a* of the weighted sum (ACM_DEC_NONE if no usable configuration) */
static uint8_t
wsum_star(const acm_wsum_t *w, const acm_decide_t *d, uint16_t q_rep, int budget_ok,
          int64_t p_budget_nw)
{
  int64_t jx[ACM_DEC_NCFG_MAX], jmin = 0, jmax = 0, range;
  int64_t a = (int64_t)w->alpha_permille, bt = 1000 - a;
  uint8_t g[ACM_DEC_NCFG_MAX], i, any_d = 0, ng = 0, best = ACM_DEC_NONE, cheap = ACM_DEC_NONE;
  for(i = 0; i < d->ncfg; i++) {
    any_d |= (uint8_t)(usable(d, i) && d_ok(d, i, q_rep));
  }
  for(i = 0; i < d->ncfg; i++) {           /* G: L, capacity and (if possible) deadline */
    g[i] = (uint8_t)(usable(d, i) && (!any_d || d_ok(d, i, q_rep)));
    if(!g[i]) {
      continue;
    }
    jx[i] = acm_decide_e128(&d->item[i], q_rep) / d->item[i].b;
    if(ng == 0u || jx[i] < jmin) {
      jmin = jx[i];
    }
    if(ng == 0u || jx[i] > jmax) {
      jmax = jx[i];
    }
    ng++;
  }
  range = jmax - jmin;
  for(i = 0; i < d->ncfg; i++) {
    if(!g[i]) {
      continue;
    }
    if(cheap == ACM_DEC_NONE || jx[i] < jx[cheap]) {
      cheap = i;
    }
    if(!acm_decide_afford(d, i, q_rep, budget_ok, p_budget_nw)) {
      continue;
    }
    if(best == ACM_DEC_NONE) {
      best = i;
    } else {
      /* score x 2 x 1000 x range: alpha (rank - 1) range - 2 beta (Jx - J_min) */
      int64_t si = a * (int64_t)(d->item[i].rank - 1u) * range - 2 * bt * (jx[i] - jmin);
      int64_t sb = a * (int64_t)(d->item[best].rank - 1u) * range - 2 * bt * (jx[best] - jmin);
      if(range == 0) {
        si = a * (int64_t)(d->item[i].rank - 1u);
        sb = a * (int64_t)(d->item[best].rank - 1u);
      }
      if(si > sb) {
        best = i;
      }
    }
  }
  return best != ACM_DEC_NONE ? best : cheap;
}

acm_decision_t
acm_wsum_step(acm_wsum_t *w, const acm_decide_t *d, uint16_t q_rep, int budget_ok,
              int64_t p_budget_nw, uint32_t now_ms)
{
  acm_decision_t res;
  res.sw = ACM_SW_NONE;
  res.error = 0;
  res.f_empty = 0;
  res.b_empty = 0;
  if(q_rep != ACM_DEC_Q_INF && q_rep > ACM_DEC_Q_ENERGY_INF) {   /* keeps products < 2^63 */
    res.error = 1;
    res.star = ACM_DEC_NONE;
    res.idx = w->cur;
    return res;
  }
  res.star = wsum_star(w, d, q_rep, budget_ok, p_budget_nw);
  if(res.star == ACM_DEC_NONE) {
    res.error = 1;
    res.idx = w->cur;
    return res;
  }
  if(w->cur == ACM_DEC_NONE) {
    res.sw = ACM_SW_INITIAL;
    w->cur = res.star;
    w->t_last_ms = now_ms;
  } else if(res.star != w->cur) {
    if(w->cand != res.star) {
      w->cand = res.star;
      w->t_cand_ms = now_ms;
    }
    if((uint32_t)(now_ms - w->t_cand_ms) >= d->cfg.t_h_ms
       && (uint32_t)(now_ms - w->t_last_ms) >= d->cfg.t_dw_ms) {
      res.sw = ACM_SW_VOLUNTARY;
      w->cur = res.star;
      w->t_last_ms = now_ms;
      w->cand = ACM_DEC_NONE;
    }
  } else {
    w->cand = ACM_DEC_NONE;
  }
  res.idx = w->cur;
  return res;
}
