/* Checks the lemmas of Propositions 1 and 2 on the decision code. */
#include <stdio.h>
#include <string.h>
#include "acm_decide.h"
#include "acm_policy.h"
#include "acm_ctx.h"
#include "acm_profiles.h"
#include "node-e0-cfg.h"

#define NB_MAX 200

static acm_node_cfg_t cfg;
static acm_decide_t base;
static int64_t budgets[NB_MAX];
static int nbud;

static uint16_t
qrep_of(uint8_t ql)
{
  return ql >= ACM_Q_LEVELS - 1 ? ACM_Q_REP_INFEASIBLE : cfg.ctx.q_up[ql];
}

static int
in_g(const acm_decide_t *d, uint8_t i, uint8_t r)
{
  return d->item[i].rank >= r && d->item[i].l_ok && d->item[i].cap_ok;
}

static void
make_budgets(void)
{
  uint8_t ql, i;
  nbud = 0;
  budgets[nbud++] = 0;
  budgets[nbud++] = (int64_t)1 << 40;
  for(ql = 0; ql < ACM_Q_LEVELS; ql++) {
    for(i = 0; i < base.ncfg; i++) {
      int64_t lo = 0, hi = (int64_t)1 << 40;
      if(!acm_decide_afford(&base, i, qrep_of(ql), 1, hi)) {
        continue;
      }
      while(lo < hi) {                       /* smallest budget that makes i affordable */
        int64_t mid = lo + (hi - lo) / 2;
        if(acm_decide_afford(&base, i, qrep_of(ql), 1, mid)) {
          hi = mid;
        } else {
          lo = mid + 1;
        }
      }
      if(nbud + 2 <= NB_MAX) {
        budgets[nbud++] = lo;
        budgets[nbud++] = lo - 1;
      }
    }
  }
}

/* two steps with the same inputs from the state */
static void
steps_from(uint8_t cur, uint8_t r, uint8_t ql, int ok, int64_t bud, acm_decision_t res[2])
{
  acm_decide_t d = base;
  uint32_t now = 0x40000000u;
  d.cur = cur;
  d.cand = ACM_DEC_NONE;
  d.t_last_ms = now - 0x20000000u;
  d.t_cand_ms = 0;
  res[0] = acm_decide_step(&d, r, qrep_of(ql), ok, bud, now);
  res[1] = acm_decide_step(&d, r, qrep_of(ql), ok, bud, now + d.cfg.t_h_ms + d.cfg.t_dw_ms);
}

static int
nonvol(acm_switch_t sw)
{
  return sw == ACM_SW_FORCED || sw == ACM_SW_FAILSAFE || sw == ACM_SW_INITIAL;
}

/* returns the number of failures; prints one result line */
static long
check_variant(const char *name, uint32_t dmax_us, int print_m)
{
  acm_decide_cfg_t dc = cfg.dec;
  long l1_cases = 0, l1_fail = 0, l2_cases = 0, l2_fail = 0, qexit = 0, nonvac = 0, vol = 0;
  uint8_t c, th, q, c2, th2, q2, a, ql, i;
  int b, ok, rc;
  uint64_t dq2 = 0;
  acm_decision_t res[2];

  dc.dmax_us = dmax_us;
  rc = acm_decide_init(&base, &dc, cfg.qrep);
  if(rc != 0) {
    printf("V %s dmax_us %lu init %d -> skipped\n", name, (unsigned long)dmax_us, rc);
    return 0;
  }
  for(i = 0; i < base.ncfg; i++) {
    if(base.item[i].l_ok && base.item[i].cap_ok) {
      uint64_t v = acm_decide_d_us(&base, &base.item[i], qrep_of(2));
      if(v > dq2) dq2 = v;
    }
  }
  make_budgets();

  for(c = 0; c < 3; c++)
    for(th = 0; th < 3; th++)
      for(q = 0; q < ACM_Q_LEVELS; q++) {
        uint8_t r = acm_policy_rmin(ACM_CLASS_WAVE, c, th);
        for(a = 0; a <= base.ncfg; a++) {
          uint8_t cur = (a == base.ncfg) ? ACM_DEC_NONE : a;
          for(ok = 0; ok < 2; ok++)
            for(b = 0; b < nbud; b++) {
              int k;
              steps_from(cur, r, q, ok, budgets[b], res);
              l1_cases++;
              for(k = 0; k < 2; k++) {
                if(res[k].error || res[k].idx >= base.ncfg || !in_g(&base, res[k].idx, r)) {
                  l1_fail++;
                }
                vol += res[k].sw == ACM_SW_VOLUNTARY;
              }
            }
        }
      }

  for(c = 0; c < 3; c++)
    for(th = 0; th < 3; th++)
      for(q = 0; q < ACM_Q_LEVELS; q++) {
        uint8_t rs = acm_policy_rmin(ACM_CLASS_WAVE, c, th);
        uint8_t sel[ACM_DEC_NCFG_MAX + 1], nsel = 0;
        for(i = 0; i < base.ncfg; i++) {
          if(acm_decide_in_f(&base, i, rs, qrep_of(q))) {
            sel[nsel++] = i;
          }
        }
        if(nsel == 0) {                                   /* F(l_s) empty: fail-safe choice */
          steps_from(ACM_DEC_NONE, rs, q, 1, budgets[0], res);
          sel[nsel++] = res[0].idx;
        }
        for(i = 0; i < nsel; i++) {
          for(c2 = 0; c2 < 3; c2++)
            for(th2 = 0; th2 < 3; th2++)
              for(q2 = 0; q2 < ACM_Q_LEVELS; q2++) {
                int norise = c2 <= c && th2 <= th && q2 <= q;
                uint8_t rt = acm_policy_rmin(ACM_CLASS_WAVE, c2, th2);
                for(ok = 0; ok < 2; ok++)
                  for(b = 0; b < nbud; b++) {
                    int nv;
                    steps_from(sel[i], rt, q2, ok, budgets[b], res);
                    nv = nonvol(res[0].sw) || nonvol(res[1].sw);
                    if(norise) {
                      l2_cases++;
                      if(nv) {
                        if(q == ACM_Q_LEVELS - 1 && q2 < ACM_Q_LEVELS - 1) {
                          qexit++;
                        } else {
                          l2_fail++;
                        }
                      }
                    } else {
                      nonvac += nv;
                    }
                  }
              }
        }
      }
  printf("V %s dmax_us %lu init 0 | maxD(q2) %lu H_lat %s | L1 cases %ld failures %ld "
         "(voluntary steps %ld) | L2 cases %ld failures %ld q-exit %ld | non-vacuity %ld\n",
         name, (unsigned long)dmax_us, (unsigned long)dq2, dq2 <= dmax_us ? "yes" : "no",
         l1_cases, l1_fail, vol, l2_cases, l2_fail, qexit, nonvac);

  if(print_m) {
    for(ql = 0; ql < ACM_Q_LEVELS; ql++) {
      uint16_t qr = qrep_of(ql);
      double pmax = 0, pmin = 1e30, emax = 0, smax = 0, efr = 0;
      uint8_t p, ns;
      for(i = 0; i < base.ncfg; i++) {
        const acm_dec_item_t *it = &base.item[i];
        double e_uj, p_mw;
        if(!it->l_ok || !it->cap_ok) {
          continue;
        }
        e_uj = (double)acm_decide_e128(it, qr) / 128.0 / 1e7;                 /* 0.1 pJ -> uJ */
        p_mw = (double)cfg.dec.f_hz / it->b * e_uj / 1000.0;
        if(p_mw > pmax) pmax = p_mw;
        if(p_mw < pmin) pmin = p_mw;
        if(e_uj > emax) emax = e_uj;
        if(e_uj / it->b > smax) smax = e_uj / it->b;
      }
      for(p = 1; p <= 5; p++) {          /* every frame size: profile p, 1..32 samples, L <= 127 */
        const acm_profile_t *pr = &acm_profiles[p - 1u];
        for(ns = 1; ns <= 32u; ns++) {
          uint32_t nb = (uint32_t)ns * cfg.dec.s_k + cfg.dec.h_app;
          uint32_t L = (uint32_t)cfg.dec.h_hdr_fcs + pr->overhead + nb;
          acm_dec_item_t it;
          double e_uj;
          if(L > 127u || nb > ACM_PROF_NMAX) {
            continue;
          }
          memset(&it, 0, sizeof(it));
          it.ecpu_dpj = (int64_t)pr->cycles[ACM_PROF_OP_E][nb] * pr->e_dpj_per_cycle[ACM_PROF_OP_E];
          it.eframe_dpj = cfg.dec.e0_dpj + cfg.dec.eb_dpj * (int64_t)(L + 6u);
          e_uj = (double)acm_decide_e128(&it, qr) / 128.0 / 1e7;
          if(e_uj > efr) efr = e_uj;
        }
      }
      printf("M q%u P_dyn min %.4f max %.4f mW | E_pkt max configurations %.3f uJ, every frame "
             "size %.3f uJ | per-sample max %.3f uJ\n",
             ql, pmin, pmax, emax, efr, smax);
    }
  }
  /* under H_lat the second alternative of the charging lemma must not occur */
  return l1_fail + l2_fail + (nonvac == 0) + (l1_cases == 0) + (l2_cases == 0)
         + (dq2 <= dmax_us && qexit != 0);
}

int
main(void)
{
  static const uint8_t id_s[2] = { 0, 1 };
  static const uint32_t stress[] = { 600000u, 500000u, 450000u, 400000u };
  long fail = 0;
  unsigned k;
  int h_ok = 1, ql;

  node_e0_cfg(&cfg, id_s, 0);
  for(ql = 0; ql < 3; ql++) {
    h_ok &= cfg.qrep[ql] == cfg.ctx.q_up[ql];
  }
  h_ok &= cfg.ctx.h_c_ms > 0u && cfg.ctx.h_theta_ms > 0u && cfg.ctx.h_q_ms > 0u
          && cfg.dec.t_dw_ms > 0u;
  h_ok &= cfg.dec.h_hdr_fcs == 41u && cfg.dec.h_app == 6u && cfg.dec.s_k == 2u;
  printf("H qrep %u %u %u q_up %u %u %u | h_c %lu h_theta %lu h_q %lu T_dw %lu ms | "
         "h_hdr_fcs %u h_app %u s_k %u -> %s\n",
         cfg.qrep[0], cfg.qrep[1], cfg.qrep[2], cfg.ctx.q_up[0], cfg.ctx.q_up[1], cfg.ctx.q_up[2],
         (unsigned long)cfg.ctx.h_c_ms, (unsigned long)cfg.ctx.h_theta_ms,
         (unsigned long)cfg.ctx.h_q_ms, (unsigned long)cfg.dec.t_dw_ms, cfg.dec.h_hdr_fcs,
         cfg.dec.h_app, cfg.dec.s_k, h_ok ? "ok" : "NOT ok");
  fail += !h_ok;
  fail += check_variant("E0", cfg.dec.dmax_us, 1);
  {                                           /* Assumption 3 (H_lat) must hold for E0 */
    uint64_t dq2 = 0;
    uint8_t i;
    for(i = 0; i < base.ncfg; i++) {
      if(base.item[i].l_ok && base.item[i].cap_ok) {
        uint64_t v = acm_decide_d_us(&base, &base.item[i], qrep_of(2));
        if(v > dq2) dq2 = v;
      }
    }
    fail += dq2 > cfg.dec.dmax_us;
  }
  for(k = 0; k < sizeof(stress) / sizeof(stress[0]); k++) {
    fail += check_variant("stress", stress[k], 0);
  }
  printf("%s\n", fail ? "PROP_CHECK FAIL" : "PROP_CHECK PASS");
  return fail ? 1 : 0;
}
