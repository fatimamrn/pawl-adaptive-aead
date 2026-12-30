/* Tests of the decision code. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "acm_ctx.h"
#include "acm_policy.h"
#include "acm_decide.h"

static int failures;
#define CHECK(cond, ...) \
  do { \
    if(!(cond)) { \
      failures++; \
      if(failures <= 20) { \
        printf("FAIL %s:%d ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
      } \
    } \
  } while(0)

static uint64_t rng_state;
static uint32_t
rnd(void)
{
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return (uint32_t)((rng_state * 2685821657736338717ULL) >> 32);
}
static uint32_t
rnd_below(uint32_t n)
{ return rnd() % n; }

/* WAVE, BIDMC 125 Hz */
static const acm_decide_cfg_t wave_cfg = {
  125u, 2u, 6u, 4u, { 8u, 16u, 24u, 32u }, 1000000u, 41u, -689430000LL, 29918600LL, 86405800u, 0u, 20000u, 50000u, 1u, 72000000u, 10000u, 60000u, 50u
};
static const uint16_t qrep[3] = { 192u, 320u, 512u };

static const acm_ctx_cfg_t ctx_cfg = {
  31, 300000u, { 192u, 320u, 512u }, { 160u, 256u, 448u }, 60000u, 120000u, 10000u, 60000u, 1u, 3u
};

static void
print_table(void)
{
  acm_decide_t d;
  uint8_t i;
  int rc = acm_decide_init(&d, &wave_cfg, qrep);
  printf("TABLE init_rc=%d ncfg=%u\n", rc, d.ncfg);
  for(i = 0; i < d.ncfg; i++) {
    const acm_dec_item_t *it = &d.item[i];
    printf("CFG %u p=%u b=%u rank=%u n=%u L=%u l_ok=%u cap_ok=%u ecpu=%lld eframe=%lld "
           "e128_q1=%lld tcpu=%u base=%u d_q1=%llu d_q193=%llu\n",
           i, it->p, it->b, it->rank, it->n,
           it->L, it->l_ok, it->cap_ok, (long long)it->ecpu_dpj, (long long)it->eframe_dpj,
           it->l_ok ? (long long)acm_decide_e128(it, 128u) : 0LL, it->tcpu_us, it->base_us,
           it->l_ok ? (unsigned long long)acm_decide_d_us(&d, it, 128u) : 0ULL,
           it->l_ok ? (unsigned long long)acm_decide_d_us(&d, it, 193u) : 0ULL);
  }
}

/* ---------------------------------------------------------------- unit checks */
static void
test_units(void)
{
  acm_decide_t d;
  acm_decide_cfg_t c = wave_cfg;
  acm_decision_t r;
  uint8_t i, n_l = 0;
  uint16_t qbad[3] = { 192u, 320u, 512u };
  /* floor table */
  CHECK(acm_policy_rmin(ACM_CLASS_WAVE, 0, 0) == 1 && acm_policy_rmin(ACM_CLASS_WAVE, 1, 0) == 2
            && acm_policy_rmin(ACM_CLASS_WAVE, 2, 0) == 2 && acm_policy_rmin(ACM_CLASS_WAVE, 0, 1) == 2
            && acm_policy_rmin(ACM_CLASS_WAVE, 0, 2) == 2 && acm_policy_rmin(ACM_CLASS_VITAL, 0, 0) == 2
            && acm_policy_rmin(ACM_CLASS_ALARM, 0, 0) == 2,
        "floor table");
  CHECK(acm_policy_fixed_profile(ACM_CLASS_WAVE) == 0
            && acm_policy_fixed_profile(ACM_CLASS_VITAL) == 5
            && acm_policy_fixed_profile(ACM_CLASS_ALARM) == 5,
        "fixed profiles");
  CHECK(acm_decide_init(&d, &wave_cfg, qrep) == 0 && d.ncfg == 20, "init");
  for(i = 0; i < d.ncfg; i++) {
    n_l += d.item[i].l_ok;
    CHECK(d.item[i].n == d.item[i].b * 2 + 6, "eq 7");
    CHECK(d.item[i].L == 41 + acm_profiles[d.item[i].p - 1].overhead + d.item[i].n, "eq 8");
    CHECK(d.item[i].cap_ok == (125u * 1000u <= 20000u * d.item[i].b), "capacity");
  }
  CHECK(n_l == 17, "17 admissible frames, got %u", n_l);
  /* invalid configurations */
  c.delta_permille = 1000;
  CHECK(acm_decide_init(&d, &c, qrep) == -1, "delta");
  c = wave_cfg;
  c.b_set[1] = 8;
  CHECK(acm_decide_init(&d, &c, qrep) == -2, "b order");
  c = wave_cfg;
  c.b_set[3] = 65;
  CHECK(acm_decide_init(&d, &c, qrep) == -2, "b max");
  c = wave_cfg;
  c.e0_dpj = -3000000000LL;
  CHECK(acm_decide_init(&d, &c, qrep) == -3, "E_frame<=0");
  /* deployment infeasible: capacity 5 cells/s < 125/24 -> no rank-2 configuration */
  c = wave_cfg;
  c.cap_mcps = 5000u;
  CHECK(acm_decide_init(&d, &c, qrep) > 0, "capacity infeasible -> positive code");
  /* deadline infeasible at q level 2 with a long slotframe */
  c = wave_cfg;
  c.t_sf_us = 2000000u;
  CHECK(acm_decide_init(&d, &c, qbad) > 0, "deadline infeasible");
  /* affordability boundary, exact: P_dyn = f / b x E_pkt; threshold room = ceil(.) nW */
  (void)acm_decide_init(&d, &wave_cfg, qrep);
  {
    int64_t lhs = (int64_t)wave_cfg.f_hz * acm_decide_e128(&d.item[0], 128u);
    int64_t den = (int64_t)d.item[0].b * 1280000;
    int64_t room = (lhs + den - 1) / den;
    int64_t base = (int64_t)wave_cfg.p_base_nw + wave_cfg.p_fix_nw;
    CHECK(lhs % den != 0, "test needs a non-integer threshold");
    CHECK(acm_decide_afford(&d, 0, 128u, 1, base + room), "afford at threshold");
    CHECK(!acm_decide_afford(&d, 0, 128u, 1, base + room - 1), "not afford below threshold");
    CHECK(!acm_decide_afford(&d, 0, 128u, 0, base + room), "budget status not OK");
  }
  /* capacity boundary: f / b == C is schedulable */
  c = wave_cfg;
  c.cap_mcps = 15625u;                 /* 125 / 8 cells per second */
  CHECK(acm_decide_init(&d, &c, qrep) == 0 && d.item[0].b == 8 && d.item[0].cap_ok == 1,
        "capacity equality");
  /* no usable parent: energy evaluated with ETX 4 */
  (void)acm_decide_init(&d, &wave_cfg, qrep);
  CHECK(acm_decide_e128(&d.item[0], ACM_DEC_Q_INF) == acm_decide_e128(&d.item[0], 512u)
            && acm_decide_e128(&d.item[0], 512u) > acm_decide_e128(&d.item[0], 128u),
        "ETX 4");
  /* rule (ii): a_cur becomes unaffordable, a* affordable */
  c = wave_cfg;
  c.delta_permille = 500u;
  CHECK(acm_decide_init(&d, &c, qrep) == 0, "init (ii)");
  r = acm_decide_step(&d, 1, 128, 1, 1000000000LL, 0);
  {
    uint8_t cur = r.idx;
    int64_t lhs = (int64_t)c.f_hz * acm_decide_e128(&d.item[cur], 128u);
    int64_t den = (int64_t)d.item[cur].b * 1280000;
    int64_t bud = (int64_t)c.p_base_nw + c.p_fix_nw + (lhs + den - 1) / den - 1;
    CHECK(!acm_decide_afford(&d, cur, 128u, 1, bud), "(ii) a_cur unaffordable");
    r = acm_decide_step(&d, 1, 128, 1, bud, 1000);
    CHECK(r.sw == ACM_SW_NONE && r.star != cur && acm_decide_afford(&d, r.star, 128u, 1, bud),
          "(ii) a* affordable, not yet switched");
    r = acm_decide_step(&d, 1, 128, 1, bud, 60000);
    CHECK(r.sw == ACM_SW_VOLUNTARY && r.idx != cur, "(ii) voluntary switch");
  }
  /* first decision is an initial selection; floor respected; affordable -> rank max */
  (void)acm_decide_init(&d, &wave_cfg, qrep);
  r = acm_decide_step(&d, 1, 192, 1, 1000000000LL, 0);
  CHECK(r.sw == ACM_SW_INITIAL && d.item[r.idx].rank == 3, "rich budget -> P5");
  /* exhausted budget, same floor: voluntary move only after T_h and T_dw */
  r = acm_decide_step(&d, 1, 192, 0, 0, 1000);
  CHECK(r.sw == ACM_SW_NONE && r.b_empty, "no immediate voluntary switch");
  r = acm_decide_step(&d, 1, 192, 0, 0, 11000);
  CHECK(r.sw == ACM_SW_NONE, "T_h met but T_dw not");
  r = acm_decide_step(&d, 1, 192, 0, 0, 60000);
  CHECK(r.sw == ACM_SW_VOLUNTARY && d.item[r.idx].rank == 1, "cheapest after T_dw");
  /* floor rise -> forced, immediate */
  r = acm_decide_step(&d, 2, 192, 0, 0, 60001);
  CHECK(r.sw == ACM_SW_FORCED && d.item[r.idx].rank >= 2, "forced on floor rise");
  /* no parent: F empty, keep a_cur while it meets the floor */
  r = acm_decide_step(&d, 2, ACM_DEC_Q_INF, 0, 0, 60002);
  CHECK(r.f_empty && r.sw == ACM_SW_NONE && d.item[r.idx].rank >= 2, "F empty keep");
}

/* ---------------------------------------------------------------- properties */
static long tot_forced, tot_vol, tot_failsafe_keep, tot_steps;

static void
test_properties(const acm_decide_cfg_t *dc, const acm_ctx_cfg_t *cc, uint32_t dt_max)
{
  int trial;
  for(trial = 0; trial < 300; trial++) {
    acm_ctx_t x;
    acm_decide_t d;
    uint32_t t = rnd(), t0 = t, t_last_sw = 0;
    int have_sw = 0, step, rises = 0, n_forced = 0, n_vol = 0, n_init = 0;
    uint8_t prev_c, prev_th, prev_q;
    int rises_step = 0, prev_in_f = 0;
    CHECK(acm_ctx_init(&x, cc, 3000000000000LL, 0, 86405800u, 0x7FFFFFFFu, t) == 0,
          "ctx init");
    CHECK(acm_decide_init(&d, dc, qrep) == 0, "decide init");
    prev_c = x.c.level;
    prev_th = x.theta.level;
    prev_q = x.q.level;
    for(step = 0; step < 3000; step++) {
      acm_decision_t r;
      uint8_t rmin, ev;
      int64_t bud = (int64_t)86405800 + (int64_t)rnd_below(4000000) - 500000;
      t += 1 + rnd_below(dt_max);
      switch(rnd_below(6)) {
      case 0:
        acm_ctx_set_c_raw(&x, (uint8_t)rnd_below(3));
        break;
      case 1:
        acm_ctx_set_etx(&x, (rnd_below(12) == 0) ? 0xFFFFu
                                                 : (uint16_t)(128 + rnd_below(500)));
        break;
      case 2:
        acm_ctx_on_gw_msg(&x, t, (uint8_t)(rnd_below(8) == 0 ? 1 + rnd_below(2) : 0), 1);
        break;
      case 3:
        if(rnd_below(4) == 0) { acm_ctx_on_local_failure(&x, t); }
        break;
      default:
        break;
      }
      ev = acm_ctx_update(&x, t);
      (void)ev;
      rises_step = 0;
      if(x.c.level > prev_c) {
        rises++;
        rises_step++;
      }
      if(x.theta.level > prev_th) {
        rises++;
        rises_step++;
      }
      if(x.q.level > prev_q) {
        rises++;
        rises_step++;
      }
      prev_c = x.c.level;
      prev_th = x.theta.level;
      prev_q = x.q.level;
      rmin = acm_policy_rmin(ACM_CLASS_WAVE, x.c.level, x.theta.level);
      {
        uint8_t before = d.cur;
        int cur_out = (before != ACM_DEC_NONE)
                      && !acm_decide_in_f(&d, before, rmin, acm_ctx_q_rep(&x));
        if(cur_out && prev_in_f) {
          CHECK(rises_step > 0, "A3: a_cur left F without a level rise");
        }
      }
      r = acm_decide_step(&d, rmin, acm_ctx_q_rep(&x), rnd_below(5) != 0, bud, t);
      CHECK(!r.error, "error");
      CHECK(d.item[r.idx].rank >= rmin, "P1 rank %u < r_min %u", d.item[r.idx].rank, rmin);
      if(r.sw != ACM_SW_NONE) {
        if(r.sw == ACM_SW_VOLUNTARY) {
          n_vol++;
          CHECK(!have_sw || (uint32_t)(t - t_last_sw) >= dc->t_dw_ms, "P2b spacing");
        } else if(r.sw == ACM_SW_INITIAL) {
          n_init++;
        } else {
          n_forced++;
        }
        have_sw = 1;
        t_last_sw = t;
      }
      prev_in_f = acm_decide_in_f(&d, r.idx, rmin, acm_ctx_q_rep(&x));
      tot_steps++;
      tot_failsafe_keep += r.f_empty && r.sw == ACM_SW_NONE;
    }
    {
      uint32_t T = t - t0;
      double bound = (double)T / dc->t_dw_ms + 1.0
                     + (double)T / cc->h_c_ms + (double)T / cc->h_theta_ms
                     + (double)T / cc->h_q_ms + 3 + 3 + 4;
      tot_forced += n_forced;
      tot_vol += n_vol;
      CHECK(n_init == 1, "one initial selection");
      CHECK(n_forced <= rises, "P2a forced %d > rises %d", n_forced, rises);
      CHECK((uint32_t)n_vol <= T / dc->t_dw_ms + 1u, "P2b voluntary %d", n_vol);
      CHECK((double)(n_init + n_forced + n_vol) <= bound, "P2c total");
    }
  }
}

static void
test_adversarial(void)
{
  acm_ctx_t x;
  acm_decide_t d;
  uint32_t t, T = 6u * 3600000u, next_th = 0, next_q = 0, next_b = 0;
  uint8_t th = 0;
  uint16_t etx = 130;
  int ok = 1, n_sw = 0, n_vol = 0;
  int64_t bud = 90000000;
  CHECK(acm_ctx_init(&x, &ctx_cfg, 3000000000000LL, 0, 0u, 0x7FFFFFFFu, 0) == 0, "ctx");
  CHECK(acm_decide_init(&d, &wave_cfg, qrep) == 0, "dec");
  for(t = 0; t < T; t += 1000) {
    acm_decision_t r;
    uint8_t rmin;
    if(t >= next_th) {
      th = (uint8_t)rnd_below(3);
      next_th = t + 1000 * (1 + rnd_below(300));
    }
    if(t >= next_q) {
      etx = (uint16_t)(rnd_below(5) == 0 ? 0xFFFFu : 128 + rnd_below(500));
      next_q = t + 1000 * (1 + rnd_below(300));
    }
    if(t >= next_b) {
      ok = rnd_below(4) != 0;
      bud = 86405800 + (int64_t)rnd_below(6000000);
      next_b = t + 1000 * (1 + rnd_below(300));
    }
    acm_ctx_on_gw_msg(&x, t, th, 1);
    acm_ctx_set_etx(&x, etx);
    (void)acm_ctx_update(&x, t);
    rmin = acm_policy_rmin(ACM_CLASS_WAVE, x.c.level, x.theta.level);
    r = acm_decide_step(&d, rmin, acm_ctx_q_rep(&x), ok, bud, t);
    CHECK(d.item[r.idx].rank >= rmin, "P1 adversarial");
    n_sw += r.sw != ACM_SW_NONE;
    n_vol += r.sw == ACM_SW_VOLUNTARY;
  }
  {
    double bound = (double)T / wave_cfg.t_dw_ms + 1.0 + (double)T / ctx_cfg.h_c_ms
                   + (double)T / ctx_cfg.h_theta_ms + (double)T / ctx_cfg.h_q_ms + 3 + 3 + 4;
    printf("ADVERSARIAL T=6h switches=%d (voluntary %d) bound=%.1f\n", n_sw, n_vol, bound);
    CHECK((double)n_sw <= bound, "adversarial bound");
  }
}

static int
dump(uint32_t seed)
{
  acm_decide_t d;
  int i;
  rng_state = 0x9E3779B97F4A7C15ULL ^ seed;
  (void)acm_decide_init(&d, &wave_cfg, qrep);
  for(i = 0; i < 4000; i++) {
    static uint32_t t;
    static const uint16_t qs[5] = { 192u, 320u, 512u, 0xFFFFu, 128u };
    uint8_t rmin = (uint8_t)(1 + rnd_below(2));
    uint16_t q = qs[rnd_below(5)];
    int ok = rnd_below(6) != 0;
    int64_t bud = (int64_t)86405800 + (int64_t)rnd_below(6000000) - 1000000;
    acm_decision_t r;
    if(i == 0) { t = 0xFFFFFFFFu - 50000u; }
    t += rnd_below(4) == 0 ? rnd_below(70000) : rnd_below(3000);
    r = acm_decide_step(&d, rmin, q, ok, bud, t);
    printf("D %d %u %u %u %d %lld -> %u %u %d %u %u %u\n", i, t, rmin, q, ok, (long long)bud,
           r.idx, r.star, (int)r.sw, r.f_empty, r.b_empty, r.error);
  }
  return 0;
}

int
main(int argc, char **argv)
{
  if(argc == 2 && strcmp(argv[1], "table") == 0) {
    print_table();
    return 0;
  }
  if(argc == 3 && strcmp(argv[1], "dump") == 0) {
    return dump((uint32_t)strtoul(argv[2], NULL, 10));
  }
  if(argc == 2 && strcmp(argv[1], "check") == 0) {
    rng_state = 0x0123456789ABCDEFULL;
    test_units();
    test_properties(&wave_cfg, &ctx_cfg, 5000u);
    printf("PROPS nominal: steps=%ld forced=%ld voluntary=%ld failsafe_keep=%ld\n",
           tot_steps, tot_forced, tot_vol, tot_failsafe_keep);
    {
      /* stressed timing (short holds and dwell) to exercise many switches */
      acm_decide_cfg_t dc = wave_cfg;
      acm_ctx_cfg_t cc = ctx_cfg;
      dc.t_h_ms = 200u;
      dc.t_dw_ms = 1000u;
      dc.delta_permille = 10u;
      cc.h_c_ms = 2000u;
      cc.h_q_ms = 1500u;
      cc.h_theta_ms = 2500u;
      cc.t_hb_ms = 1000u;
      cc.w_theta_ms = 2000u;
      tot_steps = tot_forced = tot_vol = tot_failsafe_keep = 0;
      test_properties(&dc, &cc, 800u);
      printf("PROPS stressed: steps=%ld forced=%ld voluntary=%ld failsafe_keep=%ld\n",
             tot_steps, tot_forced, tot_vol, tot_failsafe_keep);
    }
    test_adversarial();
    printf("ACM_DECIDE_TEST %s failures=%d\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
  }
  fprintf(stderr, "usage: %s check | table | dump SEED\n", argv[0]);
  return 2;
}
