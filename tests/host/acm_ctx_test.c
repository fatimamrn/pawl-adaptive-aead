/* Tests of the context code. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "acm_ctx.h"

static uint64_t rng_state;
static uint32_t
rnd(void)                     /* xorshift64* */
{
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return (uint32_t)((rng_state * 2685821657736338717ULL) >> 32);
}
static uint32_t
rnd_below(uint32_t n)
{ return rnd() % n; }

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

static const acm_ctx_cfg_t default_cfg = {
  31, 300000u,                         /* medwin 31 samples, h_c 300 s */
  { 192u, 320u, 512u },
  { 160u, 256u, 448u },
  60000u,   /* q thresholds, h_q 60 s */
  120000u,
  10000u,
  60000u,
  1u,
  3u      /* h_theta 120 s, T_hb 10 s, W 60 s, n1 1, n2 3 */
};

/* ---------------------------------------------------------------- hysteresis props */
static void
test_hyst_props(void)
{
  int trial;
  for(trial = 0; trial < 2000; trial++) {
    acm_hyst_t h;
    uint8_t L = (uint8_t)(2 + rnd_below(3));
    uint32_t hold = 1 + rnd_below(5000);
    uint32_t t0 = rnd(), t = t0, last_down = 0;
    int have_down = 0, ups = 0, downs = 0, step;
    acm_hyst_init(&h, L, (uint8_t)rnd_below(L), hold, t);
    for(step = 0; step < 500; step++) {
      uint8_t before = h.level, raw = (uint8_t)rnd_below(L);
      acm_hyst_event_t ev;
      t += rnd_below(hold / 2 + 2);
      ev = acm_hyst_step(&h, raw, raw < h.level, t);
      CHECK(h.level >= raw, "H1 level %u < raw %u", h.level, raw);
      if(ev == ACM_HYST_UP) {
        ups++;
        CHECK(h.level == raw && raw > before, "H3 up %u->%u raw %u", before, h.level, raw);
      } else if(ev == ACM_HYST_DOWN) {
        downs++;
        CHECK(h.level + 1u == before, "H3 down %u->%u", before, h.level);
        if(have_down) {
          CHECK((uint32_t)(t - last_down) >= hold, "H2 %u < %u", (unsigned)(t - last_down), hold);
        }
        have_down = 1;
        last_down = t;
      } else {
        CHECK(h.level == before, "no event but level changed");
      }
    }
    CHECK(ups <= downs + (L - 1) + (int)0, "H4 ups %d downs %d L %u", ups, downs, L);
    CHECK((uint32_t)downs <= (uint32_t)(t - t0) / hold + 1u, "H5 downs %d T %u hold %u",
          downs, (unsigned)(t - t0), hold);
  }
}

/* ---------------------------------------------------------------- q props */
static void
test_q_props(void)
{
  acm_ctx_t x;
  uint32_t t = 0xFFFF0000u, last_down = 0;
  int i, have_down = 0, ups = 0, downs = 0;
  uint32_t t0 = t;
  CHECK(acm_ctx_init(&x, &default_cfg, 1000000000LL, 0, 86405800u, 3600000u, t) == 0, "init");
  for(i = 0; i < 200000; i++) {
    uint8_t before = x.q.level, ev;
    uint16_t etx = (rnd_below(20) == 0) ? 0xFFFFu : (uint16_t)(128u + rnd_below(600));
    t += rnd_below(30000);
    acm_ctx_set_etx(&x, etx);
    ev = acm_ctx_update(&x, t);
    if(x.q.level < ACM_Q_LEVELS - 1) {
      CHECK(etx <= acm_ctx_q_rep(&x), "H1q etx %u > rep %u (level %u)", etx, acm_ctx_q_rep(&x),
            x.q.level);
    } else {
      CHECK(acm_ctx_q_rep(&x) == ACM_Q_REP_INFEASIBLE, "top level rep");
    }
    if(x.q.level > before) {
      ups++;
      CHECK(ev & 2u, "q up flag");
      CHECK(x.q.level == acm_q_raw_level(etx, default_cfg.q_up), "H3q up level");
    } else if(x.q.level < before) {
      downs++;
      CHECK(x.q.level + 1u == before, "H3q down");
      CHECK(etx <= default_cfg.q_down[x.q.level], "q down above down threshold");
      if(have_down) {
        CHECK((uint32_t)(t - last_down) >= default_cfg.h_q_ms, "H2q");
      }
      have_down = 1;
      last_down = t;
    }
  }
  CHECK(ups <= downs + ACM_Q_LEVELS - 1, "H4q");
  CHECK((uint32_t)downs <= (uint32_t)(t - t0) / default_cfg.h_q_ms + 1u, "H5q");
}

/* ---------------------------------------------------------------- full trace */
typedef struct {
  uint32_t dt;
  uint8_t kind;          /* 0 vitals, 1 etx, 2 gw msg, 3 local failure, 4 debit, 5 c_raw */
  uint16_t a, b, c;
} ev_t;

static void
gen_trace(ev_t *ev, int n)
{
  int i;
  for(i = 0; i < n; i++) {
    uint32_t k = rnd_below(100);
    ev[i].dt = (rnd_below(50) == 0) ? rnd_below(150000) : rnd_below(3000);
    ev[i].a = ev[i].b = ev[i].c = 0;
    if(k < 30) {                              /* vitals: mostly normal, sometimes wide */
      ev[i].kind = 0;
      if(rnd_below(10) < 7) {
        ev[i].a = (uint16_t)(12 + rnd_below(9));
        ev[i].b = (uint16_t)(96 + rnd_below(5));
        ev[i].c = (uint16_t)(51 + rnd_below(40));
      } else {
        ev[i].a = (uint16_t)rnd_below(45);
        ev[i].b = (uint16_t)(80 + rnd_below(21));
        ev[i].c = (uint16_t)(30 + rnd_below(130));
      }
    } else if(k < 50) {                       /* ETX, sometimes no parent */
      ev[i].kind = 1;
      ev[i].a = (rnd_below(15) == 0) ? 0xFFFFu
                                     : (uint16_t)((rnd_below(10) < 7) ? 128 + rnd_below(200) : 128 + rnd_below(560));
    } else if(k < 75) {                       /* gateway message, mostly heartbeats */
      ev[i].kind = 2;
      ev[i].a = (uint16_t)((rnd_below(10) < 8) ? 0 : 1 + rnd_below(2));
      ev[i].b = (uint16_t)(rnd_below(10) < 8);
    } else if(k < 80) {
      ev[i].kind = 3;                         /* local verification failure */
    } else if(k < 95) {
      ev[i].kind = 4;                         /* packet energy debit (nJ) */
      ev[i].a = (uint16_t)rnd_below(60000);
    } else {
      ev[i].kind = 5;                         /* external criticality */
      ev[i].a = (uint16_t)rnd_below(3);
    }
  }
}

/* Runs a trace; prints one line per event if out != NULL; returns a checksum. */
static uint64_t
run_trace(const ev_t *ev, int n, uint32_t t_start, FILE *out, int check)
{
  acm_ctx_t x;
  uint32_t t = t_start;
  uint64_t sum = 1469598103934665603ULL;
  uint32_t last_down[3] = { 0, 0, 0 };
  int have_down[3] = { 0, 0, 0 }, i;
  if(acm_ctx_init(&x, &default_cfg, 700000000000LL, 20000000000LL, 86405800u,
                  7200000u, t)
     != 0) {
    CHECK(0, "init failed");
    return 0;
  }
  for(i = 0; i < n; i++) {
    int64_t bud;
    acm_budget_status_t st;
    uint8_t flags, cb = x.c.level, tb = x.theta.level;
    t += ev[i].dt;
    switch(ev[i].kind) {
    case 0:
      acm_ctx_push_vitals(&x, ev[i].a, ev[i].b, ev[i].c);
      break;
    case 1:
      acm_ctx_set_etx(&x, ev[i].a);
      break;
    case 2:
      acm_ctx_on_gw_msg(&x, t, (uint8_t)ev[i].a, ev[i].b);
      break;
    case 3:
      acm_ctx_on_local_failure(&x, t);
      break;
    case 4:
      acm_vbatt_debit(&x.batt, ev[i].a);
      break;
    default:
      acm_ctx_set_c_raw(&x, (uint8_t)ev[i].a);
      break;
    }
    flags = acm_ctx_update(&x, t);
    st = acm_vbatt_budget_nw(&x.batt, t, &bud);
    if(check) {
      CHECK(x.c.level >= x.c_raw, "H1c");
      CHECK(x.theta.level >= x.theta_raw, "H1theta");
      if(x.c.level < cb) {
        if(have_down[0]) { CHECK((uint32_t)(t - last_down[0]) >= default_cfg.h_c_ms, "H2c"); }
        have_down[0] = 1;
        last_down[0] = t;
      }
      if(x.theta.level < tb) {
        if(have_down[2]) {
          CHECK((uint32_t)(t - last_down[2]) >= default_cfg.h_theta_ms, "H2theta");
        }
        have_down[2] = 1;
        last_down[2] = t;
      }
    }
    if(out != NULL) {
      fprintf(out, "%d %u c=%u/%u q=%u/%u rep=%u th=%u/%u gw=%u loc=%u hb=%u f=%u t2=%u "
                   "e=%lld dyn=%lld st=%d bud=%lld\n",
              i, (unsigned)(t - t_start), x.c_raw, x.c.level, x.q_raw, x.q.level,
              acm_ctx_q_rep(&x), x.theta_raw, x.theta.level, x.theta_gw,
              acm_ctx_theta_loc(&x, t), acm_ctx_theta_hb(&x, t), flags, x.theta2_entered,
              (long long)x.batt.e_nj, (long long)x.batt.e_dyn_nj, (int)st, (long long)bud);
    }
    sum = (sum ^ ((uint64_t)x.c.level | ((uint64_t)x.q.level << 8) | ((uint64_t)x.theta.level << 16) | ((uint64_t)flags << 24) | ((uint64_t)st << 32))) * 1099511628211ULL;
    sum = (sum ^ (uint64_t)x.batt.e_nj) * 1099511628211ULL;
    sum = (sum ^ (uint64_t)bud) * 1099511628211ULL;
  }
  return sum;
}

static void
test_traces_and_wrap(void)
{
  static ev_t ev[20000];
  int k;
  for(k = 0; k < 20; k++) {
    uint64_t a, b;
    gen_trace(ev, 20000);
    a = run_trace(ev, 20000, 0u, NULL, 1);
    b = run_trace(ev, 20000, 0xFFFFFFFFu - rnd_below(3600000u), NULL, 1);
    CHECK(a == b, "W wrap checksum differs (trace %d)", k);
  }
}

/* ---------------------------------------------------------------- unit checks */
static void
test_units(void)
{
  acm_vbatt_t b;
  acm_medwin_t m;
  acm_ctx_t x;
  acm_ctx_cfg_t bad = default_cfg;
  int64_t bud;
  /* NEWS2 boundaries (RCP 2017 Chart 1) */
  CHECK(acm_news2_score_rr(8) == 3 && acm_news2_score_rr(9) == 1 && acm_news2_score_rr(11) == 1
            && acm_news2_score_rr(12) == 0 && acm_news2_score_rr(20) == 0
            && acm_news2_score_rr(21) == 2 && acm_news2_score_rr(24) == 2
            && acm_news2_score_rr(25) == 3,
        "RR bands");
  CHECK(acm_news2_score_spo2_scale1(91) == 3 && acm_news2_score_spo2_scale1(92) == 2
            && acm_news2_score_spo2_scale1(93) == 2 && acm_news2_score_spo2_scale1(94) == 1
            && acm_news2_score_spo2_scale1(95) == 1 && acm_news2_score_spo2_scale1(96) == 0,
        "SpO2 bands");
  CHECK(acm_news2_score_pulse(40) == 3 && acm_news2_score_pulse(41) == 1
            && acm_news2_score_pulse(50) == 1 && acm_news2_score_pulse(51) == 0
            && acm_news2_score_pulse(90) == 0 && acm_news2_score_pulse(91) == 1
            && acm_news2_score_pulse(110) == 1 && acm_news2_score_pulse(111) == 2
            && acm_news2_score_pulse(130) == 2 && acm_news2_score_pulse(131) == 3,
        "pulse bands");
  /* RCP Chart 2 categories */
  CHECK(acm_news2_level(1, 1, 2) == 0 && acm_news2_level(3, 0, 0) == 1
            && acm_news2_level(2, 2, 1) == 1 && acm_news2_level(2, 2, 2) == 1
            && acm_news2_level(3, 3, 1) == 2 && acm_news2_level(0, 0, 0) == 0,
        "levels");
  /* median */
  CHECK(acm_medwin_init(&m, 4) == -1 && acm_medwin_init(&m, 0) == -1
            && acm_medwin_init(&m, 65) == -1 && acm_medwin_init(&m, 3) == 0,
        "medwin size");
  CHECK(acm_medwin_median(&m) == 0, "empty median");
  acm_medwin_push(&m, 9);
  acm_medwin_push(&m, 1);
  CHECK(acm_medwin_median(&m) == 1, "lower median of 2");
  acm_medwin_push(&m, 5);
  CHECK(acm_medwin_median(&m) == 5, "median of 3");
  acm_medwin_push(&m, 7);
  CHECK(acm_medwin_median(&m) == 5, "window slides (1,5,7)");
  /* battery: exact background accounting, no drift */
  CHECK(acm_vbatt_init(&b, 1000000000LL, 0, 86405800u, 3600000u, 0) == 0, "vbatt init");
  acm_vbatt_advance(&b, 1);    /* 86405800 pJ = 86405 nJ, rem 800 */
  CHECK(b.e_nj == 1000000000LL - 86405 && b.rem == 800u, "1 ms");
  acm_vbatt_advance(&b, 2);    /* +86405800 + 800 -> 86406 nJ, rem 600 */
  CHECK(b.e_nj == 1000000000LL - 86405 - 86406 && b.rem == 600u, "2 ms carry");
  CHECK(acm_vbatt_budget_nw(&b, 2, &bud) == ACM_BUDGET_OK
            && bud == (int64_t)((1000000000LL - 172811) * 1000 / (3600000 - 2)),
        "budget eq 3");
  CHECK(acm_vbatt_budget_nw(&b, 3600000u, &bud) == ACM_BUDGET_MISSION_END && bud == 0, "end");
  acm_vbatt_debit(&b, 0xFFFFFFFFu);
  CHECK(acm_vbatt_budget_nw(&b, 2, &bud) == ACM_BUDGET_EXHAUSTED && bud == 0, "exhausted");
  CHECK(acm_vbatt_init(&b, 1, 2, 0, 1, 0) == -1 && acm_vbatt_init(&b, 10, 0, 1000000001u, 1, 0) == -1 && acm_vbatt_init(&b, 10, 0, 0, 0, 0) == -1, "vbatt bad args");
  /* config checks */
  bad.medwin_size = 30;
  CHECK(acm_ctx_cfg_check(&bad) == -1, "cfg even window");
  bad = default_cfg;
  bad.q_down[1] = 320;
  CHECK(acm_ctx_cfg_check(&bad) == -2, "cfg schmitt");
  bad = default_cfg;
  bad.n_loc2 = 9;
  CHECK(acm_ctx_cfg_check(&bad) == -5, "cfg ring");
  /* fail-safe start and heartbeat boundary (T_hb = 10 s -> 20 s) */
  CHECK(acm_ctx_init(&x, &default_cfg, 1000000LL, 0, 0, 3600000u, 100u) == 0, "ctx init");
  CHECK(x.c.level == 1 && x.theta.level == 1 && x.q.level == 3
            && acm_ctx_q_rep(&x) == ACM_Q_REP_INFEASIBLE,
        "fail-safe start");
  CHECK(acm_ctx_theta_hb(&x, 100u) == 1, "no hb yet");
  acm_ctx_on_gw_msg(&x, 1000u, 0, 0);
  CHECK(acm_ctx_theta_hb(&x, 1000u) == 1, "alert does not count as heartbeat");
  acm_ctx_on_gw_msg(&x, 1000u, 0, 1);
  CHECK(acm_ctx_theta_hb(&x, 21000u) == 0 && acm_ctx_theta_hb(&x, 21001u) == 1, "2 T_hb");
  /* local failures: window 60 s, n1 1, n2 3 */
  acm_ctx_on_local_failure(&x, 2000u);
  acm_ctx_on_local_failure(&x, 3000u);
  CHECK(acm_ctx_theta_loc(&x, 3000u) == 1, "2 failures -> 1");
  acm_ctx_on_local_failure(&x, 4000u);
  CHECK(acm_ctx_theta_loc(&x, 4000u) == 2 && acm_ctx_theta_loc(&x, 61999u) == 2
            && acm_ctx_theta_loc(&x, 62000u) == 1 && acm_ctx_theta_loc(&x, 64000u) == 0,
        "window boundaries");
  /* theta 2 escalation flag and descents one level per h_theta */
  acm_ctx_on_gw_msg(&x, 5000u, 2, 1);
  CHECK((acm_ctx_update(&x, 5000u) & 4u) && x.theta.level == 2 && x.theta2_entered, "theta 2");
  acm_ctx_on_gw_msg(&x, 6000u, 0, 1);
  (void)acm_ctx_update(&x, 70000u);   /* loc 0 from 64 s; hb at 6 s -> missing after 26 s */
  CHECK(x.theta.level == 2, "hold not elapsed (65 s < 120 s)");
  (void)acm_ctx_update(&x, 125000u);
  CHECK(x.theta.level == 1 && x.theta_raw == 1, "one level down, hb missing keeps raw 1");
}

static int
dump(uint32_t seed)
{
  static ev_t ev[3000];
  unsigned v;
  rng_state = 0x9E3779B97F4A7C15ULL ^ seed;
  for(v = 0; v <= 400u; v++) {
    printf("S %u %u %u %u\n", v, acm_news2_score_rr((uint16_t)v),
           acm_news2_score_spo2_scale1((uint16_t)v), acm_news2_score_pulse((uint16_t)v));
  }
  {
    unsigned a, b, c;
    for(a = 0; a < 4; a++)
      for(b = 0; b < 4; b++)
        for(c = 0; c < 4; c++) {
          printf("L %u %u %u %u\n", a, b, c, acm_news2_level((uint8_t)a, (uint8_t)b, (uint8_t)c));
        }
  }
  {
    acm_medwin_t m;
    int i;
    (void)acm_medwin_init(&m, 31);
    for(i = 0; i < 500; i++) {
      uint16_t s = (uint16_t)rnd_below(300);
      acm_medwin_push(&m, s);
      printf("M %u %u\n", s, acm_medwin_median(&m));
    }
  }
  gen_trace(ev, 3000);
  {
    int i;
    for(i = 0; i < 3000; i++) {
      printf("E %u %u %u %u %u\n", ev[i].dt, ev[i].kind, ev[i].a, ev[i].b, ev[i].c);
    }
  }
  (void)run_trace(ev, 3000, 0xFFFFFFFFu - 1000000u, stdout, 0);
  return 0;
}

int
main(int argc, char **argv)
{
  if(argc == 3 && strcmp(argv[1], "dump") == 0) {
    return dump((uint32_t)strtoul(argv[2], NULL, 10));
  }
  if(argc == 2 && strcmp(argv[1], "check") == 0) {
    rng_state = 0x0123456789ABCDEFULL;
    test_units();
    test_hyst_props();
    test_q_props();
    test_traces_and_wrap();
    printf("ACM_CTX_TEST %s failures=%d\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
  }
  fprintf(stderr, "usage: %s check | dump SEED\n", argv[0]);
  return 2;
}
