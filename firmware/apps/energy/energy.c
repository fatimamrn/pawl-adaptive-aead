/* Measures the energy of the five AEAD profiles with the INA226 monitor. */
#include "contiki.h"
#include "sys/int-master.h"
#include "dev/watchdog.h"
#include "acm_cycles.h"
#include "acm_aead.h"
#include "acm_aead_selftest.h"

#include <stdio.h>
#include <string.h>

#define FW_VERSION   1
#define FIRST_DELAY  (60 * CLOCK_SECOND)
#define IDLE_TIME    (150 * CLOCK_SECOND / 100)
#define RUN_GAP      (5 * CLOCK_SECOND)
#define F_CPU        72000000UL
#define T_BASE       (F_CPU * 15UL / 10UL)   /* 1.5 s */
#define T_STEP       (F_CPU / 10UL)          /* 0.1 s */
#define AD_LEN       4
#define N_SIZES      7
#define N_POINTS     (1 + ACM_NPROFILES * (2 + 3 * N_SIZES))
#define BUF_LEN      80
#define BUSY_CAL     1000

static const uint8_t sizes[N_SIZES] = { 0, 16, 32, 48, 64, 74, 80 };
static const char ops[3] = { 'E', 'D', 'R' };

typedef struct { uint8_t p; char op; uint8_t n; } point_t;
static point_t pts[N_POINTS];

static uint8_t pt[BUF_LEN], ct[BUF_LEN], ct_ref[BUF_LEN], out[BUF_LEN];
static uint8_t ad[AD_LEN], nonce[ACM_MAX_NONCE_LEN], key[ACM_MAX_KEY_LEN];
static uint8_t tag[ACM_MAX_TAG_LEN], tag_ref[ACM_MAX_TAG_LEN], tagx[ACM_MAX_TAG_LEN];
static acm_aead_ctx_t ctx;
static acm_cycles_regs_t regs;
static int cycles_rc;
static uint32_t rng, run_fail;

#define UL(x) ((unsigned long)(x))

PROCESS(energy_process, "energy");
AUTOSTART_PROCESSES(&energy_process);
/* --------------------------------------------------------------------------- */
static void
fill(uint8_t *b, size_t n)
{
  size_t i;

  for(i = 0; i < n; i++) {
    rng ^= rng << 13;       /* xorshift32 (Marsaglia 2003), test data only */
    rng ^= rng >> 17;
    rng ^= rng << 5;
    b[i] = (uint8_t)rng;
  }
}
/* --------------------------------------------------------------------------- */
static void __attribute__((noinline))
busy_loop(uint32_t n)
{
  volatile uint32_t sink = 0;
  uint32_t i;

  for(i = 0; i < n; i++) {
    sink += i;
  }
}
/* --------------------------------------------------------------------------- */
static void
build_points(void)
{
  int p, k, s, i = 0;

  pts[i].p = 0; pts[i].op = 'S'; pts[i].n = 0; i++;
  for(p = ACM_P1; p <= ACM_P5; p++) {
    pts[i].p = p; pts[i].op = 'B'; pts[i].n = 0; i++;
    pts[i].p = p; pts[i].op = 'K'; pts[i].n = 0; i++;
    for(k = 0; k < 3; k++) {
      for(s = 0; s < N_SIZES; s++) {
        pts[i].p = p; pts[i].op = ops[k]; pts[i].n = sizes[s]; i++;
      }
    }
  }
}
/* --------------------------------------------------------------------------- */
/* One operation of the point, used for calibration and as reference result. */
static int
one_op(int p, char op, size_t n)
{
  switch(op) {
  case 'K': return acm_aead_setkey(&ctx, p, key);
  case 'E': return acm_aead_encrypt(&ctx, nonce, ad, AD_LEN, pt, n, ct, tag);
  case 'D': return acm_aead_decrypt(&ctx, nonce, ad, AD_LEN, ct_ref, n, tag_ref, out);
  case 'R': return acm_aead_decrypt(&ctx, nonce, ad, AD_LEN, ct_ref, n, tagx, out) != ACM_AEAD_ERR_AUTH;
  default:  busy_loop(BUSY_CAL); return 0;
  }
}
/* --------------------------------------------------------------------------- */
/* The measured loop: N operations, interrupts enabled, nothing printed. */
static uint32_t __attribute__((noinline))
run_loop(int p, char op, size_t n, uint32_t N, int *rc_out)
{
  uint32_t a, b, i;
  int rc = 0;

  a = acm_cycles_now();
  switch(op) {
  case 'K':
    for(i = 0; i < N; i++) { rc |= acm_aead_setkey(&ctx, p, key); }
    break;
  case 'E':
    for(i = 0; i < N; i++) { rc |= acm_aead_encrypt(&ctx, nonce, ad, AD_LEN, pt, n, ct, tag); }
    break;
  case 'D':
    for(i = 0; i < N; i++) { rc |= acm_aead_decrypt(&ctx, nonce, ad, AD_LEN, ct_ref, n, tag_ref, out); }
    break;
  case 'R':
    for(i = 0; i < N; i++) {
      rc |= (acm_aead_decrypt(&ctx, nonce, ad, AD_LEN, ct_ref, n, tagx, out) != ACM_AEAD_ERR_AUTH);
    }
    break;
  default:
    busy_loop(N);
    break;
  }
  b = acm_cycles_now();
  *rc_out = rc;
  return acm_cycles_elapsed(a, b);
}
/* --------------------------------------------------------------------------- */
static void
do_selftest(uint32_t run, unsigned idx)
{
  acm_aead_selftest_t st;
  uint32_t a, b, f;

  a = acm_cycles_now();
  f = acm_aead_selftest(&st);
  b = acm_cycles_now();
  run_fail += f;
  printf("ACM3 SELFTEST r=%lu b=%s ccm=%lu/%lu chachapoly=%lu/%lu ascon_diff=%lu/%lu fail=%lu\n",
         UL(run), ACM_ASCON_IMPL, UL(st.ccm_pass), UL(st.ccm_total), UL(st.cp_pass),
         UL(st.cp_total), UL(st.ascon_pass), UL(st.ascon_total), UL(f));
  printf("ACM3 L r=%lu b=%s i=%u p=0 op=S n=0 ad=0 N=1 c1=%lu cyc=%lu ok=%d\n",
         UL(run), ACM_ASCON_IMPL, idx, UL(acm_cycles_elapsed(a, b)),
         UL(acm_cycles_elapsed(a, b)), f == 0);
}
/* --------------------------------------------------------------------------- */
static void
do_point(uint32_t run, unsigned idx)
{
  const int p = pts[idx].p;
  const char op = pts[idx].op;
  const size_t n = pts[idx].n;
  const uint32_t target = T_BASE + T_STEP * (idx % 8);
  int_master_status_t s;
  uint32_t a, b, c1, N, cyc;
  int rc, ok;
  size_t j;

  /* key and data (same seeds as apps/bench) */
  rng = 0x6B657900UL ^ (uint32_t)p;
  fill(key, acm_aead_info[p].key_len);
  acm_aead_init(&ctx);
  ok = (acm_aead_setkey(&ctx, p, key) == 0);
  rng = 0x9E3779B9UL ^ ((uint32_t)p << 24) ^ ((uint32_t)n << 8) ^ (uint32_t)AD_LEN;
  fill(nonce, acm_aead_info[p].nonce_len);
  fill(ad, AD_LEN);
  fill(pt, n);
  ok &= (acm_aead_encrypt(&ctx, nonce, ad, AD_LEN, pt, n, ct_ref, tag_ref) == 0);
  memcpy(tagx, tag_ref, sizeof(tagx));
  tagx[0] ^= 0x01;

  /* calibration: one operation, interrupts masked */
  s = int_master_read_and_disable();
  a = acm_cycles_now();
  rc = one_op(p, op, n);
  b = acm_cycles_now();
  int_master_status_set(s);
  c1 = acm_cycles_elapsed(a, b);
  ok &= (rc == 0);
  N = (op == 'B') ? (uint32_t)(((uint64_t)target * BUSY_CAL) / c1) : target / c1;
  if(N == 0) {
    N = 1;
  }

  memset(out, 0xA5, sizeof(out));
  cyc = run_loop(p, op, n, N, &rc);
  watchdog_periodic();

  ok &= (rc == 0);
  if(op == 'E') {
    ok &= (memcmp(ct, ct_ref, n) == 0) && (memcmp(tag, tag_ref, acm_aead_info[p].tag_len) == 0);
  } else if(op == 'D') {
    ok &= (memcmp(out, pt, n) == 0);
  } else if(op == 'R') {
    for(j = 0; j < n; j++) {
      ok &= (out[j] == 0);
    }
  }
  acm_aead_free(&ctx);
  run_fail += !ok;
  printf("ACM3 L r=%lu b=%s i=%u p=%d op=%c n=%u ad=%u N=%lu c1=%lu cyc=%lu ok=%d\n",
         UL(run), ACM_ASCON_IMPL, idx, p, op, (unsigned)n,
         (unsigned)((op == 'B' || op == 'K') ? 0 : AD_LEN), UL(N), UL(c1), UL(cyc), ok);
}
/* --------------------------------------------------------------------------- */
PROCESS_THREAD(energy_process, ev, data)
{
  static struct etimer et;
  static uint32_t run = 0;
  static unsigned idx;

  PROCESS_BEGIN();

  cycles_rc = acm_cycles_init(&regs);
  build_points();

  etimer_set(&et, FIRST_DELAY);
  PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
  while(1) {
    run++;
    run_fail = 0;
    printf("ACM3 RUN_BEGIN r=%lu b=%s fw=energy v=%d points=%d cycles_rc=%d cpuid=%08lx f_cpu=%lu\n",
           UL(run), ACM_ASCON_IMPL, FW_VERSION, N_POINTS, cycles_rc, UL(regs.cpuid), UL(F_CPU));
    for(idx = 0; idx < N_POINTS; idx++) {
      etimer_set(&et, IDLE_TIME);
      PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
      if(pts[idx].op == 'S') {
        do_selftest(run, idx);
      } else {
        do_point(run, idx);
      }
    }
    etimer_set(&et, IDLE_TIME);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
    printf("ACM3 RUN_END r=%lu b=%s points=%d fail=%lu\n",
           UL(run), ACM_ASCON_IMPL, N_POINTS, UL(run_fail));
    etimer_set(&et, RUN_GAP);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
  }

  PROCESS_END();
}
/* --------------------------------------------------------------------------- */
