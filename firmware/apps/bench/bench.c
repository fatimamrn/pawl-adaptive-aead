/* Measures the cycles of the five AEAD profiles on the M3 node. */
#include "contiki.h"
#include "sys/int-master.h"
#include "dev/watchdog.h"
#include "acm_cycles.h"
#include "acm_aead.h"
#include "acm_aead_selftest.h"

#include <stdio.h>
#include <string.h>

#define FW_VERSION   1
#define FIRST_DELAY  (30 * CLOCK_SECOND)
#define RUN_PERIOD   (60 * CLOCK_SECOND)
#define N_REP        30
#define N_MAX_A      80
#define AD_MAIN      4
#define AD_SWEEP_N   32
#define BUF_LEN      2048
#define AD_MAX       32

static const uint16_t sizes_b[] = { 128, 256, 512, 1024, 2048 };
static const uint8_t ad_sweep[] = { 0, 1, 2, 4, 8, 12, 13, 14, 15, 16, 17, 24, 32 };

static uint8_t pt[BUF_LEN], ct[BUF_LEN], out[BUF_LEN];
static uint8_t ad[AD_MAX], nonce[ACM_MAX_NONCE_LEN], key[ACM_MAX_KEY_LEN];
static uint8_t tag[ACM_MAX_TAG_LEN], tagx[ACM_MAX_TAG_LEN];
static uint32_t cyc_e[N_REP], cyc_d[N_REP], cyc_r[N_REP], cyc_k[N_REP];
static acm_aead_ctx_t ctx;
static acm_cycles_regs_t regs;
static int cycles_rc;
static uint32_t k_first_ccm;
static uint32_t run_lines, run_fail;
static uint32_t rng;

#define UL(x) ((unsigned long)(x))

PROCESS(bench_process, "bench");
AUTOSTART_PROCESSES(&bench_process);
/* --------------------------------------------------------------------------- */
static uint8_t
rng_byte(void)
{
  /* xorshift32 (Marsaglia 2003), deterministic test data only */
  rng ^= rng << 13;
  rng ^= rng >> 17;
  rng ^= rng << 5;
  return (uint8_t)rng;
}
/* --------------------------------------------------------------------------- */
static void
fill(uint8_t *b, size_t n)
{
  size_t i;

  for(i = 0; i < n; i++) {
    b[i] = rng_byte();
  }
}
/* --------------------------------------------------------------------------- */
static void
print_cycles(const uint32_t *c)
{
  int i;

  for(i = 0; i < N_REP; i++) {
    printf(i == 0 ? "%lu" : ",%lu", UL(c[i]));
  }
  printf("\n");
  run_lines++;
  watchdog_periodic();
}
/* --------------------------------------------------------------------------- */
static void
measure_setkey(uint32_t run, int p)
{
  int_master_status_t s;
  uint32_t a, b;
  int i, rc = 0;

  rng = 0x6B657900UL ^ (uint32_t)p;
  fill(key, acm_aead_info[p].key_len);
  acm_aead_init(&ctx);
  for(i = 0; i < N_REP; i++) {
    s = int_master_read_and_disable();
    a = acm_cycles_now();
    rc |= acm_aead_setkey(&ctx, p, key);
    b = acm_cycles_now();
    int_master_status_set(s);
    cyc_k[i] = acm_cycles_elapsed(a, b);
  }
  acm_aead_free(&ctx);
  run_fail += (rc != 0);
  printf("ACM2 K r=%lu b=%s p=%d ok=%d c=", UL(run), ACM_ASCON_IMPL, p, rc == 0);
  print_cycles(cyc_k);
}
/* --------------------------------------------------------------------------- */
static void
measure_point(uint32_t run, int p, size_t n, size_t adl)
{
  const size_t nl = acm_aead_info[p].nonce_len;
  const size_t tl = acm_aead_info[p].tag_len;
  int_master_status_t s;
  uint32_t a, b;
  int i, rc;
  int ok_e = 1, ok_d = 1, ok_r = 1;
  size_t j;

  rng = 0x9E3779B9UL ^ ((uint32_t)p << 24) ^ ((uint32_t)n << 8) ^ (uint32_t)adl;
  for(i = 0; i < N_REP; i++) {
    fill(nonce, nl);
    fill(ad, adl);
    fill(pt, n);

    s = int_master_read_and_disable();
    a = acm_cycles_now();
    rc = acm_aead_encrypt(&ctx, nonce, ad, adl, pt, n, ct, tag);
    b = acm_cycles_now();
    int_master_status_set(s);
    cyc_e[i] = acm_cycles_elapsed(a, b);
    ok_e &= (rc == ACM_AEAD_OK);

    memset(out, 0, n);
    s = int_master_read_and_disable();
    a = acm_cycles_now();
    rc = acm_aead_decrypt(&ctx, nonce, ad, adl, ct, n, tag, out);
    b = acm_cycles_now();
    int_master_status_set(s);
    cyc_d[i] = acm_cycles_elapsed(a, b);
    ok_d &= (rc == ACM_AEAD_OK) && memcmp(out, pt, n) == 0;

    memcpy(tagx, tag, tl);
    tagx[0] ^= 0x01;
    memset(out, 0xA5, n);
    s = int_master_read_and_disable();
    a = acm_cycles_now();
    rc = acm_aead_decrypt(&ctx, nonce, ad, adl, ct, n, tagx, out);
    b = acm_cycles_now();
    int_master_status_set(s);
    cyc_r[i] = acm_cycles_elapsed(a, b);
    ok_r &= (rc == ACM_AEAD_ERR_AUTH);
    for(j = 0; j < n; j++) {
      ok_r &= (out[j] == 0);
    }
  }
  run_fail += !ok_e + !ok_d + !ok_r;
  printf("ACM2 M r=%lu b=%s p=%d op=E n=%u ad=%u ok=%d c=", UL(run), ACM_ASCON_IMPL,
         p, (unsigned)n, (unsigned)adl, ok_e);
  print_cycles(cyc_e);
  printf("ACM2 M r=%lu b=%s p=%d op=D n=%u ad=%u ok=%d c=", UL(run), ACM_ASCON_IMPL,
         p, (unsigned)n, (unsigned)adl, ok_d);
  print_cycles(cyc_d);
  printf("ACM2 M r=%lu b=%s p=%d op=R n=%u ad=%u ok=%d c=", UL(run), ACM_ASCON_IMPL,
         p, (unsigned)n, (unsigned)adl, ok_r);
  print_cycles(cyc_r);
}
/* --------------------------------------------------------------------------- */
static void
do_run(uint32_t run)
{
  acm_aead_selftest_t st;
  uint32_t st_fail;
  int p;
  size_t n, i;

  run_lines = 0;
  run_fail = 0;
  printf("ACM2 RUN_BEGIN r=%lu b=%s fw=bench v=%d reps=%d cycles_rc=%d cpuid=%08lx k_first_ccm=%lu\n",
         UL(run), ACM_ASCON_IMPL, FW_VERSION, N_REP, cycles_rc, UL(regs.cpuid), UL(k_first_ccm));
  run_lines++;

  st_fail = acm_aead_selftest(&st);
  run_fail += st_fail;
  printf("ACM2 SELFTEST r=%lu b=%s ccm=%lu/%lu chachapoly=%lu/%lu ascon_diff=%lu/%lu fail=%lu\n",
         UL(run), ACM_ASCON_IMPL, UL(st.ccm_pass), UL(st.ccm_total), UL(st.cp_pass),
         UL(st.cp_total), UL(st.ascon_pass), UL(st.ascon_total), UL(st_fail));
  run_lines++;
  watchdog_periodic();

  for(p = ACM_P1; p <= ACM_P5; p++) {
    measure_setkey(run, p);
  }
  for(p = ACM_P1; p <= ACM_P5; p++) {
    rng = 0x6B657900UL ^ (uint32_t)p;
    fill(key, acm_aead_info[p].key_len);
    acm_aead_init(&ctx);
    run_fail += (acm_aead_setkey(&ctx, p, key) != 0);
    for(n = 0; n <= N_MAX_A; n++) {
      measure_point(run, p, n, AD_MAIN);
    }
    for(i = 0; i < sizeof(sizes_b) / sizeof(sizes_b[0]); i++) {
      measure_point(run, p, sizes_b[i], AD_MAIN);
    }
    for(i = 0; i < sizeof(ad_sweep); i++) {
      measure_point(run, p, AD_SWEEP_N, ad_sweep[i]);
    }
    acm_aead_free(&ctx);
  }
  printf("ACM2 RUN_END r=%lu b=%s lines=%lu fail=%lu\n",
         UL(run), ACM_ASCON_IMPL, UL(run_lines), UL(run_fail));
}
/* --------------------------------------------------------------------------- */
PROCESS_THREAD(bench_process, ev, data)
{
  static struct etimer et;
  static uint32_t run = 0;
  int_master_status_t s;
  uint32_t a, b;

  PROCESS_BEGIN();

  cycles_rc = acm_cycles_init(&regs);

  /* First CCM key setup after boot */
  rng = 0x6B657900UL ^ (uint32_t)ACM_P3;
  fill(key, acm_aead_info[ACM_P3].key_len);
  acm_aead_init(&ctx);
  s = int_master_read_and_disable();
  a = acm_cycles_now();
  acm_aead_setkey(&ctx, ACM_P3, key);
  b = acm_cycles_now();
  int_master_status_set(s);
  k_first_ccm = acm_cycles_elapsed(a, b);
  acm_aead_free(&ctx);

  etimer_set(&et, FIRST_DELAY);
  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
    run++;
    do_run(run);
    etimer_set(&et, RUN_PERIOD);
  }

  PROCESS_END();
}
/* --------------------------------------------------------------------------- */
