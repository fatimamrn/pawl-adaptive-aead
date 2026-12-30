/* Measures the profile cycles inside the final binary. */
#include <stdio.h>
#include <string.h>
#include "contiki.h"
#include "sys/int-master.h"
#include "dev/watchdog.h"
#include "acm_cycles.h"
#include "acm_aead.h"
#include "node-selfbench.h"

#define N_REP       30
#define ACM_SB_NMAX 80
#define AD_LEN      6

static uint8_t pt[ACM_SB_NMAX], ct[ACM_SB_NMAX], out[ACM_SB_NMAX];
static uint8_t ad[AD_LEN], nonce[ACM_MAX_NONCE_LEN], key[ACM_MAX_KEY_LEN];
static uint8_t tag[ACM_MAX_TAG_LEN], tagx[ACM_MAX_TAG_LEN];
static uint32_t cyc[3][N_REP], srt[N_REP];
static acm_aead_ctx_t ctx;
static uint32_t rng, fails;

#define UL(x) ((unsigned long)(x))

static void
fill(uint8_t *b, size_t n)
{
  size_t i;

  for(i = 0; i < n; i++) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    b[i] = (uint8_t)rng;
  }
}

/* o = { lower middle, upper middle, min, max } of the N_REP (even) values */
static void
stats(const uint32_t *c, uint32_t *o)
{
  int i, j;
  uint32_t v;

  for(i = 0; i < N_REP; i++) {
    v = c[i];
    for(j = i; j > 0 && srt[j - 1] > v; j--) {
      srt[j] = srt[j - 1];
    }
    srt[j] = v;
  }
  o[0] = srt[N_REP / 2 - 1];
  o[1] = srt[N_REP / 2];
  o[2] = srt[0];
  o[3] = srt[N_REP - 1];
}

static void
measure_setkey(int p)
{
  int_master_status_t s;
  uint32_t a, b, o[4];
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
    cyc[0][i] = acm_cycles_elapsed(a, b);
  }
  acm_aead_free(&ctx);
  fails += (rc != 0);
  stats(cyc[0], o);
  printf("N CYK p=%d m=%lu:%lu:%lu:%lu\n", p, UL(o[0]), UL(o[1]), UL(o[2]), UL(o[3]));
}

static void
measure_point(int p, size_t n)
{
  const size_t nl = acm_aead_info[p].nonce_len;
  const size_t tl = acm_aead_info[p].tag_len;
  int_master_status_t s;
  uint32_t a, b, o[3][4];
  int i, rc, ok = 1;
  size_t j;

  rng = 0x9E3779B9UL ^ ((uint32_t)p << 24) ^ ((uint32_t)n << 8) ^ (uint32_t)AD_LEN;
  for(i = 0; i < N_REP; i++) {
    fill(nonce, nl);
    fill(ad, AD_LEN);
    fill(pt, n);

    s = int_master_read_and_disable();
    a = acm_cycles_now();
    rc = acm_aead_encrypt(&ctx, nonce, ad, AD_LEN, pt, n, ct, tag);
    b = acm_cycles_now();
    int_master_status_set(s);
    cyc[0][i] = acm_cycles_elapsed(a, b);
    ok &= (rc == ACM_AEAD_OK);

    memset(out, 0, sizeof(out));
    s = int_master_read_and_disable();
    a = acm_cycles_now();
    rc = acm_aead_decrypt(&ctx, nonce, ad, AD_LEN, ct, n, tag, out);
    b = acm_cycles_now();
    int_master_status_set(s);
    cyc[1][i] = acm_cycles_elapsed(a, b);
    ok &= (rc == ACM_AEAD_OK) && memcmp(out, pt, n) == 0;

    memcpy(tagx, tag, tl);
    tagx[0] ^= 0x01;
    memset(out, 0xA5, sizeof(out));
    s = int_master_read_and_disable();
    a = acm_cycles_now();
    rc = acm_aead_decrypt(&ctx, nonce, ad, AD_LEN, ct, n, tagx, out);
    b = acm_cycles_now();
    int_master_status_set(s);
    cyc[2][i] = acm_cycles_elapsed(a, b);
    ok &= (rc == ACM_AEAD_ERR_AUTH);
    for(j = 0; j < n; j++) {
      ok &= (out[j] == 0);
    }
  }
  fails += !ok;
  for(i = 0; i < 3; i++) {
    stats(cyc[i], o[i]);
  }
  printf("N CYC p=%d ad=%d n=%u E=%lu:%lu:%lu:%lu D=%lu:%lu:%lu:%lu R=%lu:%lu:%lu:%lu ok=%d\n",
         p, AD_LEN, (unsigned)n, UL(o[0][0]), UL(o[0][1]), UL(o[0][2]), UL(o[0][3]),
         UL(o[1][0]), UL(o[1][1]), UL(o[1][2]), UL(o[1][3]),
         UL(o[2][0]), UL(o[2][1]), UL(o[2][2]), UL(o[2][3]), ok);
  watchdog_periodic();
}

uint32_t
node_selfbench_run(void)
{
  acm_cycles_regs_t regs;
  int p;
  size_t n;

  fails = (acm_cycles_init(&regs) != ACM_CYCLES_OK);
  for(p = ACM_P1; p <= ACM_P5; p++) {
    measure_setkey(p);
  }
  for(p = ACM_P1; p <= ACM_P5; p++) {
    rng = 0x6B657900UL ^ (uint32_t)p;
    fill(key, acm_aead_info[p].key_len);
    acm_aead_init(&ctx);
    fails += (acm_aead_setkey(&ctx, p, key) != 0);
    for(n = 0; n <= ACM_SB_NMAX; n++) {
      measure_point(p, n);
    }
    acm_aead_free(&ctx);
  }
  printf("N CYC_END points=%u fail=%lu\n", (unsigned)(5u * (ACM_SB_NMAX + 1u)), UL(fails));
  return fails;
}
