/* Tests of the key store code. */
#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "acm_store.h"
#include "acm_flash_sim.h"

#define EMAX 8192u
static uint8_t chain[EMAX][ACM_KDF_PRK_LEN];
static uint32_t chain_n;
static const uint8_t MS[32] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
  0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
  0x1e, 0x1f
};
static const uint8_t SALT[8] = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7 };
static long failures;

#define FAIL(...) \
  do { \
    failures++; \
    if(failures <= 20) { \
      printf("FAIL "); \
      printf(__VA_ARGS__); \
      printf("\n"); \
    } \
  } while(0)

static const uint8_t *
prk_of(uint32_t e)
{
  acm_kdf_t k;
  if(e >= EMAX) {
    return NULL;
  }
  if(chain_n == 0u) {
    if(acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT)) != 0) {
      return NULL;
    }
    memcpy(chain[0], k.prk, 32);
    chain_n = 1;
  }
  while(chain_n <= e) {
    memcpy(k.prk, chain[chain_n - 1u], 32);
    k.epoch = chain_n - 1u;
    if(acm_kdf_ratchet(&k) != 0) {
      return NULL;
    }
    memcpy(chain[chain_n], k.prk, 32);
    chain_n++;
  }
  return chain[e];
}

/* I4: no PRK_j, j <= upto, anywhere in the region (every byte offset) */
static int
flash_has_old_prk(uint32_t upto, uint32_t *which, uint32_t *where)
{
  uint32_t j, o;
  for(j = 0; j <= upto; j++) {
    const uint8_t *p = prk_of(j);
    for(o = 0; o + 32u <= sizeof(sim_mem); o++) {
      if(sim_mem[o] == p[0] && memcmp(&sim_mem[o], p, 32) == 0) {
        *which = j;
        *where = o;
        return 1;
      }
    }
  }
  return 0;
}

/* ---------- power-loss campaign ---------- */
typedef struct {
  uint32_t steps, K, reboot_every;
} plan_t;

static volatile uint32_t h_step, h_boots, h_tears;
static volatile int64_t h_max_used;       /* -1: none */
static volatile int h_provisioned;
static long h_i4_checks;

static void
use_epoch(uint32_t e, int check_i4)
{
  uint32_t w, o;
  if((int64_t)e <= h_max_used) {
    FAIL("I5/I2 epoch %" PRIu32 " used again (max used %" PRId64 ")", e, h_max_used);
  }
  h_max_used = e;
  if(check_i4) {
    h_i4_checks++;
    if(flash_has_old_prk(e, &w, &o)) {
      FAIL("I4 PRK_%" PRIu32 " present at offset %" PRIu32 " when epoch %" PRIu32 " is used", w, o, e);
    }
  }
}

/* one power-on session; returns normally at the end of the plan, or longjmps on a tear */
static void
session(const plan_t *pl, int i4_every_step)
{
  acm_store_t s;
  acm_kdf_t k;
  int rc, first = 1;
  uint32_t since = 0;
  h_boots++;
  rc = acm_store_open(&s, &k);
  if(rc == ACM_STORE_ENOREC) {
    if(h_provisioned) {
      FAIL("I1 no valid record after provisioning (boot %" PRIu32 ")", h_boots);
      return;
    }
    if(acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT)) != 0) {
      FAIL("kdf init");
      return;
    }
    rc = acm_store_provision(&s, &k);
    if(rc != ACM_STORE_OK) {
      FAIL("provision rc=%d", rc);
      return;
    }
    h_provisioned = 1;
  } else if(rc != ACM_STORE_OK) {
    FAIL("open rc=%d", rc);
    return;
  } else {
    h_provisioned = 1;        /* a tear after the commit of provisioning: record is valid */
    if((int64_t)k.epoch <= h_max_used) {
      FAIL("I2 resumed at epoch %" PRIu32 " <= max used %" PRId64, k.epoch, h_max_used);
    }
    if(memcmp(k.prk, prk_of(k.epoch), 32) != 0) {
      FAIL("I3 PRK loaded at epoch %" PRIu32 " differs from the chain", k.epoch);
    }
  }
  while(h_step < pl->steps) {
    rc = acm_store_ready(&s, &k, pl->K, 1);
    if(rc != ACM_STORE_OK) {
      FAIL("I5 ready rc=%d at epoch %" PRIu32, rc, k.epoch);
      return;
    }
    use_epoch(k.epoch, i4_every_step || first);
    first = 0;
    h_step++;
    if(acm_kdf_ratchet(&k) != 0) {
      FAIL("ratchet");
      return;
    }
    if(pl->reboot_every != 0u && ++since == pl->reboot_every) {
      return;                                /* clean reset: caller starts a new session */
    }
  }
}

/* run a whole plan from blank flash; tears at sim_tear_at (and a second one if second>0) */
static long
run_plan(const plan_t *pl, long tear_at, int mode, long second, int i4_every_step)
{
  uint32_t w, o;
  sim_reset_mem();
  h_step = 0;
  h_boots = 0;
  h_tears = 0;
  h_max_used = -1;
  h_provisioned = 0;
  sim_tear_at = tear_at;
  sim_tear_mode = mode;
  while(h_step < pl->steps && failures < 20) {
    if(setjmp(sim_jmp) == 0) {
      session(pl, i4_every_step);
      if(failures) {
        break;
      }
    } else {
      h_tears++;
      sim_tear_at = (second > 0 && h_tears == 1u) ? sim_ops + second : -1;
    }
    if(h_boots > pl->steps + 50u) {
      FAIL("no progress");
      break;
    }
  }
  /* final state: after one more boot the flash must hold no used PRK */
  if(failures == 0) {
    acm_store_t s;
    acm_kdf_t k;
    sim_tear_at = -1;
    if(acm_store_open(&s, &k) != ACM_STORE_OK) {
      FAIL("I1 final open");
    } else if(h_max_used >= 0 && flash_has_old_prk((uint32_t)h_max_used, &w, &o)) {
      FAIL("I4 final: PRK_%" PRIu32 " at %" PRIu32, w, o);
    }
  }
  return sim_ops;
}

static void
campaign(const char *name, const plan_t *pl, long stride)
{
  long total, t, runs = 0;
  int mode;
  long f0 = failures;
  h_i4_checks = 0;
  total = run_plan(pl, -1, 0, 0, 1);
  printf("%s clean: steps=%" PRIu32 " K=%" PRIu32 " reboot_every=%" PRIu32 " boots=%" PRIu32
         " ops=%ld erases=",
         name, pl->steps, pl->K, pl->reboot_every, h_boots, total);
  for(t = 0; t < (long)ACM_FLASH_PAGES; t++) {
    printf("%s%ld", t ? "/" : "", sim_erases[t]);
  }
  printf(" pgerr=%ld i4_checks=%ld\n", sim_pgerr, h_i4_checks);
  if(sim_pgerr != 0) {
    FAIL("%s clean run issued %ld programs on non-erased locations", name, sim_pgerr);
  }
  for(t = 0; t < total && failures - f0 < 20; t += stride) {
    for(mode = 0; mode < 3; mode++) {
      sim_rng = (uint32_t)(t * 3 + mode + 1);
      run_plan(pl, t, mode, ((t / stride) % 7 == 0) ? 1 + (long)(sim_rand() % 400u) : 0, 0);
      runs++;
    }
  }
  printf("%s tears: points=%ld (stride %ld) x 3 modes = %ld runs (1 in 7 with a 2nd tear) "
         "failures=%ld -> %s\n",
         name, (total + stride - 1) / stride, stride, runs,
         failures - f0, failures == f0 ? "PASS" : "FAIL");
}

/* ---------- unit tests ---------- */
static void
unit(void)
{
  acm_store_t s;
  acm_kdf_t k, k2;
  uint32_t i, n_norec = 0, e, w, o;
  long f0 = failures;
  int rc;
  static const uint8_t chk[] = "123456789";

  /* U1 CRC-32 check value (IEEE 802.3, 'CRC-32' catalogue check 0xCBF43926) */
  if(acm_store_crc32(chk, 9) != 0xCBF43926u) {
    FAIL("U1 crc32");
  }
  /* U2 blank flash: ENOREC, no flash operation */
  sim_reset_mem();
  if(acm_store_open(&s, &k) != ACM_STORE_ENOREC || sim_ops != 0) {
    FAIL("U2 blank open");
  }
  /* U3 provision + open */
  acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT));
  if(acm_store_provision(&s, &k) != ACM_STORE_OK) {
    FAIL("U3 provision");
  }
  memset(&k2, 0, sizeof(k2));
  if(acm_store_open(&s, &k2) != ACM_STORE_OK || k2.epoch != 0u || memcmp(k2.prk, prk_of(0), 32)) {
    FAIL("U3 open after provision");
  }
  if(acm_store_free_slots(&s) != ACM_STORE_SPP - 1u) {
    FAIL("U3 free slots %" PRIu32, acm_store_free_slots(&s));
  }
  /* U4 sim semantics (PM0075 p. 14): non-zero over programmed -> PGERR, 0x0000 allowed */
  if(acm_flash_prog16(0, 0x1234u) != ACM_FLASH_EPGERR || acm_flash_prog16(0, 0u) != ACM_FLASH_OK
     || sim_mem[0] != 0u || sim_mem[1] != 0u) {
    FAIL("U4 flash model");
  }
  /* U5 EFULL when the next page is not blank and erasing is not allowed */
  sim_reset_mem();
  acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT));
  acm_store_provision(&s, &k);
  memset(&sim_mem[ACM_FLASH_PAGE_SIZE + 100u], 0x00, 2);          /* dirty page 1 */
  for(i = 0, rc = ACM_STORE_OK; i < 200u && rc == ACM_STORE_OK; i++) {
    rc = acm_store_ready(&s, &k, 1, 0);
    if(rc == ACM_STORE_OK) {
      acm_kdf_ratchet(&k);
    }
  }
  if(rc != ACM_STORE_EFULL || s.next != ACM_STORE_SPP || s.n_erase != 0u) {
    FAIL("U5 EFULL rc=%d next=%" PRIu32, rc, s.next);
  }
  if(acm_store_ready(&s, &k, 1, 1) != ACM_STORE_OK || s.n_erase != 1u) {
    FAIL("U5 erase when allowed");
  }
  /* U6 a failing program during append: EFLASH, reservation unchanged, then recovery */
  sim_reset_mem();
  acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT));
  acm_store_provision(&s, &k);
  sim_fail_at = sim_ops + 5;
  e = s.reserved;
  if(acm_store_ready(&s, &k, 4, 1) != ACM_STORE_EFLASH || s.reserved != e) {
    FAIL("U6 failed append not reported");
  }
  for(i = 0; i < ACM_STORE_REC; i++) {               /* failed slot 1 entirely zeroed */
    if(sim_mem[ACM_STORE_REC + i] != 0u) {
      FAIL("U6 failed slot not zeroed (byte %" PRIu32 ")", i);
      break;
    }
  }
  if(acm_store_ready(&s, &k, 4, 1) != ACM_STORE_OK || s.reserved != k.epoch + 4u
     || flash_has_old_prk(k.epoch, &w, &o)) {
    FAIL("U6 recovery");
  }
  if(acm_store_open(&s, &k2) != ACM_STORE_OK || k2.epoch != 4u) {
    FAIL("U6 reopen epoch %" PRIu32, k2.epoch);
  }
  /* U7 random images: no valid record is ever found (header + CRC-32 + commit) */
  for(i = 0; i < 1000u; i++) {
    uint32_t j;
    sim_rng = i + 7u;
    for(j = 0; j < sizeof(sim_mem); j++) {
      sim_mem[j] = (uint8_t)sim_rand();
    }
    sim_ops = 0;
    n_norec += (acm_store_open(&s, &k2) == ACM_STORE_ENOREC && sim_ops == 0);
  }
  if(n_norec != 1000u) {
    FAIL("U7 random images: ENOREC %" PRIu32 "/1000", n_norec);
  }
  /* U8 parameters: K = 0, K > K_MAX, overflow */
  sim_reset_mem();
  acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT));
  acm_store_provision(&s, &k);
  if(acm_store_ready(&s, &k, 0, 1) != ACM_STORE_EPARAM
     || acm_store_ready(&s, &k, ACM_STORE_K_MAX + 1u, 1) != ACM_STORE_EPARAM) {
    FAIL("U8 K range");
  }
  k2 = k;
  k2.epoch = UINT32_MAX - 3u;
  s.reserved = k2.epoch;
  if(acm_store_ready(&s, &k2, 8, 1) != ACM_STORE_ERANGE) {
    FAIL("U8 overflow");
  }
  /* U9 wear: K = 1, 10000 epochs, no reset: erases balanced and = records / slots */
  sim_reset_mem();
  acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT));
  acm_store_provision(&s, &k);
  for(i = 0; i < 10000u; i++) {
    if(acm_store_ready(&s, &k, 1, 1) != ACM_STORE_OK) {
      FAIL("U9 ready");
      break;
    }
    acm_kdf_ratchet(&k);
  }
  {
    long tot = 0, mn = sim_erases[0], mx = sim_erases[0];
    uint32_t p;
    for(p = 0; p < ACM_STORE_PAGES; p++) {
      tot += sim_erases[p];
      mn = sim_erases[p] < mn ? sim_erases[p] : mn;
      mx = sim_erases[p] > mx ? sim_erases[p] : mx;
    }
    /* 10001 records; the first ACM_STORE_PAGES pages start blank */
    printf("U9 wear: records=10001 erases=%ld (expected %u) min/max per page %ld/%ld "
           "progs=%" PRIu32 "\n",
           tot, (10001u - 1u) / ACM_STORE_SPP + 1u - ACM_STORE_PAGES,
           mn, mx, s.n_prog);
    if((unsigned long)tot != (10001u - 1u) / ACM_STORE_SPP + 1u - ACM_STORE_PAGES || mx - mn > 1) {
      FAIL("U9 wear");
    }
  }
  /* U10 record format */
  {
    static const uint32_t flip[3] = { 6u + 17u, 0u, 0u };  /* m = 1: commit erased */
    uint32_t m;
    for(m = 0; m < 3u; m++) {
      sim_reset_mem();
      acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT));
      acm_store_provision(&s, &k);
      if(m == 1u) {
        sim_mem[42] = 0xFFu;                          /* commit as if never written */
        sim_mem[43] = 0xFFu;
      } else {
        sim_mem[flip[m]] ^= 0x01u;
      }
      if(acm_store_open(&s, &k2) != ACM_STORE_ENOREC) {
        FAIL("U10 corrupted record %" PRIu32 " accepted", m);
      }
    }
    {
      uint8_t r5[ACM_STORE_REC], r9[ACM_STORE_REC];
      uint32_t c;
      sim_reset_mem();
      acm_kdf_init(&k, MS, sizeof(MS), SALT, sizeof(SALT));
      acm_kdf_advance(&k, 5, 5);
      acm_store_provision(&s, &k);
      memcpy(r5, sim_mem, ACM_STORE_REC);
      sim_reset_mem();
      acm_kdf_advance(&k, 9, 4);
      acm_store_provision(&s, &k);
      memcpy(r9, sim_mem, ACM_STORE_REC);
      for(c = 0; c < 2u; c++) {                     /* both slot orders */
        sim_reset_mem();
        memcpy(&sim_mem[0], c ? r5 : r9, ACM_STORE_REC);
        memcpy(&sim_mem[ACM_STORE_REC], c ? r9 : r5, ACM_STORE_REC);
        if(acm_store_open(&s, &k2) != ACM_STORE_OK || k2.epoch != 9u
           || memcmp(k2.prk, prk_of(9), 32) != 0) {
          FAIL("U10 largest epoch not chosen (order %" PRIu32 ", got %" PRIu32 ")", c, k2.epoch);
        }
      }
    }
  }
  printf("UNIT U1-U10 %s\n", failures == f0 ? "PASS" : "FAIL");
}

static int
dump(const char *dir)
{
  /* images taken just before open() after a tear, from the K = 3 plan */
  plan_t pl = { 200, 3, 23 };
  static long total, t;                     /* static: not clobbered by longjmp */
  static int n, mode;
  total = run_plan(&pl, -1, 0, 0, 0);
  n = 0;
  char path[512];
  for(t = 1; t < total; t += 97) {
    for(mode = 0; mode < 3; mode++) {
      acm_store_t s;
      acm_kdf_t k;
      FILE *f;
      int rc, j;
      sim_reset_mem();
      sim_rng = (uint32_t)(t * 3 + mode + 1);
      h_step = 0;
      h_boots = 0;
      h_tears = 0;
      h_max_used = -1;
      h_provisioned = 0;
      sim_tear_at = t;
      sim_tear_mode = mode;
      if(setjmp(sim_jmp) == 0) {
        while(h_step < pl.steps) {
          session(&pl, 0);
        }
        continue;                            /* no tear: nothing to dump */
      }
      sim_tear_at = -1;
      snprintf(path, sizeof(path), "%s/img_%05ld_%d.bin", dir, t, mode);
      f = fopen(path, "wb");
      if(f == NULL || fwrite(sim_mem, 1, sizeof(sim_mem), f) != sizeof(sim_mem)) {
        return 1;
      }
      fclose(f);
      rc = acm_store_open(&s, &k);
      printf("%s rc=%d", path, rc);
      if(rc == ACM_STORE_OK) {
        printf(" epoch=%" PRIu32 " prk=", k.epoch);
        for(j = 0; j < 32; j++) {
          printf("%02x", k.prk[j]);
        }
      }
      printf("\n");
      n++;
    }
  }
  fprintf(stderr, "dumped %d images\n", n);
  return 0;
}

int
main(int argc, char **argv)
{
  long stride = 1;
  if(argc >= 2 && strcmp(argv[1], "dump") == 0 && argc == 3) {
    return dump(argv[2]);
  }
  if(argc < 2 || strcmp(argv[1], "check") != 0) {
    fprintf(stderr, "usage: %s check [stride] | dump DIR\n", argv[0]);
    return 2;
  }
  if(argc == 3) {
    stride = atol(argv[2]);
    if(stride < 1) {
      stride = 1;
    }
  }
  printf("pages=%u slots/page=%u record=%u bytes\n", (unsigned)ACM_STORE_PAGES,
         (unsigned)ACM_STORE_SPP, (unsigned)ACM_STORE_REC);
  unit();
  {
    plan_t p1 = { 120, 1, 37 }, p2 = { 200, 3, 23 }, p3 = { 60, 8, 11 };
    campaign("P1", &p1, stride);
    campaign("P2", &p2, stride);
    campaign("P3", &p3, stride);
  }
  printf("ACM_STORE_TEST %s (failures=%ld)\n", failures ? "FAIL" : "PASS", failures);
  return failures ? 1 : 0;
}
