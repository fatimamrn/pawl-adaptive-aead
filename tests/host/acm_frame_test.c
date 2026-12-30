/* Tests of the secure frame code. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "acm_frame.h"
#include "acm_policy.h"

static const uint8_t MS[32] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
  0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
  0x1e, 0x1f
};
static const uint8_t SALT[8] = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7 };
static const uint8_t IDS[2] = { 0x29, 0x60 };
static long failures;
static uint32_t rng = 1u;

#define FAIL(...) \
  do { \
    failures++; \
    if(failures <= 30) { \
      printf("FAIL "); \
      printf(__VA_ARGS__); \
      printf("\n"); \
    } \
  } while(0)

static uint32_t
rnd(void)
{
  rng ^= rng << 13;
  rng ^= rng >> 17;
  rng ^= rng << 5;
  return rng;
}

static void
ks_at(acm_kdf_t *k, uint32_t e)
{
  acm_kdf_init(k, MS, sizeof(MS), SALT, sizeof(SALT));
  acm_kdf_advance(k, e, e);
}

static void
hex(const char *tag, const uint8_t *b, size_t n)
{
  size_t i;
  printf(" %s=", tag);
  if(n == 0u) {
    printf("-");
  }
  for(i = 0; i < n; i++) {
    printf("%02x", b[i]);
  }
}

/* receiver state that must not change on a rejected frame */
typedef struct {
  uint32_t epoch;
  uint8_t prk[32], any, cur;
  uint16_t top;
  uint64_t bitmap;
} snap_t;

static void
snap(const acm_frame_rx_t *r, snap_t *s)
{
  memset(s, 0, sizeof(*s));
  s->epoch = r->ks.epoch;
  memcpy(s->prk, r->ks.prk, 32);
  s->any = r->any;
  s->cur = r->cur;
  s->top = r->top;
  s->bitmap = r->bitmap;
}

static int
open1(acm_frame_rx_t *r, const uint8_t *f, size_t n, uint8_t *pt, size_t *pl,
      acm_frame_check_t chk)
{
  uint8_t p;
  uint32_t e;
  uint16_t s;
  return acm_frame_open(r, f, n, pt, 256, pl, &p, &e, &s, chk, NULL);
}

static void
unit(void)
{
  acm_frame_tx_t tx;
  acm_frame_rx_t rx;
  acm_kdf_t ks, k0;
  uint8_t pt[128], f[256], out[256], g[256];
  size_t fl, pl, i, n;
  snap_t a, b;
  uint32_t e;
  int rc, p;
  long f0 = failures;

  ks_at(&k0, 0);
  /* U1 round trip, U2 header layout, all profiles, lengths 0..80 */
  for(p = 1; p <= 5; p++) {
    ks_at(&ks, 7);
    acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
    acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
    for(n = 0; n <= 80; n++) {
      for(i = 0; i < n; i++) {
        pt[i] = (uint8_t)rnd();
      }
      rc = acm_frame_seal(&tx, &ks, (uint8_t)p, pt, n, f, sizeof(f), &fl);
      if(rc != ACM_FRAME_OK || fl != 4u + n + acm_aead_info[p].tag_len
         || f[0] != (uint8_t)(0x20 | p) || f[1] != 7u || f[2] != (uint8_t)(n >> 8)
         || f[3] != (uint8_t)n) {
        FAIL("U2 header p=%d n=%zu rc=%d", p, n, rc);
      }
      rc = open1(&rx, f, fl, out, &pl, NULL);
      if(rc != ACM_FRAME_OK || pl != n || memcmp(out, pt, n) != 0 || rx.ks.epoch != 7u) {
        FAIL("U1 round trip p=%d n=%zu rc=%d", p, n, rc);
      }
    }
    acm_frame_tx_wipe(&tx);
    acm_frame_rx_wipe(&rx);
  }
  /* U3 every single-bit change of a frame is rejected and leaves the receiver unchanged */
  for(p = 1; p <= 5; p++) {
    ks_at(&ks, 3);
    acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
    acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
    pt[0] = ACM_FRAME_META(0, 2, 0);
    acm_frame_seal(&tx, &ks, (uint8_t)p, pt, 20, f, sizeof(f), &fl);
    for(i = 0; i < fl * 8u; i++) {
      memcpy(g, f, fl);
      g[i / 8u] ^= (uint8_t)(1u << (i % 8u));
      snap(&rx, &a);
      rc = open1(&rx, g, fl, out, &pl, NULL);
      snap(&rx, &b);
      if(rc == ACM_FRAME_OK || memcmp(&a, &b, sizeof(a)) != 0) {
        FAIL("U3 p=%d bit %zu accepted or state changed (rc=%d)", p, i, rc);
      } else if(i / 8u == 0u && i % 8u >= 5u && rc != ACM_FRAME_EFORMAT) {
        FAIL("U3 p=%d version bit %zu rc=%d (expected EFORMAT)", p, i, rc);
      }
    }
    if(open1(&rx, f, fl, out, &pl, NULL) != ACM_FRAME_OK) {
      FAIL("U3 p=%d original frame rejected after the tampering tests", p);
    }
  }
  /* U4 downgrade A1: P2 frame relabelled P1 (tag truncated), P4 -> P3 */
  for(p = 2; p <= 4; p += 2) {
    ks_at(&ks, 1);
    acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
    acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
    acm_frame_seal(&tx, &ks, (uint8_t)p, pt, 30, f, sizeof(f), &fl);
    f[0] = (uint8_t)(0x20 | (p - 1));
    rc = open1(&rx, f, fl - 8u, out, &pl, NULL);
    if(rc != ACM_FRAME_EAUTH) {
      FAIL("U4 downgrade P%d->P%d rc=%d", p, p - 1, rc);
    }
  }
  /* U5 replay window (64): duplicate, reorder inside, boundary */
  ks_at(&ks, 2);
  acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
  acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
  {
    static uint8_t fr[200][64];
    static size_t frl[200];
    for(i = 0; i < 200; i++) {
      acm_frame_seal(&tx, &ks, 3, pt, 10, fr[i], sizeof(fr[i]), &frl[i]);
    }
    if(open1(&rx, fr[100], frl[100], out, &pl, NULL) != ACM_FRAME_OK
       || open1(&rx, fr[100], frl[100], out, &pl, NULL) != ACM_FRAME_EREPLAY) {
      FAIL("U5 duplicate");
    }
    if(open1(&rx, fr[37], frl[37], out, &pl, NULL) != ACM_FRAME_OK) {     /* off 63 */
      FAIL("U5 seq top-63 rejected");
    }
    if(open1(&rx, fr[36], frl[36], out, &pl, NULL) != ACM_FRAME_EREPLAY) { /* off 64 */
      FAIL("U5 seq top-64 accepted");
    }
    if(open1(&rx, fr[37], frl[37], out, &pl, NULL) != ACM_FRAME_EREPLAY) {
      FAIL("U5 duplicate at window edge accepted");
    }
    if(open1(&rx, fr[180], frl[180], out, &pl, NULL) != ACM_FRAME_OK          /* shift 80 */
       || open1(&rx, fr[116], frl[116], out, &pl, NULL) != ACM_FRAME_EREPLAY  /* off 64 */
       || open1(&rx, fr[100], frl[100], out, &pl, NULL) != ACM_FRAME_EREPLAY
       || open1(&rx, fr[117], frl[117], out, &pl, NULL) != ACM_FRAME_OK       /* off 63 */
       || open1(&rx, fr[121], frl[121], out, &pl, NULL) != ACM_FRAME_OK
       || open1(&rx, fr[179], frl[179], out, &pl, NULL) != ACM_FRAME_OK
       || open1(&rx, fr[179], frl[179], out, &pl, NULL) != ACM_FRAME_EREPLAY) {
      FAIL("U5 jump of 80 / window after jump");
    }
  }
  acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
  acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
  ks_at(&ks, 64);
  acm_frame_seal(&tx, &ks, 5, pt, 8, f, sizeof(f), &fl);
  if(open1(&rx, f, fl, out, &pl, NULL) != ACM_FRAME_OK || rx.ks.epoch != 64u) {
    FAIL("U6 forward jump of w_eps = 64");
  }
  ks_at(&ks, 129);
  acm_frame_seal(&tx, &ks, 5, pt, 8, f, sizeof(f), &fl);
  if(open1(&rx, f, fl, out, &pl, NULL) != ACM_FRAME_EEPOCH) {
    FAIL("U6 jump of 65 accepted");
  }
  ks_at(&ks, 63);
  acm_frame_seal(&tx, &ks, 5, pt, 8, f, sizeof(f), &fl);
  if(open1(&rx, f, fl, out, &pl, NULL) != ACM_FRAME_EEPOCH) {
    FAIL("U6 older epoch accepted");
  }
  ks_at(&ks, 70);
  acm_frame_seal(&tx, &ks, 5, pt, 8, f, sizeof(f), &fl);
  f[fl - 1u] ^= 1u;
  snap(&rx, &a);
  rc = open1(&rx, f, fl, out, &pl, NULL);
  snap(&rx, &b);
  if(rc != ACM_FRAME_EAUTH || memcmp(&a, &b, sizeof(a)) != 0) {
    FAIL("U6 forged later epoch changed the receiver (rc=%d)", rc);
  }
  for(e = 70; e <= 300; e += 23) {            /* epoch byte wraps at 256 */
    ks_at(&ks, e);
    acm_frame_seal(&tx, &ks, 4, pt, 8, f, sizeof(f), &fl);
    if(open1(&rx, f, fl, out, &pl, NULL) != ACM_FRAME_OK || rx.ks.epoch != e) {
      FAIL("U6 epoch %" PRIu32 " (byte %u)", e, (unsigned)(e & 0xFFu));
    }
  }
  /* U7 sequence space: 65536 frames per epoch, then ESEQ; new epoch restarts at 0 */
  ks_at(&ks, 5);
  acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
  for(i = 0; i <= 0xFFFFu; i++) {
    if(acm_frame_seal(&tx, &ks, 1, pt, 0, f, sizeof(f), &fl) != ACM_FRAME_OK) {
      FAIL("U7 seal %zu", i);
      break;
    }
  }
  if(f[2] != 0xFFu || f[3] != 0xFFu || acm_frame_seal(&tx, &ks, 1, pt, 0, f, sizeof(f), &fl) != ACM_FRAME_ESEQ) {
    FAIL("U7 sequence exhaustion not reported");
  }
  acm_kdf_ratchet(&ks);
  if(acm_frame_seal(&tx, &ks, 1, pt, 0, f, sizeof(f), &fl) != ACM_FRAME_OK || f[2] != 0u
     || f[3] != 0u || f[1] != 6u) {
    FAIL("U7 new epoch does not restart seq at 0");
  }
  /* U8 security floor at the receiver (Proposition 1) */
  {
    static const struct {
      int p;
      uint8_t meta;
      int ok;
    } fc[] = {
      { 1, ACM_FRAME_META(0, 0, 0), 1 },
      { 1, ACM_FRAME_META(0, 1, 0), 0 },
      { 2, ACM_FRAME_META(0, 1, 0), 1 },
      { 3, ACM_FRAME_META(0, 0, 1), 0 },
      { 4, ACM_FRAME_META(0, 2, 2), 1 },
      { 3, ACM_FRAME_META(1, 0, 0), 0 },
      { 5, ACM_FRAME_META(1, 0, 0), 1 },
      { 5, ACM_FRAME_META(2, 2, 2), 1 },
      { 2, (uint8_t)(ACM_FRAME_META(0, 0, 0) | 1u), 0 },
      { 5, ACM_FRAME_META(3, 0, 0), 0 },
      { 5, ACM_FRAME_META(0, 3, 0), 0 },
      { 5, ACM_FRAME_META(0, 0, 3), 0 },
    };
    for(i = 0; i < sizeof(fc) / sizeof(fc[0]); i++) {
      ks_at(&ks, 0);
      acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
      acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
      pt[0] = fc[i].meta;
      acm_frame_seal(&tx, &ks, (uint8_t)fc[i].p, pt, 12, f, sizeof(f), &fl);
      snap(&rx, &a);
      rc = open1(&rx, f, fl, out, &pl, acm_frame_floor_check);
      snap(&rx, &b);
      if(fc[i].ok ? rc != ACM_FRAME_OK
                  : (rc != ACM_FRAME_ECHECK || memcmp(&a, &b, sizeof(a)) != 0 || out[0] != 0u)) {
        FAIL("U8 floor case %zu (P%d meta %02x) rc=%d", i, fc[i].p, fc[i].meta, rc);
      }
    }
  }
  /* U9 sender id bound by the AAD and the nonce; U10 direction bound by the keys */
  {
    static const uint8_t other[2] = { 0x29, 0x61 };
    ks_at(&ks, 0);
    acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
    acm_frame_seal(&tx, &ks, 3, pt, 12, f, sizeof(f), &fl);
    acm_frame_rx_init(&rx, &k0, other, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
    if(open1(&rx, f, fl, out, &pl, NULL) != ACM_FRAME_EAUTH) {
      FAIL("U9 other sender id accepted");
    }
    acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_DOWN, ACM_FRAME_W_EPS_DOWN);
    if(open1(&rx, f, fl, out, &pl, NULL) != ACM_FRAME_EAUTH) {
      FAIL("U10 uplink frame accepted as downlink");
    }
  }
  printf("UNIT U1-U10 %s\n", failures == f0 ? "PASS" : "FAIL");
}

static void
vectors(void)
{
  acm_frame_tx_t tx;
  acm_kdf_t ks;
  acm_frame_slot_t *s;
  uint8_t pt[96], f[160], nonce[16], aad[ACM_FRAME_AAD_LEN];
  size_t fl, n;
  int p, d, j;
  static const uint32_t ep[3] = { 0, 1, 300 };
  for(j = 0; j < 3; j++) {
    for(d = 0; d <= 1; d++) {
      for(p = 1; p <= 5; p++) {
        ks_at(&ks, ep[j]);
        acm_frame_tx_init(&tx, IDS, (uint8_t)d);
        for(n = 0; n <= 80; n += 16) {
          size_t i;
          for(i = 0; i < n; i++) {
            pt[i] = (uint8_t)(i * 7u + (size_t)p);
          }
          if(acm_frame_seal(&tx, &ks, (uint8_t)p, pt, n, f, sizeof(f), &fl) != ACM_FRAME_OK) {
            printf("ERROR seal\n");
            return;
          }
          s = tx.slot[0].used && tx.slot[0].profile == p ? &tx.slot[0] : &tx.slot[1];
          acm_kdf_nonce(&s->keys, IDS, 2, (uint16_t)(tx.seq - 1u), nonce);
          memcpy(aad, f, 4);
          memcpy(aad + 4, IDS, 2);
          printf("V p=%d d=%d e=%" PRIu32 " seq=%" PRIu32, p, d, ep[j], tx.seq - 1u);
          hex("ids", IDS, 2);
          hex("pt", pt, n);
          hex("key", s->keys.key, s->keys.key_len);
          hex("nonce", nonce, s->keys.iv_len);
          hex("aad", aad, sizeof(aad));
          hex("frame", f, fl);
          printf("\n");
        }
        acm_frame_tx_wipe(&tx);
      }
    }
  }
}

/* random stream */
static void
scenario(uint32_t seed)
{
  acm_frame_tx_t tx;
  acm_frame_rx_t rx;
  acm_kdf_t ks, k0;
  static uint8_t q[48][160];
  static size_t ql[48];
  uint8_t pt[64], out[256], f[160];
  size_t fl, pl, n, i;
  int qn = 0, ev, rc;
  uint8_t p, rp;
  uint32_t re;
  uint16_t rs;
  rng = seed ? seed : 1u;
  ks_at(&k0, 0);
  ks = k0;
  acm_frame_tx_init(&tx, IDS, ACM_KDF_UP);
  acm_frame_rx_init(&rx, &k0, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
  for(ev = 0; ev < 3000; ev++) {
    uint32_t r = rnd() % 100u;
    if(r < 2u) {                                  /* sender epoch change */
      uint32_t j = rnd() % 100u;
      uint32_t jump = j < 85u ? 1u + rnd() % 9u : (j < 97u ? 40u + rnd() % 25u : 65u + rnd() % 6u);
      acm_kdf_advance(&ks, ks.epoch + jump, jump);
      if(ks.epoch - rx.ks.epoch > ACM_FRAME_W_EPS_UP && rnd() % 4u == 0u) {
        acm_frame_rx_wipe(&rx);                   /* out of reach: re-provision receiver */
        acm_frame_rx_init(&rx, &ks, IDS, ACM_KDF_UP, ACM_FRAME_W_EPS_UP);
        printf("R e=%" PRIu32 "\n", ks.epoch);
      }
      continue;
    }
    p = (uint8_t)(3u + rnd() % 3u);
    n = rnd() % 41u;
    for(i = 0; i < n; i++) {
      pt[i] = (uint8_t)rnd();
    }
    if(n > 0u) {                                  /* meta: mostly valid for the floor */
      uint8_t c = (uint8_t)(rnd() % 3u), th = (uint8_t)(rnd() % 3u);
      pt[0] = (rnd() % 8u == 0u) ? (uint8_t)rnd() : ACM_FRAME_META(0, c, th);
    }
    if(acm_frame_seal(&tx, &ks, p, pt, n, f, sizeof(f), &fl) != ACM_FRAME_OK) {
      continue;
    }
    if(r < 20u) {                                 /* forged: random body and tag */
      for(i = 4; i < fl; i++) {
        f[i] = (uint8_t)rnd();
      }
    } else if(r < 26u) {                          /* tampered single bit */
      i = rnd() % (fl * 8u);
      f[i / 8u] ^= (uint8_t)(1u << (i % 8u));
    }
    if(r >= 26u && r < 50u && qn < 48) {          /* delayed: delivered later */
      memcpy(q[qn], f, fl);
      ql[qn++] = fl;
      continue;
    }
    for(;;) {
      rc = acm_frame_open(&rx, f, fl, out, sizeof(out), &pl, &rp, &re, &rs,
                          acm_frame_floor_check, NULL);
      printf("S rc=%d e=%" PRIu32, rc, rx.ks.epoch);
      hex("frame", f, fl);
      printf("\n");
      if(qn > 0 && rnd() % 3u == 0u) {            /* release a delayed or duplicated frame */
        int k = (int)(rnd() % (uint32_t)qn);
        memcpy(f, q[k], ql[k]);
        fl = ql[k];
        if(rnd() % 4u == 0u) {
          memcpy(q[k], q[qn - 1], ql[qn - 1]);
          ql[k] = ql[qn - 1];
          qn--;
        }
        continue;
      }
      break;
    }
  }
}

int
main(int argc, char **argv)
{
  if(argc >= 2 && strcmp(argv[1], "check") == 0) {
    unit();
    printf("ACM_FRAME_TEST %s (failures=%ld)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
  }
  if(argc >= 2 && strcmp(argv[1], "vectors") == 0) {
    vectors();
    return 0;
  }
  if(argc == 3 && strcmp(argv[1], "scenario") == 0) {
    scenario((uint32_t)strtoul(argv[2], NULL, 10));
    return 0;
  }
  fprintf(stderr, "usage: %s check | vectors | scenario SEED\n", argv[0]);
  return 2;
}
