/* Tests of the key schedule code. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "acm_kdf.h"
#include "acm_profiles.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"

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

static uint8_t ms[32], salt[8];
static const uint8_t id_s[2] = { 0x29, 0x60 };
static const uint16_t seqs[4] = { 0u, 1u, 0x1234u, 0xFFFFu };

static void
hex(const char *tag, const uint8_t *b, size_t n)
{
  size_t i;
  printf("%s=", tag);
  for(i = 0; i < n; i++) {
    printf("%02x", b[i]);
  }
}

static size_t
unhex(const char *s, uint8_t *out)
{
  size_t n = 0;
  unsigned v;
  while(s[0] && s[1] && sscanf(s, "%2x", &v) == 1) {
    out[n++] = (uint8_t)v;
    s += 2;
  }
  return n;
}

static void
fill(void)
{
  int i;
  for(i = 0; i < 32; i++) {
    ms[i] = (uint8_t)i;
  }
  for(i = 0; i < 8; i++) {
    salt[i] = (uint8_t)(0xA0 + i);
  }
}

/* RFC 5869 Appendix A, SHA-256 test cases 1-3 (Mbed TLS tests/suites/test_suite_hkdf.data) */
static void
t_rfc5869(void)
{
  static const char *const c[3][5] = {
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c",
      "f0f1f2f3f4f5f6f7f8f9",
      "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" },
    { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
      "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87" },
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
      "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8" }
  };
  const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  int i;
  for(i = 0; i < 3; i++) {
    uint8_t ikm[96], sl[96], info[96], prk[32], eprk[32], okm[96], eokm[96];
    size_t ni = unhex(c[i][0], ikm), ns = unhex(c[i][1], sl), nf = unhex(c[i][2], info);
    size_t np = unhex(c[i][3], eprk), no = unhex(c[i][4], eokm);
    CHECK(np == 32 && mbedtls_hkdf_extract(md, ns ? sl : NULL, ns, ikm, ni, prk) == 0
              && memcmp(prk, eprk, 32) == 0,
          "RFC 5869 TC%d PRK", i + 1);
    CHECK(mbedtls_hkdf_expand(md, prk, 32, nf ? info : NULL, nf, okm, no) == 0
              && memcmp(okm, eokm, no) == 0,
          "RFC 5869 TC%d OKM", i + 1);
  }
}

static void
t_errors(void)
{
  acm_kdf_t k, k0;
  acm_kdf_keys_t ks;
  uint8_t nb[16];
  CHECK(acm_kdf_init(&k, ms, 15, salt, 8) == ACM_KDF_EPARAM, "MS < 128 bits refused");
  CHECK(acm_kdf_init(&k, ms, 32, NULL, 8) == ACM_KDF_EPARAM, "NULL salt with length");
  CHECK(acm_kdf_init(&k, ms, 32, NULL, 0) == ACM_KDF_OK && k.epoch == 0u, "empty salt");
  CHECK(acm_kdf_init(&k, ms, 32, salt, 8) == ACM_KDF_OK, "init");
  CHECK(acm_kdf_derive(&k, 0, ACM_KDF_UP, &ks) == ACM_KDF_EPARAM, "p 0");
  CHECK(acm_kdf_derive(&k, 6, ACM_KDF_UP, &ks) == ACM_KDF_EPARAM, "p 6");
  CHECK(acm_kdf_derive(&k, 1, 2, &ks) == ACM_KDF_EPARAM, "d 2");
  /* advance: backwards and too far refused, state unchanged */
  CHECK(acm_kdf_advance(&k, 5, 10) == ACM_KDF_OK && k.epoch == 5u, "advance 5");
  k0 = k;
  CHECK(acm_kdf_advance(&k, 4, 10) == ACM_KDF_ERANGE && memcmp(&k, &k0, sizeof k) == 0,
        "backwards refused");
  CHECK(acm_kdf_advance(&k, 16, 10) == ACM_KDF_ERANGE && memcmp(&k, &k0, sizeof k) == 0,
        "beyond max_steps refused");
  CHECK(acm_kdf_advance(&k, 15, 10) == ACM_KDF_OK && k.epoch == 15u, "exactly max_steps");
  CHECK(acm_kdf_advance(&k, 15, 0) == ACM_KDF_OK && k.epoch == 15u, "no-op advance");
  /* epoch overflow */
  k.epoch = UINT32_MAX - 1u;
  CHECK(acm_kdf_ratchet(&k) == ACM_KDF_OK && k.epoch == UINT32_MAX, "last epoch");
  k0 = k;
  CHECK(acm_kdf_ratchet(&k) == ACM_KDF_ERANGE && memcmp(&k, &k0, sizeof k) == 0,
        "epoch overflow refused, state unchanged");
  /* nonce argument checks */
  CHECK(acm_kdf_derive(&k, 5, ACM_KDF_UP, &ks) == ACM_KDF_OK && ks.iv_len == 12u, "P5 iv 12");
  CHECK(acm_kdf_nonce(&ks, id_s, 7, 1, nb) == ACM_KDF_EPARAM, "id_s longer than nu - 6");
  CHECK(acm_kdf_nonce(&ks, NULL, 0, 1, nb) == ACM_KDF_OK, "empty id_s allowed");
}

/* advance(n) == n single steps; ratchet changes the PRK; lengths follow the table */
static void
t_schedule(void)
{
  acm_kdf_t a, b;
  acm_kdf_keys_t ks;
  int e, p, d;
  CHECK(acm_kdf_init(&a, ms, 32, salt, 8) == 0 && acm_kdf_init(&b, ms, 32, salt, 8) == 0, "init");
  for(e = 0; e < 25; e++) {
    uint8_t before[32];
    memcpy(before, a.prk, 32);
    CHECK(acm_kdf_ratchet(&a) == 0 && memcmp(before, a.prk, 32) != 0, "ratchet changes PRK");
  }
  CHECK(acm_kdf_advance(&b, 25, 25) == 0 && memcmp(&a, &b, sizeof a) == 0, "advance == steps");
  for(p = 1; p <= 5; p++) {
    for(d = 0; d <= 1; d++) {
      CHECK(acm_kdf_derive(&a, (uint8_t)p, (uint8_t)d, &ks) == 0
                && ks.key_len == acm_profiles[p - 1].key_len
                && ks.iv_len == acm_profiles[p - 1].nonce_len && ks.epoch == 25u
                && ks.p == p && ks.d == d,
            "lengths p %d d %d", p, d);
    }
  }
}

/* key separation: every (epoch, p, d) key and IV distinct over 64 epochs */
static void
t_separation(void)
{
  static uint8_t keys[64 * 10][32], ivs[64 * 10][16];
  acm_kdf_t k;
  int e, p, d, n = 0, i, j, dup_k = 0, dup_iv = 0;
  CHECK(acm_kdf_init(&k, ms, 32, salt, 8) == 0, "init");
  for(e = 0; e < 64; e++) {
    for(p = 1; p <= 5; p++) {
      for(d = 0; d <= 1; d++) {
        acm_kdf_keys_t ks;
        CHECK(acm_kdf_derive(&k, (uint8_t)p, (uint8_t)d, &ks) == 0, "derive");
        memset(keys[n], 0, 32);
        memset(ivs[n], 0, 16);
        memcpy(keys[n], ks.key, ks.key_len);
        memcpy(ivs[n], ks.iv, ks.iv_len);
        n++;
      }
    }
    CHECK(acm_kdf_ratchet(&k) == 0, "ratchet");
  }
  for(i = 0; i < n; i++) {
    for(j = i + 1; j < n; j++) {
      dup_k += memcmp(keys[i], keys[j], 16) == 0;     /* first 16 bytes: shortest key */
      dup_iv += memcmp(ivs[i], ivs[j], 12) == 0;      /* first 12 bytes: shortest IV */
    }
  }
  CHECK(dup_k == 0 && dup_iv == 0, "separation: %d equal keys, %d equal IVs", dup_k, dup_iv);
  printf("SEPARATION items=%d equal_keys=%d equal_ivs=%d\n", n, dup_k, dup_iv);
}

static int
cmp13(const void *a, const void *b)
{
  return memcmp(a, b, 13);
}

/* nonce layout (S, padded id, padded seq, XOR IV) and uniqueness over all 2^16 seq */
static void
t_nonce(void)
{
  acm_kdf_t k;
  acm_kdf_keys_t ks;
  static uint8_t seen[65536][13];
  uint8_t nb[16], plain[16];
  uint32_t s;
  int p, i, dup = 0;
  CHECK(acm_kdf_init(&k, ms, 32, salt, 8) == 0, "init");
  for(p = 1; p <= 5; p++) {
    CHECK(acm_kdf_derive(&k, (uint8_t)p, ACM_KDF_UP, &ks) == 0, "derive");
    CHECK(acm_kdf_nonce(&ks, id_s, 2, 0xABCDu, nb) == 0, "nonce");
    for(i = 0; i < ks.iv_len; i++) {
      plain[i] = (uint8_t)(nb[i] ^ ks.iv[i]);
    }
    CHECK(plain[0] == 2 && plain[ks.iv_len - 7] == 0x29 && plain[ks.iv_len - 6] == 0x60
              && plain[ks.iv_len - 5] == 0 && plain[ks.iv_len - 4] == 0 && plain[ks.iv_len - 3] == 0
              && plain[ks.iv_len - 2] == 0xAB && plain[ks.iv_len - 1] == 0xCD,
          "layout p %d", p);
    for(i = 1; i < ks.iv_len - 7; i++) {
      CHECK(plain[i] == 0, "id padding p %d byte %d", p, i);
    }
  }
  CHECK(acm_kdf_derive(&k, 3, ACM_KDF_UP, &ks) == 0 && ks.iv_len == 13u, "P3 nu 13");
  for(s = 0; s < 65536u; s++) {
    CHECK(acm_kdf_nonce(&ks, id_s, 2, (uint16_t)s, seen[s]) == 0, "nonce");
  }
  qsort(seen, 65536u, sizeof(seen[0]), cmp13);
  for(s = 1; s < 65536u; s++) {
    dup += memcmp(seen[s], seen[s - 1], 13) == 0;
  }
  CHECK(dup == 0, "nonce uniqueness: %d duplicates", dup);
  printf("NONCES p=3 seq=65536 duplicates=%d\n", dup);
}

static int
dump(void)
{
  acm_kdf_t k;
  int e, p, d, i;
  if(acm_kdf_init(&k, ms, 32, salt, 8) != 0) {
    return 1;
  }
  for(e = 0; e <= 40; e++) {
    printf("E %d ", e);
    hex("prk", k.prk, 32);
    printf("\n");
    for(p = 1; p <= 5; p++) {
      for(d = 0; d <= 1; d++) {
        acm_kdf_keys_t ks;
        if(acm_kdf_derive(&k, (uint8_t)p, (uint8_t)d, &ks) != 0) {
          return 1;
        }
        printf("K %d %d %d ", e, p, d);
        hex("key", ks.key, ks.key_len);
        printf(" ");
        hex("iv", ks.iv, ks.iv_len);
        printf("\n");
        for(i = 0; i < 4; i++) {
          uint8_t nb[16];
          if(acm_kdf_nonce(&ks, id_s, 2, seqs[i], nb) != 0) {
            return 1;
          }
          printf("N %d %d %d %u ", e, p, d, (unsigned)seqs[i]);
          hex("nonce", nb, ks.iv_len);
          printf("\n");
        }
      }
    }
    if(acm_kdf_ratchet(&k) != 0) {
      return 1;
    }
  }
  return 0;
}

int
main(int argc, char **argv)
{
  fill();
  if(argc == 2 && strcmp(argv[1], "dump") == 0) {
    return dump();
  }
  if(argc == 2 && strcmp(argv[1], "check") == 0) {
    t_rfc5869();
    t_errors();
    t_schedule();
    t_separation();
    t_nonce();
    printf("ACM_KDF_TEST %s failures=%d\n", failures ? "FAIL" : "PASS", failures);
    return failures != 0;
  }
  fprintf(stderr, "usage: %s check | dump\n", argv[0]);
  return 2;
}
