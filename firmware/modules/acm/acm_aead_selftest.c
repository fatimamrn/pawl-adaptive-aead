/* Checks the profiles with known answers at boot. */
#include <string.h>
#include "acm_aead.h"
#include "acm_aead_selftest.h"
#include "acm_aead_vectors.h"
#include "crypto_aead.h"

#define ST_MAX_MSG 80  /* Ascon differential test: message lengths 0..80 */
#define ST_MAX_AD  17   /* Ascon differential test: AD lengths 0..17 */
#define ST_BUF     272     /* >= longest official vector (265-byte RFC 8439 A.5) */

static uint8_t st_ct[ST_BUF];
static uint8_t st_ref[ST_BUF];
static uint8_t st_pt[ST_BUF];
static uint8_t st_out[ST_BUF];
static uint8_t st_tag[ACM_MAX_TAG_LEN];
static acm_aead_ctx_t st_ctx;

static int
all_zero(const uint8_t *b, size_t n)
{
  uint8_t acc = 0;
  size_t i;

  for(i = 0; i < n; i++) {
    acc |= b[i];
  }
  return acc == 0;
}

/* Encrypt, compare with ct_ref || tag_ref, decrypt, then check rejection. */
static int
check_one(int profile, const uint8_t *key, const uint8_t *nonce,
          const uint8_t *ad, size_t ad_len, const uint8_t *pt, size_t len,
          const uint8_t *ct_ref, const uint8_t *tag_ref)
{
  size_t tl = acm_aead_info[profile].tag_len;
  int ok = 1;

  acm_aead_init(&st_ctx);
  if(acm_aead_setkey(&st_ctx, profile, key) != 0) {
    acm_aead_free(&st_ctx);
    return 0;
  }
  ok &= acm_aead_encrypt(&st_ctx, nonce, ad, ad_len, pt, len, st_ct, st_tag) == ACM_AEAD_OK;
  ok &= memcmp(st_ct, ct_ref, len) == 0 && memcmp(st_tag, tag_ref, tl) == 0;
  ok &= acm_aead_decrypt(&st_ctx, nonce, ad, ad_len, st_ct, len, st_tag, st_out) == ACM_AEAD_OK;
  ok &= memcmp(st_out, pt, len) == 0;
  st_tag[tl - 1] ^= 0x01;
  memset(st_out, 0xA5, len);
  ok &= acm_aead_decrypt(&st_ctx, nonce, ad, ad_len, st_ct, len, st_tag, st_out) == ACM_AEAD_ERR_AUTH;
  ok &= all_zero(st_out, len);
  acm_aead_free(&st_ctx);
  return ok;
}

uint32_t
acm_aead_selftest(acm_aead_selftest_t *r)
{
  static const uint8_t key[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
  };
  uint8_t nonce[16], ad[ST_MAX_AD];
  unsigned long long clen;
  size_t i, len, ad_len;
  const acm_aead_vec_t *v;

  memset(r, 0, sizeof(*r));

  for(i = 0; i < ACM_CCM_VECTORS_N; i++) {
    v = &acm_ccm_vectors[i];
    if(v->pt_len > ST_BUF) {
      r->ccm_total++;
      continue;
    }
    r->ccm_total++;
    r->ccm_pass += check_one(v->tag_len == 8 ? ACM_P3 : ACM_P4, v->key, v->nonce,
                             v->ad, v->ad_len, v->pt, v->pt_len,
                             v->ct, v->ct + v->pt_len);
  }
  for(i = 0; i < ACM_CP_VECTORS_N; i++) {
    v = &acm_cp_vectors[i];
    if(v->pt_len > ST_BUF) {
      r->cp_total++;
      continue;
    }
    r->cp_total++;
    r->cp_pass += check_one(ACM_P5, v->key, v->nonce, v->ad, v->ad_len,
                            v->pt, v->pt_len, v->ct, v->ct + v->pt_len);
  }

  for(len = 0; len <= ST_MAX_MSG; len++) {
    for(ad_len = 0; ad_len <= ST_MAX_AD; ad_len++) {
      for(i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)(len * 7 + ad_len * 13 + i);
      }
      for(i = 0; i < ad_len; i++) {
        ad[i] = (uint8_t)(0x40 + i + len);
      }
      for(i = 0; i < len; i++) {
        st_pt[i] = (uint8_t)(i * 3 + ad_len);
      }
      crypto_aead_encrypt(st_ref, &clen, st_pt, len, ad, ad_len, NULL, nonce, key);
      r->ascon_total += 2;
      r->ascon_pass += (clen == len + 16) && check_one(ACM_P2, key, nonce, ad, ad_len, st_pt, len, st_ref, st_ref + len);
      r->ascon_pass += check_one(ACM_P1, key, nonce, ad, ad_len, st_pt, len, st_ref, st_ref + len);
    }
  }
  return (r->ccm_total - r->ccm_pass) + (r->cp_total - r->cp_pass) + (r->ascon_total - r->ascon_pass);
}
