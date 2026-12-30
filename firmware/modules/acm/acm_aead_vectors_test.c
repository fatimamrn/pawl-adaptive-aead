/* Known-answer tests of P3, P4 and P5. */
#include <stdio.h>
#include <string.h>
#include "mbedtls/ccm.h"
#include "mbedtls/chachapoly.h"
#include "acm_aead_vectors.h"
#include "acm_aead_vectors_test.h"

#define ACM_MAX_MSG 512
static unsigned char out[ACM_MAX_MSG], dec[ACM_MAX_MSG], tag[16], bad_tag[16];

static int
check_ccm(const acm_aead_vec_t *v)
{
  mbedtls_ccm_context ctx;
  int enc_ok, dec_ok, rej_ok;
  mbedtls_ccm_init(&ctx);
  if(v->pt_len > ACM_MAX_MSG || mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, v->key, 8 * v->key_len) != 0) {
    mbedtls_ccm_free(&ctx);
    return 0;
  }
  enc_ok = mbedtls_ccm_encrypt_and_tag(&ctx, v->pt_len, v->nonce, v->nonce_len, v->ad, v->ad_len,
                                       v->pt, out, tag, v->tag_len)
               == 0
           && memcmp(out, v->ct, v->pt_len) == 0 && memcmp(tag, v->ct + v->pt_len, v->tag_len) == 0;
  dec_ok = mbedtls_ccm_auth_decrypt(&ctx, v->pt_len, v->nonce, v->nonce_len, v->ad, v->ad_len,
                                    v->ct, dec, v->ct + v->pt_len, v->tag_len)
               == 0
           && memcmp(dec, v->pt, v->pt_len) == 0;
  memcpy(bad_tag, v->ct + v->pt_len, v->tag_len);
  bad_tag[0] ^= 0x01;
  rej_ok = mbedtls_ccm_auth_decrypt(&ctx, v->pt_len, v->nonce, v->nonce_len, v->ad, v->ad_len,
                                    v->ct, dec, bad_tag, v->tag_len)
           == MBEDTLS_ERR_CCM_AUTH_FAILED;
  mbedtls_ccm_free(&ctx);
  printf("AEADVEC CCM tau=%u enc=%d dec=%d rej=%d name=%s\n",
         (unsigned)v->tag_len, enc_ok, dec_ok, rej_ok, v->name);
  return enc_ok && dec_ok && rej_ok;
}

static int
check_chachapoly(const acm_aead_vec_t *v)
{
  mbedtls_chachapoly_context ctx;
  int enc_ok, dec_ok, rej_ok;
  mbedtls_chachapoly_init(&ctx);
  if(v->pt_len > ACM_MAX_MSG || v->key_len != 32 || v->nonce_len != 12 || v->tag_len != 16
     || mbedtls_chachapoly_setkey(&ctx, v->key) != 0) {
    mbedtls_chachapoly_free(&ctx);
    return 0;
  }
  enc_ok = mbedtls_chachapoly_encrypt_and_tag(&ctx, v->pt_len, v->nonce, v->ad, v->ad_len,
                                              v->pt, out, tag)
               == 0
           && memcmp(out, v->ct, v->pt_len) == 0 && memcmp(tag, v->ct + v->pt_len, 16) == 0;
  dec_ok = mbedtls_chachapoly_auth_decrypt(&ctx, v->pt_len, v->nonce, v->ad, v->ad_len,
                                           v->ct + v->pt_len, v->ct, dec)
               == 0
           && memcmp(dec, v->pt, v->pt_len) == 0;
  memcpy(bad_tag, v->ct + v->pt_len, 16);
  bad_tag[0] ^= 0x01;
  rej_ok = mbedtls_chachapoly_auth_decrypt(&ctx, v->pt_len, v->nonce, v->ad, v->ad_len,
                                           bad_tag, v->ct, dec)
           == MBEDTLS_ERR_CHACHAPOLY_AUTH_FAILED;
  mbedtls_chachapoly_free(&ctx);
  printf("AEADVEC CHACHAPOLY tau=16 enc=%d dec=%d rej=%d name=%s\n", enc_ok, dec_ok, rej_ok, v->name);
  return enc_ok && dec_ok && rej_ok;
}

int
acm_aead_vectors_run(void)
{
  unsigned i, pass = 0, total = 0, t8 = 0, t16 = 0;
  for(i = 0; i < ACM_CCM_VECTORS_N; i++) {
    total++;
    if(check_ccm(&acm_ccm_vectors[i])) {
      pass++;
      if(acm_ccm_vectors[i].tag_len == 8) {
        t8++;
      } else {
        t16++;
      }
    }
  }
  for(i = 0; i < ACM_CP_VECTORS_N; i++) {
    total++;
    pass += check_chachapoly(&acm_cp_vectors[i]);
  }
  printf("AEADVEC SUMMARY total=%u pass=%u fail=%u ccm_tau8_pass=%u ccm_tau16_pass=%u\n",
         total, pass, total - pass, t8, t16);
  return (int)(total - pass);
}
