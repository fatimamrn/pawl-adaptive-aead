/* One interface for the five AEAD profiles. */
#include <string.h>
#include "acm_aead.h"
#include "acm_ascon.h"
#include "mbedtls/platform_util.h"

const acm_aead_info_t acm_aead_info[ACM_NPROFILES + 1] = {
  { 0, 0, 0 },
  { 16, 16, 8 },  /* P1 */
  { 16, 16, 16 }, /* P2 */
  { 16, 13, 8 },  /* P3 */
  { 16, 13, 16 }, /* P4 */
  { 32, 12, 16 }, /* P5 */
};

void
acm_aead_init(acm_aead_ctx_t *ctx)
{
  memset(ctx, 0, sizeof(*ctx));
  mbedtls_ccm_init(&ctx->ccm);
  mbedtls_chachapoly_init(&ctx->chachapoly);
}

int
acm_aead_setkey(acm_aead_ctx_t *ctx, int profile, const uint8_t *key)
{
  int rc;

  switch(profile) {
  case ACM_P1:
  case ACM_P2:
    memcpy(ctx->key, key, ACM_ASCON_KEY_LEN);
    rc = 0;
    break;
  case ACM_P3:
  case ACM_P4:
    rc = mbedtls_ccm_setkey(&ctx->ccm, MBEDTLS_CIPHER_ID_AES, key, 128);
    break;
  case ACM_P5:
    rc = mbedtls_chachapoly_setkey(&ctx->chachapoly, key);
    break;
  default:
    return ACM_AEAD_ERR_PARAM;
  }
  if(rc == 0) {
    ctx->profile = profile;
  }
  return rc;
}

int
acm_aead_encrypt(acm_aead_ctx_t *ctx, const uint8_t *nonce,
                 const uint8_t *ad, size_t ad_len,
                 const uint8_t *pt, size_t len, uint8_t *ct, uint8_t *tag)
{
  switch(ctx->profile) {
  case ACM_P1:
  case ACM_P2:
    return acm_ascon_encrypt(ct, tag, acm_aead_info[ctx->profile].tag_len,
                             pt, len, ad, ad_len, nonce, ctx->key)
                   == 0
               ? ACM_AEAD_OK
               : ACM_AEAD_ERR_PARAM;
  case ACM_P3:
  case ACM_P4:
    return mbedtls_ccm_encrypt_and_tag(&ctx->ccm, len, nonce, 13, ad, ad_len,
                                       pt, ct, tag, acm_aead_info[ctx->profile].tag_len);
  case ACM_P5:
    return mbedtls_chachapoly_encrypt_and_tag(&ctx->chachapoly, len, nonce,
                                              ad, ad_len, pt, ct, tag);
  default:
    return ACM_AEAD_ERR_PARAM;
  }
}

int
acm_aead_decrypt(acm_aead_ctx_t *ctx, const uint8_t *nonce,
                 const uint8_t *ad, size_t ad_len,
                 const uint8_t *ct, size_t len, const uint8_t *tag, uint8_t *pt)
{
  int rc;

  switch(ctx->profile) {
  case ACM_P1:
  case ACM_P2:
    rc = acm_ascon_decrypt(pt, tag, acm_aead_info[ctx->profile].tag_len,
                           ct, len, ad, ad_len, nonce, ctx->key);
    return rc == 0 ? ACM_AEAD_OK : (rc == -1 ? ACM_AEAD_ERR_AUTH : ACM_AEAD_ERR_PARAM);
  case ACM_P3:
  case ACM_P4:
    rc = mbedtls_ccm_auth_decrypt(&ctx->ccm, len, nonce, 13, ad, ad_len,
                                  ct, pt, tag, acm_aead_info[ctx->profile].tag_len);
    return rc == MBEDTLS_ERR_CCM_AUTH_FAILED ? ACM_AEAD_ERR_AUTH : rc;
  case ACM_P5:
    rc = mbedtls_chachapoly_auth_decrypt(&ctx->chachapoly, len, nonce,
                                         ad, ad_len, tag, ct, pt);
    return rc == MBEDTLS_ERR_CHACHAPOLY_AUTH_FAILED ? ACM_AEAD_ERR_AUTH : rc;
  default:
    return ACM_AEAD_ERR_PARAM;
  }
}

void
acm_aead_free(acm_aead_ctx_t *ctx)
{
  mbedtls_ccm_free(&ctx->ccm);
  mbedtls_chachapoly_free(&ctx->chachapoly);
  mbedtls_platform_zeroize(ctx->key, sizeof(ctx->key));
  ctx->profile = 0;
}
