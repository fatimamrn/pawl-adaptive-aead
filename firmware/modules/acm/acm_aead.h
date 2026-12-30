/* One interface for the five AEAD profiles. */
#ifndef ACM_AEAD_H_
#define ACM_AEAD_H_

#include <stddef.h>
#include <stdint.h>
#include "mbedtls/ccm.h"
#include "mbedtls/chachapoly.h"

#define ACM_P1        1
#define ACM_P2        2
#define ACM_P3        3
#define ACM_P4        4
#define ACM_P5        5
#define ACM_NPROFILES 5

#define ACM_MAX_KEY_LEN   32
#define ACM_MAX_NONCE_LEN 16
#define ACM_MAX_TAG_LEN   16

/* Return codes: 0 = success; positive = ACM errors below; negative = Mbed TLS error codes */
#define ACM_AEAD_OK        0
#define ACM_AEAD_ERR_AUTH  1 /* tag verification failed, plaintext zeroed */
#define ACM_AEAD_ERR_PARAM 2 /* unknown profile or bad length */

typedef struct {
  uint8_t key_len;   /* bytes */
  uint8_t nonce_len; /* bytes */
  uint8_t tag_len;   /* bytes */
} acm_aead_info_t;

/* Indexed by profile number (entry 0 unused). */
extern const acm_aead_info_t acm_aead_info[ACM_NPROFILES + 1];

typedef struct {
  int profile;
  uint8_t key[ACM_MAX_KEY_LEN]; /* Ascon only: raw key (no key schedule) */
  mbedtls_ccm_context ccm;
  mbedtls_chachapoly_context chachapoly;
} acm_aead_ctx_t;

void acm_aead_init(acm_aead_ctx_t *ctx);
int acm_aead_setkey(acm_aead_ctx_t *ctx, int profile, const uint8_t *key);
int acm_aead_encrypt(acm_aead_ctx_t *ctx, const uint8_t *nonce,
                     const uint8_t *ad, size_t ad_len,
                     const uint8_t *pt, size_t len, uint8_t *ct, uint8_t *tag);
int acm_aead_decrypt(acm_aead_ctx_t *ctx, const uint8_t *nonce,
                     const uint8_t *ad, size_t ad_len,
                     const uint8_t *ct, size_t len, const uint8_t *tag, uint8_t *pt);
void acm_aead_free(acm_aead_ctx_t *ctx);

#endif /* ACM_AEAD_H_ */
