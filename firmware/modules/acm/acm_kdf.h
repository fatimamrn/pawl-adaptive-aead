/* Key ratchet and key derivation with HKDF-SHA256. */
#ifndef ACM_KDF_H_
#define ACM_KDF_H_

#include <stddef.h>
#include <stdint.h>

#define ACM_KDF_PRK_LEN 32u   /* SHA-256 output */
#define ACM_KDF_MS_MIN  16u   /* master secret >= 128 bits */
#define ACM_KDF_KEY_MAX 32u
#define ACM_KDF_IV_MAX  16u
#define ACM_KDF_UP      0u
#define ACM_KDF_DOWN    1u

#define ACM_KDF_OK      0
#define ACM_KDF_EPARAM  2     /* invalid argument */
#define ACM_KDF_ECRYPTO 3     /* error returned by Mbed TLS */
#define ACM_KDF_ERANGE  4     /* epoch would go backwards, overflow or exceed max_steps */

typedef struct {
  uint8_t prk[ACM_KDF_PRK_LEN];  /* PRK of the current epoch */
  uint32_t epoch;
} acm_kdf_t;

typedef struct {
  uint32_t epoch;
  uint8_t p, d, key_len, iv_len;
  uint8_t key[ACM_KDF_KEY_MAX];
  uint8_t iv[ACM_KDF_IV_MAX];
} acm_kdf_keys_t;

/* PRK_0 from the master secret (ms_len >= ACM_KDF_MS_MIN); salt may be empty (NULL, 0). */
int acm_kdf_init(acm_kdf_t *k, const uint8_t *ms, size_t ms_len, const uint8_t *salt,
                 size_t salt_len);
/* One ratchet step: epoch + 1, previous PRK erased. State unchanged on error. */
int acm_kdf_ratchet(acm_kdf_t *k);
/* Ratchet up to epoch 'target' (target >= epoch, at most max_steps steps). */
int acm_kdf_advance(acm_kdf_t *k, uint32_t target, uint32_t max_steps);
/* Key and IV of profile p, direction d, for the current epoch. */
int acm_kdf_derive(const acm_kdf_t *k, uint8_t p, uint8_t d, acm_kdf_keys_t *out);
/* AEAD nonce (out has keys->iv_len bytes); id_len <= iv_len - 6. */
int acm_kdf_nonce(const acm_kdf_keys_t *keys, const uint8_t *id_s, uint8_t id_len,
                  uint16_t seq, uint8_t *out);
/* Erase secret material (mbedtls_platform_zeroize: not removed by the optimiser). */
void acm_kdf_wipe(void *buf, size_t len);

#endif /* ACM_KDF_H_ */
