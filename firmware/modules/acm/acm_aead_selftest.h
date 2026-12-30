/* Checks the profiles with known answers at boot. */
#ifndef ACM_AEAD_SELFTEST_H_
#define ACM_AEAD_SELFTEST_H_

#include <stdint.h>

typedef struct {
  uint32_t ccm_total, ccm_pass;       /* official AES-128-CCM vectors, P3 / P4 */
  uint32_t cp_total, cp_pass;         /* official ChaCha20-Poly1305 vectors, P5 */
  uint32_t ascon_total, ascon_pass;   /* P1 / P2 against crypto_aead_encrypt() */
} acm_aead_selftest_t;

/* Returns the number of failed checks (0 = all passed). */
uint32_t acm_aead_selftest(acm_aead_selftest_t *r);

#endif /* ACM_AEAD_SELFTEST_H_ */
