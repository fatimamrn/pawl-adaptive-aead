/* Ascon-AEAD128 with a 64- or 128-bit tag. */
#ifndef ACM_ASCON_H_
#define ACM_ASCON_H_

#include <stddef.h>
#include <stdint.h>

#define ACM_ASCON_KEY_LEN   16
#define ACM_ASCON_NONCE_LEN 16
#define ACM_ASCON_TAG_LEN   16 /* full tag; tag_len may be 8 or 16 */

/* 0 on success, -2 if tag_len is not 8 or 16 */
int acm_ascon_encrypt(uint8_t *c, uint8_t *t, size_t tag_len,
                      const uint8_t *m, size_t mlen,
                      const uint8_t *ad, size_t adlen,
                      const uint8_t *npub, const uint8_t *k);

/* 0 if the tag is valid, -1 otherwise (m is then zeroed), -2 bad tag_len */
int acm_ascon_decrypt(uint8_t *m, const uint8_t *t, size_t tag_len,
                      const uint8_t *c, size_t clen,
                      const uint8_t *ad, size_t adlen,
                      const uint8_t *npub, const uint8_t *k);

#endif /* ACM_ASCON_H_ */
