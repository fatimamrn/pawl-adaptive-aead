/* Ascon-AEAD128 with a 64- or 128-bit tag. */
#include <string.h>
#include "aead.c"
#include "acm_ascon.h"

int
acm_ascon_encrypt(uint8_t *c, uint8_t *t, size_t tag_len,
                  const uint8_t *m, size_t mlen,
                  const uint8_t *ad, size_t adlen,
                  const uint8_t *npub, const uint8_t *k)
{
  uint8_t tag[CRYPTO_ABYTES];

  if(tag_len != 8 && tag_len != CRYPTO_ABYTES) {
    return -2;
  }
  ascon_aead_encrypt(tag, c, m, mlen, ad, adlen, npub, k);
  memcpy(t, tag, tag_len);
  return 0;
}

int
acm_ascon_decrypt(uint8_t *m, const uint8_t *t, size_t tag_len,
                  const uint8_t *c, size_t clen,
                  const uint8_t *ad, size_t adlen,
                  const uint8_t *npub, const uint8_t *k)
{
  ascon_state_t s;
  ascon_key_t key;
  uint8_t tag[CRYPTO_ABYTES];
  uint8_t diff = 0;
  size_t i;
  int rc;

  if(tag_len == CRYPTO_ABYTES) {
    rc = ascon_aead_decrypt(m, t, c, clen, ad, adlen, npub, k);
  } else if(tag_len == 8) {
    ascon_loadkey(&key, k);
    ascon_initaead(&s, &key, npub);
    ascon_adata(&s, ad, adlen);
    ascon_decrypt(&s, m, c, clen);
    ascon_final(&s, &key);
    ascon_gettag(&s, tag);
    for(i = 0; i < tag_len; i++) {
      diff |= (uint8_t)(tag[i] ^ t[i]);
    }
    rc = diff;
  } else {
    return -2;
  }
  if(rc != 0) {
    memset(m, 0, clen);
    return -1;
  }
  return 0;
}
