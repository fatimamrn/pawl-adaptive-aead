/* Key ratchet and key derivation with HKDF-SHA256. */
#include <string.h>
#include "acm_kdf.h"
#include "acm_profiles.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

static const uint8_t L_RATCHET[] = { 'a', 'c', 'm', '-', 'r', 'a', 't', 'c', 'h', 'e', 't' };
static const uint8_t L_KEY[] = { 'a', 'c', 'm', '-', 'k', 'e', 'y' };
static const uint8_t L_IV[] = { 'a', 'c', 'm', '-', 'i', 'v' };

static const mbedtls_md_info_t *
sha256(void)
{
  return mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
}

void
acm_kdf_wipe(void *buf, size_t len)
{
  mbedtls_platform_zeroize(buf, len);
}

int
acm_kdf_init(acm_kdf_t *k, const uint8_t *ms, size_t ms_len, const uint8_t *salt,
             size_t salt_len)
{
  const mbedtls_md_info_t *md = sha256();
  if(k == NULL || ms == NULL || ms_len < ACM_KDF_MS_MIN || (salt == NULL && salt_len != 0u)
     || md == NULL) {
    return ACM_KDF_EPARAM;
  }
  if(mbedtls_hkdf_extract(md, salt, salt_len, ms, ms_len, k->prk) != 0) {
    acm_kdf_wipe(k->prk, sizeof(k->prk));
    return ACM_KDF_ECRYPTO;
  }
  k->epoch = 0;
  return ACM_KDF_OK;
}

int
acm_kdf_ratchet(acm_kdf_t *k)
{
  uint8_t next[ACM_KDF_PRK_LEN];
  const mbedtls_md_info_t *md = sha256();
  if(k == NULL || md == NULL) {
    return ACM_KDF_EPARAM;
  }
  if(k->epoch == UINT32_MAX) {
    return ACM_KDF_ERANGE;
  }
  if(mbedtls_hkdf_expand(md, k->prk, sizeof(k->prk), L_RATCHET, sizeof(L_RATCHET), next,
                         sizeof(next))
     != 0) {
    acm_kdf_wipe(next, sizeof(next));
    return ACM_KDF_ECRYPTO;
  }
  memcpy(k->prk, next, sizeof(next));
  acm_kdf_wipe(next, sizeof(next));
  k->epoch++;
  return ACM_KDF_OK;
}

int
acm_kdf_advance(acm_kdf_t *k, uint32_t target, uint32_t max_steps)
{
  int rc;
  if(k == NULL) {
    return ACM_KDF_EPARAM;
  }
  if(target < k->epoch || target - k->epoch > max_steps) {
    return ACM_KDF_ERANGE;
  }
  while(k->epoch < target) {
    rc = acm_kdf_ratchet(k);
    if(rc != ACM_KDF_OK) {
      return rc;
    }
  }
  return ACM_KDF_OK;
}

static int
expand_label(const acm_kdf_t *k, const uint8_t *label, size_t label_len, uint8_t p,
             uint8_t d, uint8_t *out, size_t out_len)
{
  uint8_t info[16];
  int rc;
  memcpy(info, label, label_len);
  info[label_len] = p;
  info[label_len + 1u] = d;
  rc = mbedtls_hkdf_expand(sha256(), k->prk, sizeof(k->prk), info, label_len + 2u, out,
                           out_len);
  return rc == 0 ? ACM_KDF_OK : ACM_KDF_ECRYPTO;
}

int
acm_kdf_derive(const acm_kdf_t *k, uint8_t p, uint8_t d, acm_kdf_keys_t *out)
{
  const acm_profile_t *pr;
  int rc;
  if(k == NULL || out == NULL || p < 1u || p > 5u || (d != ACM_KDF_UP && d != ACM_KDF_DOWN)
     || sha256() == NULL) {
    return ACM_KDF_EPARAM;
  }
  pr = &acm_profiles[p - 1u];
  if(pr->key_len == 0u || pr->key_len > ACM_KDF_KEY_MAX || pr->nonce_len < 7u
     || pr->nonce_len > ACM_KDF_IV_MAX) {
    return ACM_KDF_EPARAM;
  }
  memset(out, 0, sizeof(*out));
  out->epoch = k->epoch;
  out->p = p;
  out->d = d;
  out->key_len = pr->key_len;
  out->iv_len = pr->nonce_len;
  rc = expand_label(k, L_KEY, sizeof(L_KEY), p, d, out->key, out->key_len);
  if(rc == ACM_KDF_OK) {
    rc = expand_label(k, L_IV, sizeof(L_IV), p, d, out->iv, out->iv_len);
  }
  if(rc != ACM_KDF_OK) {
    acm_kdf_wipe(out, sizeof(*out));
  }
  return rc;
}

int
acm_kdf_nonce(const acm_kdf_keys_t *keys, const uint8_t *id_s, uint8_t id_len, uint16_t seq,
              uint8_t *out)
{
  uint8_t n, idf, i;
  if(keys == NULL || out == NULL || (id_s == NULL && id_len != 0u) || keys->iv_len < 7u
     || keys->iv_len > ACM_KDF_IV_MAX) {
    return ACM_KDF_EPARAM;
  }
  n = keys->iv_len;
  idf = (uint8_t)(n - 6u);                      /* field for the left-padded id_s */
  if(id_len > idf) {
    return ACM_KDF_EPARAM;
  }
  memset(out, 0, n);
  out[0] = id_len;                              /* S */
  if(id_len != 0u) {
    memcpy(&out[1u + idf - id_len], id_s, id_len);
  }
  out[n - 2u] = (uint8_t)(seq >> 8);            /* Partial IV, network byte order, */
  out[n - 1u] = (uint8_t)(seq & 0xFFu);         /* left-padded to 5 bytes */
  for(i = 0; i < n; i++) {
    out[i] ^= keys->iv[i];
  }
  return ACM_KDF_OK;
}
