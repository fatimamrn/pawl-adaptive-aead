/* Secure frame: format, sealing, opening, replay window. */
#include <string.h>
#include "acm_frame.h"
#include "acm_policy.h"
#include "acm_profiles.h"

static void
slot_wipe(acm_frame_slot_t *s)
{
  if(s->used) {
    acm_aead_free(&s->aead);
  }
  acm_kdf_wipe(s, sizeof(*s));
}

/* keys of (profile, ks->epoch, dir) into slot s; 0 or ACM_FRAME_ECRYPTO */
static int
slot_key(acm_frame_slot_t *s, const acm_kdf_t *ks, uint8_t profile, uint8_t dir)
{
  slot_wipe(s);
  acm_aead_init(&s->aead);
  s->used = 1;
  if(acm_kdf_derive(ks, profile, dir, &s->keys) != ACM_KDF_OK
     || acm_aead_setkey(&s->aead, profile, s->keys.key) != ACM_AEAD_OK) {
    slot_wipe(s);
    return ACM_FRAME_ECRYPTO;
  }
  s->profile = profile;
  return ACM_FRAME_OK;
}

static void
make_aad(uint8_t *aad, const uint8_t *hdr, const uint8_t *id_s)
{
  memcpy(aad, hdr, ACM_FRAME_HDR);
  memcpy(aad + ACM_FRAME_HDR, id_s, ACM_FRAME_ID_LEN);
}

void
acm_frame_tx_init(acm_frame_tx_t *t, const uint8_t id_s[ACM_FRAME_ID_LEN], uint8_t dir)
{
  memset(t, 0, sizeof(*t));
  memcpy(t->id_s, id_s, ACM_FRAME_ID_LEN);
  t->dir = dir;
}

void
acm_frame_tx_wipe(acm_frame_tx_t *t)
{
  int i;
  for(i = 0; i < ACM_FRAME_SLOTS; i++) {
    slot_wipe(&t->slot[i]);
  }
  t->keyed = 0;
}

int
acm_frame_seal(acm_frame_tx_t *t, const acm_kdf_t *ks, uint8_t profile,
               const uint8_t *pt, size_t len, uint8_t *out, size_t out_cap,
               size_t *out_len)
{
  acm_frame_slot_t *s = NULL;
  uint8_t aad[ACM_FRAME_AAD_LEN], nonce[ACM_KDF_IV_MAX];
  size_t tag_len;
  int i, rc;

  if(t == NULL || ks == NULL || out == NULL || out_len == NULL || (pt == NULL && len != 0u)
     || profile < 1u || profile > ACM_NPROFILES) {
    return ACM_FRAME_EPARAM;
  }
  tag_len = acm_aead_info[profile].tag_len;
  if(out_cap < ACM_FRAME_HDR + len + tag_len) {
    return ACM_FRAME_EPARAM;
  }
  if(!t->keyed || ks->epoch != t->epoch) {     /* new epoch: forget keys, restart seq */
    acm_frame_tx_wipe(t);
    t->epoch = ks->epoch;
    t->seq = 0;
    t->keyed = 1;
  }
  if(t->seq > ACM_FRAME_SEQ_MAX) {
    return ACM_FRAME_ESEQ;
  }
  for(i = 0; i < ACM_FRAME_SLOTS; i++) {
    if(t->slot[i].used && t->slot[i].profile == profile) {
      s = &t->slot[i];
    }
  }
  if(s == NULL) {
    s = &t->slot[t->victim];
    t->victim = (uint8_t)((t->victim + 1u) % ACM_FRAME_SLOTS);
    rc = slot_key(s, ks, profile, t->dir);
    if(rc != ACM_FRAME_OK) {
      return rc;
    }
  }
  out[0] = (uint8_t)((ACM_FRAME_VERSION << 5) | profile);
  out[1] = (uint8_t)(t->epoch & 0xFFu);
  out[2] = (uint8_t)(t->seq >> 8);
  out[3] = (uint8_t)(t->seq & 0xFFu);
  make_aad(aad, out, t->id_s);
  if(acm_kdf_nonce(&s->keys, t->id_s, ACM_FRAME_ID_LEN, (uint16_t)t->seq, nonce) != ACM_KDF_OK) {
    return ACM_FRAME_ECRYPTO;
  }
  rc = acm_aead_encrypt(&s->aead, nonce, aad, sizeof(aad), pt, len, out + ACM_FRAME_HDR,
                        out + ACM_FRAME_HDR + len);
  acm_kdf_wipe(nonce, sizeof(nonce));
  if(rc != ACM_AEAD_OK) {
    return ACM_FRAME_ECRYPTO;
  }
  t->seq++;                                       /* a sequence number is never reused */
  *out_len = ACM_FRAME_HDR + len + tag_len;
  return ACM_FRAME_OK;
}

int
acm_frame_rx_init(acm_frame_rx_t *r, const acm_kdf_t *ks0,
                  const uint8_t id_s[ACM_FRAME_ID_LEN], uint8_t dir, uint8_t w_eps)
{
  if(r == NULL || ks0 == NULL || id_s == NULL || w_eps > ACM_FRAME_W_EPS_MAX) {
    return ACM_FRAME_EPARAM;
  }
  memset(r, 0, sizeof(*r));
  r->ks = *ks0;
  memcpy(r->id_s, id_s, ACM_FRAME_ID_LEN);
  r->dir = dir;
  r->w_eps = w_eps;
  return ACM_FRAME_OK;
}

void
acm_frame_rx_wipe(acm_frame_rx_t *r)
{
  slot_wipe(&r->slot[0]);
  slot_wipe(&r->slot[1]);
  acm_kdf_wipe(&r->ks, sizeof(r->ks));
}

int
acm_frame_open(acm_frame_rx_t *r, const uint8_t *in, size_t len, uint8_t *pt,
               size_t pt_cap, size_t *pt_len, uint8_t *profile, uint32_t *epoch,
               uint16_t *seq, acm_frame_check_t check, void *arg)
{
  acm_kdf_t c;
  acm_frame_slot_t *s;
  uint8_t aad[ACM_FRAME_AAD_LEN], nonce[ACM_KDF_IV_MAX], p, d;
  uint16_t sq;
  size_t tag_len, n;
  int rc;

  if(r == NULL || in == NULL || pt == NULL || pt_len == NULL) {
    return ACM_FRAME_EPARAM;
  }
  /* 1 format */
  if(len < ACM_FRAME_HDR) {
    return ACM_FRAME_EFORMAT;
  }
  p = (uint8_t)(in[0] & 0x1Fu);
  if((in[0] >> 5) != ACM_FRAME_VERSION || p < 1u || p > ACM_NPROFILES) {
    return ACM_FRAME_EFORMAT;
  }
  tag_len = acm_aead_info[p].tag_len;
  if(len < ACM_FRAME_HDR + tag_len) {
    return ACM_FRAME_EFORMAT;
  }
  n = len - ACM_FRAME_HDR - tag_len;
  if(n > pt_cap) {
    return ACM_FRAME_EPARAM;
  }
  /* 2 epoch: forward distance modulo 256 */
  d = (uint8_t)(((uint32_t)in[1] - r->ks.epoch) & 0xFFu);     /* mod 256 (256 | 2^32) */
  if(d > r->w_eps || r->ks.epoch > UINT32_MAX - d) {
    return ACM_FRAME_EEPOCH;
  }
  sq = (uint16_t)((in[2] << 8) | in[3]);
  /* 3 replay, only within the current epoch */
  if(d == 0u && r->any) {
    if(sq <= r->top) {
      uint16_t off = (uint16_t)(r->top - sq);
      if(off >= ACM_FRAME_WIN || ((r->bitmap >> off) & 1u) != 0u) {
        return ACM_FRAME_EREPLAY;
      }
    }
  }
  /* 4 keys on a copy of the key schedule, then AEAD */
  c = r->ks;
  s = NULL;
  if(d != 0u && acm_kdf_advance(&c, r->ks.epoch + d, d) != ACM_KDF_OK) {
    rc = ACM_FRAME_ECRYPTO;
    goto fail;
  }
  if(d == 0u && r->slot[r->cur].used && r->slot[r->cur].profile == p) {
    s = &r->slot[r->cur];
  } else {
    s = &r->slot[r->cur ^ 1u];
    rc = slot_key(s, &c, p, r->dir);
    if(rc != ACM_FRAME_OK) {
      goto fail;
    }
  }
  make_aad(aad, in, r->id_s);
  if(acm_kdf_nonce(&s->keys, r->id_s, ACM_FRAME_ID_LEN, sq, nonce) != ACM_KDF_OK) {
    rc = ACM_FRAME_ECRYPTO;
    goto fail;
  }
  rc = acm_aead_decrypt(&s->aead, nonce, aad, sizeof(aad), in + ACM_FRAME_HDR, n,
                        in + ACM_FRAME_HDR + n, pt);
  acm_kdf_wipe(nonce, sizeof(nonce));
  if(rc != ACM_AEAD_OK) {
    rc = rc == ACM_AEAD_ERR_AUTH ? ACM_FRAME_EAUTH : ACM_FRAME_ECRYPTO;
    goto fail;
  }
  /* 5 caller check */
  if(check != NULL && check(p, pt, n, arg) != 0) {
    rc = ACM_FRAME_ECHECK;
    goto fail;
  }
  /* 6 commit */
  if(s != &r->slot[r->cur]) {                 /* the freshly keyed slot becomes current */
    slot_wipe(&r->slot[r->cur]);
    r->cur ^= 1u;
  }
  if(d != 0u) {
    r->ks = c;                                /* older PRK overwritten */
    r->any = 1;
    r->top = sq;
    r->bitmap = 1u;
  } else if(!r->any) {
    r->any = 1;
    r->top = sq;
    r->bitmap = 1u;
  } else if(sq > r->top) {
    uint16_t sh = (uint16_t)(sq - r->top);
    r->bitmap = sh >= ACM_FRAME_WIN ? 1u : ((r->bitmap << sh) | 1u);
    r->top = sq;
  } else {
    r->bitmap |= (uint64_t)1u << (r->top - sq);
  }
  acm_kdf_wipe(&c, sizeof(c));
  acm_kdf_wipe(aad, sizeof(aad));
  *pt_len = n;
  if(profile != NULL) {
    *profile = p;
  }
  if(epoch != NULL) {
    *epoch = r->ks.epoch;
  }
  if(seq != NULL) {
    *seq = sq;
  }
  return ACM_FRAME_OK;

fail:                                         /* receiver state unchanged */
  if(s != NULL && s != &r->slot[r->cur]) {
    slot_wipe(s);
  }
  acm_kdf_wipe(&c, sizeof(c));
  memset(pt, 0, n);
  return rc;
}

int
acm_frame_floor_check(uint8_t profile, const uint8_t *pt, size_t len, void *arg)
{
  uint8_t m, k, cl, th;
  (void)arg;
  if(len < 1u || profile < 1u || profile > ACM_NPROFILES) {
    return 1;
  }
  m = pt[0];
  k = (uint8_t)(m >> 6);
  cl = (uint8_t)((m >> 4) & 3u);
  th = (uint8_t)((m >> 2) & 3u);
  if((m & 3u) != 0u || k > 2u || cl > 2u || th > 2u) {
    return 1;
  }
  return acm_profiles[profile - 1u].rank >= acm_policy_rmin((acm_class_t)k, cl, th) ? 0 : 1;
}
