/* Secure frame: format, sealing, opening, replay window. */
#ifndef ACM_FRAME_H_
#define ACM_FRAME_H_

#include <stddef.h>
#include <stdint.h>
#include "acm_aead.h"
#include "acm_kdf.h"

#define ACM_FRAME_VERSION   1u
#define ACM_FRAME_HDR       4u
#define ACM_FRAME_ID_LEN    2u
#define ACM_FRAME_AAD_LEN   (ACM_FRAME_HDR + ACM_FRAME_ID_LEN)
#define ACM_FRAME_WIN       64u          /* replay window (RFC 4303 3.4.3 default) */
#define ACM_FRAME_W_EPS_MAX 127u        /* RFC 1982: unambiguous 8-bit forward distance */
#define ACM_FRAME_SEQ_MAX   0xFFFFu
/* Receiver epoch windows [CHOIX] */
#define ACM_FRAME_W_EPS_UP   64u
#define ACM_FRAME_W_EPS_DOWN 0u

#define ACM_FRAME_OK      0
#define ACM_FRAME_EPARAM  1   /* bad argument or buffer too small */
#define ACM_FRAME_EFORMAT 2   /* version, profile or length */
#define ACM_FRAME_EEPOCH  3   /* epoch outside [E_cur, E_cur + w_eps] */
#define ACM_FRAME_EREPLAY 4   /* sequence number already received or left of the window */
#define ACM_FRAME_EAUTH   5   /* AEAD verification failed */
#define ACM_FRAME_ECHECK  6   /* caller check (e.g. security floor) rejected the plaintext */
#define ACM_FRAME_ESEQ    7   /* sender: sequence space of the epoch exhausted */
#define ACM_FRAME_ECRYPTO 8   /* key derivation or AEAD library error */

/* uplink meta byte: k (2) | c (2) | theta_used (2) | 0 (2) */
#define ACM_FRAME_META(k, c, th) ((uint8_t)(((k) << 6) | ((c) << 4) | ((th) << 2)))

typedef struct {
  uint8_t used, profile;
  acm_kdf_keys_t keys;
  acm_aead_ctx_t aead;
} acm_frame_slot_t;

#define ACM_FRAME_SLOTS 2   /* e.g. the WAVE profile and P5 (VITAL/ALARM) of one epoch */

typedef struct {
  uint32_t epoch;
  uint32_t seq;                    /* next sequence number; > 0xFFFF = exhausted */
  uint8_t dir, keyed;
  uint8_t id_s[ACM_FRAME_ID_LEN];
  uint8_t victim;                  /* next slot to replace */
  acm_frame_slot_t slot[ACM_FRAME_SLOTS];
} acm_frame_tx_t;

typedef struct {
  acm_kdf_t ks;                    /* key schedule at E_cur (owns the PRK) */
  uint8_t dir, any, w_eps;
  uint8_t id_s[ACM_FRAME_ID_LEN];
  uint16_t top;                    /* highest validated seq in E_cur (if any) */
  uint64_t bitmap;                 /* bit i set: seq top - i received */
  uint8_t cur;                     /* slot[cur]: keys of E_cur for the last profile seen */
  acm_frame_slot_t slot[2];        /* slot[cur ^ 1] */
} acm_frame_rx_t;

/* Caller check on the decrypted plaintext; return 0 to accept. */
typedef int (*acm_frame_check_t)(uint8_t profile, const uint8_t *pt, size_t len, void *arg);

void acm_frame_tx_init(acm_frame_tx_t *t, const uint8_t id_s[ACM_FRAME_ID_LEN], uint8_t dir);
/* out receives ACM_FRAME_HDR + len + tag bytes; *out_len set on success */
int acm_frame_seal(acm_frame_tx_t *t, const acm_kdf_t *ks, uint8_t profile,
                   const uint8_t *pt, size_t len, uint8_t *out, size_t out_cap,
                   size_t *out_len);
void acm_frame_tx_wipe(acm_frame_tx_t *t);

/* ks0: receiver key schedule (copied); w_eps <= ACM_FRAME_W_EPS_MAX */
int acm_frame_rx_init(acm_frame_rx_t *r, const acm_kdf_t *ks0,
                      const uint8_t id_s[ACM_FRAME_ID_LEN], uint8_t dir, uint8_t w_eps);
/* pt receives len - 4 - tag bytes; profile, epoch and seq of the accepted frame returned */
int acm_frame_open(acm_frame_rx_t *r, const uint8_t *in, size_t len, uint8_t *pt,
                   size_t pt_cap, size_t *pt_len, uint8_t *profile, uint32_t *epoch,
                   uint16_t *seq, acm_frame_check_t check, void *arg);
void acm_frame_rx_wipe(acm_frame_rx_t *r);

/* Security floor on an uplink plaintext (meta byte), for use as acm_frame_check_t */
int acm_frame_floor_check(uint8_t profile, const uint8_t *pt, size_t len, void *arg);

#endif /* ACM_FRAME_H_ */
