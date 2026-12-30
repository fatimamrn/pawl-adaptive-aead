/* Keeps the key state in flash across resets. */
#ifndef ACM_STORE_H_
#define ACM_STORE_H_

#include <stdint.h>
#include "acm_kdf.h"
#include "acm_flash.h"

#ifndef ACM_STORE_PAGES
#define ACM_STORE_PAGES 2u             /* pages 0 .. ACM_STORE_PAGES - 1 of the region */
#endif
#define ACM_STORE_REC    44u
#define ACM_STORE_SPP    (ACM_FLASH_PAGE_SIZE / ACM_STORE_REC)     /* 46 slots per page */
#define ACM_STORE_SLOTS  (ACM_STORE_PAGES * ACM_STORE_SPP)
#define ACM_STORE_HDR    0xAC01u
#define ACM_STORE_COMMIT 0x5AC3u
#define ACM_STORE_K_MAX  64u

#define ACM_STORE_OK     0
#define ACM_STORE_EPARAM 1
#define ACM_STORE_ENOREC 2   /* no valid record: node not provisioned (must not transmit) */
#define ACM_STORE_EFULL  3   /* next page must be erased and erasing was not allowed */
#define ACM_STORE_EFLASH 4   /* flash operation failed; the previous record stays live */
#define ACM_STORE_EKDF   5   /* acm_kdf error */
#define ACM_STORE_ERANGE 6   /* epoch + K overflows */
#define ACM_STORE_ESCRUB 7   /* new record live, but the old one could not be zeroed */

typedef struct {
  uint32_t live;        /* slot index of the live record */
  uint32_t next;        /* slot index where the next record will be written */
  uint32_t reserved;    /* epoch of the live record: epochs >= reserved are unused */
  uint32_t n_prog, n_erase, n_scrub;   /* flash operations issued (statistics) */
} acm_store_t;

int acm_store_open(acm_store_t *s, acm_kdf_t *k);

/* Provisioning: erase the region and store k0 (normally epoch 0, PRK_0) as live record. */
int acm_store_provision(acm_store_t *s, const acm_kdf_t *k0);

/* Must return ACM_STORE_OK before epoch k->epoch is used */
int acm_store_ready(acm_store_t *s, const acm_kdf_t *k, uint32_t K, int allow_erase);

/* Records that can still be written before an erase is needed. */
uint32_t acm_store_free_slots(const acm_store_t *s);

/* CRC-32 (IEEE 802.3, reflected, init and final XOR 0xFFFFFFFF), exported for the tests */
uint32_t acm_store_crc32(const uint8_t *p, uint32_t n);

#endif /* ACM_STORE_H_ */
