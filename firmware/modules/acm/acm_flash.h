/* Flash operations used by the key store. */
#ifndef ACM_FLASH_H_
#define ACM_FLASH_H_

#include <stdint.h>

#define ACM_FLASH_PAGE_SIZE 2048u
#ifndef ACM_FLASH_PAGES
#define ACM_FLASH_PAGES 2u
#endif

#define ACM_FLASH_OK      0
#define ACM_FLASH_EPARAM  1   /* odd or out-of-region offset, bad page */
#define ACM_FLASH_EPGERR  2   /* PGERR: location not erased (value other than 0x0000) */
#define ACM_FLASH_EWRPRT  3   /* WRPRTERR: write-protected */
#define ACM_FLASH_EVERIFY 4   /* read-back differs */

/* Program the half-word at 'off' (even). */
int acm_flash_prog16(uint32_t off, uint16_t v);
/* Erase page 'page' (0 .. ACM_FLASH_PAGES - 1) and verify that it reads all 0xFF. */
int acm_flash_erase(uint32_t page);
/* Copy 'len' bytes from 'off' to dst. */
void acm_flash_read(uint32_t off, void *dst, uint32_t len);

#endif /* ACM_FLASH_H_ */
