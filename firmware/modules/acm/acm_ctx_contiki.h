/* Reads the clock and the link quality from Contiki-NG. */
#ifndef ACM_CTX_CONTIKI_H_
#define ACM_CTX_CONTIKI_H_

#include <stdint.h>

uint16_t acm_ctx_contiki_parent_etx(void);
uint32_t acm_ctx_contiki_now_ms(void);

#endif /* ACM_CTX_CONTIKI_H_ */
