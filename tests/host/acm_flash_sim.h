/* Model of the flash memory, with power cuts. */
#ifndef ACM_FLASH_SIM_H_
#define ACM_FLASH_SIM_H_

#include <setjmp.h>
#include <stdint.h>
#include "acm_flash.h"

extern uint8_t sim_mem[ACM_FLASH_PAGES * ACM_FLASH_PAGE_SIZE];
extern long sim_ops, sim_tear_at, sim_fail_at, sim_erases[ACM_FLASH_PAGES], sim_pgerr;
extern int sim_tear_mode;
extern uint32_t sim_rng;
extern jmp_buf sim_jmp;

uint32_t sim_rand(void);
void sim_reset_mem(void);

#endif /* ACM_FLASH_SIM_H_ */
