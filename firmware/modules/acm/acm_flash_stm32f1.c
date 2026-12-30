/* Flash operations on the STM32F1. */
#include <string.h>
#include "acm_flash.h"

#define FLASH_KEYR (*(volatile uint32_t *)0x40022004UL)
#define FLASH_SR   (*(volatile uint32_t *)0x4002200CUL)
#define FLASH_CR   (*(volatile uint32_t *)0x40022010UL)
#define FLASH_AR   (*(volatile uint32_t *)0x40022014UL)
#define RCC_CR     (*(volatile uint32_t *)0x40021000UL)

#define SR_BSY      (1UL << 0)
#define SR_PGERR    (1UL << 2)
#define SR_WRPRTERR (1UL << 4)
#define SR_EOP      (1UL << 5)
#define CR_PG       (1UL << 0)
#define CR_PER      (1UL << 1)
#define CR_STRT     (1UL << 6)
#define CR_LOCK     (1UL << 7)
#define RCC_HSION   (1UL << 0)
#define RCC_HSIRDY  (1UL << 1)
#define KEY1        0x45670123UL
#define KEY2        0xCDEF89ABUL

#define FLASH_END   0x08080000UL
#define REGION_BASE (FLASH_END - ACM_FLASH_PAGES * ACM_FLASH_PAGE_SIZE)
#define REGION_SIZE (ACM_FLASH_PAGES * ACM_FLASH_PAGE_SIZE)

uint32_t acm_flash_last_sr;          /* FLASH_SR at the end of the last operation */

static uint32_t
hsi_on(void)
{
  uint32_t was = RCC_CR & RCC_HSION;
  if(!was) {
    RCC_CR |= RCC_HSION;
    while((RCC_CR & RCC_HSIRDY) == 0u) {
    }
  }
  return was;
}

static void
hsi_restore(uint32_t was)
{
  if(!was) {
    RCC_CR &= ~RCC_HSION;
  }
}

static void
begin(void)
{
  while(FLASH_SR & SR_BSY) {           /* no operation ongoing */
  }
  if(FLASH_CR & CR_LOCK) {
    FLASH_KEYR = KEY1;
    FLASH_KEYR = KEY2;
  }
  FLASH_SR = SR_PGERR | SR_WRPRTERR | SR_EOP;     /* clear the flags (write 1) */
}

static uint32_t
wait_done(void)
{
  uint32_t sr;
  __asm__ __volatile__("dsb" ::: "memory");
  (void)FLASH_SR;                       /* ES0340 2.2.10: BSY not read in the first cycle */
  do {
    sr = FLASH_SR;
  } while(sr & SR_BSY);
  return sr;
}

int
acm_flash_prog16(uint32_t off, uint16_t v)
{
  volatile uint16_t *a;
  uint32_t was, sr;
  uint16_t rd;
  if((off & 1u) != 0u || off > REGION_SIZE - 2u) {
    return ACM_FLASH_EPARAM;
  }
  a = (volatile uint16_t *)(REGION_BASE + off);
  was = hsi_on();
  begin();
  FLASH_CR = CR_PG;
  *a = v;
  sr = wait_done();
  FLASH_CR = 0u;
  rd = *a;                              /* verify; stalls while an operation runs */
  FLASH_CR = CR_LOCK;
  hsi_restore(was);
  acm_flash_last_sr = sr;
  if(sr & SR_WRPRTERR) {
    return ACM_FLASH_EWRPRT;
  }
  if(sr & SR_PGERR) {
    return ACM_FLASH_EPGERR;
  }
  return rd == v ? ACM_FLASH_OK : ACM_FLASH_EVERIFY;
}

int
acm_flash_erase(uint32_t page)
{
  const volatile uint32_t *w;
  uint32_t was, sr, i, bad = 0;
  if(page >= ACM_FLASH_PAGES) {
    return ACM_FLASH_EPARAM;
  }
  w = (const volatile uint32_t *)(REGION_BASE + page * ACM_FLASH_PAGE_SIZE);
  was = hsi_on();
  begin();
  FLASH_CR = CR_PER;
  FLASH_AR = REGION_BASE + page * ACM_FLASH_PAGE_SIZE;
  FLASH_CR = CR_PER | CR_STRT;
  sr = wait_done();
  FLASH_CR = 0u;
  for(i = 0; i < ACM_FLASH_PAGE_SIZE / 4u; i++) {   /* verify; stalls while erasing */
    bad |= w[i] ^ 0xFFFFFFFFUL;
  }
  FLASH_CR = CR_LOCK;
  hsi_restore(was);
  acm_flash_last_sr = sr;
  if(sr & SR_WRPRTERR) {
    return ACM_FLASH_EWRPRT;
  }
  return bad == 0u ? ACM_FLASH_OK : ACM_FLASH_EVERIFY;
}

void
acm_flash_read(uint32_t off, void *dst, uint32_t len)
{
  memcpy(dst, (const void *)(REGION_BASE + off), len);
}
