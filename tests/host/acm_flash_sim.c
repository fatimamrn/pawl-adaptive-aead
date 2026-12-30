/* Model of the flash memory, with power cuts. */
#include <setjmp.h>
#include <string.h>
#include "acm_flash.h"
#include "acm_flash_sim.h"

uint8_t sim_mem[ACM_FLASH_PAGES * ACM_FLASH_PAGE_SIZE];
long sim_ops, sim_tear_at = -1, sim_fail_at = -1, sim_erases[ACM_FLASH_PAGES], sim_pgerr;
int sim_tear_mode;
uint32_t sim_rng = 1u;
jmp_buf sim_jmp;

uint32_t
sim_rand(void)
{
  /* xorshift32 (Marsaglia 2003) */
  sim_rng ^= sim_rng << 13;
  sim_rng ^= sim_rng >> 17;
  sim_rng ^= sim_rng << 5;
  return sim_rng;
}

void
sim_reset_mem(void)
{
  memset(sim_mem, 0xFF, sizeof(sim_mem));
  memset(sim_erases, 0, sizeof(sim_erases));
  sim_ops = 0;
  sim_pgerr = 0;
  sim_tear_at = -1;
  sim_fail_at = -1;
}

static uint16_t
rd16(uint32_t off)
{
  return (uint16_t)(sim_mem[off] | (sim_mem[off + 1u] << 8));
}

static void
wr16(uint32_t off, uint16_t v)
{
  sim_mem[off] = (uint8_t)v;
  sim_mem[off + 1u] = (uint8_t)(v >> 8);
}

int
acm_flash_prog16(uint32_t off, uint16_t v)
{
  long op;
  uint16_t cur, clr;
  if((off & 1u) != 0u || off + 2u > sizeof(sim_mem)) {
    return ACM_FLASH_EPARAM;
  }
  op = sim_ops++;
  cur = rd16(off);
  if(op == sim_fail_at) {
    return ACM_FLASH_EVERIFY;
  }
  if(cur != 0xFFFFu && v != 0u) {
    sim_pgerr++;
    if(op == sim_tear_at) {
      longjmp(sim_jmp, 1);
    }
    return ACM_FLASH_EPGERR;
  }
  clr = (uint16_t)(cur & (uint16_t)~v);          /* bits this program clears */
  if(op == sim_tear_at) {
    if(sim_tear_mode == 1) {
      wr16(off, (uint16_t)(cur & (uint16_t)~(clr & (uint16_t)sim_rand())));
    } else if(sim_tear_mode == 2) {
      wr16(off, (uint16_t)(cur & v));
    }
    longjmp(sim_jmp, 1);
  }
  wr16(off, (uint16_t)(cur & v));
  return rd16(off) == v ? ACM_FLASH_OK : ACM_FLASH_EVERIFY;
}

int
acm_flash_erase(uint32_t page)
{
  long op;
  uint32_t o, base = page * ACM_FLASH_PAGE_SIZE;
  if(page >= ACM_FLASH_PAGES) {
    return ACM_FLASH_EPARAM;
  }
  op = sim_ops++;
  if(op == sim_fail_at) {
    return ACM_FLASH_EVERIFY;
  }
  if(op == sim_tear_at) {
    if(sim_tear_mode == 1) {
      for(o = 0; o < ACM_FLASH_PAGE_SIZE; o += 2u) {
        uint32_t r = sim_rand() % 3u;
        if(r == 1u) {
          wr16(base + o, 0xFFFFu);
        } else if(r == 2u) {
          wr16(base + o, (uint16_t)sim_rand());
        }
      }
    } else if(sim_tear_mode == 2) {
      memset(&sim_mem[base], 0xFF, ACM_FLASH_PAGE_SIZE);
      sim_erases[page]++;
    }
    longjmp(sim_jmp, 1);
  }
  memset(&sim_mem[base], 0xFF, ACM_FLASH_PAGE_SIZE);
  sim_erases[page]++;
  for(o = 0; o < ACM_FLASH_PAGE_SIZE; o++) {
    if(sim_mem[base + o] != 0xFFu) {
      return ACM_FLASH_EVERIFY;
    }
  }
  return ACM_FLASH_OK;
}

void
acm_flash_read(uint32_t off, void *dst, uint32_t len)
{
  memcpy(dst, &sim_mem[off], len);
}
