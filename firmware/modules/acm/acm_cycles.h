/* Cycle counter of the Cortex-M3. */
#ifndef ACM_CYCLES_H_
#define ACM_CYCLES_H_

#include <stdint.h>

#define ACM_SCB_CPUID  (*(volatile uint32_t *)0xE000ED00UL)
#define ACM_DEMCR      (*(volatile uint32_t *)0xE000EDFCUL)
#define ACM_DWT_CTRL   (*(volatile uint32_t *)0xE0001000UL)
#define ACM_DWT_CYCCNT (*(volatile uint32_t *)0xE0001004UL)

#define ACM_DEMCR_TRCENA        (1UL << 24)
#define ACM_DWT_CTRL_NOCYCCNT   (1UL << 25)
#define ACM_DWT_CTRL_CYCCNTENA  (1UL << 0)
#define ACM_DWT_CTRL_NUMCOMP(v) (((v) >> 28) & 0xFUL)

/* GCC compiler barrier: memory accesses are not moved across it. */
#define ACM_COMPILER_BARRIER() __asm__ __volatile__("" ::: "memory")

/* acm_cycles_init() return codes */
#define ACM_CYCLES_OK          0
#define ACM_CYCLES_NOT_PRESENT -1 /* DWT_CTRL.NOCYCCNT = 1 */
#define ACM_CYCLES_NOT_ENABLED -2 /* enable bits not set, or counter not advancing */

typedef struct {
  uint32_t cpuid;
  uint32_t demcr_before;    /* DEMCR at boot, before any write */
  uint32_t dwt_ctrl_before; /* UNKNOWN if TRCENA was 0 (DDI 0403E.b C1.6.5) */
  uint32_t demcr_after;
  uint32_t dwt_ctrl_after;
} acm_cycles_regs_t;

/* Sets DEMCR.TRCENA, clears CYCCNT and sets DWT_CTRL.CYCCNTENA. */
int acm_cycles_init(acm_cycles_regs_t *regs);

/* always_inline: a single load, no call overhead, whatever the -O level */
static inline __attribute__((always_inline)) uint32_t
acm_cycles_now(void)
{
  uint32_t c;

  ACM_COMPILER_BARRIER();
  c = ACM_DWT_CYCCNT;
  ACM_COMPILER_BARRIER();
  return c;
}

static inline __attribute__((always_inline)) uint32_t
acm_cycles_elapsed(uint32_t start, uint32_t end)
{
  return end - start; /* modulo 2^32 */
}

#endif /* ACM_CYCLES_H_ */
