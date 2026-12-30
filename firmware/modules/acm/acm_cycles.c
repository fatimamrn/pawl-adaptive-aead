/* Cycle counter of the Cortex-M3. */
#include "acm_cycles.h"

int
acm_cycles_init(acm_cycles_regs_t *regs)
{
  uint32_t a, b;

  regs->cpuid = ACM_SCB_CPUID;
  regs->demcr_before = ACM_DEMCR;
  regs->dwt_ctrl_before = ACM_DWT_CTRL;

  ACM_DEMCR |= ACM_DEMCR_TRCENA;
  if(ACM_DWT_CTRL & ACM_DWT_CTRL_NOCYCCNT) {
    regs->demcr_after = ACM_DEMCR;
    regs->dwt_ctrl_after = ACM_DWT_CTRL;
    return ACM_CYCLES_NOT_PRESENT;
  }
  ACM_DWT_CYCCNT = 0;
  ACM_DWT_CTRL |= ACM_DWT_CTRL_CYCCNTENA;

  regs->demcr_after = ACM_DEMCR;
  regs->dwt_ctrl_after = ACM_DWT_CTRL;

  a = acm_cycles_now();
  b = acm_cycles_now();
  if(!(regs->demcr_after & ACM_DEMCR_TRCENA)
     || !(regs->dwt_ctrl_after & ACM_DWT_CTRL_CYCCNTENA)
     || a == b) {
    return ACM_CYCLES_NOT_ENABLED;
  }
  return ACM_CYCLES_OK;
}
