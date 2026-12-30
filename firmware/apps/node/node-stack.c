/* Measures the stack depth by painting. */
#include <stdint.h>
#include <sys/types.h>
#include "contiki.h"
#include "sys/int-master.h"
#include "node-stack.h"

#define NS_HEAP_GUARD 8192u
#define NS_SP_MARGIN  256u
#define NS_PATTERN    0xC5A5C5A5UL

extern uint32_t _ebss, _estack;
caddr_t _sbrk(int incr);              /* openlab boot.c */

static uint32_t *lo, *hi;

void
node_stack_paint(void)
{
  int_master_status_t s = int_master_read_and_disable();
  uintptr_t sp, l, h;
  uint32_t *p;

  __asm__ __volatile__("mov %0, sp" : "=r"(sp));
  l = ((uintptr_t)_sbrk(0) + NS_HEAP_GUARD + 3u) & ~(uintptr_t)3u;
  h = (sp - NS_SP_MARGIN) & ~(uintptr_t)3u;
  if(h > l) {
    lo = (uint32_t *)l;
    hi = (uint32_t *)h;
    for(p = lo; p < hi; p++) {
      *p = NS_PATTERN;
    }
  }
  int_master_status_set(s);
}

void
node_stack_report(node_stack_t *r)
{
  uintptr_t brk = (uintptr_t)_sbrk(0);
  uint32_t *p = lo;

  r->heap = (uint32_t)(brk - (uintptr_t)&_ebss);
  if(lo == NULL) {
    r->depth = r->gap = r->window = 0;
    r->sat = 1;
    return;
  }
  while(p < hi && *p == NS_PATTERN) {
    p++;
  }
  r->depth = (uint32_t)((uintptr_t)&_estack - (uintptr_t)p);
  r->gap = (uintptr_t)p > brk ? (uint32_t)((uintptr_t)p - brk) : 0u;
  r->window = (uint32_t)((uintptr_t)hi - (uintptr_t)lo);
  r->sat = (p == lo);
}
