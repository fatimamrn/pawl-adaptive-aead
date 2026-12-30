/* Reads the clock and the link quality from Contiki-NG. */
#include "contiki.h"
#include "net/routing/rpl-lite/rpl.h"
#include "acm_ctx_contiki.h"

#if (1000 % CLOCK_SECOND) != 0
#error "acm_ctx_contiki_now_ms() requires CLOCK_SECOND to divide 1000"
#endif

uint16_t
acm_ctx_contiki_parent_etx(void)
{
  if(!curr_instance.used) {
    return 0xFFFFu;
  }
  /* NULL parent -> 0xffff (rpl_neighbor_get_link_metric) */
  return rpl_neighbor_get_link_metric(curr_instance.dag.preferred_parent);
}

uint32_t
acm_ctx_contiki_now_ms(void)
{
  return (uint32_t)clock_time() * (uint32_t)(1000 / CLOCK_SECOND);
}
