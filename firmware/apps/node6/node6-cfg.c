/* Configuration of a multi-hop patient. */
#include "node6-cfg.h"

uint32_t
node6_cap_mcps(uint8_t m)
{
  uint32_t c = (uint32_t)m * 1000000u / 280u;
  return c > 1200u ? c - 1200u : 0u;
}

void
node6_cfg(acm_node_cfg_t *c, uint8_t m, uint8_t depth)
{
  c->dec.cap_mcps = node6_cap_mcps(m);
  c->dec.hops = depth;
  c->dec.e0_dpj = 1199330000LL;
  c->dec.eb_dpj = 27037500LL;
  c->dec.p_base_nw = 86552300u;
  c->dec.p_fix_nw = 352334u;
}
