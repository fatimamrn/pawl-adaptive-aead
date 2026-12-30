/* Configuration of a multi-hop patient. */
#ifndef NODE6_CFG_H_
#define NODE6_CFG_H_

#include <stdint.h>
#include "acm_node.h"

uint32_t node6_cap_mcps(uint8_t m);
void node6_cfg(acm_node_cfg_t *c, uint8_t m, uint8_t depth);

#endif /* NODE6_CFG_H_ */
