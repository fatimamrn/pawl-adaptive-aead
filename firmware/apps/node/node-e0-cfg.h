/* Base configuration of the patient node. */
#ifndef NODE_E0_CFG_H_
#define NODE_E0_CFG_H_

#include <stdint.h>
#include "acm_node.h"

void node_e0_cfg(acm_node_cfg_t *c, const uint8_t id_s[2], uint32_t boot_ms);

#endif /* NODE_E0_CFG_H_ */
