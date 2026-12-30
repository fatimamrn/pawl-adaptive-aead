/* Frame layout of the multi-hop load test. */
#ifndef E6_COMMON_H_
#define E6_COMMON_H_

#define E6_NODE_PORT 8765
#define E6_ROOT_PORT 5678
#define E6_HDR       12
/* frame classes of the patient load */
#define E6_W_LEN(b) (2 * (b) + 6 + 20)
#define E6_V_LEN    32
#define E6_MAX_LEN  E6_W_LEN(32)

#endif /* E6_COMMON_H_ */
