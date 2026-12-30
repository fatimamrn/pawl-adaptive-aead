/* Reads the run command from the serial line. */
#ifndef ACM_RUN_H_
#define ACM_RUN_H_

#include <stdint.h>
#include "acm_node.h"

#define ACM_RUN_OK     0
#define ACM_RUN_EINVAL -1

enum {
  ACM_RUN_TH,
  ACM_RUN_TDW,
  ACM_RUN_DELTA,
  ACM_RUN_DMAX,
  ACM_RUN_HC,
  ACM_RUN_HQ,
  ACM_RUN_HTH,
  ACM_RUN_THB,
  ACM_RUN_WTH,
  ACM_RUN_N1,
  ACM_RUN_N2,
  ACM_RUN_WC,
  ACM_RUN_QU0,
  ACM_RUN_QU1,
  ACM_RUN_QU2,
  ACM_RUN_QD0,
  ACM_RUN_QD1,
  ACM_RUN_QD2,
  ACM_RUN_ALPHA,
  ACM_RUN_EINIT,
  ACM_RUN_NRK0,
  ACM_RUN_NRK1,
  ACM_RUN_NRK2,
  ACM_RUN_ESC,
  ACM_RUN_FLOOR,
  ACM_RUN_LOG,
  ACM_RUN_EOVH,
  ACM_RUN_NKEY
};

typedef struct {
  uint32_t run_id;
  uint8_t policy;
  uint8_t budget;
  uint32_t set;                     /* bit k: key k given */
  uint32_t val[ACM_RUN_NKEY];       /* value of key k when given, else 0 */
} acm_run_t;

int acm_run_parse(const char *line, acm_run_t *out);
/* names as in the command, "?" for an out-of-range value */
const char *acm_run_policy_name(uint8_t policy);
const char *acm_run_budget_name(uint8_t budget);
const char *acm_run_key_name(unsigned key);
/* value of key k if given, else dflt */
uint32_t acm_run_value(const acm_run_t *r, unsigned key, uint32_t dflt);
/* sets policy and the given parameters in the configuration (einit and log are not fields of it) */
void acm_run_apply(const acm_run_t *r, acm_node_cfg_t *c);

#endif /* ACM_RUN_H_ */
