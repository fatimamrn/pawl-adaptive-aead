/* Policies compared with PAWL. */
#ifndef ACM_BASELINE_H_
#define ACM_BASELINE_H_

#include <stdint.h>
#include "acm_decide.h"

typedef enum {
  ACM_POL_OURS = 0,
  ACM_POL_FLOOR_ONLY = 1,
  ACM_POL_STATIC_MAX = 2,
  ACM_POL_STATIC_BEST = 3,
  ACM_POL_STATIC_LIGHT = 4,
  ACM_POL_WSUM = 5
} acm_pol_t;

#define ACM_POL_N 6

typedef struct {
  uint8_t cur, cand;
  uint32_t t_last_ms, t_cand_ms;
  uint16_t alpha_permille;
} acm_wsum_t;

/* index of the configuration of a static policy, ACM_DEC_NONE if there is none */
uint8_t acm_baseline_static(const acm_decide_t *d, acm_pol_t pol, const uint16_t qrep[3]);

int acm_baseline_budget_levels(const acm_decide_t *d, uint16_t q_rep, int64_t out[3]);

/* P_dyn of configuration i at q_rep, nW, rounded up (as the affordability test) */
int64_t acm_baseline_pdyn_nw(const acm_decide_t *d, uint8_t i, uint16_t q_rep);

int acm_wsum_init(acm_wsum_t *w, uint16_t alpha_permille);
acm_decision_t acm_wsum_step(acm_wsum_t *w, const acm_decide_t *d, uint16_t q_rep,
                             int budget_ok, int64_t p_budget_nw, uint32_t now_ms);

#endif /* ACM_BASELINE_H_ */
