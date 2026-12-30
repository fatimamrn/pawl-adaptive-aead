/* Security floor. */
#include "acm_policy.h"

/* rank 1 only when the patient is stable and there is no threat */
uint8_t
acm_policy_rmin(acm_class_t k, uint8_t c, uint8_t theta)
{
  if(k != ACM_CLASS_WAVE) {
    return 2;
  }
  return (c == 0u && theta == 0u) ? 1u : 2u;
}

/* vital signs and alarms always use P5 */
uint8_t
acm_policy_fixed_profile(acm_class_t k)
{
  return (k == ACM_CLASS_WAVE) ? 0u : ACM_POLICY_FIXED_PROFILE;
}
