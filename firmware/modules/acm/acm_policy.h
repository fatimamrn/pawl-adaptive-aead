/* Security floor. */
#ifndef ACM_POLICY_H_
#define ACM_POLICY_H_

#include <stdint.h>

typedef enum {
  ACM_CLASS_WAVE = 0,
  ACM_CLASS_VITAL = 1,
  ACM_CLASS_ALARM = 2
} acm_class_t;

#define ACM_POLICY_FIXED_PROFILE 5u   /* P5 ChaCha20-Poly1305, rank 3 */

uint8_t acm_policy_rmin(acm_class_t k, uint8_t c, uint8_t theta);
/* 0 for WAVE (adaptive), ACM_POLICY_FIXED_PROFILE for VITAL and ALARM */
uint8_t acm_policy_fixed_profile(acm_class_t k);

#endif /* ACM_POLICY_H_ */
