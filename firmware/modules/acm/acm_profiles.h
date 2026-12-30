/* Measured costs of the profiles (generated). */
/* acm_profiles.h - measured profile sheets, final firmware binary. */
#ifndef ACM_PROFILES_H_
#define ACM_PROFILES_H_

#include <stdint.h>

#define ACM_PROF_NMAX   80   /* table covers plaintext lengths 0..ACM_PROF_NMAX, ad = 6 */
#define ACM_PROF_OP_E   0
#define ACM_PROF_OP_D   1
#define ACM_PROF_OP_R   2
#define ACM_PROF_OP_K   3
#define ACM_PROF_H_SEC  4

typedef struct {
  uint8_t id, rank;                  /* profile number, security rank */
  uint8_t key_len, nonce_len, tag_len;  /* bytes */
  uint8_t overhead;                  /* bytes on the wire: H_sec + tag */
  uint16_t e_dpj_per_cycle[4];       /* energy per cycle, 0.1 pJ, index ACM_PROF_OP_* */
  uint32_t cycles_setkey;            /* median, DWT */
  uint32_t cycles[3][ACM_PROF_NMAX + 1];  /* E, D, R cycles for n = 0..NMAX (median, DWT) */
  uint16_t flash, ram, stack;        /* bytes; flash/RAM shared within P1/P2 and P3/P4 */
} acm_profile_t;

extern const acm_profile_t acm_profiles[5];   /* index = profile number - 1 */

#endif /* ACM_PROFILES_H_ */
