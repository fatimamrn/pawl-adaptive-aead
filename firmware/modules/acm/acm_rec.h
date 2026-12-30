/* Tables of one medical record, generated at build time. */
#ifndef ACM_REC_H_
#define ACM_REC_H_

#include <stdint.h>

#define ACM_REC_BIDMC     1
#define ACM_REC_MITDB     2
#define ACM_REC_CRAW_NONE 0xFFu
#define ACM_REC_NAME_LEN  12

#ifndef ACM_REC_KIND
#error "ACM_REC_KIND must be given (ACM_REC_BIDMC or ACM_REC_MITDB)"
#endif

#if ACM_REC_KIND == ACM_REC_BIDMC
#define ACM_REC_FS_HZ 125u
#define ACM_REC_NWAVE 60001u
#define ACM_REC_NSEC  481u
#elif ACM_REC_KIND == ACM_REC_MITDB
#define ACM_REC_FS_HZ 360u
#define ACM_REC_NWAVE 108000u
#define ACM_REC_NSEC  300u
#else
#error "unknown ACM_REC_KIND"
#endif

extern const uint8_t acm_rec_kind;
extern const uint16_t acm_rec_fs_hz;
extern const uint32_t acm_rec_nwave;
extern const uint32_t acm_rec_nsec;
extern const char acm_rec_name[ACM_REC_NAME_LEN];
extern const uint8_t acm_rec_md5[16];
extern const int16_t acm_rec_wave[ACM_REC_NWAVE];
extern const uint8_t acm_rec_push[ACM_REC_NSEC];
extern const uint16_t acm_rec_vit[ACM_REC_NSEC][3];
extern const uint8_t acm_rec_craw[ACM_REC_NSEC];

#endif /* ACM_REC_H_ */
