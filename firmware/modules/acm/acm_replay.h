/* Feeds the node with one medical record. */
#ifndef ACM_REPLAY_H_
#define ACM_REPLAY_H_

#include <stdint.h>
#include "acm_ctx.h"
#include "acm_rec.h"

typedef struct {
  uint32_t wu_s;                    /* warm-up, seconds */
  uint32_t win_s;                   /* window = mission, seconds */
  uint32_t hold;                    /* record second held during the warm-up */
  uint32_t next_sec;                /* next node second whose inputs are fed */
} acm_replay_t;

/* 0 ok; -1 f_hz differs from the record; -2 no pushed second (BIDMC); -3 wu_s too large */
int acm_replay_init(acm_replay_t *r, uint32_t f_hz, uint32_t wu_s);
uint32_t acm_replay_rec_sec(const acm_replay_t *r, uint32_t sec);
uint32_t acm_replay_rec_sample(const acm_replay_t *r, uint32_t s);
/* feeds the context inputs of node seconds next_sec .. sec (catches up after a delay) */
void acm_replay_feed(acm_replay_t *r, acm_ctx_t *ctx, uint32_t sec);
/* acm_node_sample_t and acm_node_vital_t (arg = the acm_replay_t) */
int16_t acm_replay_wave(void *arg, uint32_t s);
void acm_replay_vital(void *arg, uint32_t sec, uint16_t out[3]);

#endif /* ACM_REPLAY_H_ */
