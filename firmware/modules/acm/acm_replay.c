/* Feeds the node with one medical record. */
#include "acm_replay.h"

int
acm_replay_init(acm_replay_t *r, uint32_t f_hz, uint32_t wu_s)
{
  uint32_t k;
  if(f_hz != acm_rec_fs_hz) {
    return -1;
  }
  if(wu_s > 3600u) {
    return -3;
  }
  r->wu_s = wu_s;
  /* BIDMC 480 s = samples 0 .. 59 999 (the last sample is the end point); MIT-BIH 300 s */
  r->win_s = (acm_rec_kind == ACM_REC_BIDMC ? acm_rec_nwave - 1u : acm_rec_nwave) / acm_rec_fs_hz;
  r->next_sec = 0;
  /* held second: BIDMC the first pushed second, MIT-BIH second 0 */
  for(k = 0; acm_rec_kind == ACM_REC_BIDMC && k < acm_rec_nsec && !acm_rec_push[k]; k++) {
  }
  if(k == acm_rec_nsec) {
    return -2;
  }
  r->hold = k;
  return 0;
}

uint32_t
acm_replay_rec_sec(const acm_replay_t *r, uint32_t sec)
{
  uint32_t k;
  if(sec < r->wu_s) {
    return r->hold;
  }
  k = sec - r->wu_s;
  return k < acm_rec_nsec ? k : acm_rec_nsec - 1u;
}

uint32_t
acm_replay_rec_sample(const acm_replay_t *r, uint32_t s)
{
  uint32_t w = r->wu_s * acm_rec_fs_hz, i;
  if(s < w) {
    return r->hold * acm_rec_fs_hz + s % acm_rec_fs_hz;
  }
  i = s - w;
  return i < acm_rec_nwave ? i : acm_rec_nwave - 1u;
}

void
acm_replay_feed(acm_replay_t *r, acm_ctx_t *ctx, uint32_t sec)
{
  for(; r->next_sec <= sec; r->next_sec++) {
    uint32_t k = acm_replay_rec_sec(r, r->next_sec);
    if(acm_rec_kind != ACM_REC_BIDMC) {
      acm_ctx_set_c_raw(ctx, acm_rec_craw[k]);
    } else if(acm_rec_push[k]) {
      acm_ctx_push_vitals(ctx, acm_rec_vit[k][0], acm_rec_vit[k][1], acm_rec_vit[k][2]);
    }
  }
}

int16_t
acm_replay_wave(void *arg, uint32_t s)
{
  return acm_rec_wave[acm_replay_rec_sample((const acm_replay_t *)arg, s)];
}

void
acm_replay_vital(void *arg, uint32_t sec, uint16_t out[3])
{
  const acm_replay_t *r = (const acm_replay_t *)arg;
  uint32_t k = acm_replay_rec_sec(r, sec), j;
  out[0] = out[1] = out[2] = 0u;
  if(acm_rec_kind != ACM_REC_BIDMC) {        /* MIT-BIH: no numerics, 0, 0, 0 */
    return;
  }
  if(sec >= r->wu_s) {                       /* last pushed second <= k in the window */
    while(k > 0u && !acm_rec_push[k]) {
      k--;
    }
    if(!acm_rec_push[k]) {                   /* none yet in the window: the held values */
      k = r->hold;
    }
  }
  for(j = 0; j < 3u; j++) {
    out[j] = acm_rec_vit[k][j];
  }
}
