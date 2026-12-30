/* Base configuration of the patient node. */
#include <string.h>
#include "node-e0-cfg.h"

static const uint8_t E0_MS[32] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
  0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
  0x1e, 0x1f
};
static const uint8_t E0_SALT[8] = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7 };

void
node_e0_cfg(acm_node_cfg_t *c, const uint8_t id_s[2], uint32_t boot_ms)
{
  static const acm_ctx_cfg_t ctx = {
    31, 300000u, { 192u, 320u, 512u }, { 160u, 256u, 448u }, 60000u, 120000u, 10000u, 60000u, 1u, 3u
  };
  static const acm_decide_cfg_t dec = {
    125u, 2u, 6u, 4u, { 8u, 16u, 24u, 32u }, 1000000u, 41u, 1248360000LL, 31883900LL, 87466200u, 395524u, 20000u, 70000u, 1u, 72000000u, 10000u, 60000u, 50u
  };
  memset(c, 0, sizeof(*c));         /* any field added later starts at 0 (off / NULL) */
  c->ms = E0_MS;
  c->ms_len = sizeof(E0_MS);
  c->salt = E0_SALT;
  c->salt_len = sizeof(E0_SALT);
  c->id_s[0] = id_s[0];
  c->id_s[1] = id_s[1];
  c->ctx = ctx;
  c->dec = dec;
  c->qrep[0] = 192u;
  c->qrep[1] = 320u;
  c->qrep[2] = 512u;
  c->store_k = 8u;
  c->tight_budget = 1u;
  c->sweep_t0_ms = boot_ms + 320000u;
  c->sweep_t1_ms = boot_ms + 480000u;
  c->sweep_frames = 12u;
  c->alert_min_ms = 5000u;
  c->e0_rx_dpj = -26370000LL;
  c->eb_rx_dpj = 26733600LL;
  c->e_r_nj = 189585u;
  c->e_st_nj = 229938u;
  c->e_er_nj = 205794u;
  c->n_rk[0] = 65536u;
  c->n_rk[1] = 4096u;
  c->n_rk[2] = 256u;
  c->esc_ratchet = 1u;
  c->policy = 0u;                   /* ACM_POL_OURS */
  c->ws_alpha_permille = 500u;
  c->wave_fn = NULL;                /* E0: synthetic samples and constant vitals */
  c->vital_fn = NULL;
  c->src_arg = NULL;
}
