/* Host driver of the multi-hop patient node, used by attack_injection.py. */
#include <stdio.h>
#include <string.h>
#include "acm_node.h"
#include "acm_baseline.h"
#include "acm_flash_sim.h"
#include "acm_replay.h"
#include "node-e0-cfg.h"
#include "node6-cfg.h"

#define WARMUP_S 360u

static acm_node_t node;
static acm_replay_t rep;
static uint32_t boot_ms;
static int64_t rx_attack_nj;

static void
send_cb(void *arg, const uint8_t *fr, size_t len, const acm_node_tx_t *i)
{
  size_t k;
  (void)arg;
  printf("U %u %u %u %u %u %lu ", i->kind, i->p, i->c, i->th, i->sw, (unsigned long)i->epoch);
  for(k = 0; k < len; k++) {
    printf("%02x", fr[k]);
  }
  printf("\n");
}

static uint32_t
next_due(void)
{
  uint32_t w = acm_node_due_ms(&node);
  uint32_t v = node.t0_ms + 1000u * node.next_vital;
  return v < w ? v : w;
}

int
main(void)
{
  static char line[1024], hex[600];
  static const uint8_t id[2] = { 0xb5, 0x68 };
  acm_node_cfg_t cfg;
  uint8_t fr[ACM_NODE_FRAME_MAX];
  int64_t p0 = 0;
  while(fgets(line, sizeof(line), stdin) != NULL) {
    unsigned long now;
    unsigned forged, v;
    size_t n = 0;
    if(sscanf(line, "B %lu", &now) == 1) {                 /* boot, tree A, one hop, MEDIUM */
      int64_t lv[3];
      int rc;
      boot_ms = (uint32_t)now;
      sim_reset_mem();
      node_e0_cfg(&cfg, id, boot_ms);
      cfg.dec.f_hz = acm_rec_fs_hz;
      cfg.sweep_frames = 0u;
      cfg.wave_fn = acm_replay_wave;
      cfg.vital_fn = acm_replay_vital;
      cfg.src_arg = &rep;
      node6_cfg(&cfg, 2u, 1u);
      rc = acm_replay_init(&rep, acm_rec_fs_hz, WARMUP_S);
      rc |= acm_node_provision(&node, &cfg);
      rc |= acm_node_boot(&node, &cfg, boot_ms);
      rc |= acm_baseline_budget_levels(&node.dec, cfg.qrep[0], lv);
      p0 = (int64_t)cfg.dec.p_base_nw + cfg.dec.p_fix_nw + lv[1];
      acm_node_set_budget(&node, p0);
      printf("B %d %lld %lu\n", rc, (long long)p0, (unsigned long)next_due());
    } else if(sscanf(line, "M %lu %u", &now, &v) == 2) {   /* mission start */
      printf("M %d\n", acm_node_mission_start(&node, (uint32_t)now, p0 * (int64_t)v / 1000, v));
    } else if(sscanf(line, "T %lu", &now) == 1) {          /* tick */
      acm_replay_feed(&rep, &node.ctx, ((uint32_t)now - boot_ms) / 1000u);
      acm_node_tick(&node, (uint32_t)now, 0u, (uint32_t)now / 10u, 128u, send_cb, NULL);
      printf("K %lu\n", (unsigned long)next_due());
    } else if(sscanf(line, "D %lu %u %599s", &now, &forged, hex) == 3) {
      int64_t e = node.ctx.batt.e_dyn_nj;
      int rc;
      while(n < sizeof(fr) && hex[2u * n] != '\0' && sscanf(hex + 2u * n, "%2x", &v) == 1) {
        fr[n++] = (uint8_t)v;
      }
      rc = acm_node_downlink(&node, (uint32_t)now, fr, n);
      if(forged) {
        rx_attack_nj += node.ctx.batt.e_dyn_nj - e;
      }
      printf("R %d %u\n", rc, node.ctx.theta.level);
    } else if(line[0] == 'S') {
      const acm_node_stats_t *s = &node.st;
      printf("S wave=%ld viol=%ld epochs=%ld sw=%ld rx_ok=%ld rx_fail=%ld rx_stale=%ld "
             "e_dyn=%lld e_rx_attack=%lld th=%u halted=%u\n",
             s->wave, s->viol, s->epochs, s->sw_forced + s->sw_vol + s->sw_fs, s->rx_ok, s->rx_fail,
             s->rx_stale, (long long)node.ctx.batt.e_dyn_nj, (long long)rx_attack_nj,
             node.ctx.theta.level, node.halted);
    }
    fflush(stdout);
  }
  return 0;
}
