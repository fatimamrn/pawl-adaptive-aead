/* Runs the node core on a PC. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "acm_node.h"
#include "acm_flash_sim.h"
#include "node-e0-cfg.h"

static acm_node_t node;
static char flash_path[256];

static void
send_cb(void *arg, const uint8_t *fr, size_t len, const acm_node_tx_t *i)
{
  size_t k;
  (void)arg;
  printf("U %u %u %u %u %u %u %u %u %lu %u %u ", i->kind, i->p, i->b, i->n, i->c, i->th,
         i->sweep, i->sw, (unsigned long)i->epoch, i->seq, i->len);
  for(k = 0; k < len; k++) {
    printf("%02x", fr[k]);
  }
  printf("\n");
}

static size_t
unhex(const char *h, uint8_t *out, size_t cap)
{
  size_t n = 0;
  unsigned v;
  while(n < cap && h[2 * n] && h[2 * n + 1] && sscanf(h + 2 * n, "%2x", &v) == 1) {
    out[n++] = (uint8_t)v;
  }
  return n;
}

static void
save_flash(void)
{
  FILE *f;
  if(flash_path[0] == '\0') {
    return;
  }
  f = fopen(flash_path, "wb");
  if(f != NULL) {
    (void)fwrite(sim_mem, 1, sizeof(sim_mem), f);
    fclose(f);
  }
}

int
main(void)
{
  static char line[1024], hex[600];
  acm_node_cfg_t cfg;
  uint8_t id[2] = { 0, 0 }, fr[ACM_NODE_FRAME_MAX];
  sim_reset_mem();
  while(fgets(line, sizeof(line), stdin) != NULL) {
    unsigned long now, ls4b;
    unsigned ms1b, etx, c, idv;
    switch(line[0]) {
    case 'F': {
      FILE *f;
      if(sscanf(line, "F %255s", flash_path) != 1) {
        return 2;
      }
      f = fopen(flash_path, "rb");
      if(f != NULL) {
        if(fread(sim_mem, 1, sizeof(sim_mem), f) != sizeof(sim_mem)) {
          return 2;
        }
        fclose(f);
      }
    } break;
    case 'P':
      node_e0_cfg(&cfg, id, 0u);
      printf("P %d\n", acm_node_provision(&node, &cfg));
      save_flash();
      break;
    case 'B':
      if(sscanf(line, "B %lu %x", &now, &idv) != 2) {
        return 2;
      }
      id[0] = (uint8_t)(idv >> 8);
      id[1] = (uint8_t)idv;
      node_e0_cfg(&cfg, id, (uint32_t)now);
      {
        int rc = acm_node_boot(&node, &cfg, (uint32_t)now);
        printf("B %d %lu\n", rc, (unsigned long)node.boot_epoch);
      }
      break;
    case 'C':
      if(sscanf(line, "C %u", &c) == 1 && c <= 2u) {
        acm_ctx_set_c_raw(&node.ctx, (uint8_t)c);
      }
      break;
    case 'T':
      if(sscanf(line, "T %lu %u %lu %u", &now, &ms1b, &ls4b, &etx) != 4) {
        return 2;
      }
      acm_node_tick(&node, (uint32_t)now, (uint8_t)ms1b, (uint32_t)ls4b, (uint16_t)etx, send_cb,
                    NULL);
      printf("K %lu\n", (unsigned long)acm_node_due_ms(&node));
      break;
    case 'D': {
      size_t n;
      int rc;
      if(sscanf(line, "D %lu %599s", &now, hex) != 2) {
        return 2;
      }
      n = unhex(hex, fr, sizeof(fr));
      rc = acm_node_downlink(&node, (uint32_t)now, fr, n);
      printf("R %d %u\n", rc, node.ctx.theta.level);
    } break;
    case 'S': {
      const acm_node_stats_t *s = &node.st;
      printf("S frames=%ld wave=%ld vital=%ld alarm=%ld sweep=%ld viol=%ld seal_err=%ld eseq=%ld "
             "epochs=%ld store_writes=%ld sw_forced=%ld sw_vol=%ld sw_fs=%ld rx_ok=%ld rx_hb=%ld "
             "rx_alert=%ld rx_alert_drop=%ld rx_fail=%ld rx_stale=%ld halted=%u epoch=%lu "
             "rk_esc=%ld rk_per=%ld\n",
             s->frames, s->wave, s->vital, s->alarm, s->sweep, s->viol, s->seal_err, s->eseq,
             s->epochs, s->store_writes, s->sw_forced, s->sw_vol, s->sw_fs, s->rx_ok, s->rx_hb,
             s->rx_alert, s->rx_alert_drop, s->rx_fail, s->rx_stale, node.halted,
             (unsigned long)node.ks.epoch, s->rk_esc, s->rk_per);
    } break;
    case 'Q':
      save_flash();
      return 0;
    default:
      break;
    }
    fflush(stdout);
  }
  save_flash();
  return 0;
}
