/* Checks at boot the assumptions of the proofs. */
#include <stdio.h>
#include <string.h>
#include "acm_node.h"
#include "acm_flash_sim.h"
#include "node-e0-cfg.h"

static acm_node_t node;
static uint8_t before[sizeof(sim_mem)];

static int
run_case(const char *name, const acm_node_cfg_t *cfg, int want)
{
  long ops;
  int rc, same, ok;
  sim_reset_mem();
  if(acm_node_provision(&node, cfg) != ACM_NODE_OK) {
    printf("NODE_HYP case=%s provisioning failed -> FAIL\n", name);
    return 0;
  }
  memcpy(before, sim_mem, sizeof(sim_mem));
  ops = sim_ops;
  rc = acm_node_boot(&node, cfg, 1000u);
  same = memcmp(before, sim_mem, sizeof(sim_mem)) == 0 && ops == sim_ops;
  if(want == ACM_NODE_EHYP) {
    ok = rc == ACM_NODE_EHYP && node.halted == 1u && same;
  } else {
    ok = rc == ACM_NODE_OK && node.halted == 0u;
  }
  printf("NODE_HYP case=%s boot=%d halted=%u flash_unchanged=%d -> %s\n", name, rc, node.halted,
         same, ok ? "ok" : "FAIL");
  return ok;
}

int
main(void)
{
  static const uint8_t id[2] = { 0x12, 0x34 };
  acm_node_cfg_t e0, c;
  int pass = 0, total = 0;

  node_e0_cfg(&e0, id, 1000u);

  total++;
  pass += run_case("e0", &e0, ACM_NODE_OK);
  c = e0;
  c.ctx.h_c_ms = 0u;
  total++;
  pass += run_case("h_c=0", &c, ACM_NODE_EHYP);
  c = e0;
  c.ctx.h_q_ms = 0u;
  total++;
  pass += run_case("h_q=0", &c, ACM_NODE_EHYP);
  c = e0;
  c.ctx.h_theta_ms = 0u;
  total++;
  pass += run_case("h_theta=0", &c, ACM_NODE_EHYP);
  c = e0;
  c.qrep[0] = (uint16_t)(c.ctx.q_up[0] + 1u);
  total++;
  pass += run_case("qrep0!=q_up0", &c, ACM_NODE_EHYP);
  c = e0;
  c.qrep[2] = (uint16_t)(c.ctx.q_up[2] - 1u);
  total++;
  pass += run_case("qrep2!=q_up2", &c, ACM_NODE_EHYP);
  c = e0;
  c.dec.t_dw_ms = 0u;
  total++;
  pass += run_case("t_dw=0", &c, ACM_NODE_EHYP);
  c = e0;
  c.dec.h_hdr_fcs = 39u;
  total++;
  pass += run_case("h_hdr_fcs=39", &c, ACM_NODE_EHYP);
  c = e0;
  c.dec.h_app = 7u;
  total++;
  pass += run_case("h_app=7", &c, ACM_NODE_EHYP);
  c = e0;
  c.dec.s_k = 1u;
  total++;
  pass += run_case("s_k=1", &c, ACM_NODE_EHYP);
  c = e0;
  c.n_rk[2] = 0u;
  total++;
  pass += run_case("n_rk2=0", &c, ACM_NODE_EHYP);
  c = e0;
  c.n_rk[2] = c.n_rk[1] + 1u;
  total++;
  pass += run_case("n_rk2>n_rk1", &c, ACM_NODE_EHYP);
  c = e0;
  c.n_rk[1] = c.n_rk[0] + 1u;
  total++;
  pass += run_case("n_rk1>n_rk0", &c, ACM_NODE_EHYP);
  c = e0;
  c.n_rk[0] = 65537u;
  c.n_rk[1] = 65537u;
  total++;
  pass += run_case("n_rk0>65536", &c, ACM_NODE_EHYP);

  printf("NODE_HYP %s cases=%d failures=%d\n", pass == total ? "PASS" : "FAIL", total,
         total - pass);
  return pass == total ? 0 : 1;
}
