/* Patient node of the multi-hop runs. */
#include <stdio.h>
#include <string.h>
#include "contiki.h"
#include "dev/serial-line.h"
#include "dev/watchdog.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "net/linkaddr.h"
#include "net/mac/tsch/tsch.h"
#include "acm_node.h"
#include "acm_ctx_contiki.h"
#include "acm_aead_selftest.h"
#include "acm_e6.h"
#include "acm_flash.h"
#include "acm_run.h"
#include "acm_replay.h"
#include "node-e0-cfg.h"
#include "node6-cfg.h"
#include "node-selfbench.h"
#include "node-stack.h"

#define UDP_NODE_PORT 8765
#define UDP_ROOT_PORT 5678
#define WU_S          360u                 /* warm-up, s */
#define MARK_START    2u                   /* 600 ms */
#define MARK_END      5u                   /* 900 ms */
#define MARK_LEAD_MS  2000u                /* start marker 2 s before the window */
#define STORE_BASE    (0x08080000UL - ACM_FLASH_PAGES * ACM_FLASH_PAGE_SIZE)
/* os/dev/serial-line.c keeps at most 127 characters of a line (128-byte buffer */
#ifdef SERIAL_LINE_CONF_BUFSIZE
#error "node5 expects the default serial-line buffer of 128 bytes"
#endif
#define LINE_MAX_OK 127u

/* linker symbols: image end = load address of .data + its size; acm_store_base (Makefile) */
extern uint32_t _sidata, _sdata, _edata;
extern const uint8_t acm_store_base[];

static struct simple_udp_connection conn;
static acm_node_t node;
static acm_node_cfg_t cfg;
static acm_replay_t rep;
static acm_run_t run;
static uip_ipaddr_t root_addr;
static int running;
static uint8_t log_on = 1u;              /* key log of the run command */
static uint32_t late_max, late_n;

static void
send_cb(void *arg, const uint8_t *fr, size_t len, const acm_node_tx_t *i)
{
  (void)arg;
  simple_udp_sendto(&conn, fr, (uint16_t)len, &root_addr);
  if(!log_on) {
    return;
  }
  printf("N TX t=%lu k=%u p=%u b=%u n=%u c=%u th=%u sw=%u sweep=%u e=%lu seq=%u len=%u s0=%lu\n",
         (unsigned long)i->t_ms, i->kind, i->p, i->b, i->n, i->c, i->th, i->sw, i->sweep,
         (unsigned long)i->epoch, i->seq, i->len, (unsigned long)i->s0);
}

static void
rx_cb(struct simple_udp_connection *c, const uip_ipaddr_t *sender_addr, uint16_t sender_port,
      const uip_ipaddr_t *receiver_addr, uint16_t receiver_port, const uint8_t *data,
      uint16_t datalen)
{
  uint32_t now = acm_ctx_contiki_now_ms();
  int rc;
  (void)c;
  (void)sender_addr;
  (void)sender_port;
  (void)receiver_addr;
  (void)receiver_port;
  if(!running) {
    return;
  }
  rc = acm_node_downlink(&node, now, data, datalen);
  if(!log_on) {
    return;
  }
  printf("N RX t=%lu rc=%d th=%u\n", (unsigned long)now, rc, node.ctx.theta.level);
}

static const acm_e6_row_t *e6row;

/* the cells of the node's row: (re)installed when they are not all there */
static void
e6_cells(void)
{
  struct tsch_neighbor *ts = tsch_queue_get_time_source();
  if(tsch_is_associated && acm_e6_links() != acm_e6_expected(acm_e6_ts_planned)) {
    acm_e6_install(acm_e6_ts_planned && ts != NULL ? &ts->addr : NULL);
  }
}

static uint32_t
marker(unsigned i)
{
  clock_time_t t0 = clock_time();
  clock_time_t d = (clock_time_t)((400 + 100 * (i % 8)) * CLOCK_SECOND / 1000);
  while((clock_time_t)(clock_time() - t0) < d) {
    watchdog_periodic();
  }
  return acm_ctx_contiki_now_ms();
}

/* counters of the node core and battery (N WIN at the window start, N END at its end) */
static void
counters(const char *tag, uint32_t now)
{
  const acm_node_stats_t *s = &node.st;
  printf("N %s t=%lu frames=%ld wave=%ld vital=%ld alarm=%ld viol=%ld epochs=%ld store=%ld "
         "erases=%ld rk_esc=%ld rk_per=%ld sw_forced=%ld sw_vol=%ld sw_fs=%ld rx_frames=%ld "
         "rx_ok=%ld rx_fail=%ld rx_stale=%ld seal_err=%ld e=%lld e_dyn=%lld halted=%u c=%u q=%u "
         "th=%u late_max=%lu late_n=%lu\n",
         tag, (unsigned long)now, s->frames, s->wave, s->vital, s->alarm, s->viol, s->epochs,
         s->store_writes, s->erases, s->rk_esc, s->rk_per, s->sw_forced, s->sw_vol, s->sw_fs,
         s->rx_frames, s->rx_ok, s->rx_fail, s->rx_stale, s->seal_err,
         (long long)node.ctx.batt.e_nj, (long long)node.ctx.batt.e_dyn_nj, node.halted,
         node.ctx.c.level, node.ctx.q.level, node.ctx.theta.level, (unsigned long)late_max,
         (unsigned long)late_n);
}

PROCESS(node6_process, "acm-node6");
AUTOSTART_PROCESSES(&node6_process);

PROCESS_THREAD(node6_process, ev, data)
{
  static struct etimer et;
  static acm_aead_selftest_t kat;
  static uint32_t t0, t_win, t_end, next_st, fails;
  static int64_t p_budget0;
  static uint8_t id[2], mark0;                            /* used after PROCESS_WAIT: static */
  static uint32_t einit;
  unsigned nkeys;
  uint32_t now, wake, vdue, img_end;                      /* recomputed after every wait */
  unsigned j;

  PROCESS_BEGIN();

  node_stack_paint();
  fails = acm_aead_selftest(&kat);
  printf("N KAT ccm=%lu/%lu cp=%lu/%lu ascon=%lu/%lu fail=%lu\n",
         (unsigned long)kat.ccm_pass, (unsigned long)kat.ccm_total,
         (unsigned long)kat.cp_pass, (unsigned long)kat.cp_total,
         (unsigned long)kat.ascon_pass, (unsigned long)kat.ascon_total, (unsigned long)fails);
  fails += node_selfbench_run();
  img_end = (uint32_t)&_sidata + ((uint32_t)&_edata - (uint32_t)&_sdata);
  printf("N FLASH end=0x%08lx store=0x%08lx ok=%u\n", (unsigned long)img_end,
         (unsigned long)(uint32_t)acm_store_base,
         img_end <= STORE_BASE && (uint32_t)acm_store_base == STORE_BASE);
  if(img_end > STORE_BASE || (uint32_t)acm_store_base != STORE_BASE) {
    fails++;
  }
  printf("N REC name=%.*s kind=%u fs=%u nwave=%lu nsec=%lu md5=", ACM_REC_NAME_LEN, acm_rec_name,
         acm_rec_kind, acm_rec_fs_hz, (unsigned long)acm_rec_nwave, (unsigned long)acm_rec_nsec);
  for(j = 0; j < 16u; j++) {
    printf("%02x", acm_rec_md5[j]);
  }
  printf("\n");
  e6row = acm_e6_self();
  printf("N E6 uid=%04x row=%u role=%u parent=%04x m=%u depth=%u ntx=%u nrx=%u\n",
         (unsigned)acm_e6_uid(&linkaddr_node_addr), e6row != NULL,
         e6row != NULL ? (unsigned)e6row->role : 0u, e6row != NULL ? (unsigned)e6row->parent_uid : 0u,
         e6row != NULL ? (unsigned)e6row->m : 0u, e6row != NULL ? (unsigned)e6row->depth : 0u,
         e6row != NULL ? (unsigned)e6row->n_tx : 0u, e6row != NULL ? (unsigned)e6row->n_rx : 0u);
  if(e6row == NULL || e6row->role != ACM_E6_PATIENT || e6row->m == 0u || e6row->depth == 0u) {
    fails++;
  }
  if(fails != 0u) {                                       /* fail closed */
    printf("N HALT\n");
    PROCESS_EXIT();
  }
  simple_udp_register(&conn, UDP_NODE_PORT, NULL, UDP_ROOT_PORT, rx_cb);
  id[0] = linkaddr_node_addr.u8[LINKADDR_SIZE - 2];       /* id_s = IoT-LAB uid */
  id[1] = linkaddr_node_addr.u8[LINKADDR_SIZE - 1];

  printf("N READY\n");                                    /* run command */
  etimer_set(&et, 5 * CLOCK_SECOND);
  while(1) {
    PROCESS_WAIT_EVENT();
    if(ev == serial_line_event_message && data != NULL) {
      if(strlen((const char *)data) < LINE_MAX_OK
         && acm_run_parse((const char *)data, &run) == ACM_RUN_OK) {
        break;
      }
      if(((const char *)data)[0] != '\0') {
        printf("N RUN_BAD line=%s\n", (const char *)data);
      }
    } else if(ev == PROCESS_EVENT_TIMER && data == &et) {
      printf("N READY\n");
      etimer_reset(&et);
    }
  }
  for(j = 0, nkeys = 0; j < ACM_RUN_NKEY; j++) {
    nkeys += (run.set >> j) & 1u;
  }
  printf("N RUN id=%lu policy=%s budget=%s keys=%u\n", (unsigned long)run.run_id,
         acm_run_policy_name(run.policy), acm_run_budget_name(run.budget), nkeys);

  etimer_set(&et, CLOCK_SECOND);                          /* wait for TSCH + RPL */
  while(!(tsch_is_associated && acm_e6_ts_planned && acm_e6_links() == acm_e6_expected(1)
          && NETSTACK_ROUTING.node_is_reachable()
          && NETSTACK_ROUTING.get_root_ipaddr(&root_addr))) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
    etimer_reset(&et);
    e6_cells();
  }
  t0 = acm_ctx_contiki_now_ms();
  node_e0_cfg(&cfg, id, t0);
  cfg.dec.f_hz = acm_rec_fs_hz;
  cfg.sweep_frames = 0u;
  cfg.wave_fn = acm_replay_wave;
  cfg.vital_fn = acm_replay_vital;
  cfg.src_arg = &rep;
  node6_cfg(&cfg, e6row->m, e6row->depth);              /* E6 position (node6-cfg.c) */
  acm_run_apply(&run, &cfg);                              /* policy and parameters (5.2a6c) */
  einit = acm_run_value(&run, ACM_RUN_EINIT, 100u);
  log_on = (uint8_t)acm_run_value(&run, ACM_RUN_LOG, 1u);
  printf("N PAR th=%lu tdw=%lu delta=%u dmax=%lu hc=%lu hq=%lu hth=%lu thb=%lu wth=%lu n1=%u "
         "n2=%u wc=%u qu0=%u qu1=%u qu2=%u qd0=%u qd1=%u qd2=%u alpha=%u einit=%lu nrk0=%lu "
         "nrk1=%lu nrk2=%lu esc=%u floor=%u log=%u eovh=%lu\n",
         (unsigned long)cfg.dec.t_h_ms, (unsigned long)cfg.dec.t_dw_ms, cfg.dec.delta_permille,
         (unsigned long)(cfg.dec.dmax_us / 1000u), (unsigned long)cfg.ctx.h_c_ms,
         (unsigned long)cfg.ctx.h_q_ms, (unsigned long)cfg.ctx.h_theta_ms,
         (unsigned long)cfg.ctx.t_hb_ms, (unsigned long)cfg.ctx.w_theta_ms, cfg.ctx.n_loc1,
         cfg.ctx.n_loc2, cfg.ctx.medwin_size, cfg.ctx.q_up[0], cfg.ctx.q_up[1], cfg.ctx.q_up[2],
         cfg.ctx.q_down[0], cfg.ctx.q_down[1], cfg.ctx.q_down[2], cfg.ws_alpha_permille,
         (unsigned long)einit, (unsigned long)cfg.n_rk[0], (unsigned long)cfg.n_rk[1],
         (unsigned long)cfg.n_rk[2], cfg.esc_ratchet, cfg.floor_off ? 0u : 1u, log_on,
         (unsigned long)(cfg.eovh_dpj / 10000));
  printf("N E6CFG cap_mcps=%lu hops=%u e0_dpj=%ld eb_dpj=%ld p_base_nw=%lu p_fix_nw=%lu\n",
         (unsigned long)cfg.dec.cap_mcps, cfg.dec.hops, (long)cfg.dec.e0_dpj,
         (long)cfg.dec.eb_dpj, (unsigned long)cfg.dec.p_base_nw, (unsigned long)cfg.dec.p_fix_nw);
  {
    int64_t lv[3] = { 0, 0, 0 };
    int rr = acm_replay_init(&rep, acm_rec_fs_hz, WU_S);
    int rc = acm_node_boot(&node, &cfg, t0);
    int rl = rc == ACM_NODE_OK ? acm_baseline_budget_levels(&node.dec, cfg.qrep[0], lv) : -1;
    printf("N BOOT rc=%d epoch=%lu id=%02x%02x t=%lu\n", rc, (unsigned long)node.boot_epoch,
           id[0], id[1], (unsigned long)t0);
    p_budget0 = ((int64_t)cfg.dec.p_base_nw + cfg.dec.p_fix_nw + lv[run.budget]) * einit / 100;
    printf("N CFG rc=%d fs=%u wu_s=%lu win_s=%lu hold=%lu p_disc=%ld p_budget0=%ld "
           "levels=%ld/%ld/%ld rl=%d\n",
           rr, (unsigned)cfg.dec.f_hz, (unsigned long)rep.wu_s, (unsigned long)rep.win_s,
           (unsigned long)rep.hold, (long)lv[run.budget], (long)p_budget0, (long)lv[0],
           (long)lv[1], (long)lv[2], rl);
    if(rc != ACM_NODE_OK || rr != 0 || rl != 0) {         /* fail closed */
      printf("N HALT\n");
      PROCESS_EXIT();
    }
  }
  acm_node_set_budget(&node, p_budget0);                  /* warm-up: P_budget(0) */
  t_win = t0 + 1000u * WU_S;
  t_end = t_win + 1000u * rep.win_s;
  running = 1;
  next_st = t0;
  while(1) {
    now = acm_ctx_contiki_now_ms();
    if((int32_t)(now - t_end) >= 0) {
      break;
    }
    if(!node.mission && (int32_t)(now - t_win) >= 0) {   /* mission = window */
      uint32_t t_mis = t_end - now;
      if(acm_node_mission_start(&node, now, p_budget0 * (int64_t)t_mis / 1000, t_mis) != 0) {
        printf("N HALT mission\n");
        running = 0;
        PROCESS_EXIT();
      }
      counters("WIN", now);
      late_max = 0u;
      late_n = 0u;
    }
    wake = acm_node_due_ms(&node);                        /* earliest due frame: lateness */
    vdue = node.t0_ms + 1000u * node.next_vital;
    if((int32_t)(vdue - wake) < 0) {
      wake = vdue;
    }
    if((int32_t)(now - wake) >= 0) {
      late_n++;
      if(now - wake > late_max) {
        late_max = now - wake;
      }
    }
    acm_replay_feed(&rep, &node.ctx, (now - t0) / 1000u);
    acm_node_tick(&node, now, tsch_current_asn.ms1b, tsch_current_asn.ls4b,
                  acm_ctx_contiki_parent_etx(), send_cb, NULL);
    if((int32_t)(now - next_st) >= 0) {
      const acm_node_stats_t *s = &node.st;
      node_stack_t k;
      node_stack_report(&k);
      printf("N ST t=%lu frames=%ld epochs=%ld store=%ld viol=%ld rx_ok=%ld rx_fail=%ld "
             "rx_stale=%ld halted=%u c=%u q=%u th=%u etx=%u sf1=%d stk=%lu heap=%lu gap=%lu "
             "sat=%u late_max=%lu late_n=%lu mis=%u bud=%ld e=%lld\n",
             (unsigned long)now, s->frames, s->epochs, s->store_writes, s->viol, s->rx_ok,
             s->rx_fail, s->rx_stale,
             node.halted, node.ctx.c.level, node.ctx.q.level, node.ctx.theta.level,
             node.ctx.etx128, acm_e6_links(), (unsigned long)k.depth, (unsigned long)k.heap,
             (unsigned long)k.gap, k.sat, (unsigned long)late_max, (unsigned long)late_n,
             node.mission, (long)node.budget_nw, (long long)node.ctx.batt.e_nj);
      next_st += 10000u;
      e6_cells();
    }
    if(!mark0 && (int32_t)(now - (t_win - MARK_LEAD_MS)) >= 0) {
      uint32_t b = acm_ctx_contiki_now_ms();
      uint32_t e = marker(MARK_START);
      printf("N MARK i=%u begin=%lu end=%lu\n", MARK_START, (unsigned long)b, (unsigned long)e);
      mark0 = 1;
      continue;                                           /* catch up the delayed frames */
    }
    wake = acm_node_due_ms(&node);
    vdue = node.t0_ms + 1000u * node.next_vital;
    if((int32_t)(vdue - wake) < 0) {
      wake = vdue;
    }
    if((int32_t)(next_st - wake) < 0) {
      wake = next_st;
    }
    if(!mark0 && (int32_t)(t_win - MARK_LEAD_MS - wake) < 0) {
      wake = t_win - MARK_LEAD_MS;
    }
    if(!node.mission && (int32_t)(t_win - wake) < 0) {
      wake = t_win;
    }
    if((int32_t)(t_end - wake) < 0) {
      wake = t_end;
    }
    now = acm_ctx_contiki_now_ms();
    etimer_set(&et, (int32_t)(wake - now) > 0
                        ? (clock_time_t)((wake - now) * CLOCK_SECOND / 1000u + 1u)
                        : 1u);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
  }
  running = 0;                                            /* window over: nothing more is sent */
  {
    uint32_t b = acm_ctx_contiki_now_ms();
    uint32_t e = marker(MARK_END);
    printf("N MARK i=%u begin=%lu end=%lu\n", MARK_END, (unsigned long)b, (unsigned long)e);
  }
  counters("END", t_end);
  while(1) {
    PROCESS_WAIT_EVENT();
  }

  PROCESS_END();
}
