/* Patient node with synthetic signals. */
#include <stdio.h>
#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "net/linkaddr.h"
#include "net/mac/tsch/tsch.h"
#include "acm_node.h"
#include "acm_ctx_contiki.h"
#include "acm_aead_selftest.h"
#include "acm_sched.h"
#include "node-e0-cfg.h"
#include "node-selfbench.h"
#include "node-stack.h"

#define UDP_NODE_PORT 8765
#define UDP_ROOT_PORT 5678

static struct simple_udp_connection conn;
static acm_node_t node;
static acm_node_cfg_t cfg;
static uip_ipaddr_t root_addr;
static int running;

static void
send_cb(void *arg, const uint8_t *fr, size_t len, const acm_node_tx_t *i)
{
  (void)arg;
  simple_udp_sendto(&conn, fr, (uint16_t)len, &root_addr);
  printf("N TX t=%lu k=%u p=%u b=%u n=%u c=%u th=%u sw=%u sweep=%u e=%lu seq=%u len=%u\n",
         (unsigned long)i->t_ms, i->kind, i->p, i->b, i->n, i->c, i->th, i->sw, i->sweep,
         (unsigned long)i->epoch, i->seq, i->len);
}

static void
rx_cb(struct simple_udp_connection *c, const uip_ipaddr_t *sender_addr, uint16_t sender_port,
      const uip_ipaddr_t *receiver_addr, uint16_t receiver_port, const uint8_t *data,
      uint16_t datalen)
{
  uint32_t now = acm_ctx_contiki_now_ms();
  int rc;
  (void)c; (void)sender_addr; (void)sender_port; (void)receiver_addr; (void)receiver_port;
  if(!running) {
    return;
  }
  rc = acm_node_downlink(&node, now, data, datalen);
  printf("N RX t=%lu rc=%d th=%u\n", (unsigned long)now, rc, node.ctx.theta.level);
}

static uint8_t
c_schedule(uint32_t rel_ms)
{
  if(rel_ms >= 500000u && rel_ms < 520000u) {
    return 2u;
  }
  return (rel_ms >= 400000u && rel_ms < 500000u) ? 1u : 0u;
}

PROCESS(node_process, "acm-node");
AUTOSTART_PROCESSES(&node_process);

PROCESS_THREAD(node_process, ev, data)
{
  static struct etimer et;
  static acm_aead_selftest_t kat;
  static uint32_t t_join, next_st, fails, late_max, late_n;
  static uint8_t id[2];                                   /* used after PROCESS_WAIT: static */
  uint32_t now, wake, vdue;                               /* recomputed after every wait */

  PROCESS_BEGIN();

  node_stack_paint();
  fails = acm_aead_selftest(&kat);
  printf("N KAT ccm=%lu/%lu cp=%lu/%lu ascon=%lu/%lu fail=%lu\n",
         (unsigned long)kat.ccm_pass, (unsigned long)kat.ccm_total,
         (unsigned long)kat.cp_pass, (unsigned long)kat.cp_total,
         (unsigned long)kat.ascon_pass, (unsigned long)kat.ascon_total, (unsigned long)fails);
  fails += node_selfbench_run();
  simple_udp_register(&conn, UDP_NODE_PORT, NULL, UDP_ROOT_PORT, rx_cb);
  id[0] = linkaddr_node_addr.u8[LINKADDR_SIZE - 2];       /* id_s = IoT-LAB uid */
  id[1] = linkaddr_node_addr.u8[LINKADDR_SIZE - 1];

  etimer_set(&et, CLOCK_SECOND);                          /* wait for TSCH + RPL */
  while(!(tsch_is_associated && NETSTACK_ROUTING.node_is_reachable()
          && NETSTACK_ROUTING.get_root_ipaddr(&root_addr))) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
    etimer_reset(&et);
  }
  t_join = acm_ctx_contiki_now_ms();
  node_e0_cfg(&cfg, id, t_join);
  {
    int rc = acm_node_boot(&node, &cfg, t_join);
    printf("N BOOT rc=%d epoch=%lu id=%02x%02x t=%lu\n", rc, (unsigned long)node.boot_epoch,
           id[0], id[1], (unsigned long)t_join);
    if(rc != ACM_NODE_OK || fails != 0u) {                /* fail closed */
      printf("N HALT\n");
      PROCESS_EXIT();
    }
  }
  running = 1;
  next_st = t_join;
  while(1) {
    now = acm_ctx_contiki_now_ms();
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
    acm_ctx_set_c_raw(&node.ctx, c_schedule(now - t_join));
    acm_node_tick(&node, now, tsch_current_asn.ms1b, tsch_current_asn.ls4b,
                  acm_ctx_contiki_parent_etx(), send_cb, NULL);
    if((int32_t)(now - next_st) >= 0) {
      const acm_node_stats_t *s = &node.st;
      node_stack_t k;
      node_stack_report(&k);
      printf("N ST t=%lu frames=%ld epochs=%ld store=%ld viol=%ld rx_ok=%ld rx_fail=%ld "
             "rx_stale=%ld halted=%u c=%u q=%u th=%u etx=%u sf1=%d stk=%lu heap=%lu gap=%lu "
             "sat=%u late_max=%lu late_n=%lu\n", (unsigned long)now, s->frames,
             s->epochs, s->store_writes, s->viol, s->rx_ok, s->rx_fail, s->rx_stale, node.halted,
             node.ctx.c.level, node.ctx.q.level, node.ctx.theta.level, node.ctx.etx128,
             acm_sched_links(), (unsigned long)k.depth, (unsigned long)k.heap,
             (unsigned long)k.gap, k.sat, (unsigned long)late_max, (unsigned long)late_n);
      next_st += 10000u;
    }
    wake = acm_node_due_ms(&node);
    vdue = node.t0_ms + 1000u * node.next_vital;
    if((int32_t)(vdue - wake) < 0) {
      wake = vdue;
    }
    if((int32_t)(next_st - wake) < 0) {
      wake = next_st;
    }
    now = acm_ctx_contiki_now_ms();
    etimer_set(&et, (int32_t)(wake - now) > 0
               ? (clock_time_t)((wake - now) * CLOCK_SECOND / 1000u + 1u) : 1u);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
  }

  PROCESS_END();
}
