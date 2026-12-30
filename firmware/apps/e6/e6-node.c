/* Relay or load node of the multi-hop trees. */
#include <stdio.h>
#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "net/mac/tsch/tsch.h"
#include "acm_e6.h"
#include "e6-common.h"

#define E6_F_HZ 125

static struct simple_udp_connection conn;
static uint8_t buf[E6_MAX_LEN];
static unsigned long seq;

static unsigned
batch_for(unsigned m)
{
  static const unsigned bs[] = { 8, 16, 24, 32 };
  unsigned i;
  for(i = 0; i < 4; i++) {
    if(125UL * 35UL <= (125UL * m - 42UL) * bs[i]) {
      return bs[i];
    }
  }
  return 0;
}

static void
e6_send(char type, unsigned len, const uip_ipaddr_t *dest)
{
  unsigned k;
  uint16_t me = acm_e6_uid(&linkaddr_node_addr);
  buf[0] = (uint8_t)type;
  buf[1] = (uint8_t)(me >> 8);
  buf[2] = (uint8_t)(me & 0xff);
  for(k = 0; k < 4; k++) {
    buf[3 + k] = (uint8_t)(seq >> (24 - 8 * k));
  }
  buf[7] = tsch_current_asn.ms1b;
  for(k = 0; k < 4; k++) {
    buf[8 + k] = (uint8_t)(tsch_current_asn.ls4b >> (24 - 8 * k));
  }
  for(k = E6_HDR; k < len; k++) {
    buf[k] = (uint8_t)(0xA5 ^ k);
  }
  printf("E6 TX %c %lu %02x%08lx\n", type, seq, buf[7], (unsigned long)tsch_current_asn.ls4b);
  simple_udp_sendto(&conn, buf, (uint16_t)len, dest);
  seq++;
}

PROCESS(e6_node_process, "e6-node");
AUTOSTART_PROCESSES(&e6_node_process);

PROCESS_THREAD(e6_node_process, ev, data)
{
  static struct etimer st, wt, vt;
  static const acm_e6_row_t *r;
  static unsigned b;
  static unsigned long k;
  static clock_time_t t0;
  static uint8_t ready;
  static uip_ipaddr_t dest;
  struct tsch_neighbor *ts;
  long d;

  PROCESS_BEGIN();

  r = acm_e6_self();
  b = (r != NULL && r->role == ACM_E6_PATIENT) ? batch_for(r->m) : 0;
  printf("E6 BOOT uid=%04x row=%s role=%u parent=%04x m=%u depth=%u ntx=%u nrx=%u b=%u\n",
         (unsigned)acm_e6_uid(&linkaddr_node_addr), r != NULL ? "yes" : "no",
         r != NULL ? (unsigned)r->role : 0u, r != NULL ? (unsigned)r->parent_uid : 0u,
         r != NULL ? (unsigned)r->m : 0u, r != NULL ? (unsigned)r->depth : 0u,
         r != NULL ? (unsigned)r->n_tx : 0u, r != NULL ? (unsigned)r->n_rx : 0u, b);
  simple_udp_register(&conn, E6_NODE_PORT, NULL, E6_ROOT_PORT, NULL);
  etimer_set(&st, CLOCK_SECOND);
  while(1) {
    PROCESS_WAIT_EVENT();
    if(ev != PROCESS_EVENT_TIMER) {
      continue;
    }
    if(data == &st) {
      ts = tsch_queue_get_time_source();
      if(tsch_is_associated && acm_e6_links() != acm_e6_expected(acm_e6_ts_planned)) {
        acm_e6_install(acm_e6_ts_planned && ts != NULL ? &ts->addr : NULL);
      }
      printf("E6 ST role=%u assoc=%u parent=%04x planned=%u changes=%u links=%d/%d reach=%u "
             "queue=%d sent=%lu\n",
             r != NULL ? (unsigned)r->role : 0u, (unsigned)tsch_is_associated,
             ts != NULL ? (unsigned)acm_e6_uid(&ts->addr) : 0u, (unsigned)acm_e6_ts_planned,
             (unsigned)acm_e6_ts_changes, acm_e6_links(), acm_e6_expected(acm_e6_ts_planned),
             (unsigned)NETSTACK_ROUTING.node_is_reachable(), tsch_queue_global_packet_count(), seq);
      if(!ready && b > 0 && acm_e6_ts_planned && NETSTACK_ROUTING.node_is_reachable()
         && NETSTACK_ROUTING.get_root_ipaddr(&dest)) {
        ready = 1;
        k = 0;
        t0 = clock_time();
        printf("E6 READY b=%u\n", b);
        etimer_set(&wt, 1);
        etimer_set(&vt, CLOCK_SECOND);
      }
      etimer_set(&st, 10 * CLOCK_SECOND);
    } else if(data == &wt && ready) {
      e6_send('W', E6_W_LEN(b), &dest);
      k++;
      /* k-th batch at t0 + k b / f on the 100 Hz clock (no drift); at once if already late */
      d = (long)(clock_time_t)(t0 + (clock_time_t)((k * b * CLOCK_SECOND) / E6_F_HZ) - clock_time());
      etimer_set(&wt, d > 0 ? (clock_time_t)d : 1);
    } else if(data == &vt && ready) {
      e6_send('V', E6_V_LEN, &dest);
      etimer_set(&vt, CLOCK_SECOND);
    }
  }

  PROCESS_END();
}
