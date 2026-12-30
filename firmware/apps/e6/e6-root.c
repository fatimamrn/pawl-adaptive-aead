/* Root of the multi-hop load test. */
#include <stdio.h>
#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "net/mac/tsch/tsch.h"
#include "acm_e6.h"
#include "e6-common.h"

static struct simple_udp_connection conn;
static unsigned long rx_frames;

static void
rx_cb(struct simple_udp_connection *c, const uip_ipaddr_t *sender_addr, uint16_t sender_port,
      const uip_ipaddr_t *receiver_addr, uint16_t receiver_port, const uint8_t *data,
      uint16_t datalen)
{
  unsigned long seq = 0, lo = 0;
  unsigned hi = 0, k, ok;
  (void)c;
  (void)sender_addr;
  (void)sender_port;
  (void)receiver_addr;
  (void)receiver_port;
  rx_frames++;
  if(datalen < E6_HDR) {
    printf("E6 RXBAD len=%u\n", (unsigned)datalen);
    return;
  }
  for(k = 3; k < 7; k++) {
    seq = (seq << 8) | data[k];
  }
  hi = data[7];
  for(k = 8; k < 12; k++) {
    lo = (lo << 8) | data[k];
  }
  ok = 1;
  for(k = E6_HDR; k < datalen; k++) {
    ok &= data[k] == (uint8_t)(0xA5 ^ k);
  }
  printf("E6 RX %02x%02x %c %lu %02x%08lx %02x%08lx %u %u\n", (unsigned)data[1], (unsigned)data[2],
         data[0], seq, hi, lo, (unsigned)tsch_current_asn.ms1b,
         (unsigned long)tsch_current_asn.ls4b, (unsigned)datalen, ok);
}

PROCESS(e6_root_process, "e6-root");
AUTOSTART_PROCESSES(&e6_root_process);

PROCESS_THREAD(e6_root_process, ev, data)
{
  static struct etimer et;
  const acm_e6_row_t *r;

  PROCESS_BEGIN();

  r = acm_e6_self();
  printf("E6 BOOT uid=%04x row=%s role=root nrx=%u\n", (unsigned)acm_e6_uid(&linkaddr_node_addr),
         r != NULL ? "yes" : "no", r != NULL ? (unsigned)r->n_rx : 0u);
  NETSTACK_ROUTING.root_start();
  simple_udp_register(&conn, E6_ROOT_PORT, NULL, E6_NODE_PORT, rx_cb);
  etimer_set(&et, CLOCK_SECOND);
  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
    if(tsch_is_coordinator && tsch_is_associated && acm_e6_links() != acm_e6_expected(0)) {
      acm_e6_install(NULL);
    }
    printf("E6 ST role=root links=%d/%d rx=%lu queue=%d\n", acm_e6_links(), acm_e6_expected(0),
           rx_frames, tsch_queue_global_packet_count());
    etimer_set(&et, acm_e6_links() == acm_e6_expected(0) ? 10 * CLOCK_SECOND : CLOCK_SECOND);
  }

  PROCESS_END();
}
