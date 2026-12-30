/* Root of the multi-hop runs. */
#include <stdio.h>
#include <string.h>
#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "net/mac/tsch/tsch.h"
#include "dev/serial-line.h"
#include "acm_e6.h"

#define UDP_NODE_PORT 8765
#define UDP_ROOT_PORT 5678
#define ROOT_NODES    8
#define FRAME_MAX     128

static struct simple_udp_connection conn;
static struct {
  uint8_t used;
  uint16_t id;
  uip_ipaddr_t addr;
} tab[ROOT_NODES];

static void
rx_cb(struct simple_udp_connection *c, const uip_ipaddr_t *sender_addr, uint16_t sender_port,
      const uip_ipaddr_t *receiver_addr, uint16_t receiver_port, const uint8_t *data,
      uint16_t datalen)
{
  uint16_t id = (uint16_t)((sender_addr->u8[14] << 8) | sender_addr->u8[15]), k;
  int i, free_i = -1;
  (void)c; (void)sender_port; (void)receiver_addr; (void)receiver_port;
  for(i = 0; i < ROOT_NODES; i++) {
    if(tab[i].used && tab[i].id == id) {
      break;
    }
    if(!tab[i].used && free_i < 0) {
      free_i = i;
    }
  }
  if(i == ROOT_NODES && free_i >= 0) {
    i = free_i;
    tab[i].used = 1;
    tab[i].id = id;
    printf("GW ADDR %04x ", id); /* learned patient address, for the E7 attacker target (5.3e) */
    for(k = 0; k < sizeof(sender_addr->u8); k++) {
      printf("%02x", sender_addr->u8[k]);
    }
    printf("\n");
  }
  if(i < ROOT_NODES) {
    uip_ipaddr_copy(&tab[i].addr, sender_addr);
  }
  printf("GW U %04x %02x%08lx ", id, tsch_current_asn.ms1b, (unsigned long)tsch_current_asn.ls4b);
  for(k = 0; k < datalen; k++) {
    printf("%02x", data[k]);
  }
  printf("\n");
}

static int
hexval(char ch)
{
  if(ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if(ch >= 'a' && ch <= 'f') {
    return ch - 'a' + 10;
  }
  if(ch >= 'A' && ch <= 'F') {
    return ch - 'A' + 10;
  }
  return -1;
}

static void
downlink(const char *line)
{
  static uint8_t fr[FRAME_MAX];
  const char *h;
  unsigned id = 0;
  int i, n = 0;
  if(strncmp(line, "GW D ", 5) != 0) {
    return;
  }
  for(i = 5; i < 9; i++) {
    int v = hexval(line[i]);
    if(v < 0) {
      printf("ROOT DROP id ----\n");
      return;
    }
    id = (id << 4) | (unsigned)v;
  }
  if(line[9] != ' ') {
    printf("ROOT DROP format %04x\n", id);
    return;
  }
  for(h = line + 10; h[0] != '\0' && h[1] != '\0' && n < FRAME_MAX; h += 2) {
    int a = hexval(h[0]), b = hexval(h[1]);
    if(a < 0 || b < 0) {
      break;
    }
    fr[n++] = (uint8_t)((a << 4) | b);
  }
  if(h[0] != '\0' && h[0] != '\r' && h[0] != '\n') {
    printf("ROOT DROP hex %04x\n", id);
    return;
  }
  for(i = 0; i < ROOT_NODES; i++) {
    if(tab[i].used && tab[i].id == id) {
      simple_udp_sendto(&conn, fr, (uint16_t)n, &tab[i].addr);
      return;
    }
  }
  printf("ROOT DROP unknown %04x\n", id);
}

PROCESS(root_process, "acm-root");
AUTOSTART_PROCESSES(&root_process);

PROCESS_THREAD(root_process, ev, data)
{
  static struct etimer et;

  PROCESS_BEGIN();

  NETSTACK_ROUTING.root_start();
  simple_udp_register(&conn, UDP_ROOT_PORT, NULL, UDP_NODE_PORT, rx_cb);
  {
    const acm_e6_row_t *r = acm_e6_self();
    printf("ROOT E6 uid=%04x row=%u role=%u nrx=%u\n", (unsigned)acm_e6_uid(&linkaddr_node_addr),
           r != NULL, r != NULL ? (unsigned)r->role : 0u, r != NULL ? (unsigned)r->n_rx : 0u);
  }
  printf("ROOT READY\n");
  etimer_set(&et, CLOCK_SECOND);
  while(1) {
    PROCESS_WAIT_EVENT();
    if(ev == serial_line_event_message && data != NULL) {
      downlink((const char *)data);
    } else if(ev == PROCESS_EVENT_TIMER && data == &et) {
      if(tsch_is_coordinator && tsch_is_associated) {
        if(acm_e6_links() != acm_e6_expected(0)) {
          acm_e6_install(NULL);
        }
        printf("ROOT SCHED links=%d\n", acm_e6_links());
      }
      etimer_set(&et, acm_e6_links() == acm_e6_expected(0) ? 10 * CLOCK_SECOND : CLOCK_SECOND);
    }
  }

  PROCESS_END();
}
