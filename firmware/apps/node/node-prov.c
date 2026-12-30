/* Writes the first key record in flash. */
#include <stdio.h>
#include "contiki.h"
#include "net/linkaddr.h"
#include "acm_node.h"
#include "node-e0-cfg.h"

static acm_node_t node;

PROCESS(prov_process, "acm-node-prov");
AUTOSTART_PROCESSES(&prov_process);

PROCESS_THREAD(prov_process, ev, data)
{
  static struct etimer et;
  static int rc, rc_open;
  static acm_store_t st;
  static acm_kdf_t k;
  static acm_node_cfg_t cfg;
  static uint8_t id[2];                  /* printed after PROCESS_WAIT: must be static */

  PROCESS_BEGIN();

  id[0] = linkaddr_node_addr.u8[LINKADDR_SIZE - 2];
  id[1] = linkaddr_node_addr.u8[LINKADDR_SIZE - 1];
  node_e0_cfg(&cfg, id, 0u);
  rc = acm_node_provision(&node, &cfg);
  rc_open = acm_store_open(&st, &k);
  etimer_set(&et, 5 * CLOCK_SECOND);
  while(1) {
    printf("N PROV rc=%d open=%d epoch=%lu id=%02x%02x\n", rc, rc_open, (unsigned long)k.epoch,
           id[0], id[1]);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&et));
    etimer_reset(&et);
  }

  PROCESS_END();
}
