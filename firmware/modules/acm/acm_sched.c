/* Fixed schedule of the single-hop runs. */
#include "contiki.h"
#include "lib/list.h"
#include "net/mac/tsch/tsch.h"
#include "acm_sched.h"

#if !TSCH_SCHEDULE_WITH_6TISCH_MINIMAL
#error "acm_sched: the 6TiSCH minimal slotframe (EB, RPL, downlink) is required"
#endif
#if TSCH_SCHEDULE_DEFAULT_LENGTH != ACM_SCHED_LEN
#error "acm_sched: slotframe length must equal the minimal slotframe length (alignment)"
#endif
#if TSCH_SCHEDULE_MAX_SLOTFRAMES < 2 || TSCH_SCHEDULE_MAX_LINKS < (1 + ACM_SCHED_NCELLS)
#error "acm_sched: TSCH schedule tables too small"
#endif
#if ACM_SCHED_FIRST + ACM_SCHED_NCELLS > ACM_SCHED_LEN || ACM_SCHED_FIRST == 0
#error "acm_sched: dedicated cells must avoid timeslot 0 of the minimal slotframe"
#endif

static int
install(uint8_t options, const linkaddr_t *addr)
{
  struct tsch_slotframe *sf;
  uint16_t ts;
  int n = 0;

  sf = tsch_schedule_get_slotframe_by_handle(ACM_SCHED_HANDLE);
  if(sf != NULL) {
    tsch_schedule_remove_slotframe(sf);      /* removes its links, updates Tx link counts */
  }
  if(addr == NULL) {
    return 0;
  }
  sf = tsch_schedule_add_slotframe(ACM_SCHED_HANDLE, ACM_SCHED_LEN);
  if(sf == NULL) {
    return 0;
  }
  for(ts = ACM_SCHED_FIRST; ts < ACM_SCHED_FIRST + ACM_SCHED_NCELLS; ts++) {
    if(tsch_schedule_add_link(sf, options, LINK_TYPE_NORMAL, addr, ts, 0) != NULL) {
      n++;
    }
  }
  return n;
}

int
acm_sched_node_install(const linkaddr_t *parent)
{
  return install(LINK_OPTION_TX, parent);
}

int
acm_sched_root_install(void)
{
  return install(LINK_OPTION_RX, &tsch_broadcast_address);
}

int
acm_sched_links(void)
{
  struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(ACM_SCHED_HANDLE);
  return sf == NULL ? 0 : list_length(sf->links_list);
}

/* TSCH_CALLBACK_NEW_TIME_SOURCE (project-conf.h of the node applications) */
void
acm_sched_new_time_source(const struct tsch_neighbor *old, const struct tsch_neighbor *new)
{
  (void)old;
  acm_sched_node_install(new != NULL ? &new->addr : NULL);
}
