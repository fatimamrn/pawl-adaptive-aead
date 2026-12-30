/* Fixed schedule and fixed parents of the multi-hop trees. */
#include <string.h>
#include "contiki.h"
#include "lib/list.h"
#include "net/mac/tsch/tsch.h"
#include "net/routing/rpl-lite/rpl.h"
#include "acm_e6.h"

#if !TSCH_SCHEDULE_WITH_6TISCH_MINIMAL
#error "acm_e6: the 6TiSCH minimal slotframe (EB, RPL, downlink) is required"
#endif
#if TSCH_SCHEDULE_DEFAULT_LENGTH != ACM_E6_LEN
#error "acm_e6: slotframe length must equal the minimal slotframe length (alignment)"
#endif
#if TSCH_SCHEDULE_MAX_SLOTFRAMES < 2 || TSCH_SCHEDULE_MAX_LINKS < (1 + ACM_E6_MAXCELLS)
#error "acm_e6: TSCH schedule tables too small"
#endif
#if LINKADDR_SIZE != 8
#error "acm_e6: the uid is read in an 8-byte link-layer address (iotlab platform.c)"
#endif

volatile uint16_t acm_e6_ts_changes;
volatile uint8_t acm_e6_ts_planned;

static const acm_e6_row_t *self_row;
static uint8_t self_done;

uint16_t
acm_e6_uid(const linkaddr_t *a)
{
  return (uint16_t)((a->u8[6] << 8) | a->u8[7]);
}

void
acm_e6_addr(uint16_t uid, linkaddr_t *a)
{
  /* same layout as set_linkaddr() of the iotlab platform (IOTLAB_UID_ADDR 1) */
  memset(a, 0, sizeof(*a));
  a->u8[0] = 0x02;
  a->u8[6] = (uint8_t)(uid >> 8);
  a->u8[7] = (uint8_t)(uid & 0xff);
}

const acm_e6_row_t *
acm_e6_self(void)
{
  uint8_t i;
  uint16_t me;
  if(!self_done) {
    me = acm_e6_uid(&linkaddr_node_addr);
    for(i = 0; i < acm_e6_nrows; i++) {
      if(acm_e6_rows[i].uid == me) {
        self_row = &acm_e6_rows[i];
      }
    }
    self_done = 1;
  }
  return self_row;
}

int
acm_e6_is_planned_parent(const linkaddr_t *a)
{
  linkaddr_t p;
  const acm_e6_row_t *r = acm_e6_self();
  if(r == NULL || r->role == ACM_E6_ROOT || a == NULL) {
    return 0;
  }
  acm_e6_addr(r->parent_uid, &p);
  return linkaddr_cmp(a, &p);
}

int
acm_e6_install(const linkaddr_t *parent)
{
  struct tsch_slotframe *sf;
  const acm_e6_row_t *r = acm_e6_self();
  uint8_t i;
  int n = 0;

  if(r == NULL) {
    return -1;
  }
  sf = tsch_schedule_get_slotframe_by_handle(ACM_E6_HANDLE);
  if(sf != NULL) {
    tsch_schedule_remove_slotframe(sf); /* removes its links, updates Tx link counts */
  }
  sf = tsch_schedule_add_slotframe(ACM_E6_HANDLE, ACM_E6_LEN);
  if(sf == NULL) {
    return 0;
  }
  for(i = 0; i < r->n_rx; i++) {
    if(tsch_schedule_add_link(sf, LINK_OPTION_RX, LINK_TYPE_NORMAL, &tsch_broadcast_address,
                              r->rx[i][0], r->rx[i][1])
       != NULL) {
      n++;
    }
  }
  if(parent != NULL && acm_e6_is_planned_parent(parent)) {
    for(i = 0; i < r->n_tx; i++) {
      if(tsch_schedule_add_link(sf, LINK_OPTION_TX, LINK_TYPE_NORMAL, parent, r->tx[i][0],
                                r->tx[i][1])
         != NULL) {
        n++;
      }
    }
  }
  return n;
}

int
acm_e6_links(void)
{
  struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(ACM_E6_HANDLE);
  return sf == NULL ? 0 : list_length(sf->links_list);
}

int
acm_e6_expected(int with_parent)
{
  const acm_e6_row_t *r = acm_e6_self();
  if(r == NULL) {
    return -1;
  }
  return r->n_rx + (with_parent ? r->n_tx : 0);
}

/* TSCH_CALLBACK_NEW_TIME_SOURCE (project-conf.h of the E6 applications) */
void
acm_e6_new_time_source(const struct tsch_neighbor *old, const struct tsch_neighbor *new)
{
  (void)old;
  acm_e6_ts_changes++;
  acm_e6_ts_planned = new != NULL &&acm_e6_is_planned_parent(&new->addr);
  acm_e6_install(acm_e6_ts_planned ? &new->addr : NULL);
}

/* objective function: MRHOF, with the planned parent as the only acceptable parent */
extern rpl_of_t rpl_mrhof;

static void
of_reset(void)
{
  rpl_mrhof.reset();
}

static uint16_t
of_link_metric(rpl_nbr_t *nbr)
{
  return rpl_mrhof.nbr_link_metric(nbr);
}

static int
of_usable(rpl_nbr_t *nbr)
{
  return rpl_mrhof.nbr_has_usable_link(nbr);
}

static int
of_acceptable(rpl_nbr_t *nbr)
{
  return acm_e6_is_planned_parent(rpl_neighbor_get_lladdr(nbr))
         && rpl_mrhof.nbr_is_acceptable_parent(nbr);
}

static uint16_t
of_path_cost(rpl_nbr_t *nbr)
{
  return rpl_mrhof.nbr_path_cost(nbr);
}

static rpl_rank_t
of_rank_via(rpl_nbr_t *nbr)
{
  return rpl_mrhof.rank_via_nbr(nbr);
}

static rpl_nbr_t *
of_best(rpl_nbr_t *nbr1, rpl_nbr_t *nbr2)
{
  return rpl_mrhof.best_parent(nbr1, nbr2);
}

static void
of_update_mc(void)
{
  rpl_mrhof.update_metric_container();
}

rpl_of_t acm_e6_of = {
  of_reset,
  of_link_metric,
  of_usable,
  of_acceptable,
  of_path_cost,
  of_rank_via,
  of_best,
  of_update_mc,
  RPL_OCP_MRHOF
};
