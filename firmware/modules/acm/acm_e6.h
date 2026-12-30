/* Fixed schedule and fixed parents of the multi-hop trees. */
#ifndef ACM_E6_H_
#define ACM_E6_H_

#include <stdint.h>
#include "net/linkaddr.h"
#include "net/mac/tsch/tsch.h"

#define ACM_E6_HANDLE   1
#define ACM_E6_LEN      7
#define ACM_E6_MAXCELLS 6

enum { ACM_E6_ROOT = 0,
       ACM_E6_RELAY = 1,
       ACM_E6_PATIENT = 2 };

typedef struct {
  uint16_t uid;        /* IoT-LAB uid of the node */
  uint16_t parent_uid; /* planned parent, 0 for the root */
  uint8_t role, m, depth, n_tx, n_rx;
  uint8_t tx[ACM_E6_MAXCELLS][2]; /* {timeslot, channel offset} */
  uint8_t rx[ACM_E6_MAXCELLS][2];
} acm_e6_row_t;

/* table of the topology (generated file of the application) */
extern const acm_e6_row_t acm_e6_rows[];
extern const uint8_t acm_e6_nrows;

/* row of this node, NULL if the node is not in the table */
const acm_e6_row_t *acm_e6_self(void);
/* link-layer address of a node from its uid (as set by the iotlab platform) */
void acm_e6_addr(uint16_t uid, linkaddr_t *a);
uint16_t acm_e6_uid(const linkaddr_t *a);
int acm_e6_is_planned_parent(const linkaddr_t *a);
/* (re)installs slotframe 1 */
int acm_e6_install(const linkaddr_t *parent);
/* links of slotframe 1, and the number expected with a planned parent (or without) */
int acm_e6_links(void);
int acm_e6_expected(int with_parent);
/* TSCH_CALLBACK_NEW_TIME_SOURCE of the E6 applications */
void acm_e6_new_time_source(const struct tsch_neighbor *old, const struct tsch_neighbor *new);
/* time-source changes seen, and whether the last one was the planned parent */
extern volatile uint16_t acm_e6_ts_changes;
extern volatile uint8_t acm_e6_ts_planned;

#endif /* ACM_E6_H_ */
