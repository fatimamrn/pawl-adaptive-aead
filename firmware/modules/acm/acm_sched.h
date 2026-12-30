/* Fixed schedule of the single-hop runs. */
#ifndef ACM_SCHED_H_
#define ACM_SCHED_H_

#include "net/linkaddr.h"

#define ACM_SCHED_HANDLE 1u
#define ACM_SCHED_LEN    7u    /* = TSCH_SCHEDULE_DEFAULT_LENGTH (checked at build time) */
#define ACM_SCHED_FIRST  1u    /* timeslots ACM_SCHED_FIRST .. ACM_SCHED_FIRST + N - 1 */
#define ACM_SCHED_NCELLS 6u

/* Node: (re)install the Tx links towards parent */
int acm_sched_node_install(const linkaddr_t *parent);
/* Root: install the Rx links. Returns the number of links installed. */
int acm_sched_root_install(void);
/* Number of links currently in slotframe ACM_SCHED_HANDLE (0 if it does not exist). */
int acm_sched_links(void);

#endif /* ACM_SCHED_H_ */
