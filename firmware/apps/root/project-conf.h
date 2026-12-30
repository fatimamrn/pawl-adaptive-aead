#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

#define IEEE802154_CONF_PANID           0xAC4D
#define IEEE802154_CONF_DEFAULT_CHANNEL 11

/* TSCH builds only (make MAKE_MAC=MAKE_MAC_TSCH) */
#if MAC_CONF_WITH_TSCH
/* Accept EBs from our PAN ID only */
#define TSCH_CONF_JOIN_MY_PANID_ONLY 1
#define TSCH_CONF_DEFAULT_HOPPING_SEQUENCE (uint8_t[]){ 11, 12, 13, 23 }
#define TSCH_CALLBACK_NEW_TIME_SOURCE acm_sched_new_time_source
/* No burst (frame-pending bit never set, tsch-slot-operation.c:507) */
#define TSCH_CONF_BURST_MAX_LEN 0
#endif

#endif /* PROJECT_CONF_H_ */
