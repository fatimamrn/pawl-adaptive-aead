#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

#define IEEE802154_CONF_PANID           0xAC4D
#define IEEE802154_CONF_DEFAULT_CHANNEL 11

#if MAC_CONF_WITH_TSCH
#define TSCH_CONF_JOIN_MY_PANID_ONLY       1
#define TSCH_CONF_DEFAULT_HOPPING_SEQUENCE (uint8_t[]){ 11, 12, 13, 23 }
#define TSCH_CALLBACK_NEW_TIME_SOURCE acm_e6_new_time_source
/* no burst, as the deployed node: every frame in a scheduled cell */
#define TSCH_CONF_BURST_MAX_LEN 0
#endif

/* Routing pinned to the planned tree */
#ifndef __ASSEMBLER__
struct rpl_of;
extern struct rpl_of acm_e6_of;
#endif
#define RPL_CONF_SUPPORTED_OFS { &acm_e6_of }

/* Receiver sensitivity (AT86RF231 register RX_SYN, radio-rf2xx.c) */
#ifdef E6_RX_THRESHOLD
#define RF2XX_RX_RSSI_THRESHOLD E6_RX_THRESHOLD
#endif

#endif /* PROJECT_CONF_H_ */
