# Multi-hop schedule: root and relays
CONTIKI_PROJECT = e6-root e6-node
all: $(CONTIKI_PROJECT)

TARGET ?= iotlab
BOARD ?= m3
ARCH_PATH ?= ../../iot-lab-contiki-ng/arch
CONTIKI = ../../iot-lab-contiki-ng/contiki-ng
MAKE_MAC = MAKE_MAC_TSCH

PROJECTDIRS += ../../modules/acm
# E6_TABLE: the table compiled in
E6_TABLE ?= e6-table.c
PROJECT_SOURCEFILES += acm_e6.c $(E6_TABLE)
ifdef E6_RX_THRESHOLD
CFLAGS += -DE6_RX_THRESHOLD=$(E6_RX_THRESHOLD)
endif

include $(CONTIKI)/Makefile.include
