# Root of the multi-hop runs
CONTIKI_PROJECT = root6
all: $(CONTIKI_PROJECT)

TARGET ?= iotlab
BOARD ?= m3
ARCH_PATH ?= ../../iot-lab-contiki-ng/arch
CONTIKI = ../../iot-lab-contiki-ng/contiki-ng
MAKE_MAC = MAKE_MAC_TSCH

E6_TABLE ?= e6-table-ta.c
E6_RX_THRESHOLD ?= 9
CFLAGS += -DE6_RX_THRESHOLD=$(E6_RX_THRESHOLD)
PROJECTDIRS += ../../modules/acm ../e6
PROJECT_SOURCEFILES += acm_e6.c $(E6_TABLE)

include $(CONTIKI)/Makefile.include
