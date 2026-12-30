# Root of the single-hop runs
CONTIKI_PROJECT = root
all: $(CONTIKI_PROJECT)

TARGET ?= iotlab
BOARD ?= m3
ARCH_PATH ?= ../../iot-lab-contiki-ng/arch
CONTIKI = ../../iot-lab-contiki-ng/contiki-ng
MAKE_MAC = MAKE_MAC_TSCH

# Step 3.6a: E5 schedule
PROJECTDIRS += ../../modules/acm
PROJECT_SOURCEFILES += acm_sched.c

include $(CONTIKI)/Makefile.include
