# Patient node of the multi-hop runs, one build per record
CONTIKI_PROJECT = node6
all: $(CONTIKI_PROJECT)

TARGET ?= iotlab
BOARD ?= m3
ARCH_PATH ?= ../../iot-lab-contiki-ng/arch
CONTIKI = ../../iot-lab-contiki-ng/contiki-ng
MAKE_MAC = MAKE_MAC_TSCH

REC_KIND ?= bidmc
REC_GEN ?= synth-$(REC_KIND)
ifeq ($(REC_KIND),bidmc)
  CFLAGS += -DACM_REC_KIND=1
else ifeq ($(REC_KIND),mitdb)
  CFLAGS += -DACM_REC_KIND=2
else
  $(error REC_KIND must be bidmc or mitdb)
endif
BUILD_DIR_CONFIG = $(REC_KIND)
E6_TABLE ?= e6-table-ta.c
E6_RX_THRESHOLD ?= 9
CFLAGS += -DE6_RX_THRESHOLD=$(E6_RX_THRESHOLD)

ASCON = ../../third_party/ascon-c
MBEDTLS = ../../third_party/mbedtls
ASCON_IMPL ?= armv7m
ifeq ($(filter $(ASCON_IMPL),opt32 armv7m),)
  $(error ASCON_IMPL must be opt32 or armv7m)
endif

# Production flash region of acm_store: last 2 pages, 0x0807F000
CFLAGS += -DACM_FLASH_PAGES=2 -DACM_STORE_PAGES=2
ACM_STORE_BASE ?= 0x0807F000
LDFLAGS += -Wl,--defsym=acm_store_base=$(ACM_STORE_BASE) ../node5/node5-flash-guard.ld

# ascon-c (unmodified): aead.c is compiled inside acm_ascon.c, NOT listed here
PROJECTDIRS += $(ASCON)/crypto_aead/asconaead128/$(ASCON_IMPL) $(ASCON)/tests
PROJECT_SOURCEFILES += permutations.c
CFLAGS += -DACM_ASCON_IMPL=\"$(ASCON_IMPL)\"

# ACM modules, the E0 configuration and the boot checks of firmware/apps/node (same files)
PROJECTDIRS += ../../modules/acm ../node ../e6
PROJECT_SOURCEFILES += acm_node.c acm_ctx.c acm_ctx_contiki.c acm_policy.c acm_decide.c acm_baseline.c
# profile table
ACM_PROFILES ?= acm_profiles_e6.c
PROJECT_SOURCEFILES += $(ACM_PROFILES) acm_kdf.c acm_frame.c acm_store.c acm_flash_stm32f1.c
PROJECT_SOURCEFILES += acm_ascon.c acm_aead.c acm_aead_selftest.c node-e0-cfg.c
PROJECT_SOURCEFILES += acm_e6.c acm_cycles.c node-selfbench.c node-stack.c
# Phase 5: run command and record replay
PROJECT_SOURCEFILES += acm_run.c acm_replay.c
# E6 position of the patient
PROJECT_SOURCEFILES += node6-cfg.c

# Mbed TLS 3.6.7, unmodified, minimal configuration (AEAD of P3-P5, HKDF-SHA256)
CFLAGS += -I$(MBEDTLS)/include -DMBEDTLS_CONFIG_FILE='"acm_mbedtls_config.h"'
PROJECT_SOURCEFILES += aes.c ccm.c chacha20.c poly1305.c chachapoly.c block_cipher.c
PROJECT_SOURCEFILES += hkdf.c md.c sha256.c platform_util.c constant_time.c

# Generated record table, last of the project objects
PROJECT_SOURCEFILES += acm_rec_table.c
# E6 table after the record table
PROJECT_SOURCEFILES += $(E6_TABLE)

include $(CONTIKI)/Makefile.include

# Searched AFTER the Contiki/IoT-LAB directories
vpath %.c $(MBEDTLS)/library

# Record table: generated from REC_GEN, compiled with the flags of every other object
GEN = ../../../datasets/gen_record_tables.py
REC_DIR = $(BUILD_DIR_BOARD)/rec
.PHONY: rec-args
$(REC_DIR)/args: rec-args
	@mkdir -p $(REC_DIR)
	@echo '$(REC_GEN)' | cmp -s - $@ || echo '$(REC_GEN)' > $@
$(REC_DIR)/acm_rec_table.c: $(REC_DIR)/args $(GEN)
	python3 $(GEN) $(REC_GEN) $@ > $(REC_DIR)/gen.txt
	@cat $(REC_DIR)/gen.txt
$(OBJECTDIR)/acm_rec_table.o: $(REC_DIR)/acm_rec_table.c | $(OBJECTDIR)
	$(TRACE_CC)
	$(Q)$(CC) $(CFLAGS) $(PLATFORM_INCLUDE_PATH) -c $< -o $@
