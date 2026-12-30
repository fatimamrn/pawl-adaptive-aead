# Patient node and its provisioning firmware
CONTIKI_PROJECT = node node-prov
all: $(CONTIKI_PROJECT)

TARGET ?= iotlab
BOARD ?= m3
ARCH_PATH ?= ../../iot-lab-contiki-ng/arch
CONTIKI = ../../iot-lab-contiki-ng/contiki-ng
MAKE_MAC = MAKE_MAC_TSCH

ASCON = ../../third_party/ascon-c
MBEDTLS = ../../third_party/mbedtls
ASCON_IMPL ?= armv7m
ifeq ($(filter $(ASCON_IMPL),opt32 armv7m),)
  $(error ASCON_IMPL must be opt32 or armv7m)
endif

# Production flash region of acm_store: last 2 pages, 0x0807F000
CFLAGS += -DACM_FLASH_PAGES=2 -DACM_STORE_PAGES=2

# ascon-c (unmodified): aead.c is compiled inside acm_ascon.c, NOT listed here
PROJECTDIRS += $(ASCON)/crypto_aead/asconaead128/$(ASCON_IMPL) $(ASCON)/tests
PROJECT_SOURCEFILES += permutations.c
CFLAGS += -DACM_ASCON_IMPL=\"$(ASCON_IMPL)\"

# ACM modules and the E0 configuration
PROJECTDIRS += ../../modules/acm
PROJECT_SOURCEFILES += acm_node.c acm_ctx.c acm_ctx_contiki.c acm_policy.c acm_decide.c acm_baseline.c
PROJECT_SOURCEFILES += acm_profiles.c acm_kdf.c acm_frame.c acm_store.c acm_flash_stm32f1.c
PROJECT_SOURCEFILES += acm_ascon.c acm_aead.c acm_aead_selftest.c node-e0-cfg.c
# Step 3.6a: E5 schedule, boot cycle table, stack budget
PROJECT_SOURCEFILES += acm_sched.c acm_cycles.c node-selfbench.c node-stack.c

# Mbed TLS 3.6.7, unmodified, minimal configuration (AEAD of P3-P5, HKDF-SHA256)
CFLAGS += -I$(MBEDTLS)/include -DMBEDTLS_CONFIG_FILE='"acm_mbedtls_config.h"'
PROJECT_SOURCEFILES += aes.c ccm.c chacha20.c poly1305.c chachapoly.c block_cipher.c
PROJECT_SOURCEFILES += hkdf.c md.c sha256.c platform_util.c constant_time.c

include $(CONTIKI)/Makefile.include

# Searched AFTER the Contiki/IoT-LAB directories
vpath %.c $(MBEDTLS)/library
