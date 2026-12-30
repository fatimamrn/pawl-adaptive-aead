# Cycle benchmark of the AEAD profiles
CONTIKI_PROJECT = bench
all: $(CONTIKI_PROJECT)

TARGET ?= iotlab
BOARD ?= m3
ARCH_PATH ?= ../../iot-lab-contiki-ng/arch
CONTIKI = ../../iot-lab-contiki-ng/contiki-ng

# Radio silent, as firmware/apps/radio-silent
MAKE_NET = MAKE_NET_NULLNET
MAKE_MAC = MAKE_MAC_NULLMAC
MAKE_ROUTING = MAKE_ROUTING_NULLROUTING

ASCON = ../../third_party/ascon-c
MBEDTLS = ../../third_party/mbedtls
ASCON_IMPL ?= opt32
ifeq ($(filter $(ASCON_IMPL),opt32 armv7m),)
  $(error ASCON_IMPL must be opt32 or armv7m)
endif

# ascon-c (unmodified): aead.c is compiled inside acm_ascon.c, NOT listed here
PROJECTDIRS += $(ASCON)/crypto_aead/asconaead128/$(ASCON_IMPL) $(ASCON)/tests
PROJECT_SOURCEFILES += permutations.c
CFLAGS += -DACM_ASCON_IMPL=\"$(ASCON_IMPL)\"

# ACM modules
PROJECTDIRS += ../../modules/acm
PROJECT_SOURCEFILES += acm_cycles.c acm_ascon.c acm_aead.c acm_aead_selftest.c

# Mbed TLS 3.6 legacy modules, unmodified, minimal configuration (as crypto-kat)
CFLAGS += -I$(MBEDTLS)/include -DMBEDTLS_CONFIG_FILE='"acm_mbedtls_config.h"'
PROJECT_SOURCEFILES += aes.c ccm.c chacha20.c poly1305.c chachapoly.c platform_util.c block_cipher.c constant_time.c

include $(CONTIKI)/Makefile.include

# Searched AFTER the Contiki/IoT-LAB directories
vpath %.c $(MBEDTLS)/library
