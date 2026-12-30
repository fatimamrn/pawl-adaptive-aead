/* Small Mbed TLS configuration for P3, P4, P5 and HKDF. */
#ifndef ACM_MBEDTLS_CONFIG_H
#define ACM_MBEDTLS_CONFIG_H
#define MBEDTLS_AES_C
#define MBEDTLS_CCM_C
#define MBEDTLS_CHACHA20_C
#define MBEDTLS_POLY1305_C
#define MBEDTLS_CHACHAPOLY_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_MD_C
#define MBEDTLS_HKDF_C
#define MBEDTLS_SELF_TEST
#endif
