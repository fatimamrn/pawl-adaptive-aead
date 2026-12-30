/* Node side of the test between the node and the gateway. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "acm_frame.h"

static const uint8_t MS[32] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
  0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
  0x1e, 0x1f
};
static const uint8_t SALT[8] = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7 };
static const uint8_t IDS[2] = { 0x29, 0x60 };

int
main(void)
{
  static char line[2048];
  acm_frame_rx_t rx;
  acm_kdf_t ks;
  uint8_t f[512], pt[512], p;
  uint32_t e, cur = UINT32_MAX, oe;
  uint16_t sq;
  size_t n, pl, i;
  int rc;
  while(fgets(line, sizeof(line), stdin) != NULL) {
    char *h = strstr(line, "frame=");
    if(strncmp(line, "e=", 2) != 0 || h == NULL) {
      continue;
    }
    e = (uint32_t)strtoul(line + 2, NULL, 10);
    h += 6;
    for(n = 0; h[2 * n] != '\0' && h[2 * n] != '\n' && h[2 * n + 1] != '\0' && n < sizeof(f); n++) {
      unsigned v;
      if(sscanf(h + 2 * n, "%2x", &v) != 1) {
        break;
      }
      f[n] = (uint8_t)v;
    }
    if(e != cur) {
      if(cur != UINT32_MAX) {
        acm_frame_rx_wipe(&rx);
      }
      acm_kdf_init(&ks, MS, sizeof(MS), SALT, sizeof(SALT));
      acm_kdf_advance(&ks, e, e);
      acm_frame_rx_init(&rx, &ks, IDS, ACM_KDF_DOWN, ACM_FRAME_W_EPS_DOWN);
      cur = e;
    }
    rc = acm_frame_open(&rx, f, n, pt, sizeof(pt), &pl, &p, &oe, &sq, NULL, NULL);
    printf("rc=%d pt=", rc);
    if(rc != ACM_FRAME_OK || pl == 0u) {
      printf("-");
    } else {
      for(i = 0; i < pl; i++) {
        printf("%02x", pt[i]);
      }
    }
    printf("\n");
  }
  return 0;
}
