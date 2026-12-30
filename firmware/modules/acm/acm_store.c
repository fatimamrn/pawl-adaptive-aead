/* Keeps the key state in flash across resets. */
#include <string.h>
#include "acm_store.h"

#if ACM_STORE_PAGES < 2u || ACM_STORE_PAGES > ACM_FLASH_PAGES
#error "acm_store needs 2 <= ACM_STORE_PAGES <= ACM_FLASH_PAGES"
#endif

#define OFF_EPOCH  2u
#define OFF_PRK    6u
#define OFF_CRC    38u
#define OFF_COMMIT 42u

uint32_t
acm_store_crc32(const uint8_t *p, uint32_t n)
{
  uint32_t c = 0xFFFFFFFFu;
  uint32_t i;
  int b;
  for(i = 0; i < n; i++) {
    c ^= p[i];
    for(b = 0; b < 8; b++) {
      c = (c & 1u) ? (c >> 1) ^ 0xEDB88320u : c >> 1;
    }
  }
  return c ^ 0xFFFFFFFFu;
}

static uint32_t
slot_off(uint32_t slot)
{
  return (slot / ACM_STORE_SPP) * ACM_FLASH_PAGE_SIZE + (slot % ACM_STORE_SPP) * ACM_STORE_REC;
}

static uint16_t
get16(const uint8_t *b)
{
  return (uint16_t)(b[0] | (b[1] << 8));
}

static uint32_t
get32(const uint8_t *b)
{
  return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16)
         | ((uint32_t)b[3] << 24);
}

static void
put32(uint8_t *b, uint32_t v)
{
  b[0] = (uint8_t)v;
  b[1] = (uint8_t)(v >> 8);
  b[2] = (uint8_t)(v >> 16);
  b[3] = (uint8_t)(v >> 24);
}

static int
rec_valid(const uint8_t *r)
{
  return get16(r) == ACM_STORE_HDR && get16(r + OFF_COMMIT) == ACM_STORE_COMMIT
         && get32(r + OFF_CRC) == acm_store_crc32(r, OFF_CRC);
}

static int
all_value(const uint8_t *r, uint32_t n, uint8_t v)
{
  uint32_t i;
  for(i = 0; i < n; i++) {
    if(r[i] != v) {
      return 0;
    }
  }
  return 1;
}

static int
slot_free(uint32_t slot)
{
  uint8_t r[ACM_STORE_REC];
  acm_flash_read(slot_off(slot), r, ACM_STORE_REC);
  return all_value(r, ACM_STORE_REC, 0xFFu);
}

static int
page_blank(uint32_t page)
{
  uint8_t b[64];
  uint32_t o;
  for(o = 0; o < ACM_FLASH_PAGE_SIZE; o += sizeof(b)) {
    acm_flash_read(page * ACM_FLASH_PAGE_SIZE + o, b, sizeof(b));
    if(!all_value(b, sizeof(b), 0xFFu)) {
      return 0;
    }
  }
  return 1;
}

static int
erase(acm_store_t *s, uint32_t page)
{
  s->n_erase++;
  return acm_flash_erase(page) == ACM_FLASH_OK ? ACM_STORE_OK : ACM_STORE_EFLASH;
}

/* Overwrite every non-zero half-word of the slot with 0x0000 (PM0075 p */
static int
scrub(acm_store_t *s, uint32_t slot)
{
  uint8_t r[ACM_STORE_REC];
  uint32_t o, n = 0, base = slot_off(slot);
  int rc = ACM_STORE_OK;
  acm_flash_read(base, r, ACM_STORE_REC);
  for(o = 0; o < ACM_STORE_REC; o += 2u) {
    if(get16(r + o) != 0u) {
      n++;
      if(acm_flash_prog16(base + o, 0u) != ACM_FLASH_OK) {
        rc = ACM_STORE_EFLASH;
      }
    }
  }
  acm_kdf_wipe(r, sizeof(r));
  s->n_prog += n;
  s->n_scrub += (n != 0u) ? 1u : 0u;
  return rc;
}

/* First free slot after 'from' in ring order, inside 'from''s page */
static uint32_t
next_after(uint32_t from)
{
  uint32_t page = from / ACM_STORE_SPP, i;
  for(i = from + 1u; i < (page + 1u) * ACM_STORE_SPP; i++) {
    if(slot_free(i)) {
      return i;
    }
  }
  return ((page + 1u) % ACM_STORE_PAGES) * ACM_STORE_SPP;
}

/* Write (epoch, prk) into slot s->next, commit last, verify. */
static int
append(acm_store_t *s, uint32_t epoch, const uint8_t *prk)
{
  uint8_t r[ACM_STORE_REC], b[ACM_STORE_REC];
  uint32_t o, base = slot_off(s->next);
  int rc = ACM_STORE_OK;
  if(!slot_free(s->next)) {
    return ACM_STORE_EFLASH;
  }
  r[0] = (uint8_t)(ACM_STORE_HDR & 0xFFu);
  r[1] = (uint8_t)(ACM_STORE_HDR >> 8);
  put32(r + OFF_EPOCH, epoch);
  memcpy(r + OFF_PRK, prk, ACM_KDF_PRK_LEN);
  put32(r + OFF_CRC, acm_store_crc32(r, OFF_CRC));
  r[OFF_COMMIT] = (uint8_t)(ACM_STORE_COMMIT & 0xFFu);
  r[OFF_COMMIT + 1u] = (uint8_t)(ACM_STORE_COMMIT >> 8);
  for(o = 0; o < ACM_STORE_REC && rc == ACM_STORE_OK; o += 2u) {   /* commit is last */
    s->n_prog++;
    if(acm_flash_prog16(base + o, get16(r + o)) != ACM_FLASH_OK) {
      rc = ACM_STORE_EFLASH;
    }
  }
  if(rc == ACM_STORE_OK) {
    acm_flash_read(base, b, ACM_STORE_REC);
    if(memcmp(b, r, ACM_STORE_REC) != 0 || !rec_valid(b)) {
      rc = ACM_STORE_EFLASH;
    }
  }
  acm_kdf_wipe(r, sizeof(r));
  acm_kdf_wipe(b, sizeof(b));
  return rc;
}

/* Make s->next writable */
static int
prepare_next(acm_store_t *s, int allow_erase)
{
  uint32_t page = s->next / ACM_STORE_SPP;
  if(s->next % ACM_STORE_SPP != 0u || page == s->live / ACM_STORE_SPP || page_blank(page)) {
    return ACM_STORE_OK;
  }
  if(!allow_erase) {
    return ACM_STORE_EFULL;
  }
  return erase(s, page);
}

int
acm_store_open(acm_store_t *s, acm_kdf_t *k)
{
  uint8_t r[ACM_STORE_REC];
  uint32_t i, best = 0, best_epoch = 0, page;
  int found = 0, rc = ACM_STORE_OK;
  if(s == NULL || k == NULL) {
    return ACM_STORE_EPARAM;
  }
  memset(s, 0, sizeof(*s));
  for(i = 0; i < ACM_STORE_SLOTS; i++) {
    acm_flash_read(slot_off(i), r, ACM_STORE_REC);
    if(rec_valid(r) && (!found || get32(r + OFF_EPOCH) > best_epoch)) {
      found = 1;
      best = i;
      best_epoch = get32(r + OFF_EPOCH);
    }
  }
  if(!found) {
    acm_kdf_wipe(r, sizeof(r));
    return ACM_STORE_ENOREC;
  }
  acm_flash_read(slot_off(best), r, ACM_STORE_REC);
  k->epoch = best_epoch;
  memcpy(k->prk, r + OFF_PRK, ACM_KDF_PRK_LEN);
  acm_kdf_wipe(r, sizeof(r));
  s->live = best;
  s->reserved = best_epoch;
  page = best / ACM_STORE_SPP;
  /* zero every other written slot of the live page (older records, torn writes) */
  for(i = page * ACM_STORE_SPP; i < (page + 1u) * ACM_STORE_SPP; i++) {
    if(i != best && !slot_free(i) && scrub(s, i) != ACM_STORE_OK) {
      rc = ACM_STORE_EFLASH;
    }
  }
  /* erase every other non-blank page */
  for(i = 0; i < ACM_STORE_PAGES; i++) {
    if(i != page && !page_blank(i) && erase(s, i) != ACM_STORE_OK) {
      rc = ACM_STORE_EFLASH;
    }
  }
  s->next = next_after(best);
  return rc;
}

int
acm_store_provision(acm_store_t *s, const acm_kdf_t *k0)
{
  uint32_t i;
  int rc;
  if(s == NULL || k0 == NULL) {
    return ACM_STORE_EPARAM;
  }
  memset(s, 0, sizeof(*s));
  for(i = 0; i < ACM_STORE_PAGES; i++) {
    if(!page_blank(i) && erase(s, i) != ACM_STORE_OK) {
      return ACM_STORE_EFLASH;
    }
  }
  s->next = 0;
  rc = append(s, k0->epoch, k0->prk);
  if(rc != ACM_STORE_OK) {
    return rc;
  }
  s->live = 0;
  s->reserved = k0->epoch;
  s->next = next_after(0);
  return ACM_STORE_OK;
}

int
acm_store_ready(acm_store_t *s, const acm_kdf_t *k, uint32_t K, int allow_erase)
{
  acm_kdf_t c;
  uint32_t old;
  int rc;
  if(s == NULL || k == NULL || K < 1u || K > ACM_STORE_K_MAX) {
    return ACM_STORE_EPARAM;
  }
  if(k->epoch < s->reserved) {
    return ACM_STORE_OK;                     /* already covered by the live record */
  }
  if(k->epoch > UINT32_MAX - K) {
    return ACM_STORE_ERANGE;
  }
  rc = prepare_next(s, allow_erase);
  if(rc != ACM_STORE_OK) {
    return rc;
  }
  c = *k;
  if(acm_kdf_advance(&c, k->epoch + K, K) != ACM_KDF_OK) {
    acm_kdf_wipe(&c, sizeof(c));
    return ACM_STORE_EKDF;
  }
  rc = append(s, c.epoch, c.prk);
  acm_kdf_wipe(&c, sizeof(c));
  if(rc != ACM_STORE_OK) {
    (void)scrub(s, s->next);                 /* no PRK left in a failed slot */
    s->next = next_after(s->next);           /* slot possibly dirty: never reuse it */
    return rc;
  }
  old = s->live;
  s->live = s->next;
  s->reserved = k->epoch + K;
  s->next = next_after(s->live);
  return scrub(s, old) == ACM_STORE_OK ? ACM_STORE_OK : ACM_STORE_ESCRUB;
}

uint32_t
acm_store_free_slots(const acm_store_t *s)
{
  uint32_t i, n = 0, page;
  if(s == NULL) {
    return 0;
  }
  page = s->next / ACM_STORE_SPP;
  for(i = s->next; i < (page + 1u) * ACM_STORE_SPP; i++) {
    n += (uint32_t)slot_free(i);
  }
  return n;
}
