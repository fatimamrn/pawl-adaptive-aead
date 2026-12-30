/* Reads the run command from the serial line. */
#include <string.h>
#include "acm_run.h"

static const char *const POLICY[] = { "OURS", "FLOOR", "STMAX", "STBEST", "STLIGHT", "WSUM" };
static const char *const BUDGET[] = { "TIGHT", "MEDIUM", "LOOSE" };

#define N_POLICY (sizeof(POLICY) / sizeof(POLICY[0]))
#define N_BUDGET (sizeof(BUDGET) / sizeof(BUDGET[0]))

/* parameters, in the order of the enum of acm_run.h */
static const struct {
  const char *name;
  uint32_t lo, hi;
} KEY[ACM_RUN_NKEY] = {
  { "th", 0u, 2147483647u },
  { "tdw", 0u, 2147483647u },
  { "delta", 0u, 999u },
  { "dmax", 1u, 4294u },
  { "hc", 0u, 2147483647u },
  { "hq", 0u, 2147483647u },
  { "hth", 0u, 2147483647u },
  { "thb", 1u, 1073741823u },
  { "wth", 0u, 2147483647u },
  { "n1", 0u, 255u },
  { "n2", 0u, 255u },
  { "wc", 0u, 255u },
  { "qu0", 0u, 65535u },
  { "qu1", 0u, 65535u },
  { "qu2", 0u, 65535u },
  { "qd0", 0u, 65535u },
  { "qd1", 0u, 65535u },
  { "qd2", 0u, 65535u },
  { "alpha", 0u, 1000u },
  { "einit", 1u, 1000u },
  { "nrk0", 0u, 65536u },
  { "nrk1", 0u, 65536u },
  { "nrk2", 0u, 65536u },
  { "esc", 0u, 1u },
  { "floor", 0u, 1u },
  { "log", 0u, 1u },
  { "eovh", 0u, 1000000u },
};

/* the token at *p (up to a space or the end) equals one of names[0..n-1]: its index, else -1 */
static int
token(const char **p, const char *const *names, unsigned n)
{
  size_t len = strcspn(*p, " ");
  unsigned i;
  for(i = 0; i < n; i++) {
    if(strlen(names[i]) == len && strncmp(*p, names[i], len) == 0) {
      *p += len;
      return (int)i;
    }
  }
  return -1;
}

/* decimal number at *p, no sign, no leading zero (0 alone allowed when zero_ok), <= max */
static int
number(const char **p, uint32_t max, int zero_ok, uint32_t *v)
{
  uint64_t x = 0;
  if(**p < '0' || **p > '9' || (**p == '0' && !zero_ok)) {
    return -1;
  }
  if(**p == '0') {
    (*p)++;
  } else {
    while(**p >= '0' && **p <= '9') {
      x = x * 10u + (uint64_t)(**p - '0');
      if(x > max) {
        return -1;
      }
      (*p)++;
    }
  }
  if(**p >= '0' && **p <= '9') {              /* 0 followed by a digit */
    return -1;
  }
  *v = (uint32_t)x;
  return 0;
}

int
acm_run_parse(const char *line, acm_run_t *out)
{
  const char *p = line;
  acm_run_t r;
  int pol, bud;
  if(line == NULL || out == NULL || strncmp(p, "RUN ", 4) != 0) {
    return ACM_RUN_EINVAL;
  }
  memset(&r, 0, sizeof(r));
  p += 4;
  if(number(&p, UINT32_MAX, 0, &r.run_id) != 0 || *p++ != ' ') {
    return ACM_RUN_EINVAL;
  }
  pol = token(&p, POLICY, N_POLICY);
  if(pol < 0 || *p++ != ' ') {
    return ACM_RUN_EINVAL;
  }
  bud = token(&p, BUDGET, N_BUDGET);
  if(bud < 0) {
    return ACM_RUN_EINVAL;
  }
  while(*p == ' ') {                           /* parameters */
    size_t len;
    unsigned k;
    p++;
    len = strcspn(p, "=");
    for(k = 0; k < ACM_RUN_NKEY; k++) {
      if(strlen(KEY[k].name) == len && strncmp(p, KEY[k].name, len) == 0) {
        break;
      }
    }
    if(k == ACM_RUN_NKEY || p[len] != '=' || (r.set & (1ul << k)) != 0u) {
      return ACM_RUN_EINVAL;                   /* unknown key, no '=' or key given twice */
    }
    p += len + 1u;
    if(number(&p, KEY[k].hi, 1, &r.val[k]) != 0 || r.val[k] < KEY[k].lo
       || (*p != ' ' && *p != '\0')) {
      return ACM_RUN_EINVAL;
    }
    r.set |= 1ul << k;
  }
  if(*p != '\0') {
    return ACM_RUN_EINVAL;
  }
  r.policy = (uint8_t)pol;
  r.budget = (uint8_t)bud;
  *out = r;
  return ACM_RUN_OK;
}

const char *
acm_run_policy_name(uint8_t policy)
{
  return policy < N_POLICY ? POLICY[policy] : "?";
}

const char *
acm_run_budget_name(uint8_t budget)
{
  return budget < N_BUDGET ? BUDGET[budget] : "?";
}

const char *
acm_run_key_name(unsigned key)
{
  return key < ACM_RUN_NKEY ? KEY[key].name : "?";
}

uint32_t
acm_run_value(const acm_run_t *r, unsigned key, uint32_t dflt)
{
  return key < ACM_RUN_NKEY && (r->set & (1ul << key)) != 0u ? r->val[key] : dflt;
}

void
acm_run_apply(const acm_run_t *r, acm_node_cfg_t *c)
{
  unsigned j;
  c->policy = r->policy;
  c->dec.t_h_ms = acm_run_value(r, ACM_RUN_TH, c->dec.t_h_ms);
  c->dec.t_dw_ms = acm_run_value(r, ACM_RUN_TDW, c->dec.t_dw_ms);
  c->dec.delta_permille = (uint16_t)acm_run_value(r, ACM_RUN_DELTA, c->dec.delta_permille);
  if((r->set & (1ul << ACM_RUN_DMAX)) != 0u) {
    c->dec.dmax_us = r->val[ACM_RUN_DMAX] * 1000u;
  }
  c->ctx.h_c_ms = acm_run_value(r, ACM_RUN_HC, c->ctx.h_c_ms);
  c->ctx.h_q_ms = acm_run_value(r, ACM_RUN_HQ, c->ctx.h_q_ms);
  c->ctx.h_theta_ms = acm_run_value(r, ACM_RUN_HTH, c->ctx.h_theta_ms);
  c->ctx.t_hb_ms = acm_run_value(r, ACM_RUN_THB, c->ctx.t_hb_ms);
  c->ctx.w_theta_ms = acm_run_value(r, ACM_RUN_WTH, c->ctx.w_theta_ms);
  c->ctx.n_loc1 = (uint8_t)acm_run_value(r, ACM_RUN_N1, c->ctx.n_loc1);
  c->ctx.n_loc2 = (uint8_t)acm_run_value(r, ACM_RUN_N2, c->ctx.n_loc2);
  c->ctx.medwin_size = (uint8_t)acm_run_value(r, ACM_RUN_WC, c->ctx.medwin_size);
  for(j = 0; j < 3u; j++) {
    c->ctx.q_up[j] = (uint16_t)acm_run_value(r, ACM_RUN_QU0 + j, c->ctx.q_up[j]);
    c->qrep[j] = c->ctx.q_up[j];               /* q_rep = up threshold */
    c->ctx.q_down[j] = (uint16_t)acm_run_value(r, ACM_RUN_QD0 + j, c->ctx.q_down[j]);
    c->n_rk[j] = acm_run_value(r, ACM_RUN_NRK0 + j, c->n_rk[j]);
  }
  c->ws_alpha_permille = (uint16_t)acm_run_value(r, ACM_RUN_ALPHA, c->ws_alpha_permille);
  c->esc_ratchet = (uint8_t)acm_run_value(r, ACM_RUN_ESC, c->esc_ratchet);
  c->floor_off = (uint8_t)(acm_run_value(r, ACM_RUN_FLOOR, 1u) == 0u);
  c->eovh_dpj = (int64_t)acm_run_value(r, ACM_RUN_EOVH, (uint32_t)(c->eovh_dpj / 10000)) * 10000;
}
