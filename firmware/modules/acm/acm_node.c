/* Core of the patient node, without radio and clock. */
#include <string.h>
#include "acm_node.h"
#include "acm_policy.h"
#include "acm_profiles.h"

#define HDR_FCS 41u                 /* measured MAC + 6LoWPAN + UDP headers incl. FCS */
#define H_APP   6u                  /* meta + ASN */
#define S_K     2u                  /* bytes per WAVE sample written by emit() */
#define E128_NJ 1280000             /* 1 nJ in the unit of e_acc128: 128 x 10 000 x 0.1 pJ */

static uint8_t
rank_of(uint8_t p)
{
  return (p >= 1u && p <= 5u) ? acm_profiles[p - 1u].rank : 0u;
}

static int
l_ok(uint8_t p, uint32_t nsamp, uint8_t s_k)
{
  return HDR_FCS + acm_profiles[p - 1u].overhead + H_APP + nsamp * s_k <= 127u;
}

/* virtual battery (eq. 2): the energy is summed exactly, whole nJ go to the battery */
static void
debit128(acm_node_t *n, int64_t e128)
{
  int64_t nj;
  if(e128 <= 0) {
    return;
  }
  n->e_acc128 += e128;
  nj = n->e_acc128 / E128_NJ;
  n->e_acc128 -= nj * E128_NJ;
  acm_vbatt_debit(&n->ctx.batt, (uint32_t)nj);
}

static void
debit_nj(acm_node_t *n, uint32_t nj)
{
  debit128(n, (int64_t)nj * E128_NJ);
}

/* number of transmissions per frame used in eq */
static int64_t
q_energy(const acm_node_t *n)
{
  uint16_t e = n->ctx.etx128;
  if(e == ACM_Q_REP_INFEASIBLE || e > ACM_DEC_Q_ENERGY_INF) {
    return ACM_DEC_Q_ENERGY_INF;
  }
  return e < 128u ? 128 : (int64_t)e;
}

/* CPU energy x 128 of operation op on len plaintext bytes with profile p (deployed table) */
static int64_t
cpu128(uint8_t p, int op, size_t len)
{
  const acm_profile_t *pr = &acm_profiles[p - 1u];
  if(len > ACM_PROF_NMAX) {
    return 0;
  }
  return 128 * (int64_t)pr->cycles[op][len] * pr->e_dpj_per_cycle[op];
}

/* commit the current epoch to flash before it is used; fail closed */
static int
store_ready(acm_node_t *n)
{
  uint32_t before = n->store.reserved, erases = n->store.n_erase;
  int rc = acm_store_ready(&n->store, &n->ks, n->cfg.store_k, 1);
  while(erases != n->store.n_erase) {                   /* page erases, E_er each */
    erases++;
    n->st.erases++;
    debit_nj(n, n->cfg.e_er_nj);
  }
  if(rc != ACM_STORE_OK && rc != ACM_STORE_ESCRUB) {   /* ESCRUB: new record live and verified */
    n->halted = 1;
    return -1;
  }
  if(n->store.reserved != before) {
    n->st.store_writes++;
    debit_nj(n, n->cfg.e_st_nj);
  }
  return 0;
}

static uint8_t
rk_row(uint8_t c, uint8_t th)
{
  if(th >= 2u) {
    return 2u;
  }
  return (c >= 1u || th == 1u) ? 1u : 0u;
}

static int
ratchet(acm_node_t *n)
{
  if(acm_kdf_ratchet(&n->ks) != ACM_KDF_OK || store_ready(n) != 0) {
    n->halted = 1;
    return -1;
  }
  acm_frame_rx_wipe(&n->rx);
  (void)acm_frame_rx_init(&n->rx, &n->ks, n->cfg.id_s, ACM_KDF_DOWN, ACM_FRAME_W_EPS_DOWN);
  n->st.epochs++;
  debit_nj(n, n->cfg.e_r_nj);
  return 0;
}

static void
emit(acm_node_t *n, uint8_t kind, uint8_t p, uint8_t c, uint8_t th, uint32_t now_ms,
     uint8_t asn_ms1b, uint32_t asn_ls4b, uint32_t nsamp, uint32_t s0, uint8_t b, uint8_t sw,
     uint8_t sweep, acm_node_send_t send, void *arg)
{
  uint8_t pt[ACM_NODE_FRAME_MAX], fr[ACM_NODE_FRAME_MAX];
  size_t len = 0, flen = 0;
  uint32_t i;
  int rc;
  acm_node_tx_t info;

  {   /* periodic ratchet: frames already sealed in the epoch reached N_rk of this frame's row */
    uint32_t used = (n->tx.keyed && n->tx.epoch == n->ks.epoch) ? n->tx.seq : 0u;
    if(used >= n->cfg.n_rk[rk_row(c, th)]) {
      n->st.rk_per++;
      if(ratchet(n) != 0) {
        return;
      }
    }
  }
  pt[len++] = ACM_FRAME_META(kind, c, th);
  pt[len++] = asn_ms1b;
  pt[len++] = (uint8_t)(asn_ls4b >> 24);
  pt[len++] = (uint8_t)(asn_ls4b >> 16);
  pt[len++] = (uint8_t)(asn_ls4b >> 8);
  pt[len++] = (uint8_t)asn_ls4b;
  if(kind == ACM_NODE_KIND_WAVE) {
    for(i = 0; i < nsamp && len + 2u <= sizeof(pt); i++) {   /* record, or synthetic: index */
      uint32_t v = n->cfg.wave_fn != NULL ? (uint16_t)n->cfg.wave_fn(n->cfg.src_arg, s0 + i)
                                          : s0 + i;
      pt[len++] = (uint8_t)(v >> 8);
      pt[len++] = (uint8_t)v;
    }
  } else if(kind == ACM_NODE_KIND_VITAL) {                    /* RR SpO2 HR */
    uint16_t v[3] = { 16u, 98u, 72u };                        /* E0 constants */
    if(n->cfg.vital_fn != NULL) {
      n->cfg.vital_fn(n->cfg.src_arg, n->next_vital, v);
    }
    for(i = 0; i < 3u; i++) {
      pt[len++] = (uint8_t)(v[i] >> 8);
      pt[len++] = (uint8_t)v[i];
    }
  } else {
    pt[len++] = 2u;                                           /* ALARM: c reached 2 */
    pt[len++] = 0u;
  }
  rc = acm_frame_seal(&n->tx, &n->ks, p, pt, len, fr, sizeof(fr), &flen);
  if(rc == ACM_FRAME_ESEQ) {                                  /* sequence space exhausted */
    n->st.eseq++;
    if(ratchet(n) != 0) {
      return;
    }
    rc = acm_frame_seal(&n->tx, &n->ks, p, pt, len, fr, sizeof(fr), &flen);
  }
  if(rc != ACM_FRAME_OK) {
    n->st.seal_err++;
    return;
  }
  n->st.frames++;
  debit128(n, cpu128(p, ACM_PROF_OP_E, len) + 128 * n->cfg.eovh_dpj
                  + q_energy(n) * (n->cfg.dec.e0_dpj + n->cfg.dec.eb_dpj * (int64_t)(HDR_FCS + flen + 6u)));
  info.kind = kind;
  info.p = p;
  info.b = b;
  info.n = (uint8_t)nsamp;
  info.c = c;
  info.th = th;
  info.sweep = sweep;
  info.sw = sw;
  info.epoch = n->tx.epoch;
  info.seq = (uint16_t)(n->tx.seq - 1u);
  info.len = (uint8_t)flen;
  info.t_ms = now_ms;
  info.s0 = s0;
  if(send != NULL) {
    send(arg, fr, flen, &info);
  }
}

/* hypotheses of the proofs that nothing else checks; 1 when they all hold */
static int
hyp_ok(const acm_node_cfg_t *cfg)
{
  uint8_t j;
  if(cfg->ctx.h_c_ms == 0u || cfg->ctx.h_q_ms == 0u || cfg->ctx.h_theta_ms == 0u) {
    return 0;
  }
  for(j = 0; j < ACM_Q_LEVELS - 1; j++) {     /* the decision uses the run-time q_rep */
    if(cfg->qrep[j] != cfg->ctx.q_up[j]) {
      return 0;
    }
  }
  if(cfg->n_rk[2] < 1u || cfg->n_rk[2] > cfg->n_rk[1] || cfg->n_rk[1] > cfg->n_rk[0]
     || cfg->n_rk[0] > 65536u) {                 /* ratchet lemma of Proposition 3 */
    return 0;
  }
  return cfg->dec.t_dw_ms > 0u && cfg->dec.h_hdr_fcs == HDR_FCS && cfg->dec.h_app == H_APP
         && cfg->dec.s_k == S_K;
}

int
acm_node_provision(acm_node_t *n, const acm_node_cfg_t *cfg)
{
  memset(n, 0, sizeof(*n));
  if(acm_kdf_init(&n->ks, cfg->ms, cfg->ms_len, cfg->salt, cfg->salt_len) != ACM_KDF_OK) {
    return ACM_NODE_EINIT;
  }
  return acm_store_provision(&n->store, &n->ks) == ACM_STORE_OK ? ACM_NODE_OK : ACM_NODE_ESTORE;
}

int
acm_node_boot(acm_node_t *n, const acm_node_cfg_t *cfg, uint32_t now_ms)
{
  int64_t need1 = INT64_MAX, need2 = INT64_MAX;
  uint8_t i;
  int rc;

  memset(n, 0, sizeof(*n));
  n->cfg = *cfg;
  if(!hyp_ok(cfg)) {                                         /* before any flash write */
    n->halted = 1;
    return ACM_NODE_EHYP;
  }
  rc = acm_store_open(&n->store, &n->ks);
  if(rc == ACM_STORE_ENOREC) {
    n->halted = 1;
    return ACM_NODE_ENOPROV;
  }
  if(rc != ACM_STORE_OK || store_ready(n) != 0) {          /* epoch R committed before use */
    n->halted = 1;
    return ACM_NODE_ESTORE;
  }
  if(acm_ctx_init(&n->ctx, &cfg->ctx, 3000000000000LL, 0, cfg->dec.p_base_nw, 0x7FFFFFFFu,
                  now_ms)
         != 0
     || acm_decide_init(&n->dec, &cfg->dec, cfg->qrep) != 0
     || (cfg->eovh_dpj != 0 && acm_decide_set_eovh(&n->dec, cfg->eovh_dpj) != 0)) {
    n->halted = 1;
    return ACM_NODE_EINIT;
  }
  for(i = 0; i < n->dec.ncfg; i++) {                         /* budget levels at q level 0 */
    const acm_dec_item_t *it = &n->dec.item[i];
    int64_t lo = (int64_t)cfg->dec.p_base_nw, hi = lo + 200000000;
    if(!it->l_ok || !it->cap_ok || !acm_decide_afford(&n->dec, i, cfg->qrep[0], 1, hi)) {
      continue;
    }
    while(lo < hi) {
      int64_t mid = lo + (hi - lo) / 2;
      if(acm_decide_afford(&n->dec, i, cfg->qrep[0], 1, mid)) {
        hi = mid;
      } else {
        lo = mid + 1;
      }
    }
    if(it->rank == 1u && lo < need1) {
      need1 = lo;
    }
    if(it->rank >= 2u && lo < need2) {
      need2 = lo;
    }
  }
  if(cfg->policy >= ACM_POL_N || acm_wsum_init(&n->ws, cfg->ws_alpha_permille) != 0) {
    n->halted = 1;
    return ACM_NODE_EINIT;
  }
  n->static_idx = acm_baseline_static(&n->dec, (acm_pol_t)cfg->policy, cfg->qrep);
  if((cfg->policy == ACM_POL_STATIC_MAX || cfg->policy == ACM_POL_STATIC_BEST
      || cfg->policy == ACM_POL_STATIC_LIGHT)
     && n->static_idx == ACM_DEC_NONE) {
    n->halted = 1;
    return ACM_NODE_EINIT;
  }
  n->budget_ok = 1;
  n->budget_nw = (int64_t)cfg->dec.p_base_nw + 200000000;
  if(cfg->tight_budget) {
    if(need1 == INT64_MAX || need2 == INT64_MAX || need2 <= need1) {
      n->halted = 1;
      return ACM_NODE_EINIT;
    }
    n->budget_nw = need1 + (need2 - need1) / 2;
  }
  acm_frame_tx_init(&n->tx, cfg->id_s, ACM_KDF_UP);
  (void)acm_frame_rx_init(&n->rx, &n->ks, cfg->id_s, ACM_KDF_DOWN, ACM_FRAME_W_EPS_DOWN);
  n->t0_ms = now_ms;
  n->boot_epoch = n->ks.epoch;
  n->prev_c = n->ctx.c.level;
  n->prev_th = n->ctx.theta.level;
  n->d_net_ms = 0xFFFFu;
  return ACM_NODE_OK;
}

uint32_t
acm_node_due_ms(const acm_node_t *n)
{
  uint32_t need = n->b_cur > n->count ? n->b_cur - n->count : 0u;
  uint64_t s_due = (uint64_t)n->s + need;
  uint64_t f = n->cfg.dec.f_hz;
  return n->t0_ms + (uint32_t)((s_due * 1000u + f - 1u) / f);
}

/* decision of the WAVE class under the configured policy */
static acm_decision_t
pol_step(acm_node_t *n, uint8_t rmin, uint32_t now_ms)
{
  uint16_t q = acm_ctx_q_rep(&n->ctx);
  acm_decision_t r;
  switch(n->cfg.policy) {
  case ACM_POL_FLOOR_ONLY:
    return acm_decide_step(&n->dec, rmin, q, 0, 0, now_ms);
  case ACM_POL_WSUM:
    return acm_wsum_step(&n->ws, &n->dec, q, n->budget_ok, n->budget_nw, now_ms);
  case ACM_POL_STATIC_MAX:
  case ACM_POL_STATIC_BEST:
  case ACM_POL_STATIC_LIGHT:
    r.idx = n->static_idx;
    r.star = n->static_idx;
    r.sw = n->pol_started ? ACM_SW_NONE : ACM_SW_INITIAL;
    r.f_empty = 0;
    r.b_empty = 0;
    r.error = 0;
    n->pol_started = 1;
    return r;
  default:
    return acm_decide_step(&n->dec, rmin, q, n->budget_ok, n->budget_nw, now_ms);
  }
}

/* context update before every frame; ALARM and theta-2 ratchet on the rising edges */
static void
refresh(acm_node_t *n, uint32_t now_ms, uint8_t ms1b, uint32_t ls4b, acm_node_send_t send,
        void *arg)
{
  uint8_t c, th;
  (void)acm_ctx_update(&n->ctx, now_ms);
  c = n->ctx.c.level;
  th = n->ctx.theta.level;
  if((th == 2u && n->prev_th < 2u)
     || (n->cfg.esc_ratchet && (c > n->prev_c || th > n->prev_th))) {   /* 5.6: escalation */
    n->st.rk_esc++;
    (void)ratchet(n);
  }
  if(c == 2u && n->prev_c < 2u && !n->halted) {              /* ALARM, fixed P5 */
    n->st.alarm++;
    if(rank_of(ACM_POLICY_FIXED_PROFILE) < acm_policy_rmin(ACM_CLASS_ALARM, c, th)) {
      n->st.viol++;
    }
    emit(n, ACM_NODE_KIND_ALARM, ACM_POLICY_FIXED_PROFILE, c, th, now_ms, ms1b, ls4b, 0u, 0u,
         0u, 0u, 0u, send, arg);
  }
  n->prev_c = c;
  n->prev_th = th;
}

void
acm_node_tick(acm_node_t *n, uint32_t now_ms, uint8_t asn_ms1b, uint32_t asn_ls4b,
              uint16_t etx128, acm_node_send_t send, void *arg)
{
  acm_ctx_set_etx(&n->ctx, etx128);
  while(!n->halted) {
    uint32_t due = acm_node_due_ms(n);
    uint32_t vdue = n->t0_ms + 1000u * n->next_vital;
    int wave_due = (int32_t)(now_ms - due) >= 0;
    int vital_due = (int32_t)(now_ms - vdue) >= 0;
    if(vital_due && (!wave_due || (int32_t)(due - vdue) >= 0)) {
      refresh(n, now_ms, asn_ms1b, asn_ls4b, send, arg);
      if(n->halted) {
        break;
      }
      n->st.vital++;
      if(rank_of(ACM_POLICY_FIXED_PROFILE)
         < acm_policy_rmin(ACM_CLASS_VITAL, n->ctx.c.level, n->ctx.theta.level)) {
        n->st.viol++;
      }
      emit(n, ACM_NODE_KIND_VITAL, ACM_POLICY_FIXED_PROFILE, n->ctx.c.level,
           n->ctx.theta.level, now_ms, asn_ms1b, asn_ls4b, 0u, 0u, 0u, 0u, 0u, send, arg);
      n->next_vital++;
    } else if(wave_due) {
      acm_decision_t r;
      const acm_dec_item_t *it;
      uint8_t rmin, c, th, p, sweep = 0;
      uint32_t need = n->b_cur > n->count ? n->b_cur - n->count : 0u, nsend;
      n->s += need;                                          /* samples collected up to now */
      n->count += need;
      refresh(n, now_ms, asn_ms1b, asn_ls4b, send, arg);
      if(n->halted) {
        break;
      }
      c = n->ctx.c.level;
      th = n->ctx.theta.level;
      rmin = acm_policy_rmin(ACM_CLASS_WAVE, c, th);
      if(n->mission) {                                       /* eq. 3 after the mission start */
        int64_t bud;
        n->budget_ok = acm_vbatt_budget_nw(&n->ctx.batt, now_ms, &bud) == ACM_BUDGET_OK;
        n->budget_nw = bud;
      }
      r = pol_step(n, n->cfg.floor_off ? 1u : rmin, now_ms);   /* floor_off: ablation (E8) */
      if(r.idx == ACM_DEC_NONE) {                            /* no configuration: fail closed */
        n->halted = 1;
        break;
      }
      it = &n->dec.item[r.idx];
      p = it->p;
      nsend = n->count < it->b ? n->count : it->b;
      if(r.sw == ACM_SW_FORCED) {
        n->st.sw_forced++;
      } else if(r.sw == ACM_SW_VOLUNTARY) {
        n->st.sw_vol++;
      } else if(r.sw == ACM_SW_FAILSAFE) {
        n->st.sw_fs++;
      }
      if(nsend > 0u) {
        if(n->cfg.sweep_frames != 0u && (int32_t)(now_ms - n->cfg.sweep_t0_ms) >= 0
           && (int32_t)(now_ms - n->cfg.sweep_t1_ms) < 0) {
          uint32_t sf = n->cfg.sweep_frames, nmax = nsend, g;
          uint8_t ps = 0;
          for(g = 0; g < 5u; g++) {                          /* skip profiles below the floor */
            ps = (uint8_t)(1u + (n->sweep_i / sf) % 5u);
            if(rank_of(ps) >= rmin) {
              break;
            }
            n->sweep_i = (n->sweep_i / sf + 1u) * sf;
          }
          while(nmax > 0u && !l_ok(ps, nmax, n->cfg.dec.s_k)) {   /* fewer samples, L <= 127 */
            nmax--;
          }
          if(rank_of(ps) >= rmin && nmax > 0u) {
            p = ps;
            nsend = nmax;
            sweep = 1;
            n->sweep_i++;
            n->st.sweep++;
          }
        }
        if(n->cur_p != 0u && p != n->cur_p) {                /* new profile -> new epoch (7.4) */
          if(ratchet(n) != 0) {
            break;
          }
        }
        if(rank_of(p) < rmin || !l_ok(p, nsend, n->cfg.dec.s_k)) {
          n->st.viol++;
        }
        n->st.wave++;
        emit(n, ACM_NODE_KIND_WAVE, p, c, th, now_ms, asn_ms1b, asn_ls4b, nsend,
             n->s - n->count, it->b, (uint8_t)r.sw, sweep, send, arg);
        n->cur_p = p;
        n->count -= nsend;
      }
      n->b_cur = it->b;
    } else {
      break;
    }
  }
}

int
acm_node_downlink(acm_node_t *n, uint32_t now_ms, const uint8_t *frame, size_t len)
{
  uint8_t pt[32], p = 0;
  size_t pl = 0;
  uint32_t e;
  uint16_t sq;
  int rc;
  if(n->halted) {
    return ACM_FRAME_EPARAM;
  }
  rc = acm_frame_open(&n->rx, frame, len, pt, sizeof(pt), &pl, &p, &e, &sq, NULL, NULL);
  n->st.rx_frames++;
  {   /* E_rx of the L-byte frame, + decryption or rejected-tag cycles when it reached the AEAD */
    int64_t e128 = 128 * (n->cfg.e0_rx_dpj + n->cfg.eb_rx_dpj * (int64_t)(HDR_FCS + len + 6u));
    if(rc == ACM_FRAME_OK) {
      e128 += cpu128(p, ACM_PROF_OP_D, pl);
    } else if(rc == ACM_FRAME_EAUTH) {                       /* format checked: p and tag valid */
      uint8_t ph = (uint8_t)(frame[0] & 0x1Fu);
      e128 += cpu128(ph, ACM_PROF_OP_R, len - acm_profiles[ph - 1u].overhead);
    }
    debit128(n, e128);
  }
  if(rc == ACM_FRAME_OK) {
    if(p != ACM_POLICY_FIXED_PROFILE || pl != 4u || (pt[0] != 1u && pt[0] != 2u) || pt[1] > 2u) {
      n->st.rx_fail++;
      acm_ctx_on_local_failure(&n->ctx, now_ms);
      return ACM_FRAME_ECHECK;
    }
    if(pt[0] == 2u) {
      if(n->alert_seen && (uint32_t)(now_ms - n->t_alert_ms) < n->cfg.alert_min_ms) {
        n->st.rx_alert_drop++;
        return rc;
      }
      n->alert_seen = 1;
      n->t_alert_ms = now_ms;
      n->st.rx_alert++;
    } else {
      n->st.rx_hb++;
    }
    n->st.rx_ok++;
    n->d_net_ms = (uint16_t)((pt[2] << 8) | pt[3]);
    acm_ctx_on_gw_msg(&n->ctx, now_ms, pt[1], pt[0] == 1u);
  } else if(rc == ACM_FRAME_EEPOCH) {
    n->st.rx_stale++;
  } else {
    n->st.rx_fail++;
    acm_ctx_on_local_failure(&n->ctx, now_ms);
  }
  return rc;
}

void
acm_node_set_budget(acm_node_t *n, int64_t p_budget_nw)
{
  if(!n->mission) {
    n->budget_ok = 1;
    n->budget_nw = p_budget_nw;
  }
}

int
acm_node_mission_start(acm_node_t *n, uint32_t now_ms, int64_t e_init_nj, uint32_t t_mis_ms)
{
  if(n->halted
     || acm_vbatt_init(&n->ctx.batt, e_init_nj, 0, n->cfg.dec.p_base_nw, t_mis_ms, now_ms) != 0) {
    return -1;
  }
  n->mission = 1;
  n->e_acc128 = 0;
  return 0;
}
