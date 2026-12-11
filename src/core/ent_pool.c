/*
 * Entropy pool: OS seed, physical mixing, derivation with a forward ratchet.
 *
 *   seed:   pool_key = HKDF-Extract(salt = pool_key, ikm = "OS" || os_bytes)
 *   mix:    mix_acc  = SHA256("PHYS" || mix_acc || len_le32 || sample)
 *           pool_key = HKDF-Extract(salt = pool_key, ikm = "MIX" || mix_acc)
 *   derive: prk = HKDF-Extract(salt = pool_key, ikm = mix_acc || fresh_os)
 *           okm = HKDF-Expand(prk, "acuens-entropy-v1|" || domain || counter_le64, 76)
 *           key = okm[0..32), nonce = okm[32..44), pool_key = okm[44..76)
 *
 * SPDX-License-Identifier: MIT
 */
#include "ent.h"

static const char INFO_PREFIX[] = "acuens-entropy-v1|";

void ent_init(ent_ctx *c)
{
    ent_memzero(c, sizeof *c);
}

int ent_seed_os(ent_ctx *c, const uint8_t *buf, size_t len)
{
    ent_hmac_ctx h;
    if (buf == NULL || len < 32) return ENT_ERR_SEED;
    ent_hmac_init(&h, c->pool_key, 32);
    ent_hmac_update(&h, "OS", 2);
    ent_hmac_update(&h, buf, len);
    ent_hmac_final(&h, c->pool_key);
    c->os_seeded = 1;
    return ENT_OK;
}

uint32_t ent_feed_physical(ent_ctx *c, const uint8_t *data, size_t len, uint32_t est_bits_hint)
{
    ent_sha256_ctx s;
    ent_hmac_ctx h;
    uint8_t l[4];
    uint32_t credit = est_bits_hint < ENT_PHYS_MAX_CREDIT ? est_bits_hint : ENT_PHYS_MAX_CREDIT;
    l[0] = (uint8_t)len, l[1] = (uint8_t)(len >> 8), l[2] = (uint8_t)(len >> 16), l[3] = (uint8_t)(len >> 24);
    ent_sha256_init(&s);
    ent_sha256_update(&s, "PHYS", 4);
    ent_sha256_update(&s, c->mix_acc, 32);
    ent_sha256_update(&s, l, 4);
    if (len) ent_sha256_update(&s, data, len);
    ent_sha256_final(&s, c->mix_acc);

    ent_hmac_init(&h, c->pool_key, 32);
    ent_hmac_update(&h, "MIX", 3);
    ent_hmac_update(&h, c->mix_acc, 32);
    ent_hmac_final(&h, c->pool_key);

    if (len == 0) credit = 0;
    c->phys_events++;
    c->phys_est_bits += credit;
    if (c->phys_est_bits > ENT_PHYS_CAP_BITS) c->phys_est_bits = ENT_PHYS_CAP_BITS;
    return credit;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24);
}

uint32_t ent_feed_pointer(ent_ctx *c, int32_t x, int32_t y, uint32_t dt_us, uint32_t kind)
{
    uint8_t rec[16];
    uint32_t hint = 0, credit;
    /* Credit only real movement: a time step and a position change. One axis
       moving is worth 1 bit, both axes 2 bits (the cap). Everything is mixed. */
    if (c->has_last && dt_us != 0) {
        hint = (uint32_t)(x != c->last_x) + (uint32_t)(y != c->last_y);
    }
    put32(rec, (uint32_t)x);
    put32(rec + 4, (uint32_t)y);
    put32(rec + 8, dt_us);
    put32(rec + 12, kind);
    credit = ent_feed_physical(c, rec, sizeof rec, hint);
    c->last_x = x, c->last_y = y, c->has_last = 1;
    ent_memzero(rec, sizeof rec);
    return credit;
}

int ent_derive_stream(ent_ctx *c, const uint8_t *fresh_os, size_t fresh_len, const char *domain,
                      uint8_t key32[32], uint8_t nonce12[12])
{
    uint8_t prk[32], okm[76], info[64];
    size_t n = 0, d = 0;
    ent_hmac_ctx h;
    int i;
    if (!c->os_seeded) return ENT_ERR_UNSEEDED;

    ent_hmac_init(&h, c->pool_key, 32);
    ent_hmac_update(&h, c->mix_acc, 32);
    if (fresh_os != NULL && fresh_len) ent_hmac_update(&h, fresh_os, fresh_len);
    ent_hmac_final(&h, prk);

    ent_memcpy(info, INFO_PREFIX, sizeof INFO_PREFIX - 1);
    n = sizeof INFO_PREFIX - 1;
    while (domain[d] && n < sizeof info - 8) info[n++] = (uint8_t)domain[d++];
    for (i = 0; i < 8; i++) info[n++] = (uint8_t)(c->gen_counter >> (8 * i));
    ent_hkdf_expand(prk, info, n, okm, sizeof okm);

    ent_memcpy(key32, okm, 32);
    ent_memcpy(nonce12, okm + 32, 12);
    ent_memcpy(c->pool_key, okm + 44, 32); /* ratchet: the old pool key is gone */
    c->gen_counter++;
    ent_memzero(prk, sizeof prk);
    ent_memzero(okm, sizeof okm);
    ent_memzero(info, sizeof info);
    return ENT_OK;
}

void ent_pool_fingerprint(const ent_ctx *c, char out_hex16[17])
{
    ent_sha256_ctx s;
    uint8_t d[32];
    ent_sha256_init(&s);
    ent_sha256_update(&s, "FP", 2);
    ent_sha256_update(&s, c->pool_key, 32);
    ent_sha256_update(&s, c->mix_acc, 32);
    ent_sha256_final(&s, d);
    ent_hex_encode(d, 8, 0, out_hex16);
    out_hex16[16] = 0;
    ent_memzero(d, sizeof d);
}

void ent_wipe(ent_ctx *c)
{
    ent_memzero(c, sizeof *c);
}

int ent_sample_stats(ent_ctx *c, ent_stats *out)
{
    uint8_t key[32], nonce[12], blk[64];
    uint32_t hist[256], ones = 0, b, i;
    double h = 0;
    int rc = ent_derive_stream(c, NULL, 0, "stats", key, nonce);
    if (rc != ENT_OK) return rc;
    ent_memset(hist, 0, sizeof hist);
    for (b = 0; b < 64; b++) { /* 64 blocks x 64 bytes = 4096 bytes */
        ent_chacha20_block(key, b, nonce, blk);
        for (i = 0; i < 64; i++) {
            uint32_t v = blk[i];
            hist[v]++;
            v = v - ((v >> 1) & 0x55);
            v = (v & 0x33) + ((v >> 2) & 0x33);
            ones += (v + (v >> 4)) & 0x0f;
        }
    }
    for (i = 0; i < 256; i++) {
        if (hist[i]) {
            double p = hist[i] / 4096.0;
            h -= p * ent_log2(p);
        }
    }
    out->bytes = 4096;
    out->ones_permille = (ones * 1000 + 16384) / 32768;
    out->shannon_milli = (uint32_t)(h * 1000 + 0.5);
    ent_memzero(key, sizeof key);
    ent_memzero(nonce, sizeof nonce);
    ent_memzero(blk, sizeof blk);
    ent_memzero(hist, sizeof hist);
    return ENT_OK;
}
