/*
 * Primitives: memory helpers, SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104),
 * HKDF-SHA256 (RFC 5869), ChaCha20 (RFC 8439), rejection sampling, log2.
 * SPDX-License-Identifier: MIT
 */
#include "ent.h"

void ent_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

void ent_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
}

void ent_memzero(void *dst, size_t n)
{
    volatile uint8_t *d = (volatile uint8_t *)dst;
    while (n--) *d++ = 0;
}

/* ---- SHA-256 ---- */

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, hh, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (i = 0; i < 64; i++) {
        t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += hh;
    ent_memzero(w, sizeof w);
}

void ent_sha256_init(ent_sha256_ctx *s)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    ent_memcpy(s->h, iv, sizeof iv);
    s->bytes = 0;
    s->used = 0;
}

void ent_sha256_update(ent_sha256_ctx *s, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    s->bytes += len;
    while (len) {
        size_t take = 64 - s->used;
        if (take > len) take = len;
        ent_memcpy(s->buf + s->used, p, take);
        s->used += (uint32_t)take;
        p += take;
        len -= take;
        if (s->used == 64) {
            sha256_block(s->h, s->buf);
            s->used = 0;
        }
    }
}

void ent_sha256_final(ent_sha256_ctx *s, uint8_t out[32])
{
    uint64_t bits = s->bytes * 8;
    uint8_t pad = 0x80;
    int i;
    ent_sha256_update(s, &pad, 1);
    pad = 0;
    while (s->used != 56) ent_sha256_update(s, &pad, 1);
    for (i = 0; i < 8; i++) s->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_block(s->h, s->buf);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(s->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(s->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)s->h[i];
    }
    ent_memzero(s, sizeof *s);
}

void ent_sha256(const void *data, size_t len, uint8_t out[32])
{
    ent_sha256_ctx s;
    ent_sha256_init(&s);
    ent_sha256_update(&s, data, len);
    ent_sha256_final(&s, out);
}

/* ---- HMAC-SHA256 ---- */

void ent_hmac_init(ent_hmac_ctx *h, const uint8_t *key, size_t key_len)
{
    uint8_t k[64];
    int i;
    ent_memset(k, 0, sizeof k);
    if (key_len > 64)
        ent_sha256(key, key_len, k);
    else
        ent_memcpy(k, key, key_len);
    for (i = 0; i < 64; i++) k[i] ^= 0x36;
    ent_sha256_init(&h->inner);
    ent_sha256_update(&h->inner, k, 64);
    for (i = 0; i < 64; i++) k[i] ^= 0x36 ^ 0x5c;
    ent_sha256_init(&h->outer);
    ent_sha256_update(&h->outer, k, 64);
    ent_memzero(k, sizeof k);
}

void ent_hmac_update(ent_hmac_ctx *h, const void *data, size_t len)
{
    ent_sha256_update(&h->inner, data, len);
}

void ent_hmac_final(ent_hmac_ctx *h, uint8_t out[32])
{
    uint8_t ih[32];
    ent_sha256_final(&h->inner, ih);
    ent_sha256_update(&h->outer, ih, 32);
    ent_sha256_final(&h->outer, out);
    ent_memzero(ih, sizeof ih);
}

void ent_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len, uint8_t out[32])
{
    ent_hmac_ctx h;
    ent_hmac_init(&h, key, key_len);
    ent_hmac_update(&h, data, len);
    ent_hmac_final(&h, out);
}

/* ---- HKDF-SHA256 ---- */

void ent_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, uint8_t prk[32])
{
    static const uint8_t zero[32] = {0};
    if (salt == NULL || salt_len == 0) salt = zero, salt_len = 32; /* RFC 5869 2.2: HashLen zeros */
    ent_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

int ent_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
    uint8_t t[32];
    size_t done = 0, tlen = 0;
    uint8_t i = 1;
    if (okm_len > 255 * 32) return ENT_ERR_PARAM;
    while (done < okm_len) {
        ent_hmac_ctx h;
        size_t take;
        ent_hmac_init(&h, prk, 32);
        ent_hmac_update(&h, t, tlen);
        if (info_len) ent_hmac_update(&h, info, info_len);
        ent_hmac_update(&h, &i, 1);
        ent_hmac_final(&h, t);
        tlen = 32;
        take = okm_len - done < 32 ? okm_len - done : 32;
        ent_memcpy(okm + done, t, take);
        done += take;
        i++;
    }
    ent_memzero(t, sizeof t);
    return ENT_OK;
}

/* ---- ChaCha20 ---- */

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* RFC 8439 2.1 quarter round on state words a, b, c, d */
static void quarter_round(uint32_t *x, const uint8_t *q)
{
    uint32_t a = x[q[0]], b = x[q[1]], c = x[q[2]], d = x[q[3]];
    a += b, d ^= a, d = ROL(d, 16);
    c += d, b ^= c, b = ROL(b, 12);
    a += b, d ^= a, d = ROL(d, 8);
    c += d, b ^= c, b = ROL(b, 7);
    x[q[0]] = a, x[q[1]] = b, x[q[2]] = c, x[q[3]] = d;
}

/* One double round: four column rounds, then four diagonal rounds (RFC 8439 2.3). */
static const uint8_t QUARTERS[8][4] = {
    {0, 4, 8, 12}, {1, 5, 9, 13}, {2, 6, 10, 14}, {3, 7, 11, 15},
    {0, 5, 10, 15}, {1, 6, 11, 12}, {2, 7, 8, 13}, {3, 4, 9, 14},
};

void ent_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t in[16], x[16];
    int i;
    in[0] = 0x61707865, in[1] = 0x3320646e, in[2] = 0x79622d32, in[3] = 0x6b206574;
    for (i = 0; i < 8; i++) in[4 + i] = le32(key + 4 * i);
    in[12] = counter;
    for (i = 0; i < 3; i++) in[13 + i] = le32(nonce + 4 * i);
    for (i = 0; i < 16; i++) x[i] = in[i];
    for (i = 0; i < 80; i++) quarter_round(x, QUARTERS[i & 7]); /* 10 double rounds */
    for (i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        out[4 * i] = (uint8_t)v;
        out[4 * i + 1] = (uint8_t)(v >> 8);
        out[4 * i + 2] = (uint8_t)(v >> 16);
        out[4 * i + 3] = (uint8_t)(v >> 24);
    }
    ent_memzero(in, sizeof in);
    ent_memzero(x, sizeof x);
}

void ent_stream_init(ent_stream *s, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter)
{
    ent_memcpy(s->key, key, 32);
    ent_memcpy(s->nonce, nonce, 12);
    s->counter = counter;
    s->pos = 64;
}

void ent_stream_bytes(ent_stream *s, uint8_t *out, size_t n)
{
    while (n--) {
        if (s->pos == 64) {
            ent_chacha20_block(s->key, s->counter++, s->nonce, s->block);
            s->pos = 0;
        }
        *out++ = s->block[s->pos++];
    }
}

uint32_t ent_stream_u32(ent_stream *s)
{
    uint8_t b[4];
    uint32_t v;
    ent_stream_bytes(s, b, 4);
    v = le32(b);
    ent_memzero(b, sizeof b);
    return v;
}

uint32_t ent_uniform_u32(ent_stream *s, uint32_t bound)
{
    uint32_t threshold, r;
    if (bound < 2) return 0;
    threshold = (uint32_t)(0u - bound) % bound; /* 2^32 mod bound: values below it are rejected */
    for (;;) {
        r = ent_stream_u32(s);
        if (r >= threshold) return r % bound;
    }
}

/* ---- log2 without libm: x = m * 2^e, m in [sqrt(1/2), sqrt(2)), atanh series ---- */

double ent_log2(double x)
{
    union {
        double d;
        uint64_t u;
    } v;
    int e;
    double z, z2, term, sum;
    int k;
    if (!(x > 0)) return 0;
    v.d = x;
    e = (int)((v.u >> 52) & 0x7ff);
    if (e == 0) { /* subnormal: scale up by 2^64 */
        v.d = x * 18446744073709551616.0;
        e = (int)((v.u >> 52) & 0x7ff) - 64;
    }
    e -= 1023;
    v.u = (v.u & 0x000fffffffffffffull) | 0x3ff0000000000000ull; /* m in [1, 2) */
    if (v.d > 1.4142135623730951) v.d *= 0.5, e += 1;
    z = (v.d - 1) / (v.d + 1); /* |z| < 0.1716 */
    z2 = z * z;
    term = z;
    sum = 0;
    for (k = 1; k < 40; k += 2) {
        sum += term / k;
        term *= z2;
    }
    return e + sum * 2.8853900817779268; /* 2 / ln 2 */
}
