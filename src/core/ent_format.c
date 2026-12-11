/*
 * Output modes: password, BIP-39 mnemonic, hex, Base32, Base58, Base64url, UUIDv4.
 * SPDX-License-Identifier: MIT
 */
#include "ent.h"

static const char HEX_LO[] = "0123456789abcdef";
static const char HEX_UP[] = "0123456789ABCDEF";
static const char B32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static const char B64URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static const char B58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static const char PW_LOWER[] = "abcdefghijklmnopqrstuvwxyz";
static const char PW_UPPER[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char PW_DIGIT[] = "0123456789";
static const char PW_SYMBOL[] = "!@#$%^&*()-_=+[]{}.,?";

size_t ent_hex_encode(const uint8_t *in, size_t n, int upper, char *out)
{
    const char *a = upper ? HEX_UP : HEX_LO;
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = a[in[i] >> 4];
        out[2 * i + 1] = a[in[i] & 15];
    }
    out[2 * n] = 0;
    return 2 * n;
}

size_t ent_base32_encode(const uint8_t *in, size_t n, char *out)
{
    uint32_t acc = 0, bits = 0;
    size_t i, len = 0;
    for (i = 0; i < n; i++) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[len++] = B32[(acc >> bits) & 31];
        }
    }
    if (bits) out[len++] = B32[(acc << (5 - bits)) & 31];
    out[len] = 0;
    return len;
}

size_t ent_base64url_encode(const uint8_t *in, size_t n, char *out)
{
    uint32_t acc = 0, bits = 0;
    size_t i, len = 0;
    for (i = 0; i < n; i++) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out[len++] = B64URL[(acc >> bits) & 63];
        }
    }
    if (bits) out[len++] = B64URL[(acc << (6 - bits)) & 63];
    out[len] = 0;
    return len;
}

size_t ent_base58_encode(const uint8_t *in, size_t n, char *out, size_t cap)
{
    uint8_t dig[96]; /* 64 bytes need at most 88 base-58 digits */
    size_t zeros = 0, len = 0, i, j;
    if (n > 64) return 0;
    while (zeros < n && in[zeros] == 0) zeros++;
    for (i = zeros; i < n; i++) {
        uint32_t carry = in[i];
        for (j = 0; j < len; j++) {
            carry += (uint32_t)dig[j] << 8;
            dig[j] = (uint8_t)(carry % 58);
            carry /= 58;
        }
        while (carry) {
            dig[len++] = (uint8_t)(carry % 58);
            carry /= 58;
        }
    }
    if (zeros + len + 1 > cap) {
        ent_memzero(dig, sizeof dig);
        return 0;
    }
    for (i = 0; i < zeros; i++) out[i] = '1';
    for (j = 0; j < len; j++) out[zeros + j] = B58[dig[len - 1 - j]];
    out[zeros + len] = 0;
    ent_memzero(dig, sizeof dig);
    return zeros + len;
}

size_t ent_uuid4_format(uint8_t b[16], char out[37])
{
    size_t i, len = 0;
    b[6] = (uint8_t)((b[6] & 0x0F) | 0x40); /* version 4 */
    b[8] = (uint8_t)((b[8] & 0x3F) | 0x80); /* variant 10xx (RFC 9562) */
    for (i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[len++] = '-';
        out[len++] = HEX_LO[b[i] >> 4];
        out[len++] = HEX_LO[b[i] & 15];
    }
    out[len] = 0;
    return len;
}

static int is_ambiguous(char ch)
{
    return ch == '0' || ch == 'O' || ch == '1' || ch == 'l' || ch == 'I';
}

static uint32_t deci(double bits)
{
    return (uint32_t)(bits * 10 + 1e-7); /* rounded down to 0.1 bit */
}

/*
 * Exact Shannon entropy of a password of len characters over n symbols.
 * Without ENT_PW_EACH every string is equally likely: len * log2(n).
 * With it, m forced characters (one per class, size[i]) are drawn first, the
 * other r = len - m from all n symbols, then a uniform shuffle. A string whose
 * class counts are c_i has probability r!/len! * prod(c_i/size[i]) * n^-r, so
 *   H = log2(len!/r!) + sum log2(size[i]) + r*log2(n) - sum E[log2(c_i)],
 * where c_i = 1 + Binomial(r, size[i]/n).
 */
static double password_entropy(uint32_t len, uint32_t n, uint32_t m, const uint32_t *size)
{
    uint32_t r = len - m, i, t, j;
    double h = 0;
    if (m < 2) return len * ent_log2(n); /* one class: the forced character is uniform too */
    for (t = 0; t < m; t++) h += ent_log2((double)(len - t));
    for (i = 0; i < m; i++) h += ent_log2((double)size[i]);
    h += r * ent_log2(n);
    for (i = 0; i < m; i++) {
        double p = (double)size[i] / n, q = 1 - p, pmf = 1, e = 0;
        for (t = 0; t < r; t++) pmf *= q;
        for (j = 0; j <= r; j++) {
            e += pmf * ent_log2((double)(1 + j));
            pmf = pmf * (r - j) / (j + 1) * p / q;
        }
        h -= e;
    }
    return h;
}

int ent_password(ent_stream *s, uint32_t len, uint32_t flags, char *out, size_t cap, uint32_t *entropy_deci)
{
    static const char *const sets[4] = {PW_LOWER, PW_UPPER, PW_DIGIT, PW_SYMBOL};
    char alpha[96];
    uint32_t start[4], size[4], k = 0, n = 0, m, i, c;
    if (len < ENT_PW_MIN || len > ENT_PW_MAX || !(flags & ENT_PW_CLASSES)) return ENT_ERR_PARAM;
    if (cap < (size_t)len + 1) return ENT_ERR_BUFFER;
    for (c = 0; c < 4; c++) {
        const char *p;
        if (!(flags & (1u << c))) continue;
        start[k] = n;
        for (p = sets[c]; *p; p++)
            if (!((flags & ENT_PW_NO_AMBIGUOUS) && is_ambiguous(*p))) alpha[n++] = *p;
        size[k] = n - start[k];
        k++;
    }
    m = (flags & ENT_PW_EACH) ? k : 0;
    for (i = 0; i < len; i++) {
        if (i < m)
            out[i] = alpha[start[i] + ent_uniform_u32(s, size[i])];
        else
            out[i] = alpha[ent_uniform_u32(s, n)];
    }
    if (m) { /* Fisher-Yates: the forced characters end up anywhere, uniformly */
        for (i = len - 1; i > 0; i--) {
            uint32_t j = ent_uniform_u32(s, i + 1);
            char t = out[i];
            out[i] = out[j];
            out[j] = t;
        }
    }
    out[len] = 0;
    if (entropy_deci) *entropy_deci = deci(password_entropy(len, n, m, size));
    ent_memzero(alpha, sizeof alpha);
    return (int)len;
}

uint32_t ent_default_size(uint32_t mode)
{
    switch (mode) {
    case ENT_MODE_PASSWORD: return ENT_PW_DEFAULT_LEN;
    case ENT_MODE_MNEMONIC: return 24;
    case ENT_MODE_HEX: return 256;
    case ENT_MODE_BASE32: return 160;
    case ENT_MODE_BASE58: return 256;
    case ENT_MODE_BASE64URL: return 256;
    default: return 0;
    }
}

static int size_ok(uint32_t mode, uint32_t size)
{
    switch (mode) {
    case ENT_MODE_PASSWORD: return size >= ENT_PW_MIN && size <= ENT_PW_MAX;
    case ENT_MODE_MNEMONIC: return size == 12 || size == 24;
    case ENT_MODE_HEX: return size == 128 || size == 256 || size == 512;
    case ENT_MODE_BASE32: return size == 160 || size == 256;
    case ENT_MODE_BASE58:
    case ENT_MODE_BASE64URL: return size == 128 || size == 256;
    case ENT_MODE_UUID: return 1;
    default: return 0;
    }
}

static const char *const DOMAINS[8] = {"", "password", "mnemonic", "hex", "base32", "base58", "base64url", "uuid"};

int ent_generate(ent_ctx *c, uint32_t mode, uint32_t size, uint32_t flags, const uint8_t *fresh_os,
                 size_t fresh_len, char *out, size_t cap, uint32_t *entropy_deci)
{
    uint8_t key[32], nonce[12], raw[64];
    ent_stream s;
    uint32_t bits = 0;
    int rc;
    if (mode < ENT_MODE_PASSWORD || mode > ENT_MODE_UUID) return ENT_ERR_PARAM;
    if (size == 0) size = ent_default_size(mode);
    if (!size_ok(mode, size)) return ENT_ERR_PARAM;
    if (mode == ENT_MODE_PASSWORD && !(flags & ENT_PW_CLASSES)) return ENT_ERR_PARAM;
    if (out == NULL || cap < ENT_OUT_MAX) return ENT_ERR_BUFFER;
    rc = ent_derive_stream(c, fresh_os, fresh_len, DOMAINS[mode], key, nonce);
    if (rc != ENT_OK) return rc;
    ent_stream_init(&s, key, nonce, 0);

    switch (mode) {
    case ENT_MODE_PASSWORD:
        rc = ent_password(&s, size, flags, out, cap, &bits);
        break;
    case ENT_MODE_MNEMONIC:
        ent_stream_bytes(&s, raw, size == 12 ? 16 : 32);
        rc = ent_bip39_encode(raw, size == 12 ? 16 : 32, out, cap);
        bits = (size == 12 ? 128 : 256) * 10;
        break;
    case ENT_MODE_HEX:
        ent_stream_bytes(&s, raw, size / 8);
        rc = (int)ent_hex_encode(raw, size / 8, (flags & ENT_HEX_UPPER) != 0, out);
        bits = size * 10;
        break;
    case ENT_MODE_BASE32:
        ent_stream_bytes(&s, raw, size / 8);
        rc = (int)ent_base32_encode(raw, size / 8, out);
        bits = size * 10;
        break;
    case ENT_MODE_BASE58:
        ent_stream_bytes(&s, raw, size / 8);
        rc = (int)ent_base58_encode(raw, size / 8, out, cap);
        bits = size * 10;
        break;
    case ENT_MODE_BASE64URL:
        ent_stream_bytes(&s, raw, size / 8);
        rc = (int)ent_base64url_encode(raw, size / 8, out);
        bits = size * 10;
        break;
    default: /* ENT_MODE_UUID */
        ent_stream_bytes(&s, raw, 16);
        rc = (int)ent_uuid4_format(raw, out);
        bits = 1220;
        break;
    }
    if (entropy_deci) *entropy_deci = bits;
    ent_memzero(key, sizeof key);
    ent_memzero(nonce, sizeof nonce);
    ent_memzero(raw, sizeof raw);
    ent_memzero(&s, sizeof s);
    return rc;
}
