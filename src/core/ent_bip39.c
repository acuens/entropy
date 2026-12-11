/*
 * BIP-39 English mnemonics over the front-coded word list in bip39_words.inc.
 * SPDX-License-Identifier: MIT
 */
#include "ent.h"
#include "bip39_words.inc"

typedef struct {
    uint32_t pos; /* next symbol */
    uint32_t len;
    char w[9];
} bip39_iter;

static uint32_t sym_at(uint32_t i)
{
    uint32_t bit = i * 5, b = bit >> 3;
    uint32_t v = (uint32_t)ent_bip39_packed[b] | (uint32_t)ent_bip39_packed[b + 1] << 8;
    return (v >> (bit & 7)) & 31;
}

/* Decodes the next word; the iterator must start zeroed. */
static void iter_next(bip39_iter *it)
{
    uint32_t s = sym_at(it->pos++);
    it->len = s >= 26 ? s - 26 : 0;
    while (it->pos < ENT_BIP39_SYMBOLS && it->len < 8 && (s = sym_at(it->pos)) < 26) {
        it->w[it->len++] = (char)('a' + s);
        it->pos++;
    }
    it->w[it->len] = 0;
}

int ent_bip39_word(uint32_t index, char out[9])
{
    bip39_iter it;
    uint32_t i;
    if (index >= ENT_BIP39_WORDS) return 0;
    ent_memset(&it, 0, sizeof it);
    for (i = 0; i <= index; i++) iter_next(&it);
    ent_memcpy(out, it.w, it.len + 1);
    return (int)it.len;
}

int ent_bip39_index(const char *word, size_t len)
{
    bip39_iter it;
    uint32_t i, k;
    if (len < 3 || len > 8) return -1;
    ent_memset(&it, 0, sizeof it);
    for (i = 0; i < ENT_BIP39_WORDS; i++) {
        iter_next(&it);
        if (it.len != len) continue;
        for (k = 0; k < len && it.w[k] == word[k]; k++) {
        }
        if (k == len) return (int)i;
    }
    return -1;
}

void ent_bip39_list_digest(uint8_t out[32])
{
    ent_sha256_ctx s;
    bip39_iter it;
    uint32_t i;
    ent_memset(&it, 0, sizeof it);
    ent_sha256_init(&s);
    for (i = 0; i < ENT_BIP39_WORDS; i++) {
        iter_next(&it);
        ent_sha256_update(&s, it.w, it.len);
        ent_sha256_update(&s, "\n", 1);
    }
    ent_sha256_final(&s, out);
}

static uint32_t get_bit(const uint8_t *buf, uint32_t i)
{
    return (buf[i >> 3] >> (7 - (i & 7))) & 1;
}

int ent_bip39_encode(const uint8_t *entropy, size_t n, char *out, size_t cap)
{
    uint8_t buf[33];
    char w[9];
    uint32_t words, i, b, len = 0;
    if (n < 16 || n > 32 || n % 4) return ENT_ERR_PARAM;
    words = (uint32_t)(n * 8 + n / 4) / 11;
    if (cap < (size_t)words * 9) return ENT_ERR_BUFFER;
    ent_memcpy(buf, entropy, n);
    {
        uint8_t h[32];
        ent_sha256(entropy, n, h);
        buf[n] = h[0]; /* the first n/4 bits of SHA-256(entropy) are the checksum */
        ent_memzero(h, sizeof h);
    }
    for (i = 0; i < words; i++) {
        uint32_t idx = 0;
        int wl;
        for (b = 0; b < 11; b++) idx = idx << 1 | get_bit(buf, i * 11 + b);
        wl = ent_bip39_word(idx, w);
        if (i) out[len++] = ' ';
        ent_memcpy(out + len, w, (size_t)wl);
        len += (uint32_t)wl;
    }
    out[len] = 0;
    ent_memzero(buf, sizeof buf);
    ent_memzero(w, sizeof w);
    return (int)len;
}

int ent_bip39_check(const char *m, size_t len)
{
    uint8_t buf[33], h[32];
    uint32_t words = 0, bit = 0, nbytes, cs, i;
    size_t p = 0;
    int ok = 1;
    ent_memset(buf, 0, sizeof buf);
    while (p < len) {
        size_t s = p;
        int idx, b;
        while (p < len && m[p] != ' ') p++;
        if (words == 24) return ENT_ERR_PARAM;
        idx = ent_bip39_index(m + s, p - s);
        if (idx < 0) return ENT_ERR_PARAM;
        for (b = 10; b >= 0; b--, bit++)
            if ((idx >> b) & 1) buf[bit >> 3] |= (uint8_t)(0x80 >> (bit & 7));
        words++;
        if (p < len) {
            p++; /* exactly one space between words */
            if (p == len) return ENT_ERR_PARAM;
        }
    }
    if (words < 12 || words % 3) return ENT_ERR_PARAM;
    nbytes = words * 11 * 32 / 33 / 8; /* entropy bytes: 16..32 */
    cs = nbytes / 4;                   /* checksum bits */
    ent_sha256(buf, nbytes, h);
    for (i = 0; i < cs; i++)
        if (get_bit(h, i) != get_bit(buf, nbytes * 8 + i)) ok = 0;
    ent_memzero(buf, sizeof buf);
    ent_memzero(h, sizeof h);
    return ok ? ENT_OK : ENT_ERR_PARAM;
}
