/*
 * Built-in known-answer tests, run by wasm_selftest() in the browser and by
 * `entropy --selftest`. The full suites are in test/test_core.c.
 * SPDX-License-Identifier: MIT
 */
#include "ent.h"

static int eq(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    uint8_t d = 0;
    while (n--) d |= *x++ ^ *y++;
    return d == 0;
}

static size_t slen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int str_eq(const char *a, const char *b)
{
    size_t n = slen(b);
    return slen(a) == n && eq(a, b, n);
}

/* FIPS 180-4 examples */
static const uint8_t SHA_ABC[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
static const uint8_t SHA_2BLOCK[32] = {
    0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
    0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1};
/* RFC 4231 test case 2 */
static const uint8_t HMAC_JEFE[32] = {
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};
/* RFC 5869 A.1 */
static const uint8_t HKDF1_OKM[42] = {
    0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
    0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
    0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};
/* RFC 8439 2.3.2 */
static const uint8_t CHACHA_232[64] = {
    0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4,
    0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4, 0x6c, 0x4e,
    0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2, 0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2,
    0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e};
/* SHA-256 of bitcoin/bips bip-0039/english.txt */
static const uint8_t BIP39_LIST[32] = {
    0x2f, 0x5e, 0xed, 0x53, 0xa4, 0x72, 0x7b, 0x4b, 0xf8, 0x88, 0x0d, 0x8f, 0x3f, 0x19, 0x9e, 0xfc,
    0x90, 0xe5, 0x85, 0x03, 0x64, 0x6d, 0x9f, 0xf8, 0xef, 0xf3, 0xa2, 0xed, 0x3b, 0x24, 0xdb, 0xda};
/* BIP-39 vectors (trezor/python-mnemonic vectors.json) */
static const char BIP39_7F[] = "legal winner thank year wave sausage worth useful legal winner thank yellow";
static const char BIP39_FF[] = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";
/* Pool KAT from the Python reference in test/cross_check.py (case 0 of its scenario). */
static const char POOL_KAT_HEX[] = "e58e47f5151ae25a9196f7dfc2a1aa3c02ffb02d0b3febada746963366769d3a";
static const char POOL_KAT_FP0[] = "29a319f4c385611c";

#define NCHECKS 16u

uint32_t ent_selftest_count(void)
{
    return NCHECKS;
}

int ent_selftest(void)
{
    uint8_t buf[64], out[64];
    char txt[ENT_OUT_MAX];
    ent_ctx c;
    uint32_t i, d;
    int n = 0, ok;

    /* 1-2: SHA-256 */
    ent_sha256("abc", 3, out);
    if (++n, !eq(out, SHA_ABC, 32)) return n;
    ent_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    if (++n, !eq(out, SHA_2BLOCK, 32)) return n;

    /* 3: HMAC-SHA256 */
    ent_hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, out);
    if (++n, !eq(out, HMAC_JEFE, 32)) return n;

    /* 4: HKDF-SHA256 */
    for (i = 0; i < 22; i++) buf[i] = 0x0b;
    for (i = 0; i < 13; i++) buf[22 + i] = (uint8_t)i;
    for (i = 0; i < 10; i++) buf[35 + i] = (uint8_t)(0xf0 + i);
    {
        uint8_t prk[32];
        ent_hkdf_extract(buf + 22, 13, buf, 22, prk);
        ent_hkdf_expand(prk, buf + 35, 10, out, 42);
        ent_memzero(prk, sizeof prk);
    }
    if (++n, !eq(out, HKDF1_OKM, 42)) return n;

    /* 5: ChaCha20 block */
    for (i = 0; i < 32; i++) buf[i] = (uint8_t)i;
    ent_memset(buf + 32, 0, 12);
    buf[35] = 0x09, buf[39] = 0x4a;
    ent_chacha20_block(buf, 1, buf + 32, out);
    if (++n, !eq(out, CHACHA_232, 64)) return n;

    /* 6: the decoded word list is english.txt */
    ent_bip39_list_digest(out);
    if (++n, !eq(out, BIP39_LIST, 32)) return n;

    /* 7-9: BIP-39 encode and check */
    ent_memset(buf, 0x7f, 16);
    ent_bip39_encode(buf, 16, txt, sizeof txt);
    if (++n, !str_eq(txt, BIP39_7F)) return n;
    ent_memset(buf, 0xff, 32);
    ent_bip39_encode(buf, 32, txt, sizeof txt);
    if (++n, !str_eq(txt, BIP39_FF)) return n;
    ok = ent_bip39_check(BIP39_FF, sizeof BIP39_FF - 1) == ENT_OK;
    txt[slen(txt) - 1] = 'r'; /* "vote" -> "votr": not a word */
    ok &= ent_bip39_check(txt, slen(txt)) != ENT_OK;
    ok &= ent_bip39_check(BIP39_7F, sizeof BIP39_7F - 2) != ENT_OK; /* "yello" */
    if (++n, !ok) return n;

    /* 10: RFC 4648 Base32 and Base64url, Base58 */
    ent_base32_encode((const uint8_t *)"foobar", 6, txt);
    ok = str_eq(txt, "MZXW6YTBOI");
    buf[0] = 0xfb, buf[1] = 0xff, buf[2] = 0xbf;
    ent_base64url_encode(buf, 3, txt);
    ok &= str_eq(txt, "-_-_");
    ent_base58_encode((const uint8_t *)"Hello World!", 12, txt, sizeof txt);
    ok &= str_eq(txt, "2NEpo7TZRRrLZSi2U");
    buf[0] = 0, buf[1] = 0, buf[2] = 0x28, buf[3] = 0x7f, buf[4] = 0xb4, buf[5] = 0xcd;
    ent_base58_encode(buf, 6, txt, sizeof txt);
    ok &= str_eq(txt, "11233QC4");
    if (++n, !ok) return n;

    /* 11: UUIDv4 version and variant bits */
    ent_memset(buf, 0xff, 16);
    ent_uuid4_format(buf, txt);
    ok = str_eq(txt, "ffffffff-ffff-4fff-bfff-ffffffffffff");
    ent_memset(buf, 0, 16);
    ent_uuid4_format(buf, txt);
    ok &= str_eq(txt, "00000000-0000-4000-8000-000000000000");
    if (++n, !ok) return n;

    /* 12: no output before the OS seed, and a short seed is refused */
    ent_init(&c);
    ok = ent_generate(&c, ENT_MODE_HEX, 256, 0, NULL, 0, txt, sizeof txt, &d) == ENT_ERR_UNSEEDED;
    {
        ent_stats st;
        ok &= ent_sample_stats(&c, &st) == ENT_ERR_UNSEEDED;
    }
    ok &= ent_seed_os(&c, buf, 31) == ENT_ERR_SEED && !c.os_seeded;
    if (++n, !ok) return n;

    /* 13: pool known answer (physical mixing, seed, derivation, ratchet) */
    for (i = 0; i < 10; i++)
        ent_feed_pointer(&c, (int32_t)(100 + 7 * i), (int32_t)(50 + (i * i) % 13), i == 3 ? 0 : 1000 + 37 * i, 1 + i % 3);
    for (i = 0; i < 64; i++) buf[i] = (uint8_t)i;
    ent_seed_os(&c, buf, 64);
    ent_pool_fingerprint(&c, txt);
    ok = c.phys_events == 10 && c.phys_est_bits == 15 && str_eq(txt, POOL_KAT_FP0);
    {
        uint8_t fresh[32];
        fresh[0] = 'k', fresh[1] = 'a', fresh[2] = 't', fresh[3] = fresh[4] = fresh[5] = fresh[6] = 0;
        ent_sha256(fresh, 7, fresh); /* SHA256("kat" || u32le(0)) */
        ok &= ent_generate(&c, ENT_MODE_HEX, 256, 0, fresh, 32, txt, sizeof txt, &d) == 64 && d == 2560;
        ok &= str_eq(txt, POOL_KAT_HEX);
    }
    if (++n, !ok) return n;

    /* 14: every mode works and the ratchet never repeats an output */
    {
        char prev[ENT_OUT_MAX];
        uint32_t m;
        ok = 1;
        for (m = ENT_MODE_PASSWORD; m <= ENT_MODE_UUID; m++) {
            int a = ent_generate(&c, m, 0, ENT_PW_DEFAULT, NULL, 0, prev, sizeof prev, &d);
            int b = ent_generate(&c, m, 0, ENT_PW_DEFAULT, NULL, 0, txt, sizeof txt, &d);
            ok &= a > 0 && b > 0 && !str_eq(prev, txt);
        }
        ok &= ent_generate(&c, ENT_MODE_MNEMONIC, 12, 0, NULL, 0, txt, sizeof txt, &d) > 0;
        ok &= ent_bip39_check(txt, slen(txt)) == ENT_OK;
    }
    if (++n, !ok) return n;

    /* 15: rejection sampling stays in range */
    {
        ent_stream s;
        ent_stream_init(&s, buf, buf + 32, 0);
        ok = ent_uniform_u32(&s, 1) == 0;
        for (i = 0; i < 2000; i++) ok &= ent_uniform_u32(&s, 1u + i % 97) < 1u + i % 97;
        ent_memzero(&s, sizeof s);
    }
    if (++n, !ok) return n;

    /* 16: wipe leaves nothing and blocks output again */
    ent_wipe(&c);
    ok = 1;
    for (i = 0; i < sizeof c; i++) ok &= ((const uint8_t *)&c)[i] == 0;
    ok &= ent_generate(&c, ENT_MODE_UUID, 0, 0, NULL, 0, txt, sizeof txt, &d) == ENT_ERR_UNSEEDED;
    if (++n, !ok) return n;

    ent_memzero(buf, sizeof buf);
    ent_memzero(out, sizeof out);
    ent_memzero(txt, sizeof txt);
    return 0;
}
