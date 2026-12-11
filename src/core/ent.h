/*
 * acuens/entropy core: pure C99, no libc, no allocation.
 * The same sources build the freestanding wasm32 module and the native CLI.
 * SPDX-License-Identifier: MIT
 */
#ifndef ENT_H
#define ENT_H

#include <stddef.h>
#include <stdint.h>

#define ENT_OK 0
#define ENT_ERR_UNSEEDED (-1) /* no OS CSPRNG seed yet: nothing is generated */
#define ENT_ERR_PARAM (-2)    /* unsupported mode, size or flags */
#define ENT_ERR_SEED (-3)     /* OS seed shorter than 32 bytes */
#define ENT_ERR_BUFFER (-4)   /* output buffer too small */

/* Memory helpers: the core never calls the C library. */
void ent_memcpy(void *dst, const void *src, size_t n);
void ent_memset(void *dst, int c, size_t n);
/* Zeroes through a volatile pointer, so the stores are not optimised away. */
void ent_memzero(void *dst, size_t n);

/* SHA-256 (FIPS 180-4) */
typedef struct {
    uint32_t h[8];
    uint64_t bytes;
    uint8_t buf[64];
    uint32_t used;
} ent_sha256_ctx;
void ent_sha256_init(ent_sha256_ctx *s);
void ent_sha256_update(ent_sha256_ctx *s, const void *data, size_t len);
void ent_sha256_final(ent_sha256_ctx *s, uint8_t out[32]);
void ent_sha256(const void *data, size_t len, uint8_t out[32]);

/* HMAC-SHA256 (RFC 2104) */
typedef struct {
    ent_sha256_ctx inner;
    ent_sha256_ctx outer;
} ent_hmac_ctx;
void ent_hmac_init(ent_hmac_ctx *h, const uint8_t *key, size_t key_len);
void ent_hmac_update(ent_hmac_ctx *h, const void *data, size_t len);
void ent_hmac_final(ent_hmac_ctx *h, uint8_t out[32]);
void ent_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len, uint8_t out[32]);

/* HKDF-SHA256 (RFC 5869). Expand returns ENT_ERR_PARAM if okm_len > 255 * 32. */
void ent_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, uint8_t prk[32]);
int ent_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len);

/* ChaCha20 (RFC 8439): 256-bit key, 96-bit nonce, 32-bit block counter. */
void ent_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);
typedef struct {
    uint8_t key[32];
    uint8_t nonce[12];
    uint32_t counter;
    uint8_t block[64];
    uint32_t pos; /* bytes of block already used; 64 = empty */
} ent_stream;
void ent_stream_init(ent_stream *s, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter);
void ent_stream_bytes(ent_stream *s, uint8_t *out, size_t n);
uint32_t ent_stream_u32(ent_stream *s);
/* Uniform integer in [0, bound) by rejection sampling: no modulo bias. bound >= 1. */
uint32_t ent_uniform_u32(ent_stream *s, uint32_t bound);

/* Entropy pool with forward ratchet (see README, "Cryptographic design"). */
typedef struct {
    uint8_t pool_key[32];   /* current pool key; starts all zero */
    uint8_t mix_acc[32];    /* running digest of physical samples */
    uint64_t gen_counter;   /* derivations so far */
    uint32_t os_seeded;     /* 1 once >= 32 bytes of OS CSPRNG output went in */
    uint32_t phys_events;   /* physical samples mixed in */
    uint32_t phys_est_bits; /* conservative credit, <= 2 bits per sample, capped at 256 */
    int32_t last_x, last_y; /* previous pointer position, for ent_feed_pointer */
    uint32_t has_last;
} ent_ctx;

#define ENT_PHYS_MAX_CREDIT 2u
#define ENT_PHYS_CAP_BITS 256u

void ent_init(ent_ctx *c);
int ent_seed_os(ent_ctx *c, const uint8_t *buf, size_t len);
/* Mixes one sample; returns the bits credited for it (0..2). */
uint32_t ent_feed_physical(ent_ctx *c, const uint8_t *data, size_t len, uint32_t est_bits_hint);
/* Mixes one pointer sample. Credit only when time and position both moved. */
uint32_t ent_feed_pointer(ent_ctx *c, int32_t x, int32_t y, uint32_t dt_us, uint32_t kind);
int ent_derive_stream(ent_ctx *c, const uint8_t *fresh_os, size_t fresh_len, const char *domain,
                      uint8_t key32[32], uint8_t nonce12[12]);
/* First 8 bytes of SHA256("FP" || pool_key || mix_acc), as 16 hex digits and a NUL. */
void ent_pool_fingerprint(const ent_ctx *c, char out_hex16[17]);
void ent_wipe(ent_ctx *c);

typedef struct {
    uint32_t bytes;         /* sample size: 4096 */
    uint32_t ones_permille; /* share of 1 bits, per mille (ideal 500) */
    uint32_t shannon_milli; /* byte Shannon entropy, millibits per byte (ideal ~7955 for 4096 bytes) */
} ent_stats;
/* Derives a separate 4096-byte test stream (domain "stats") and measures it. */
int ent_sample_stats(ent_ctx *c, ent_stats *out);

/* Output modes, shared by the WASM module and the CLI. */
#define ENT_MODE_PASSWORD 1u
#define ENT_MODE_MNEMONIC 2u
#define ENT_MODE_HEX 3u
#define ENT_MODE_BASE32 4u
#define ENT_MODE_BASE58 5u
#define ENT_MODE_BASE64URL 6u
#define ENT_MODE_UUID 7u

/* flags */
#define ENT_PW_LOWER 0x01u
#define ENT_PW_UPPER 0x02u
#define ENT_PW_DIGIT 0x04u
#define ENT_PW_SYMBOL 0x08u
#define ENT_PW_NO_AMBIGUOUS 0x10u /* drop 0 O 1 l I */
#define ENT_PW_EACH 0x20u         /* at least one character of each selected class */
#define ENT_HEX_UPPER 0x40u
#define ENT_PW_CLASSES (ENT_PW_LOWER | ENT_PW_UPPER | ENT_PW_DIGIT | ENT_PW_SYMBOL)
#define ENT_PW_DEFAULT (ENT_PW_CLASSES | ENT_PW_EACH)

#define ENT_PW_MIN 8u
#define ENT_PW_MAX 128u
#define ENT_PW_DEFAULT_LEN 24u
#define ENT_OUT_MAX 260u /* longest output: 24 words x 8 letters + 23 spaces = 215 */

/* Default size of a mode: password length, mnemonic words, or key bits. */
uint32_t ent_default_size(uint32_t mode);
/*
 * Generates one result. size: password length (8-128), mnemonic words (12, 24),
 * key bits (hex 128/256/512, base32 160/256, base58 and base64url 128/256), 0 for
 * the default. fresh_os (may be NULL) is mixed into this derivation only.
 * Writes NUL-terminated text, returns its length or a negative ENT_ERR_*.
 * *entropy_deci receives the theoretical entropy in tenths of a bit (rounded down).
 */
int ent_generate(ent_ctx *c, uint32_t mode, uint32_t size, uint32_t flags, const uint8_t *fresh_os,
                 size_t fresh_len, char *out, size_t cap, uint32_t *entropy_deci);

/* Encoders (deterministic; used by ent_generate and by the tests). Return the text length. */
size_t ent_hex_encode(const uint8_t *in, size_t n, int upper, char *out);
size_t ent_base32_encode(const uint8_t *in, size_t n, char *out);    /* RFC 4648, no padding */
size_t ent_base64url_encode(const uint8_t *in, size_t n, char *out); /* RFC 4648 section 5, no padding */
size_t ent_base58_encode(const uint8_t *in, size_t n, char *out, size_t cap); /* Bitcoin alphabet; 0 on error */
/* Sets the RFC 9562 version 4 and variant bits in bytes (in place) and formats 8-4-4-4-12. */
size_t ent_uuid4_format(uint8_t bytes[16], char out[37]);
/* Password from a stream; *entropy_deci gets its exact Shannon entropy (see README). */
int ent_password(ent_stream *s, uint32_t len, uint32_t flags, char *out, size_t cap, uint32_t *entropy_deci);

/* BIP-39 English */
#define ENT_BIP39_WORDS 2048u
int ent_bip39_word(uint32_t index, char out[9]);        /* returns length, 0 if index >= 2048 */
int ent_bip39_index(const char *word, size_t len);      /* -1 if not in the list */
int ent_bip39_encode(const uint8_t *entropy, size_t n, char *out, size_t cap); /* n = 16..32, n % 4 == 0 */
int ent_bip39_check(const char *mnemonic, size_t len);  /* ENT_OK if words and checksum are valid */
/* SHA-256 of the decoded list as "abandon\n...zoo\n", which must equal english.txt. */
void ent_bip39_list_digest(uint8_t out[32]);

/* Fixed-point helpers without libm. */
double ent_log2(double x); /* x > 0 */

/* Built-in known-answer tests; returns 0 when all pass, else the number of the first failure. */
int ent_selftest(void);
uint32_t ent_selftest_count(void);

#endif
