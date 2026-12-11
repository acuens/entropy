/*
 * WASM C ABI: freestanding wasm32, no imports, fixed static buffers.
 *
 * JS writes input bytes (OS seed, fresh bytes) at wasm_in_ptr() and reads
 * results at wasm_out_ptr():
 *   wasm_generate  out = u32 entropy (tenths of a bit), u32 length, text
 *   wasm_pool_fp   out = 16 hex digits
 *   wasm_stats     out = u32 bytes, u32 ones per mille, u32 millibits per byte
 *   wasm_selftest  out = u32 number of checks
 * Negative return values are the ENT_ERR_* codes of src/core/ent.h.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/ent.h"

#define IN_CAP 256u
#define OUT_CAP 1024u
#define ABI_VERSION 1u

static ent_ctx g_ctx;
static uint8_t g_in[IN_CAP];
static uint8_t g_out[OUT_CAP];

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24);
}

uint32_t wasm_init(void);
uint32_t wasm_in_ptr(void);
uint32_t wasm_out_ptr(void);
int32_t wasm_seed_os(uint32_t len);
uint32_t wasm_feed_phys(int32_t x, int32_t y, uint32_t dt_us, uint32_t kind);
int32_t wasm_generate(uint32_t mode, uint32_t size, uint32_t flags, uint32_t fresh_len);
int32_t wasm_pool_fp(void);
int32_t wasm_stats(void);
uint32_t wasm_phys_bits(void);
uint32_t wasm_phys_events(void);
void wasm_wipe(void);
int32_t wasm_selftest(void);

uint32_t wasm_init(void)
{
    ent_init(&g_ctx);
    ent_memzero(g_in, sizeof g_in);
    ent_memzero(g_out, sizeof g_out);
    return ABI_VERSION;
}

uint32_t wasm_in_ptr(void)
{
    return (uint32_t)(uintptr_t)g_in;
}

uint32_t wasm_out_ptr(void)
{
    return (uint32_t)(uintptr_t)g_out;
}

/* Mixes len (>= 32) OS CSPRNG bytes from the input buffer, then clears them. */
int32_t wasm_seed_os(uint32_t len)
{
    int rc;
    if (len > IN_CAP) return ENT_ERR_PARAM;
    rc = ent_seed_os(&g_ctx, g_in, len);
    ent_memzero(g_in, len);
    return rc;
}

/* One pointer sample; returns the bits credited (0..2). */
uint32_t wasm_feed_phys(int32_t x, int32_t y, uint32_t dt_us, uint32_t kind)
{
    return ent_feed_pointer(&g_ctx, x, y, dt_us, kind);
}

/* fresh_len bytes of the input buffer (fresh OS output, may be 0) go into this derivation only. */
int32_t wasm_generate(uint32_t mode, uint32_t size, uint32_t flags, uint32_t fresh_len)
{
    uint32_t deci = 0;
    int rc;
    if (fresh_len > IN_CAP) return ENT_ERR_PARAM;
    ent_memzero(g_out, sizeof g_out);
    rc = ent_generate(&g_ctx, mode, size, flags, fresh_len ? g_in : NULL, fresh_len, (char *)g_out + 8,
                      OUT_CAP - 8, &deci);
    ent_memzero(g_in, fresh_len);
    if (rc >= 0) {
        put32(g_out, deci);
        put32(g_out + 4, (uint32_t)rc);
    }
    return rc;
}

int32_t wasm_pool_fp(void)
{
    char fp[17];
    ent_pool_fingerprint(&g_ctx, fp);
    ent_memcpy(g_out, fp, 16);
    ent_memzero(fp, sizeof fp);
    return 16;
}

int32_t wasm_stats(void)
{
    ent_stats st;
    int rc = ent_sample_stats(&g_ctx, &st);
    if (rc != ENT_OK) return rc;
    put32(g_out, st.bytes);
    put32(g_out + 4, st.ones_permille);
    put32(g_out + 8, st.shannon_milli);
    return ENT_OK;
}

uint32_t wasm_phys_bits(void)
{
    return g_ctx.phys_est_bits;
}

uint32_t wasm_phys_events(void)
{
    return g_ctx.phys_events;
}

/* Clears the pool and both buffers; nothing is generated until the next OS seed. */
void wasm_wipe(void)
{
    ent_wipe(&g_ctx);
    ent_memzero(g_in, sizeof g_in);
    ent_memzero(g_out, sizeof g_out);
}

int32_t wasm_selftest(void)
{
    int rc = ent_selftest();
    put32(g_out, ent_selftest_count());
    return rc;
}
