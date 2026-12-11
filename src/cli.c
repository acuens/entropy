/*
 * entropy: command-line front end of the same core as the web app.
 * OS randomness: getrandom(2) on Linux (falling back to /dev/urandom),
 * arc4random_buf on macOS, BCryptGenRandom on Windows.
 * SPDX-License-Identifier: MIT
 */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#include <fcntl.h>
#include <io.h>
#define OS_RNG_NAME "BCryptGenRandom"
#elif defined(__APPLE__)
#define OS_RNG_NAME "arc4random_buf"
#elif defined(__linux__)
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#define OS_RNG_NAME "getrandom"
#else
#error "entropy: supported systems are Linux, macOS and Windows"
#endif

#include "core/ent.h"

#ifndef ENT_VERSION
#define ENT_VERSION "dev"
#endif

#define MAX_COUNT 100000u
#define MAX_MIX 512u /* bytes per --mix-hex */

static const char USAGE[] =
    "usage: entropy [MODE] [OPTIONS]\n"
    "\n"
    "Modes (default: password):\n"
    "  password    [-l 8..128] [--no-upper] [--no-lower] [--no-digit] [--no-symbol]\n"
    "              [--no-ambiguous] [--no-each]                  default: 24 characters\n"
    "  mnemonic    [-w 12|24]          BIP-39 English             default: 24 words\n"
    "  hex         [-b 128|256|512] [--upper]                     default: 256 bits\n"
    "  base32      [-b 160|256]        RFC 4648, no padding       default: 160 bits\n"
    "  base58      [-b 128|256]        Bitcoin alphabet           default: 256 bits\n"
    "  base64url   [-b 128|256]        RFC 4648 section 5         default: 256 bits\n"
    "  uuid                            RFC 9562 version 4\n"
    "\n"
    "Options:\n"
    "  -n COUNT        print COUNT results, one per line (1-100000)\n"
    "  --mix-hex HEX   also mix these bytes (dice, a hardware RNG) into the pool;\n"
    "                  they add to the OS randomness, never replace it\n"
    "  --stats         report entropy, pool fingerprint and a 4096-byte sample on stderr\n"
    "  --selftest      run the built-in known-answer tests (exit 0 when all pass)\n"
    "  --version       print the version\n"
    "  -h, --help      print this help\n"
    "\n"
    "--no-ambiguous drops 0 O 1 l I. --no-each stops forcing one character of\n"
    "each selected class. Results go to stdout; everything else to stderr.\n";

static int usage_error(const char *msg, const char *arg)
{
    if (arg)
        fprintf(stderr, "entropy: %s: %s\n", msg, arg);
    else
        fprintf(stderr, "entropy: %s\n", msg);
    fputs("Try 'entropy --help'.\n", stderr);
    return 2;
}

#if defined(__linux__)
static int urandom(uint8_t *buf, size_t len)
{
    int fd;
    size_t done = 0;
    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    while (done < len) {
        ssize_t r = read(fd, buf + done, len - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)r;
    }
    close(fd);
    return 0;
}
#endif

static int os_random(uint8_t *buf, size_t len)
{
#if defined(_WIN32)
    return BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ? 0 : -1;
#elif defined(__APPLE__)
    arc4random_buf(buf, len);
    return 0;
#else
    size_t done = 0;
    while (done < len) {
        ssize_t r = getrandom(buf + done, len - done, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOSYS) return urandom(buf + done, len - done);
            return -1;
        }
        done += (size_t)r;
    }
    return 0;
#endif
}

static int parse_uint(const char *s, uint32_t max, uint32_t *out)
{
    uint32_t v = 0;
    if (s == NULL || *s == 0) return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        if (v > (max - (uint32_t)(*s - '0')) / 10) return -1;
        v = v * 10 + (uint32_t)(*s - '0');
    }
    *out = v;
    return 0;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static const struct {
    const char *name;
    uint32_t mode;
} MODES[] = {
    {"password", ENT_MODE_PASSWORD}, {"mnemonic", ENT_MODE_MNEMONIC},   {"hex", ENT_MODE_HEX},
    {"base32", ENT_MODE_BASE32},     {"base58", ENT_MODE_BASE58},       {"base64url", ENT_MODE_BASE64URL},
    {"uuid", ENT_MODE_UUID},
};

static const char *mode_name(uint32_t mode)
{
    size_t i;
    for (i = 0; i < sizeof MODES / sizeof MODES[0]; i++)
        if (MODES[i].mode == mode) return MODES[i].name;
    return "?";
}

int main(int argc, char **argv)
{
    static ent_ctx ctx;
    static uint8_t mix[MAX_MIX];
    uint8_t seed[64], fresh[32];
    char out[ENT_OUT_MAX];
    uint32_t mode = 0, size = 0, count = 1, flags = ENT_PW_DEFAULT, deci = 0, i;
    uint32_t mixed = 0;
    int want_stats = 0, pw_opt = 0, words_opt = 0, bits_opt = 0, upper_opt = 0, rc = 0, a;

#if defined(_WIN32)
    _setmode(_fileno(stdout), _O_BINARY); /* "\n", not "\r\n", on every system */
#endif
    ent_init(&ctx);

    for (a = 1; a < argc; a++) {
        const char *s = argv[a];
        if (strcmp(s, "-h") == 0 || strcmp(s, "--help") == 0) {
            fputs(USAGE, stdout);
            return 0;
        } else if (strcmp(s, "--version") == 0) {
            printf("entropy %s (https://github.com/acuens/entropy)\n", ENT_VERSION);
            return 0;
        } else if (strcmp(s, "--selftest") == 0) {
            int r = ent_selftest();
            if (r) {
                fprintf(stderr, "entropy: selftest FAILED at check %d of %u\n", r, (unsigned)ent_selftest_count());
                return 1;
            }
            printf("entropy: selftest PASS (%u known-answer checks: SHA-256, HMAC, HKDF, ChaCha20, BIP-39, encoders, pool)\n",
                   (unsigned)ent_selftest_count());
            return 0;
        } else if (strcmp(s, "--stats") == 0) {
            want_stats = 1;
        } else if (strcmp(s, "-n") == 0) {
            if (parse_uint(a + 1 < argc ? argv[++a] : NULL, MAX_COUNT, &count) || count == 0)
                return usage_error("-n wants a count from 1 to 100000", a < argc ? argv[a] : NULL);
        } else if (strcmp(s, "-l") == 0) {
            if (parse_uint(a + 1 < argc ? argv[++a] : NULL, ENT_PW_MAX, &size) || size < ENT_PW_MIN)
                return usage_error("-l wants a length from 8 to 128", a < argc ? argv[a] : NULL);
            pw_opt = 1;
        } else if (strcmp(s, "-w") == 0) {
            if (parse_uint(a + 1 < argc ? argv[++a] : NULL, 24, &size) || (size != 12 && size != 24))
                return usage_error("-w wants 12 or 24", a < argc ? argv[a] : NULL);
            words_opt = 1;
        } else if (strcmp(s, "-b") == 0) {
            if (parse_uint(a + 1 < argc ? argv[++a] : NULL, 512, &size))
                return usage_error("-b wants a number of bits", a < argc ? argv[a] : NULL);
            bits_opt = 1;
        } else if (strcmp(s, "--upper") == 0) {
            flags |= ENT_HEX_UPPER;
            upper_opt = 1;
        } else if (strcmp(s, "--no-lower") == 0) {
            flags &= ~ENT_PW_LOWER, pw_opt = 1;
        } else if (strcmp(s, "--no-upper") == 0) {
            flags &= ~ENT_PW_UPPER, pw_opt = 1;
        } else if (strcmp(s, "--no-digit") == 0) {
            flags &= ~ENT_PW_DIGIT, pw_opt = 1;
        } else if (strcmp(s, "--no-symbol") == 0) {
            flags &= ~ENT_PW_SYMBOL, pw_opt = 1;
        } else if (strcmp(s, "--no-ambiguous") == 0) {
            flags |= ENT_PW_NO_AMBIGUOUS, pw_opt = 1;
        } else if (strcmp(s, "--no-each") == 0) {
            flags &= ~ENT_PW_EACH, pw_opt = 1;
        } else if (strcmp(s, "--mix-hex") == 0) {
            const char *h = a + 1 < argc ? argv[++a] : NULL;
            size_t n = h ? strlen(h) : 0, k;
            if (n == 0 || n % 2 || n / 2 > MAX_MIX)
                return usage_error("--mix-hex wants an even number of hex digits (at most 1024)", h);
            for (k = 0; k < n; k += 2) {
                int hi = hex_val(h[k]), lo = hex_val(h[k + 1]);
                if (hi < 0 || lo < 0) return usage_error("--mix-hex: not a hex digit in", h);
                mix[k / 2] = (uint8_t)(hi << 4 | lo);
            }
            /* Mixed in, but credited 0 bits: the CLI cannot judge how random these bytes are. */
            ent_feed_physical(&ctx, mix, n / 2, 0);
            ent_memzero(mix, sizeof mix);
            mixed += (uint32_t)(n / 2);
        } else if (s[0] == '-') {
            return usage_error("unknown option", s);
        } else if (mode == 0) {
            size_t k;
            for (k = 0; k < sizeof MODES / sizeof MODES[0]; k++)
                if (strcmp(s, MODES[k].name) == 0) mode = MODES[k].mode;
            if (mode == 0) return usage_error("unknown mode", s);
        } else {
            return usage_error("unexpected argument", s);
        }
    }
    if (mode == 0) mode = ENT_MODE_PASSWORD;
    if (pw_opt && mode != ENT_MODE_PASSWORD) return usage_error("password options apply to password only", NULL);
    if (words_opt && mode != ENT_MODE_MNEMONIC) return usage_error("-w applies to mnemonic only", NULL);
    if (upper_opt && mode != ENT_MODE_HEX) return usage_error("--upper applies to hex only", NULL);
    if (bits_opt) {
        int ok = (mode == ENT_MODE_HEX && (size == 128 || size == 256 || size == 512)) ||
                 (mode == ENT_MODE_BASE32 && (size == 160 || size == 256)) ||
                 ((mode == ENT_MODE_BASE58 || mode == ENT_MODE_BASE64URL) && (size == 128 || size == 256));
        if (!ok) return usage_error("-b: unsupported size for this mode (see --help)", NULL);
    }
    if (mode == ENT_MODE_PASSWORD && !(flags & ENT_PW_CLASSES))
        return usage_error("password: every character class is turned off", NULL);

    if (os_random(seed, sizeof seed) != 0 || ent_seed_os(&ctx, seed, sizeof seed) != ENT_OK) {
        fprintf(stderr, "entropy: the OS random number generator (%s) failed\n", OS_RNG_NAME);
        rc = 1;
        goto done;
    }
    for (i = 0; i < count; i++) {
        int n;
        if (os_random(fresh, sizeof fresh) != 0) {
            fprintf(stderr, "entropy: the OS random number generator (%s) failed\n", OS_RNG_NAME);
            rc = 1;
            goto done;
        }
        n = ent_generate(&ctx, mode, size, flags, fresh, sizeof fresh, out, sizeof out, &deci);
        if (n < 0) {
            fprintf(stderr, "entropy: generation failed (%d)\n", n);
            rc = 1;
            goto done;
        }
        out[n] = '\n';
        fwrite(out, 1, (size_t)n + 1, stdout);
    }
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "entropy: cannot write the output\n");
        rc = 1;
        goto done;
    }

    if (want_stats) {
        ent_stats st;
        char fp[17];
        ent_pool_fingerprint(&ctx, fp);
        fprintf(stderr, "entropy: %s, %u.%u bits each (theoretical, given a uniform source)\n", mode_name(mode),
                (unsigned)(deci / 10), (unsigned)(deci % 10));
        fprintf(stderr, "entropy: OS CSPRNG (%s): 64-byte seed + 32 fresh bytes per result\n", OS_RNG_NAME);
        if (mixed) fprintf(stderr, "entropy: mixed %u bytes from --mix-hex (credited 0 bits)\n", (unsigned)mixed);
        fprintf(stderr, "entropy: pool fingerprint %s (one-way, changes with every result)\n", fp);
        if (ent_sample_stats(&ctx, &st) == ENT_OK)
            fprintf(stderr, "entropy: 4096-byte test stream: %u.%u%% one bits, %u.%03u bits/byte\n",
                    (unsigned)(st.ones_permille / 10), (unsigned)(st.ones_permille % 10),
                    (unsigned)(st.shannon_milli / 1000), (unsigned)(st.shannon_milli % 1000));
    }

done:
    ent_wipe(&ctx);
    ent_memzero(seed, sizeof seed);
    ent_memzero(fresh, sizeof fresh);
    ent_memzero(out, sizeof out);
    return rc;
}
