# entropy

English · [中文](README_CN.md)

Passwords, BIP-39 mnemonics and random keys, generated offline. One pure C99
core, with no libc and no allocation, builds both a WebAssembly module for the
browser and a single-file command-line tool for Linux, macOS and Windows.

**Try it:** <https://acuens.github.io/entropy/> (works offline once loaded)

- `entropy.wasm`: about 19 KB (hard limit 24,576 bytes), **0 imports**, no
  Emscripten, no WASI, no JavaScript crypto library. 13 exports, a fixed
  128 KiB memory that cannot grow.
- CLI: one file of roughly 50 KB (limit 200 KB) that links only the system
  C library (`libc.so.6`, `libSystem.B.dylib`, or `KERNEL32` + `bcrypt` + the
  Windows C runtime).
- Web page: 0 requests to other sites, a strict Content Security Policy, no
  inline scripts, no analytics. Installable as an offline web app.
- Seven outputs from one core: password, BIP-39 mnemonic (12 or 24 words),
  hex, Base32 (RFC 4648, the TOTP secret format of
  [acuens/otp](https://github.com/acuens/otp)), Base58, Base64url, UUIDv4.

## Where the randomness comes from

The **operating system's CSPRNG is the baseline**: `crypto.getRandomValues` in
the browser, `getrandom(2)` on Linux (falling back to `/dev/urandom`),
`arc4random_buf` on macOS, `BCryptGenRandom` on Windows. 64 bytes seed the pool,
and every result mixes in 32 fresh bytes. Until the OS seed is in, the core
refuses to output anything.

Mouse and touch movements on the page (and bytes passed with `--mix-hex` on the
command line) are mixed in as **defense in depth**: if either the OS generator
or the physical samples were biased in some unknown way, the output would still
be indistinguishable from random. They do not make the output "more random"
than the OS generator, and the page does not claim so. The count shown is a
conservative estimate: at most 2 bits per pointer sample, only when both the
time and the position changed, capped at 256 bits. `--mix-hex` bytes are mixed
in but credited 0 bits.

## Cryptographic design

All primitives follow public standards and are tested against their published
vectors: SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104, RFC 4231),
HKDF-SHA256 (RFC 5869), ChaCha20 (RFC 8439).

The pool (`src/core/ent_pool.c`) holds a 32-byte `pool_key`, a 32-byte
`mix_acc` digest of physical samples and a counter:

```
seed      pool_key = HKDF-Extract(salt = pool_key, ikm = "OS" || os_bytes)        (>= 32 bytes)
sample    mix_acc  = SHA-256("PHYS" || mix_acc || len_le32 || sample)
          pool_key = HKDF-Extract(salt = pool_key, ikm = "MIX" || mix_acc)
result    prk      = HKDF-Extract(salt = pool_key, ikm = mix_acc || fresh_os)
          okm      = HKDF-Expand(prk, "acuens-entropy-v1|" || mode || counter_le64, 76)
          ChaCha20 key = okm[0..32), nonce = okm[32..44), pool_key = okm[44..76)
```

The last step is a forward ratchet: the key that produced a result is
overwritten before the result is returned, so a result tells nothing about
earlier or later pool states. `prk` and `okm` are zeroed right away. The
pool fingerprint shown on the page is the first 8 bytes of
`SHA-256("FP" || pool_key || mix_acc)`: a one-way digest, never the key.

- **Uniform choices**: `ent_uniform_u32` rejects values below
  `(2^32 − n) mod n`, so there is no modulo bias. Tested with chi-square on
  200,000 draws for n = 26, 36, 58, 62, 70, 94 and 2048.
- **Passwords**: 8–128 characters from a–z, A–Z, 0–9 and `!@#$%^&*()-_=+[]{}.,?`,
  optionally without `0 O 1 l I`. "At least one of each" draws one character
  from each selected class, the rest from the whole alphabet, then shuffles all
  of them with an unbiased Fisher–Yates shuffle. The entropy shown is the exact
  Shannon entropy of that construction (equal to `length × log2(alphabet)`
  without the option; 152.8 bits instead of 153.0 for the default 24 characters).
  The formula is derived in `src/core/ent_format.c` and checked by brute force in
  `test/cross_check.py`.
- **BIP-39**: 128-bit (12 words) or 256-bit (24 words) entropy plus the SHA-256
  checksum. The 2,048-word English list is front-coded in 5-bit symbols:
  5,184 bytes instead of 13,116. The self-test checks that the decoded list has
  the SHA-256 of `english.txt` (`2f5eed53…24dbda`).
- **Base32** is RFC 4648 without padding; **Base64url** is RFC 4648 section 5
  without padding; **Base58** uses the Bitcoin alphabet; **UUIDv4** sets the
  version and variant bits of RFC 9562.
- **Memory**: no allocation; keys, streams and buffers are cleared with
  `ent_memzero` (stores through a `volatile` pointer). "Clear & wipe" on the
  page zeroes the whole WASM state and both I/O buffers.

## Limits

- A browser is a large attack surface. Extensions, a compromised system,
  clipboard history and sync, and screen recording can all see results.
- The WASM memory is wiped, but JavaScript strings and page text cannot be
  reliably erased; the copied text stays in the clipboard.
- The statistics on the page (share of one bits, byte entropy of a 4,096-byte
  test stream) show that the generator works; they cannot prove randomness.
- For keys that matter, run the CLI on an offline machine.
- The Linux binary needs glibc 2.34 or newer. The macOS binary is not notarized
  and the Windows binary is not code-signed; verify them as below.

## Command line

```
entropy                                    one 24-character password
entropy password -l 32 --no-symbol -n 5    five 32-character passwords without symbols
entropy mnemonic -w 12                     BIP-39, 12 words (default 24)
entropy hex -b 512 --upper                 512-bit key in upper-case hex
entropy base32                             160-bit TOTP secret (acuens/otp)
entropy base58 -b 128
entropy base64url
entropy uuid -n 3
entropy hex --mix-hex 3f9a01c4 --stats     mix extra bytes, report on stderr
entropy --selftest                         built-in known-answer tests (exit 0 = pass)
```

Results go to stdout, one per line; `--stats` and errors go to stderr. Options:
`-n COUNT` (1–100000), `-l 8..128`, `--no-lower`, `--no-upper`, `--no-digit`,
`--no-symbol`, `--no-ambiguous`, `--no-each`, `-w 12|24`, `-b BITS` (hex 128,
256, 512; base32 160, 256; base58 and base64url 128, 256), `--upper`,
`--mix-hex HEX`, `--stats`, `--selftest`, `--version`, `-h`.

## Verify a release

Releases are built by GitHub Actions from the public tag (`.github/workflows/release.yml`),
never on a personal machine, and attested with GitHub's build provenance (SLSA).
Each release has `SHA256SUMS.txt` and `acuens-release.json`.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify entropy-v1.0.0-linux-x86_64 --repo acuens/entropy
chmod +x entropy-v1.0.0-linux-x86_64 && ./entropy-v1.0.0-linux-x86_64 --selftest
```

Replace `v1.0.0` with the release you downloaded. On the page, the footer shows
the size and SHA-256 of the `entropy.wasm` it loaded and the result of
`wasm_selftest()`.

## Build from source

Requirements: clang with the wasm32 target and lld (`wasm-ld`) for the WASM
module; any C99 compiler for the CLI (MinGW-w64 gcc on Windows); Python 3.8+;
Node.js or Bun to run the WASM module in tests and audits.

```sh
./build.sh wasm     # build/entropy.wasm, copied to web/entropy.wasm
./build.sh cli      # build/entropy (build/entropy.exe on Windows)
./build.sh test     # C unit tests and test/cross_check.py (CLI, KAT, WASM)
./build.sh audit    # size, imports, exports, libraries, web/ and privacy gates
./build.sh          # all four
./build.sh serve    # preview at http://127.0.0.1:8000/entropy/
```

`./build.sh test` runs:

- `test/test_core.c`: FIPS 180-4, RFC 4231, RFC 5869, RFC 8439 (2.3.2, 2.4.2,
  A.1) and all 24 English BIP-39 vectors of trezor/python-mnemonic; chi-square
  tests of the sampler and of password positions; the pool state machine.
- `test/cross_check.py` (Python standard library only): an independent Python
  implementation of the whole pipeline must produce the same outputs as the
  native build and the WASM module for a fixed scenario; 200 + 200 mnemonics
  from the CLI must have valid checksums; Base32/Base64url/Base58/UUID outputs
  must decode; the WASM sections are parsed and checked.
- `test/wasm_node_check.mjs`: the module in a real WebAssembly engine.

The web app is plain HTML, CSS and JavaScript in `web/`. Served from the site
(`acuens.github.io/entropy/`) it uses the site's shared fonts (`../fonts/`, LXGW
WenKai Screen, SIL OFL 1.1); served on its own it uses installed fonts.

## Layout

```
src/core/   the C99 core: primitives, pool, outputs, BIP-39, self-test
src/wasm_api.c, src/cli.c
web/        index.html, style.css, fonts.css, app.js, sw.js, manifest, icons, entropy.wasm
test/       test_core.c, cross_check.py, wasm_node_check.mjs
tools/      gen_bip39.py (word list table), gen_icon.py (icons)
```

## License

MIT, © Acuens. See [LICENSE](LICENSE).
