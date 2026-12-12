#!/usr/bin/env bash
# Builds, tests and audits acuens/entropy. Linux, macOS, Windows (MSYS2 or Git Bash).
#
#   ./build.sh              wasm, cli, test, audit
#   ./build.sh wasm [OUT]   build/entropy.wasm (clang --target=wasm32 -nostdlib), copied to web/
#                           and, if given, to OUT
#   ./build.sh cli          build/entropy (build/entropy.exe on Windows), hardened, stripped
#   ./build.sh test         C unit tests, then test/cross_check.py against the CLI,
#                           the KAT and the WASM module (in bun or node when present)
#   ./build.sh audit [PART] hard gates; PART: wasm, cli, web, privacy or all (default)
#   ./build.sh serve [PORT] preview web/ as /entropy/ in a copy of the site layout
#   ./build.sh glyphs       the non-ASCII characters web/ uses, for the shared font subset
#
# Environment (all optional):
#   CC        native C compiler. Default: cc (gcc on Windows)
#   WASM_CC   clang with the wasm32 target and wasm-ld. Default: clang
#   PYTHON    Python 3.8+. Default: .venv's python, then python3, then python
#   JS        JavaScript runtime for the WASM run. Default: bun, then node
#   VERSION   version string of the CLI. Default: dev
#   ACUENS_SITE  a checkout of acuens.github.io for `serve`. Default: ../acuens-site
#   AUDIT_IDENTITY=0  audit privacy without checking commit authors (pull requests)
set -euo pipefail
cd "$(dirname "$0")"

VERSION=${VERSION:-dev}
WASM_MAX=24576     # bytes
CLI_MAX=204800     # bytes (200 KB)
MACOS_MIN=12.0     # oldest macOS the CLI runs on, whatever SDK builds it
WASM_EXPORTS="wasm_init wasm_in_ptr wasm_out_ptr wasm_seed_os wasm_feed_phys wasm_generate wasm_pool_fp wasm_stats wasm_phys_bits wasm_phys_events wasm_wipe wasm_selftest"
CORE_SRC=(src/core/ent_crypto.c src/core/ent_pool.c src/core/ent_format.c src/core/ent_bip39.c src/core/ent_selftest.c)

die() { echo "build.sh: $*" >&2; exit 1; }

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) OS=windows EXE=.exe ;;
    Darwin) OS=macos EXE='' ;;
    Linux) OS=linux EXE='' ;;
    *) die "unsupported system $(uname -s)" ;;
esac
CLI_OUT=build/entropy$EXE

find_python() {
    local c
    for c in "${PYTHON:-}" .venv/bin/python .venv/Scripts/python.exe python3 python; do
        [ -n "$c" ] || continue
        # A python on PATH can be a stub that does not start: run it.
        if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

find_js() {
    local c
    for c in "${JS:-}" bun node; do
        [ -n "$c" ] || continue
        if command -v "$c" >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

build_wasm() {
    local cc=${WASM_CC:-clang} ex=() f
    for f in $WASM_EXPORTS; do ex+=("-Wl,--export=$f"); done
    mkdir -p build
    # -Oz rather than -Os: 19.0 KB instead of 20.7 KB. -ffreestanding: no libc headers,
    # no library calls. Fixed 2-page memory, stack first so an overflow traps.
    "$cc" --target=wasm32 -std=c99 -nostdlib -ffreestanding -Oz -flto -Wall -Wextra -Werror \
        -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all -Wl,--export-memory \
        -Wl,--initial-memory=131072 -Wl,--max-memory=131072 -Wl,--stack-first -Wl,-z,stack-size=65536 \
        "${ex[@]}" -o build/entropy.wasm src/wasm_api.c "${CORE_SRC[@]}" ||
        die "wasm: needs clang with the wasm32 target and wasm-ld (lld), or set WASM_CC"
    cp build/entropy.wasm web/entropy.wasm
    if [ -n "${1:-}" ]; then cp build/entropy.wasm "$1"; fi
    echo "wasm: build/entropy.wasm $(wc -c < build/entropy.wasm | tr -d ' ') bytes (copied to web/entropy.wasm${1:+ and $1})"
}

build_cli() {
    local cc flags=(-std=c99 -O2 -Wall -Wextra -Werror "-DENT_VERSION=\"$VERSION\"") libs=()
    mkdir -p build
    case $OS in
        linux)
            cc=${CC:-cc}
            # -U first: Ubuntu's gcc already defines _FORTIFY_SOURCE=3, and redefining it warns.
            flags+=(-fPIE -pie -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
                "-Wl,-z,relro" "-Wl,-z,now" -s) ;;
        macos)
            cc=${CC:-cc}
            # Without a deployment target the binary is marked for the SDK's macOS (26 on
            # macos-26) and refuses to start on older systems. arc4random_buf is in 10.7+.
            flags+=("-mmacosx-version-min=$MACOS_MIN" -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2) ;;
        windows)
            cc=${CC:-gcc}
            "$cc" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu' ||
                die "cli: on Windows, CC must be a MinGW-w64 gcc or clang (got $("$cc" -dumpmachine 2>&1))"
            # Static runtime: no libgcc_s / libwinpthread DLLs. No -fstack-protector: MinGW's
            # libssp would import ADVAPI32 (CryptGenRandom) for the canary. ASLR and DEP via PE flags.
            flags+=(-static -s "-Wl,--dynamicbase" "-Wl,--nxcompat" "-Wl,--high-entropy-va")
            libs+=(-lbcrypt) ;;
    esac
    # libs is empty on Linux and macOS. Bash before 4.4 (macOS /bin/bash is 3.2) calls an
    # empty "${libs[@]}" unbound under set -u, hence the ${libs[@]+...} form.
    "$cc" "${flags[@]}" -o "$CLI_OUT" src/cli.c "${CORE_SRC[@]}" "${libs[@]+"${libs[@]}"}"
    if [ "$OS" = macos ]; then
        strip "$CLI_OUT"
        # strip can invalidate the linker's ad-hoc signature, and Apple silicon kills
        # an arm64 binary whose signature is invalid: sign it again (ad hoc).
        codesign --force --sign - "$CLI_OUT"
    fi
    echo "cli: $CLI_OUT $(wc -c < "$CLI_OUT" | tr -d ' ') bytes ($("$CLI_OUT" --version))"
}

run_tests() {
    local cc=${CC:-cc} py js args=()
    if [ "$OS" = windows ]; then cc=${CC:-gcc}; fi
    mkdir -p build
    py=$(find_python) || die "test: needs Python 3.8+ (set PYTHON)"
    "$cc" -std=c99 -O2 -Wall -Wextra -Werror -o "build/test_core$EXE" test/test_core.c "${CORE_SRC[@]}" -lm
    "./build/test_core$EXE"
    build_cli # never test a stale binary
    args=(--kat "build/test_core$EXE" --cli "$CLI_OUT")
    if [ -f build/entropy.wasm ]; then
        args+=(--wasm build/entropy.wasm)
        if js=$(find_js); then args+=(--js "$js"); fi
        if [ "${REQUIRE_JS:-0}" = 1 ]; then args+=(--require-js); fi
    else
        echo "test: no build/entropy.wasm (./build.sh wasm): WASM checks skipped"
    fi
    "$py" -I test/cross_check.py "${args[@]}"
}

# Prints the libraries the CLI links and checks them against the allow-list.
audit_cli() {
    local size libs bad
    [ -x "$CLI_OUT" ] || die "audit cli: no $CLI_OUT (./build.sh cli)"
    size=$(wc -c < "$CLI_OUT" | tr -d ' ')
    [ "$size" -lt "$CLI_MAX" ] || die "audit cli: $CLI_OUT is $size bytes, limit $CLI_MAX"
    case $OS in
        linux)
            # Each readelf output is read whole before it is searched: no `| grep -q`
            # under pipefail, and -W, as readelf otherwise truncates long symbol names.
            local re=readelf hdr dyn seg syms stack
            command -v readelf >/dev/null 2>&1 || re=llvm-readelf
            hdr=$("$re" -hW "$CLI_OUT")
            dyn=$("$re" -dW "$CLI_OUT")
            seg=$("$re" -lW "$CLI_OUT")
            syms=$("$re" --dyn-syms -W "$CLI_OUT")
            libs=$(sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' <<<"$dyn")
            bad=$(grep -v -x -E 'libc\.so\.6' <<<"$libs" || true)
            [ -z "$bad" ] || die "audit cli: links $bad (allowed: libc.so.6)"
            if ! grep -q 'Type: *DYN' <<<"$hdr" || ! grep -q 'FLAGS_1.*PIE' <<<"$dyn"; then die "audit cli: not a PIE"; fi
            grep -q GNU_RELRO <<<"$seg" || die "audit cli: no RELRO"
            stack=$(grep GNU_STACK <<<"$seg" || true)
            if [ -z "$stack" ] || [[ $stack == *RWE* ]]; then die "audit cli: executable or unmarked stack"; fi
            grep -q 'BIND_NOW\|FLAGS_1.*NOW' <<<"$dyn" || die "audit cli: no BIND_NOW"
            grep -q '__stack_chk_fail' <<<"$syms" || die "audit cli: no stack protector"
            echo "  readelf -d NEEDED: $(tr '\n' ' ' <<<"$libs"); PIE, RELRO, BIND_NOW, non-executable stack, stack protector" ;;
        macos)
            local lc arch minos sdk
            libs=$(otool -L "$CLI_OUT" | tail -n +2 | awk '{print $1}')
            bad=$(grep -v -x -E '/usr/lib/libSystem\.B\.dylib' <<<"$libs" || true)
            [ -z "$bad" ] || die "audit cli: links $bad (allowed: /usr/lib/libSystem.B.dylib)"
            # LC_BUILD_VERSION: minos is the oldest macOS that runs the binary.
            lc=$(otool -l "$CLI_OUT")
            minos=$(awk '$1 == "minos" { print $2; exit }' <<<"$lc")
            sdk=$(awk '$1 == "sdk" { print $2; exit }' <<<"$lc")
            [ "$minos" = "$MACOS_MIN" ] || die "audit cli: deployment target is macOS ${minos:-unknown}, want $MACOS_MIN"
            codesign --verify --strict "$CLI_OUT" || die "audit cli: invalid code signature (Apple silicon would kill it)"
            arch=$(lipo -archs "$CLI_OUT" 2>/dev/null || echo unknown)
            echo "  otool -L: $(tr '\n' ' ' <<<"$libs"); arch $arch; minos $minos (sdk ${sdk:-unknown}); ad-hoc signature valid" ;;
        windows)
            local od=objdump
            command -v objdump >/dev/null 2>&1 || od=llvm-objdump
            libs=$("$od" -p "$CLI_OUT" | sed -n 's/^[[:space:]]*DLL Name: \(.*\)$/\1/p' | tr -d '\r')
            [ -n "$libs" ] || die "audit cli: could not read the import table of $CLI_OUT"
            bad=$(echo "$libs" | grep -v -i -x -E 'kernel32\.dll|bcrypt\.dll|msvcrt\.dll|ucrtbase\.dll|api-ms-win-crt-[a-z0-9-]+\.dll' || true)
            [ -z "$bad" ] || die "audit cli: imports $(echo "$bad" | tr '\n' ' ')(allowed: KERNEL32, bcrypt, the C runtime)"
            echo "  objdump -p DLL Name: $(echo "$libs" | tr '\n' ' ')" ;;
    esac
    "$CLI_OUT" --selftest >/dev/null || die "audit cli: --selftest failed"
    echo "audit cli: $CLI_OUT $size bytes (< $CLI_MAX), system libraries only, --selftest PASS"
}

audit_wasm() {
    local py js size
    [ -f build/entropy.wasm ] || die "audit wasm: no build/entropy.wasm (./build.sh wasm)"
    cmp -s build/entropy.wasm web/entropy.wasm || die "audit wasm: web/entropy.wasm differs from build/entropy.wasm"
    size=$(wc -c < build/entropy.wasm | tr -d ' ')
    [ "$size" -lt "$WASM_MAX" ] || die "audit wasm: $size bytes, limit $WASM_MAX"
    py=$(find_python) || die "audit: needs Python 3.8+"
    js=$(find_js) || die "audit wasm: needs bun or node to run wasm_selftest() in a real engine"
    "$py" -I test/cross_check.py --wasm build/entropy.wasm --js "$js" --require-js >/dev/null ||
        die "audit wasm: failed (run ./build.sh test for details)"
    echo "audit wasm: $size bytes (< $WASM_MAX), 0 imports, allow-listed exports, no custom sections, wasm_selftest() PASS in $js"
}

audit_web() {
    local py
    py=$(find_python) || die "audit: needs Python 3.8+"
    "$py" -I test/cross_check.py --audit-web web
}

audit_privacy() {
    local py
    py=$(find_python) || die "audit: needs Python 3.8+"
    # AUDIT_IDENTITY=0 skips the commit identity check (pull requests: GitHub's test merge commit).
    if [ "${AUDIT_IDENTITY:-1}" = 0 ]; then
        "$py" -I test/cross_check.py --audit-privacy . --any-author
    else
        "$py" -I test/cross_check.py --audit-privacy .
    fi
}

audit() {
    case ${1:-all} in
        wasm) audit_wasm ;;
        cli) audit_cli ;;
        web) audit_web ;;
        privacy) audit_privacy ;;
        all) audit_wasm; audit_cli; audit_web; audit_privacy; echo "audit: all gates PASS" ;;
        *) die "audit: unknown part $1 (wasm, cli, web, privacy, all)" ;;
    esac
}

# The deployed page lives at acuens.github.io/entropy/ and loads ../fonts/ and
# ../favicon.svg from the site. This copies web/ into build/site/entropy/ next to
# the site's shared files (from ACUENS_SITE) and serves build/site.
serve() {
    local port=${1:-8000} site=${ACUENS_SITE:-../acuens-site} py
    py=$(find_python) || die "serve: needs Python 3.8+"
    rm -rf build/site
    mkdir -p build/site/entropy
    cp -R web/. build/site/entropy/
    if [ -d "$site/fonts" ] && [ -f "$site/favicon.svg" ]; then
        cp -R "$site/fonts" build/site/fonts
        cp "$site/favicon.svg" build/site/favicon.svg
    else
        echo "serve: no site checkout at $site (set ACUENS_SITE): ../fonts and ../favicon.svg will be missing" >&2
    fi
    echo "serve: http://127.0.0.1:$port/entropy/  (Ctrl+C to stop)"
    "$py" -m http.server "$port" --bind 127.0.0.1 --directory build/site
}

glyphs() {
    local py
    py=$(find_python) || die "glyphs: needs Python 3.8+"
    "$py" -I test/cross_check.py --glyphs web
}

case ${1:-all} in
    wasm) build_wasm "${2:-}" ;;
    cli) build_cli ;;
    test) run_tests ;;
    audit) audit "${2:-all}" ;;
    serve) serve "${2:-8000}" ;;
    glyphs) glyphs ;;
    all) build_wasm; build_cli; run_tests; audit all ;;
    *) die "unknown command $1 (wasm, cli, test, audit, serve, glyphs)" ;;
esac
