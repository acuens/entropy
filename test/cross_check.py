#!/usr/bin/env python3
"""Independent cross-check of acuens/entropy. Python standard library only.

usage: python3 test/cross_check.py [--cli build/entropy] [--kat build/test_core]
                                   [--wasm build/entropy.wasm] [--js bun|node]
                                   [--require-js] [--print-kat]

What it checks, without reusing any C code:
  1. the BIP-39 table in src/core/bip39_words.inc, decoded here, is english.txt
     (SHA-256 2f5eed53...), and the password entropy formula, by brute force;
  2. a reference implementation of the pool written from the README (HKDF via
     hmac, ChaCha20 in Python) gives the same outputs as `test_core --kat` and as
     the WASM module run by test/wasm_node_check.mjs, for a fixed scenario;
  3. the CLI: every mode and option, 200 BIP-39 mnemonics (12 and 24 words)
     with valid checksums, RFC 4648 Base32 / Base64url, Base58, UUIDv4 bits,
     --stats on stderr only, --selftest, exit codes;
  4. entropy.wasm itself: magic, 0 imports, exports equal to the allow-list,
     fixed 2-page memory, no custom (name, debug, producers) sections, < 24,576 B.
"""
import argparse
import base64
import hashlib
import hmac
import itertools
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGLISH_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
WASM_MAX = 24576
WASM_EXPORTS = sorted([
    "memory", "wasm_init", "wasm_in_ptr", "wasm_out_ptr", "wasm_seed_os", "wasm_feed_phys",
    "wasm_generate", "wasm_pool_fp", "wasm_stats", "wasm_phys_bits", "wasm_phys_events",
    "wasm_wipe", "wasm_selftest",
])

PASSWORD, MNEMONIC, HEX, BASE32, BASE58, BASE64URL, UUID = range(1, 8)
LOWER, UPPER, DIGIT, SYMBOL, NO_AMBIGUOUS, EACH, HEX_UPPER = 1, 2, 4, 8, 16, 32, 64
CLASSES = LOWER | UPPER | DIGIT | SYMBOL
SETS = ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789", "!@#$%^&*()-_=+[]{}.,?"]
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
DOMAINS = {PASSWORD: "password", MNEMONIC: "mnemonic", HEX: "hex", BASE32: "base32",
           BASE58: "base58", BASE64URL: "base64url", UUID: "uuid"}

# The fixed scenario shared with test/test_core.c (--kat) and test/wasm_node_check.mjs.
KAT_FEEDS = [(100 + 7 * i, 50 + (i * i) % 13, 0 if i == 3 else 1000 + 37 * i, 1 + i % 3) for i in range(10)]
KAT_CASES = [  # mode, size, flags, fresh
    (HEX, 256, 0, True),
    (PASSWORD, 24, CLASSES | EACH, True),
    (PASSWORD, 8, LOWER | DIGIT | EACH, True),
    (PASSWORD, 128, CLASSES | EACH | NO_AMBIGUOUS, False),
    (PASSWORD, 32, CLASSES, True),
    (PASSWORD, 20, SYMBOL | EACH, True),
    (MNEMONIC, 12, 0, True),
    (MNEMONIC, 24, 0, False),
    (HEX, 128, 0, True),
    (HEX, 256, HEX_UPPER, True),
    (HEX, 512, 0, False),
    (BASE32, 160, 0, True),
    (BASE32, 256, 0, True),
    (BASE58, 128, 0, True),
    (BASE58, 256, 0, False),
    (BASE64URL, 128, 0, True),
    (BASE64URL, 256, 0, True),
    (UUID, 0, 0, True),
]

checks = 0


def check(cond, msg):
    global checks
    checks += 1
    if not cond:
        print(f"cross_check: FAIL: {msg}", file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------- word list

def load_words():
    src = open(os.path.join(ROOT, "src", "core", "bip39_words.inc"), encoding="ascii").read()
    nsym = int(re.search(r"#define ENT_BIP39_SYMBOLS (\d+)u", src).group(1))
    body = src[src.index("{") + 1: src.rindex("}")]
    bits = int.from_bytes(bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", body)), "little")
    words, cur = [], None
    for i in range(nsym):
        s = (bits >> (5 * i)) & 31
        if s >= 26:
            if cur is not None:
                words.append(cur)
            cur = (cur or "")[: s - 26]
        else:
            cur += chr(97 + s)
    words.append(cur)
    return words


# ---------------------------------------------------------------- reference

def chacha20_block(key, counter, nonce):
    def rotl(v, n):
        return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))

    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key), counter,
          *struct.unpack("<3I", nonce)]
    x = st[:]

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(x[i] + st[i]) & 0xFFFFFFFF for i in range(16)])


def hkdf_expand(prk, info, n):
    t, out, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


class Stream:
    def __init__(self, key, nonce):
        self.key, self.nonce, self.counter, self.buf = key, nonce, 0, b""

    def read(self, n):
        while len(self.buf) < n:
            self.buf += chacha20_block(self.key, self.counter, self.nonce)
            self.counter += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def u32(self):
        return struct.unpack("<I", self.read(4))[0]

    def uniform(self, bound):
        if bound < 2:
            return 0
        threshold = (2 ** 32 - bound) % bound
        while True:
            r = self.u32()
            if r >= threshold:
                return r % bound


class Pool:
    def __init__(self):
        self.key, self.acc, self.counter = bytes(32), bytes(32), 0
        self.seeded, self.events, self.bits, self.last = False, 0, 0, None

    def seed(self, b):
        assert len(b) >= 32
        self.key = hmac.new(self.key, b"OS" + b, hashlib.sha256).digest()
        self.seeded = True

    def feed(self, data, hint):
        credit = min(hint, 2) if data else 0
        self.acc = hashlib.sha256(b"PHYS" + self.acc + struct.pack("<I", len(data)) + data).digest()
        self.key = hmac.new(self.key, b"MIX" + self.acc, hashlib.sha256).digest()
        self.events += 1
        self.bits = min(256, self.bits + credit)
        return credit

    def pointer(self, x, y, dt, kind):
        hint = 0
        if self.last is not None and dt:
            hint = (x != self.last[0]) + (y != self.last[1])
        credit = self.feed(struct.pack("<iiII", x, y, dt, kind), hint)
        self.last = (x, y)
        return credit

    def derive(self, fresh, domain):
        assert self.seeded
        prk = hmac.new(self.key, self.acc + (fresh or b""), hashlib.sha256).digest()
        okm = hkdf_expand(prk, b"acuens-entropy-v1|" + domain.encode() + struct.pack("<Q", self.counter), 76)
        self.key = okm[44:]
        self.counter += 1
        return okm[:32], okm[32:44]

    def fingerprint(self):
        return hashlib.sha256(b"FP" + self.key + self.acc).hexdigest()[:16]

    def stats(self):
        key, nonce = self.derive(None, "stats")
        data = b"".join(chacha20_block(key, b, nonce) for b in range(64))
        ones = sum(bin(x).count("1") for x in data)
        h = -sum(c / 4096 * math.log2(c / 4096) for c in (data.count(bytes([v])) for v in range(256)) if c)
        return (ones * 1000 + 16384) // 32768, int(h * 1000 + 0.5)


def classes_of(flags):
    out = []
    for c in range(4):
        if flags & (1 << c):
            out.append([ch for ch in SETS[c] if not (flags & NO_AMBIGUOUS and ch in "0O1lI")])
    return out


def password_entropy(length, sizes, each):
    """Exact Shannon entropy (bits) of the forced-then-shuffled construction."""
    n = sum(sizes)
    m = len(sizes) if each else 0
    if m < 2:
        return length * math.log2(n)
    r = length - m
    h = sum(math.log2(length - t) for t in range(m)) + sum(math.log2(s) for s in sizes) + r * math.log2(n)
    for s in sizes:
        p = s / n
        h -= sum(math.comb(r, j) * p ** j * (1 - p) ** (r - j) * math.log2(1 + j) for j in range(r + 1))
    return h


def ref_password(st, length, flags):
    cls = classes_of(flags)
    alpha = [ch for c in cls for ch in c]
    m = len(cls) if flags & EACH else 0
    out = [cls[i][st.uniform(len(cls[i]))] if i < m else alpha[st.uniform(len(alpha))] for i in range(length)]
    if m:
        for i in range(length - 1, 0, -1):
            j = st.uniform(i + 1)
            out[i], out[j] = out[j], out[i]
    return "".join(out), password_entropy(length, [len(c) for c in cls], flags & EACH)


def bip39_encode(words, ent):
    h = hashlib.sha256(ent).digest()
    bits = int.from_bytes(ent + h[:1], "big") >> (8 - len(ent) // 4)
    n = (len(ent) * 8 + len(ent) // 4) // 11
    return " ".join(words[(bits >> (11 * (n - 1 - i))) & 2047] for i in range(n))


def bip39_valid(words, index, mnemonic):
    ws = mnemonic.split(" ")
    if len(ws) not in (12, 15, 18, 21, 24) or any(w not in index for w in ws):
        return False
    bits = 0
    for w in ws:
        bits = bits << 11 | index[w]
    cs = len(ws) * 11 // 33
    ent = (bits >> cs).to_bytes(len(ws) * 11 * 32 // 33 // 8, "big")
    return bits & ((1 << cs) - 1) == hashlib.sha256(ent).digest()[0] >> (8 - cs)


def b58encode(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def b58decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + body


def ref_generate(words, pool, mode, size, flags, fresh):
    key, nonce = pool.derive(fresh, DOMAINS[mode])
    st = Stream(key, nonce)
    if mode == PASSWORD:
        text, h = ref_password(st, size, flags)
        return text, h
    if mode == MNEMONIC:
        return bip39_encode(words, st.read(16 if size == 12 else 32)), 128.0 if size == 12 else 256.0
    if mode == UUID:
        b = bytearray(st.read(16))
        b[6] = (b[6] & 0x0F) | 0x40
        b[8] = (b[8] & 0x3F) | 0x80
        return str(uuid.UUID(bytes=bytes(b))), 122.0
    raw = st.read(size // 8)
    if mode == HEX:
        t = raw.hex()
        return (t.upper() if flags & HEX_UPPER else t), float(size)
    if mode == BASE32:
        return base64.b32encode(raw).decode().rstrip("="), float(size)
    if mode == BASE58:
        return b58encode(raw), float(size)
    return base64.urlsafe_b64encode(raw).decode().rstrip("="), float(size)


def reference_kat(words):
    pool = Pool()
    credits = [pool.pointer(*f) for f in KAT_FEEDS]
    pool.seed(bytes(range(64)))
    out = {"credits": credits, "phys_bits": pool.bits, "phys_events": pool.events, "fp0": pool.fingerprint(), "cases": []}
    for i, (mode, size, flags, use_fresh) in enumerate(KAT_CASES):
        fresh = hashlib.sha256(b"kat" + struct.pack("<I", i)).digest() if use_fresh else None
        text, h = ref_generate(words, pool, mode, size, flags, fresh)
        out["cases"].append({"mode": mode, "size": size, "flags": flags, "out": text, "bits": h, "fp": pool.fingerprint()})
    out["stats"] = list(pool.stats())
    return out


def deci_ok(c_deci, bits):
    """C rounds down to 0.1 bit with its own log2; allow one step only at a boundary."""
    exact = bits * 10
    if c_deci == math.floor(exact + 1e-7):
        return True
    return abs(exact - round(exact)) < 1e-6 and abs(c_deci - exact) <= 1


def compare_kat(ref, got, who):
    check(got["credits"] == ref["credits"], f"{who}: physical credits {got['credits']} != {ref['credits']}")
    check(got["phys_bits"] == ref["phys_bits"] and got["phys_events"] == ref["phys_events"], f"{who}: physical counters")
    check(got["fp0"] == ref["fp0"], f"{who}: pool fingerprint after seeding")
    check(len(got["cases"]) == len(ref["cases"]), f"{who}: case count")
    for i, (r, g) in enumerate(zip(ref["cases"], got["cases"])):
        check(g["out"] == r["out"], f"{who}: case {i} output {g['out']!r} != {r['out']!r}")
        check(deci_ok(g["deci"], r["bits"]), f"{who}: case {i} entropy {g['deci']} vs {r['bits']:.4f}")
        check(g["fp"] == r["fp"], f"{who}: case {i} fingerprint")
    check(got["stats"] == ref["stats"], f"{who}: stats {got['stats']} != {ref['stats']}")


# ---------------------------------------------------------------- self checks of the reference

def check_reference(words):
    key = bytes(range(32))
    blk = chacha20_block(key, 1, bytes.fromhex("000000090000004a00000000"))
    check(blk.hex().startswith("10f1e7e4d13b5915500fdd1fa32071c4"), "reference ChaCha20 vs RFC 8439 2.3.2")
    st = Stream(key, bytes.fromhex("000000000000004a00000000"))
    st.read(64)  # RFC 8439 2.4.2 starts at block counter 1
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    ct = bytes(a ^ b for a, b in zip(pt, st.read(len(pt))))
    check(ct.hex().startswith("6e2e359a2568f98041ba0728dd0d6981") and ct.hex().endswith("874d"), "reference ChaCha20 vs RFC 8439 2.4.2")
    check(bip39_encode(words, bytes(16)) == " ".join(["abandon"] * 11 + ["about"]), "reference BIP-39 vector 1")
    check(bip39_encode(words, b"\xff" * 32) == " ".join(["zoo"] * 23 + ["vote"]), "reference BIP-39 vector 24 words")

    # The entropy formula against brute force on small alphabets.
    for sizes, length in (([2, 1], 3), ([2, 3], 4), ([1, 2, 2], 4), ([3, 1], 5)):
        probs = {}
        cls = [list(range(sum(sizes[:i]), sum(sizes[: i + 1]))) for i in range(len(sizes))]
        alpha = list(range(sum(sizes)))
        m = len(sizes)
        for forced in itertools.product(*cls):
            for rest in itertools.product(alpha, repeat=length - m):
                seq = list(forced) + list(rest)
                p0 = 1.0
                for s in sizes:
                    p0 /= s
                p0 /= len(alpha) ** (length - m)
                perms = list(itertools.permutations(range(length)))
                for perm in perms:
                    s = tuple(seq[perm[k]] for k in range(length))
                    probs[s] = probs.get(s, 0) + p0 / len(perms)
        brute = -sum(p * math.log2(p) for p in probs.values())
        check(abs(brute - password_entropy(length, sizes, True)) < 1e-9, f"entropy formula vs brute force {sizes} x{length}")


# ---------------------------------------------------------------- CLI

def run(cmd, ok=True):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        check(p.returncode == 0, f"{' '.join(cmd)} exited {p.returncode}: {p.stderr.strip()}")
    return p


def check_cli(cli, words, index):
    out = run([cli]).stdout
    check(re.fullmatch(r"[^\s]{24}\n", out) is not None, f"no-argument output {out!r}")
    check(run([cli, "--selftest"]).returncode == 0, "--selftest")
    v = run([cli, "--version"]).stdout
    check(v.startswith("entropy "), f"--version {v!r}")
    check("mnemonic" in run([cli, "--help"]).stdout, "--help")

    # Passwords: every option, length and class constraints.
    for args, length, flags in (([], 24, CLASSES | EACH), (["-l", "8"], 8, CLASSES | EACH),
                                (["-l", "128", "--no-ambiguous"], 128, CLASSES | EACH | NO_AMBIGUOUS),
                                (["--no-symbol", "--no-upper"], 24, LOWER | DIGIT | EACH),
                                (["--no-lower", "--no-digit", "--no-symbol"], 24, UPPER | EACH),
                                (["--no-each", "-l", "40"], 40, CLASSES)):
        lines = run([cli, "password", *args, "-n", "50"]).stdout.splitlines()
        check(len(lines) == 50 and len(set(lines)) == 50, f"password {args}: 50 distinct lines")
        cls = classes_of(flags)
        allowed = set(ch for c in cls for ch in c)
        for line in lines:
            check(len(line) == length and set(line) <= allowed, f"password {args}: {line!r}")
            if flags & EACH:
                check(all(set(line) & set(c) for c in cls), f"password {args}: a class is missing in {line!r}")

    # 200 mnemonics of each length, checksums recomputed here.
    for w in (12, 24):
        lines = run([cli, "mnemonic", "-w", str(w), "-n", "200"]).stdout.splitlines()
        check(len(lines) == 200, f"mnemonic -w {w}: 200 lines")
        for line in lines:
            check(len(line.split(" ")) == w and bip39_valid(words, index, line), f"mnemonic -w {w}: invalid {line!r}")
    check(bip39_valid(words, index, run([cli, "mnemonic"]).stdout.strip()), "mnemonic default")

    for bits in (128, 256, 512):
        for up in ([], ["--upper"]):
            for line in run([cli, "hex", "-b", str(bits), *up, "-n", "20"]).stdout.splitlines():
                pat = r"[0-9A-F]" if up else r"[0-9a-f]"
                check(re.fullmatch(pat + "{%d}" % (bits // 4), line) is not None, f"hex {bits} {up}: {line!r}")
    for bits, chars in ((160, 32), (256, 52)):
        for line in run([cli, "base32", "-b", str(bits), "-n", "50"]).stdout.splitlines():
            check(re.fullmatch(r"[A-Z2-7]{%d}" % chars, line) is not None, f"base32 {bits}: {line!r}")
            raw = base64.b32decode(line + "=" * (-len(line) % 8))
            check(len(raw) == bits // 8 and base64.b32encode(raw).decode().rstrip("=") == line, f"base32 round trip {line}")
    check(len(run([cli, "base32"]).stdout.strip()) == 32, "base32 default is 160 bits (32 characters, acuens/otp)")
    for bits in (128, 256):
        for line in run([cli, "base58", "-b", str(bits), "-n", "50"]).stdout.splitlines():
            check(set(line) <= set(B58) and len(b58decode(line)) <= bits // 8 and b58encode(b58decode(line).rjust(bits // 8, b"\0")) == line,
                  f"base58 {bits}: {line!r}")
        for line in run([cli, "base64url", "-b", str(bits), "-n", "50"]).stdout.splitlines():
            check(re.fullmatch(r"[A-Za-z0-9_-]{%d}" % math.ceil(bits / 6), line) is not None, f"base64url {bits}: {line!r}")
            raw = base64.urlsafe_b64decode(line + "=" * (-len(line) % 4))
            check(len(raw) == bits // 8 and base64.urlsafe_b64encode(raw).decode().rstrip("=") == line, f"base64url round trip {line}")
    for line in run([cli, "uuid", "-n", "100"]).stdout.splitlines():
        check(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", line) is not None, f"uuid {line!r}")
        u = uuid.UUID(line)
        check(u.version == 4 and u.variant == uuid.RFC_4122, f"uuid bits {line}")

    # --stats and --mix-hex: stdout stays one clean line, the report goes to stderr.
    p = run([cli, "hex", "--stats", "--mix-hex", "00ff10e0deadbeef"])
    check(re.fullmatch(r"[0-9a-f]{64}\n", p.stdout) is not None, f"--stats stdout {p.stdout!r}")
    check("fingerprint" in p.stderr and "bits/byte" in p.stderr and "mixed 8 bytes" in p.stderr, f"--stats stderr {p.stderr!r}")

    # Errors: bad options exit non-zero and print nothing on stdout.
    for bad in (["password", "-l", "7"], ["password", "-l", "129"], ["mnemonic", "-w", "13"], ["hex", "-b", "100"],
                ["base32", "-b", "128"], ["password", "--no-lower", "--no-upper", "--no-digit", "--no-symbol"],
                ["--mix-hex", "abc"], ["--mix-hex", "zz"], ["uuid", "-n", "0"], ["frobnicate"], ["hex", "--bogus"]):
        p = run([cli, *bad], ok=False)
        check(p.returncode != 0 and p.stdout == "", f"{bad} should fail cleanly (exit {p.returncode}, stdout {p.stdout!r})")


# ---------------------------------------------------------------- WASM binary

def leb(data, pos):
    v = shift = 0
    while True:
        b = data[pos]
        pos += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return v, pos


def check_wasm_binary(path):
    data = open(path, "rb").read()
    check(len(data) < WASM_MAX, f"{path}: {len(data)} bytes, limit {WASM_MAX}")
    check(data[:8] == b"\0asm\1\0\0\0", f"{path}: magic/version")
    pos, sections = 8, []
    while pos < len(data):
        sid = data[pos]
        size, pos = leb(data, pos + 1)
        sections.append((sid, data[pos: pos + size]))
        pos += size
    check(pos == len(data), "section sizes add up")
    ids = [s for s, _ in sections]
    custom = []
    for sid, body in sections:
        if sid == 0:
            n, p = leb(body, 0)
            custom.append(body[p: p + n].decode("utf-8", "replace"))
    check(not custom, f"custom sections present: {custom}")
    imports = 0
    for sid, body in sections:
        if sid == 2:
            imports, _ = leb(body, 0)
    check(imports == 0, f"{imports} imports")
    exports = {}
    for sid, body in sections:
        if sid == 7:
            n, p = leb(body, 0)
            for _ in range(n):
                ln, p = leb(body, p)
                name = body[p: p + ln].decode()
                p += ln
                kind = body[p]
                idx, p = leb(body, p + 1)
                exports[name] = kind
    check(sorted(exports) == WASM_EXPORTS, f"exports {sorted(exports)}")
    check(exports["memory"] == 2 and all(k == 0 for n, k in exports.items() if n != "memory"), "export kinds")
    mem = [body for sid, body in sections if sid == 5]
    check(len(mem) == 1, "one memory section")
    n, p = leb(mem[0], 0)
    flags, p = leb(mem[0], p)
    lo, p = leb(mem[0], p)
    hi, p = leb(mem[0], p) if flags & 1 else (None, p)
    check(n == 1 and lo == 2 and hi == 2, f"memory limits {lo}..{hi} pages, want fixed 2 (128 KiB)")
    low = data.lower()
    for needle in (b"emscripten", b"wasi", b"clang", b"llvm", b"/home", b"/users", b":\\", b".c\0", b".h\0"):
        check(needle not in low, f"{path} contains {needle!r}")
    return len(data), sorted(exports), ids


# ---------------------------------------------------------------- web/ static audit

CSP = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; "
       "font-src 'self'; manifest-src 'self'; worker-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none';")
WEB_FILES = ["index.html", "style.css", "fonts.css", "app.js", "sw.js", "manifest.webmanifest", "icon.svg",
             "icon-192.png", "entropy.wasm"]
SHARED = {"../", "../index.html", "../favicon.svg", "../fonts/wenkai-screen.woff2", "../fonts/wenkai-mono.woff2"}
COLORS = {
    "light": {"--bg": "#faf8f4", "--page-bg": "#f1ede5", "--fg": "#181715", "--fg-sub": "#363430",
              "--fg-muted": "#7e7970", "--line": "#dcd6ca", "--line-soft": "#e8e3d9", "--tag-bg": "#efebe2",
              "--tag-border": "#dfd9cc", "--accent": "#a84c12"},
    "dark": {"--bg": "#111315", "--page-bg": "#0b0d0e", "--fg": "#f0eee8", "--fg-sub": "#c5c3bb",
             "--fg-muted": "#7b7a74", "--line": "#282c32", "--line-soft": "#1f2328", "--tag-bg": "#1d2126",
             "--tag-border": "#2c323a", "--accent": "#d68a50"},
}


def css_vars(css, selector):
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    check(m is not None, f"style.css: no {selector} block")
    return dict(re.findall(r"(--[a-z-]+)\s*:\s*([^;]+);", m.group(1)))


def audit_web(d):
    def read(name):
        with open(os.path.join(d, name), encoding="utf-8") as f:
            return f.read()

    for name in WEB_FILES:
        check(os.path.isfile(os.path.join(d, name)), f"web/{name} is missing")
    html, css, fonts, js, sw = (read(n) for n in ("index.html", "style.css", "fonts.css", "app.js", "sw.js"))
    texts = {n: read(n) for n in WEB_FILES if not n.endswith((".png", ".wasm"))}

    # CSP: exact policy, first thing after the charset, nothing that weakens it.
    m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', html)
    check(m is not None and " ".join(m.group(1).split()) == CSP, "index.html: CSP meta differs from the required policy")
    check(html.index("Content-Security-Policy") < min(html.index("<link"), html.index("<script")), "CSP comes before any resource")
    for bad in ("unsafe-inline", "frame-ancestors", "'unsafe-eval'", "unsafe-hashes"):
        check(bad not in html, f"index.html contains {bad}")

    # No inline script, style or handler.
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.S):
        check("src=" in m.group(1) and not m.group(2).strip(), "index.html: inline <script>")
    check(re.search(r"<[^>]*\son[a-z]+\s*=", html, re.I) is None, "index.html: inline event handler")
    check(re.search(r"<[^>]*\sstyle\s*=", html, re.I) is None and "<style" not in html, "index.html: inline style")
    for name, text in texts.items():
        check("javascript:" not in text.lower(), f"{name}: javascript: URL")
    check(not re.search(r"\beval\s*\(|new Function|innerHTML|insertAdjacentHTML|document\.write", js), "app.js: eval or HTML injection")

    # External references: none, except <a href="https://..."> links and the SVG namespace.
    links = set(re.findall(r'<a\b[^>]*\shref="(https://[^"]+)"', html))
    for name, text in texts.items():
        for m in re.finditer(r"(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s\"'()<>]*", text):
            url = m.group(0)
            if name.endswith(".js") and re.match(r"//\s", text[m.start():m.start() + 3]):
                continue
            ok = (name == "index.html" and url in links) or (name == "icon.svg" and url == "http://www.w3.org/2000/svg")
            check(ok, f"{name}: external reference {url}")
    for name in ("index.html", "style.css", "fonts.css"):
        check(not re.search(r"""(src|href)\s*=\s*["']//|url\(\s*["']?//""", texts[name]), f"{name}: protocol-relative URL")
    check(all(u.startswith("https://github.com/acuens/") for u in links), f"links: {sorted(links)}")

    # Local references resolve: own files in web/, shared ones only from the site list.
    refs = re.findall(r'\s(?:src|href)="([^"#:]+)"', html) + re.findall(r"url\('([^']+)'\)", css + fonts)
    refs += re.findall(r"""['"]((?:\.\./)?[\w./-]+\.(?:wasm|css|js|svg|png|woff2|webmanifest))['"]""", js)
    for ref in refs:
        if ref.startswith("../"):
            check(ref in SHARED, f"reference outside the site's shared files: {ref}")
        else:
            check(os.path.isfile(os.path.join(d, ref)), f"missing local file: {ref}")

    # Type and colour, as on acuens.github.io.
    check(re.search(r"html\s*\{\s*font-synthesis:\s*none;\s*\}", css) is not None, "style.css: html { font-synthesis: none; }")
    check(re.search(r"button,\s*input,\s*select,\s*textarea\s*\{\s*font-family:\s*inherit;\s*\}", css) is not None,
          "style.css: form controls inherit the font")
    check(re.search(r"body\s*\{[^}]*font-family:\s*'WenKaiLocal'", css) is not None, "body font starts with WenKaiLocal")
    check(re.search(r"\.mono\s*\{[^}]*font-family:\s*'WenKaiMonoLocal'", css) is not None, ".mono starts with WenKaiMonoLocal")
    for fam, file in (("WenKaiLocal", "wenkai-screen.woff2"), ("WenKaiMonoLocal", "wenkai-mono.woff2")):
        check(re.search(r"font-family:\s*'%s';\s*src:\s*local\([^)]*\),\s*local\([^)]*\),\s*url\('\.\./fonts/%s'\) format\('woff2'\);"
                        r"\s*font-weight:\s*100 900;" % (fam, re.escape(file)), fonts) is not None, f"fonts.css: {fam}")
    for theme, sel in (("light", ':root, [data-theme="light"]'), ("dark", '[data-theme="dark"]')):
        got = css_vars(css, sel)
        for k, v in COLORS[theme].items():
            check(got.get(k) == v, f"{theme} {k} = {got.get(k)}, want {v}")
    for key in ("acuens_card_lang", "acuens_card_theme"):
        check(js.count(key) >= 2, f"app.js: localStorage key {key}")
    check("searchParams.set('lang'" in js and "q.get('theme')" in js, "app.js: ?lang= and ?theme=")
    check("touch-action: none" in css, "style.css: the pad sets touch-action: none")

    # PWA
    man = json.loads(texts["manifest.webmanifest"])
    want = {"name": "Acuens Entropy", "short_name": "Entropy", "display": "standalone", "start_url": "./",
            "scope": "./", "background_color": "#faf8f4", "theme_color": "#181715"}
    for k, v in want.items():
        check(man.get(k) == v, f"manifest {k} = {man.get(k)!r}")
    for icon in man["icons"]:
        check(os.path.isfile(os.path.join(d, icon["src"])), f"manifest icon {icon['src']}")
    check("const CACHE = 'acuens-entropy-v1';" in sw, "sw.js: versioned cache name")
    local = re.findall(r"'([^']+)'", sw[sw.index("const LOCAL"): sw.index("];", sw.index("const LOCAL"))])
    shared = re.findall(r"'([^']+)'", sw[sw.index("const SHARED"): sw.index("];", sw.index("const SHARED"))])
    for f in WEB_FILES:
        if f != "sw.js":
            check(f in local, f"sw.js does not precache {f}")
    for f in local:
        check(f == "./" or os.path.isfile(os.path.join(d, f)), f"sw.js precaches a missing file {f}")
    check(set(shared) == {"../fonts/wenkai-screen.woff2", "../fonts/wenkai-mono.woff2", "../favicon.svg"}, "sw.js shared files")
    check("origin !== self.location.origin" in sw and "req.method !== 'GET'" in sw, "sw.js: same-origin GET only")
    png = open(os.path.join(d, "icon-192.png"), "rb").read()
    check(png[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", png[16:24]) == (192, 192) and len(png) < 3072,
          f"icon-192.png: 192x192 and < 3 KB ({len(png)} bytes)")
    built = os.path.join(ROOT, "build", "entropy.wasm")
    if os.path.isfile(built):
        check(open(built, "rb").read() == open(os.path.join(d, "entropy.wasm"), "rb").read(), "web/entropy.wasm is the build")
    print(f"audit web: 0 external resources, exact CSP, no inline script/style/handlers, WenKai fonts and "
          f"acuens.github.io colours, localStorage keys, PWA manifest and offline cache ({checks} checks)")


# ---------------------------------------------------------------- privacy audit

def audit_privacy(root, identity_required=True):
    # Built from pieces so that this file does not match itself.
    words = [b"de" + b"an", b"iz" + b"an", b"root" + b"drift", b"c:" + b"\\users", b"d:" + b"\\home",
             b"c:" + b"/users", b"d:" + b"/home", b"/c/" + b"users", b"/d/" + b"home"]
    identity = "Acuens <367625276+acuens@users.noreply.github.com>"
    web_flow = "GitHub <noreply@github.com>"  # committer of commits merged on github.com
    if os.path.isdir(os.path.join(root, ".git")):
        out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True).stdout
        files = sorted(set(p for p in out.decode().split("\0") if p and os.path.isfile(os.path.join(root, p))))
    else:
        files = []
        for base, dirs, names in os.walk(root):
            dirs[:] = [x for x in dirs if x not in (".git", "build", ".venv")]
            files += [os.path.relpath(os.path.join(base, n), root) for n in names]
    for f in files:
        data = open(os.path.join(root, f), "rb").read().lower()
        for w in words:
            check(w not in data and w not in f.lower().encode(), f"{f} contains a private word or path")
    commits = 0
    if os.path.isdir(os.path.join(root, ".git")):
        log = subprocess.run(["git", "-C", root, "log", "--all", "--format=%an <%ae>%x00%cn <%ce>%x00%B%x01"],
                             capture_output=True, text=True)
        if log.returncode == 0:
            for entry in filter(None, (e.strip() for e in log.stdout.split("\x01"))):
                author, committer, body = entry.split("\x00", 2)
                commits += 1
                if identity_required:
                    check(author == identity and committer in (identity, web_flow), f"commit identity {author} / {committer}")
                for w in words:
                    check(w.decode() not in (author + committer + body).lower(), "a commit contains a private word or path")
    print(f"audit privacy: {len(files)} files and {commits} commits: 0 private names or local paths"
          + (f", every commit by {identity}" if commits and identity_required else ""))


def glyphs(d):
    chars = set()
    for name in ("index.html", "app.js"):
        with open(os.path.join(d, name), encoding="utf-8") as f:
            chars |= {c for c in f.read() if ord(c) > 0x7E}
    text = "".join(sorted(chars))
    sys.stdout.reconfigure(encoding="utf-8")
    print(f"{len(text)} non-ASCII characters in web/index.html and web/app.js (for pyftsubset --text-file):")
    print(text)


# ---------------------------------------------------------------- main

def find_js(choice):
    for c in ([choice] if choice else ["bun", "node"]):
        p = shutil.which(c)
        if p:
            return p
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli")
    ap.add_argument("--kat", help="test_core binary (prints the KAT scenario)")
    ap.add_argument("--wasm")
    ap.add_argument("--js", help="JavaScript runtime for the WASM run (default: bun, then node)")
    ap.add_argument("--require-js", action="store_true")
    ap.add_argument("--print-kat", action="store_true", help="print the reference KAT and exit")
    ap.add_argument("--audit-web", metavar="DIR", help="static audit of the web app, then exit")
    ap.add_argument("--audit-privacy", metavar="DIR", help="private names and paths in the repository, then exit")
    ap.add_argument("--any-author", action="store_true", help="with --audit-privacy: skip the commit identity check")
    ap.add_argument("--glyphs", metavar="DIR", help="print the non-ASCII characters of the web app, then exit")
    a = ap.parse_args()
    if a.audit_web or a.audit_privacy or a.glyphs:
        if a.audit_web:
            audit_web(a.audit_web)
        if a.audit_privacy:
            audit_privacy(a.audit_privacy, not a.any_author)
        if a.glyphs:
            glyphs(a.glyphs)
        return
    for k in ("cli", "kat", "wasm"):  # Windows CreateProcess wants absolute paths
        if getattr(a, k):
            setattr(a, k, os.path.abspath(getattr(a, k)))

    words = load_words()
    check(len(words) == 2048 and words == sorted(words) and len(set(w[:4] for w in words)) == 2048, "word list shape")
    check(hashlib.sha256(("\n".join(words) + "\n").encode()).hexdigest() == ENGLISH_SHA256, "word list is BIP-39 english.txt")
    index = {w: i for i, w in enumerate(words)}
    ref = reference_kat(words)
    if a.print_kat:
        print(json.dumps(ref, indent=1))
        return
    check_reference(words)
    for c in ref["cases"]:
        if c["mode"] == MNEMONIC:
            check(bip39_valid(words, index, c["out"]), "reference mnemonic checksum")
    print(f"cross_check: word list and reference implementation OK ({checks} checks)")

    if a.kat:
        got = json.loads(run([a.kat, "--kat"]).stdout)
        compare_kat(ref, got, "native")
        print(f"cross_check: native KAT equals the Python reference ({len(ref['cases'])} outputs, all 7 modes)")
    if a.cli:
        check_cli(a.cli, words, index)
        print(f"cross_check: CLI OK (200 + 200 mnemonics, every mode and option) ({checks} checks)")
    if a.wasm:
        size, exports, _ = check_wasm_binary(a.wasm)
        print(f"cross_check: entropy.wasm: {size} bytes, 0 imports, {len(exports)} exports, no custom sections")
        js = find_js(a.js)
        if js:
            p = run([js, os.path.join(ROOT, "test", "wasm_node_check.mjs"), a.wasm])
            got = json.loads(p.stdout)
            check(got["selftest"] == 0, f"wasm_selftest() returned {got['selftest']}")
            compare_kat(ref, got["kat"], "wasm")
            print(f"cross_check: {got['engine']}: wasm_selftest() PASS, KAT equals the reference, "
                  f"{got['checks']} JS-side checks")
        elif a.require_js:
            check(False, "no JavaScript runtime (bun or node) for the WASM run")
        else:
            print("cross_check: no bun or node: WASM run skipped")
    print(f"cross_check: PASS ({checks} checks)")


if __name__ == "__main__":
    main()
