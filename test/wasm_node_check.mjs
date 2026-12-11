// Runs entropy.wasm in a real WebAssembly engine (node: V8, bun: JavaScriptCore).
//
//   node test/wasm_node_check.mjs build/entropy.wasm    (or: bun test/wasm_node_check.mjs ...)
//
// Checks: 0 imports and the export allow-list, a fixed 2-page memory that cannot
// grow, wasm_selftest(), refusal before the OS seed, every mode on random seeds,
// and wasm_wipe(). Prints one JSON object, including the fixed scenario of
// test/cross_check.py, which compares it with the Python reference and the native
// build. Exits 1 on the first failed check. No dependencies.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const EXPORTS = ['memory', 'wasm_feed_phys', 'wasm_generate', 'wasm_in_ptr', 'wasm_init', 'wasm_out_ptr',
  'wasm_phys_bits', 'wasm_phys_events', 'wasm_pool_fp', 'wasm_seed_os', 'wasm_selftest', 'wasm_stats', 'wasm_wipe'];
const [PASSWORD, MNEMONIC, HEX, BASE32, BASE58, BASE64URL, UUID] = [1, 2, 3, 4, 5, 6, 7];
const LOWER = 1, UPPER = 2, DIGIT = 4, SYMBOL = 8, NO_AMBIGUOUS = 16, EACH = 32, HEX_UPPER = 64;
const CLASSES = LOWER | UPPER | DIGIT | SYMBOL;
// Same scenario as KAT_FEEDS / KAT_CASES in test/cross_check.py.
const KAT_FEEDS = Array.from({ length: 10 }, (_, i) => [100 + 7 * i, 50 + (i * i) % 13, i === 3 ? 0 : 1000 + 37 * i, 1 + i % 3]);
const KAT_CASES = [
  [HEX, 256, 0, 1], [PASSWORD, 24, CLASSES | EACH, 1], [PASSWORD, 8, LOWER | DIGIT | EACH, 1],
  [PASSWORD, 128, CLASSES | EACH | NO_AMBIGUOUS, 0], [PASSWORD, 32, CLASSES, 1], [PASSWORD, 20, SYMBOL | EACH, 1],
  [MNEMONIC, 12, 0, 1], [MNEMONIC, 24, 0, 0], [HEX, 128, 0, 1], [HEX, 256, HEX_UPPER, 1], [HEX, 512, 0, 0],
  [BASE32, 160, 0, 1], [BASE32, 256, 0, 1], [BASE58, 128, 0, 1], [BASE58, 256, 0, 0],
  [BASE64URL, 128, 0, 1], [BASE64URL, 256, 0, 1], [UUID, 0, 0, 1],
];

let checks = 0;
function check(cond, msg) {
  checks++;
  if (!cond) {
    console.error('wasm_node_check: FAIL: ' + msg);
    process.exit(1);
  }
}

const bytes = readFileSync(process.argv[2]);
const module = await WebAssembly.compile(bytes);
check(WebAssembly.Module.imports(module).length === 0, 'the module has imports');
const exportNames = WebAssembly.Module.exports(module).map(e => e.name).sort();
check(JSON.stringify(exportNames) === JSON.stringify(EXPORTS), 'exports: ' + exportNames.join(' '));
const { exports: w } = await WebAssembly.instantiate(module, {});

const IN = w.wasm_in_ptr(), OUT = w.wasm_out_ptr();
const mem = () => new Uint8Array(w.memory.buffer);
const u32 = off => new DataView(w.memory.buffer).getUint32(OUT + off, true);
const text = () => new TextDecoder().decode(mem().subarray(OUT + 8, OUT + 8 + u32(4)));
const fingerprint = () => (w.wasm_pool_fp(), new TextDecoder().decode(mem().subarray(OUT, OUT + 16)));
const zero = (off, n) => mem().subarray(off, off + n).every(b => b === 0);
const random = n => crypto.getRandomValues(new Uint8Array(n));

check(w.memory.buffer.byteLength === 131072, 'memory is 128 KiB');
let grew = true;
try { w.memory.grow(1); } catch { grew = false; }
check(!grew && w.memory.buffer.byteLength === 131072, 'memory cannot grow');
check(w.wasm_init() === 1, 'ABI version 1');

const selftest = w.wasm_selftest();
const selftestChecks = u32(0);
check(selftest === 0, 'wasm_selftest() = ' + selftest);

// Nothing before the OS seed; a short seed is refused.
w.wasm_init();
for (let m = PASSWORD; m <= UUID; m++) check(w.wasm_generate(m, 0, CLASSES | EACH, 0) === -1, 'mode ' + m + ' before the seed');
check(w.wasm_stats() === -1, 'stats before the seed');
mem().set(random(31), IN);
check(w.wasm_seed_os(31) === -3, 'a 31-byte seed is refused');
check(w.wasm_seed_os(257) === -2, 'a seed longer than the buffer is refused');

// The fixed scenario.
w.wasm_init();
const credits = KAT_FEEDS.map(f => w.wasm_feed_phys(...f));
mem().set(Uint8Array.from({ length: 64 }, (_, i) => i), IN);
check(w.wasm_seed_os(64) === 0, 'seed');
check(zero(IN, 64), 'the seed is cleared from the input buffer');
const kat = { credits, phys_bits: w.wasm_phys_bits(), phys_events: w.wasm_phys_events(), fp0: fingerprint(), cases: [] };
KAT_CASES.forEach(([mode, size, flags, useFresh], i) => {
  const label = new Uint8Array(7);
  label.set([0x6b, 0x61, 0x74]);
  new DataView(label.buffer).setUint32(3, i, true);
  if (useFresh) mem().set(createHash('sha256').update(label).digest(), IN);
  const n = w.wasm_generate(mode, size, flags, useFresh ? 32 : 0);
  check(n > 0 && u32(4) === n, 'case ' + i + ' returned ' + n);
  check(zero(IN, 32), 'fresh bytes are cleared');
  kat.cases.push({ out: text(), deci: u32(0), fp: fingerprint() });
});
check(w.wasm_stats() === 0, 'stats');
kat.stats = [u32(4), u32(8)];

// Every mode on random seeds.
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const shapes = [
  [PASSWORD, 24, CLASSES | EACH, /^[a-zA-Z0-9!@#$%^&*()\-_=+[\]{}.,?]{24}$/, 1528],
  [PASSWORD, 128, CLASSES | EACH | NO_AMBIGUOUS, /^[a-km-zA-HJ-NP-Z2-9!@#$%^&*()\-_=+[\]{}.,?]{128}$/, 8045],
  [PASSWORD, 8, LOWER | DIGIT | EACH, /^(?=.*[0-9])(?=.*[a-z])[a-z0-9]{8}$/, 411],
  [MNEMONIC, 12, 0, /^[a-z]{3,8}( [a-z]{3,8}){11}$/, 1280],
  [MNEMONIC, 24, 0, /^[a-z]{3,8}( [a-z]{3,8}){23}$/, 2560],
  [HEX, 128, 0, /^[0-9a-f]{32}$/, 1280], [HEX, 256, HEX_UPPER, /^[0-9A-F]{64}$/, 2560], [HEX, 512, 0, /^[0-9a-f]{128}$/, 5120],
  [BASE32, 160, 0, /^[A-Z2-7]{32}$/, 1600], [BASE32, 256, 0, /^[A-Z2-7]{52}$/, 2560],
  [BASE58, 128, 0, new RegExp('^[' + B58 + ']{16,22}$'), 1280], [BASE58, 256, 0, new RegExp('^[' + B58 + ']{32,44}$'), 2560],
  [BASE64URL, 128, 0, /^[A-Za-z0-9_-]{22}$/, 1280], [BASE64URL, 256, 0, /^[A-Za-z0-9_-]{43}$/, 2560],
  [UUID, 0, 0, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, 1220],
];
const t0 = performance.now();
let generated = 0;
for (let round = 0; round < 20; round++) {
  w.wasm_init();
  mem().set(random(64), IN);
  check(w.wasm_seed_os(64) === 0, 'random seed');
  for (let k = 0; k < 40; k++) w.wasm_feed_phys(k * 13 % 400, k * 7 % 300, 800 + k, 1 + k % 3);
  for (const [mode, size, flags, re, deci] of shapes) {
    const seen = new Set();
    for (let j = 0; j < 5; j++) {
      mem().set(random(32), IN);
      const n = w.wasm_generate(mode, size, flags, 32);
      const t = text();
      check(n === t.length && re.test(t) && u32(0) === deci, `mode ${mode}/${size}: ${t} (${u32(0)})`);
      seen.add(t);
      generated++;
    }
    check(seen.size === 5, `mode ${mode}/${size}: repeated output`);
  }
  check(w.wasm_stats() === 0 && u32(0) === 4096 && u32(4) >= 470 && u32(4) <= 530 && u32(8) >= 7900 && u32(8) <= 8000,
    `stats ${u32(4)} ${u32(8)}`);
}
const ms = performance.now() - t0;

// wasm_wipe clears the pool and both buffers.
w.wasm_wipe();
check(zero(IN, 256) && zero(OUT, 1024), 'buffers are zero after wipe');
check(w.wasm_phys_bits() === 0 && w.wasm_phys_events() === 0, 'counters are zero after wipe');
check(w.wasm_generate(UUID, 0, 0, 0) === -1, 'no output after wipe until the next seed');

const engine = typeof Bun !== 'undefined'
  ? `JavaScriptCore (bun ${Bun.version})`
  : `V8 ${process.versions.v8} (node ${process.versions.node})`;
console.log(JSON.stringify({
  engine, bytes: bytes.length, exports: exportNames, selftest, selftest_checks: selftestChecks,
  random_outputs: generated, random_ms: Math.round(ms), kat, checks,
}));
