// acuens/entropy web front end. Every result comes from entropy.wasm, seeded
// with crypto.getRandomValues; pointer movements on the pad are mixed in.
// No network access beyond this site's own files (see the CSP in index.html).
'use strict';

const COPY = {
  zh: {
    title: 'Acuens Entropy — 离线随机密钥生成器',
    tagline: '离线生成密码、BIP-39 助记词与随机密钥。',
    intro: '以操作系统 CSPRNG 作为 256 bit 安全基线，再把鼠标或手指的轨迹经 HKDF-SHA256 混入熵池，作为纵深防御。核心是纯 C 编写的 WebAssembly，0 外部导入、0 网络请求，断网后也能使用。',
    hGen: '生成', mPassword: '密码', mMnemonic: '助记词 (BIP-39)',
    length: '长度', noAmbiguous: '剔除易混字符 0 O 1 l I', each: '每类至少一个',
    w12: '12 词', w24: '24 词', upper: '大写',
    noteMnemonic: 'BIP-39 英文词表，末词含 SHA-256 校验和。请离线抄写，不要截图或放进云同步。',
    noteBase32: '160 bit（32 个字符）与 acuens/otp 的 TOTP 密钥格式一致。RFC 4648，无填充。',
    noteBase58: '比特币 Base58 字母表，不含 0 O I l。',
    noteBase64: 'RFC 4648 第 5 节的 URL 安全字母表，无 = 填充。',
    noteUuid: 'RFC 9562 第 4 版：122 bit 随机，版本位与变体位按标准设置。',
    entropyLabel: '理论熵', regenerate: '重新生成', copy: '复制', copied: '已复制', selected: '已选中，请手动复制',
    wipe: '清空并擦除',
    hPad: '物理熵混合', padHint: '在这里移动鼠标，或用手指滑动',
    osLabel: 'OS CSPRNG 基线', osReady: '256 bits · 已就绪', osLoading: '加载中…',
    osWiped: '已擦除 · 下次生成时重新注入', osFailed: '不可用',
    physLabel: '物理混合熵', samples: '个样本', fpLabel: '熵池指纹',
    padNote: '每个样本最多计 2 bit，且只在时间与位置都变化时计入，总数封顶 256。这是保守的估计，用来说明混入了多少，不代表比系统随机数更安全。',
    selftest: '自检', checks: '项', sample: '4096 字节抽样',
    ones: '1 比特', shannon: 'bits/字节',
    hNotes: '原理与安全边界',
    n1: '随机性的基线来自操作系统：页面打开时从 crypto.getRandomValues 取 64 字节注入熵池，之后每次生成再取 32 字节。没有系统随机数，WASM 核心拒绝输出任何结果。',
    n2: '物理熵是纵深防御：鼠标或手指的坐标与时间差经 SHA-256 与 HKDF-SHA256 混入。即使系统随机数或物理采样有一方存在未知偏差，输出依然与随机不可区分。它不会让结果比系统随机数「更安全」。',
    n3: '前向棘轮：每次输出后，熵池密钥被 HKDF 派生的新值覆盖，旧输出推不出之前或之后的状态。熵池指纹是单向摘要，只用来观察熵池在变化。',
    n4: '局限：浏览器扩展、被入侵的系统、剪贴板历史与云同步、屏幕录制都可能看到结果。「清空并擦除」会清零 WASM 内存，但 JavaScript 字符串和页面文字无法被可靠擦除。重要的密钥，建议在离线设备上用命令行版生成。',
    n5: '离线可用：页面、WASM 与字体由 Service Worker 缓存，断网后可直接打开。没有统计脚本，没有第三方资源，CSP 禁止一切外部连接。',
    n6: '命令行版：Linux、macOS、Windows 各一个单文件，与本页共用同一份 C 核心。每个版本附 SHA-256 校验和与 GitHub 构建溯源证明：',
    releases: '下载与发布说明',
    loadError: '无法加载 entropy.wasm。请通过 http(s) 打开本页（不支持 file://），并使用支持 WebAssembly 的浏览器。',
    selftestError: '自检未通过（第 {n} 项），已停止生成。',
    genError: '生成失败（错误码 {n}）。',
    themeLight: '浅色', themeDark: '深色'
  },
  en: {
    title: 'Acuens Entropy — offline random key generator',
    tagline: 'Passwords, BIP-39 mnemonics and random keys, generated offline.',
    intro: 'The OS CSPRNG is the 256-bit baseline; your mouse or finger movements are mixed into the pool with HKDF-SHA256 as defense in depth. The core is WebAssembly written in pure C: zero imports, zero network requests, and it works offline.',
    hGen: 'Generate', mPassword: 'Password', mMnemonic: 'Mnemonic (BIP-39)',
    length: 'Length', noAmbiguous: 'Skip look-alikes 0 O 1 l I', each: 'At least one of each',
    w12: '12 words', w24: '24 words', upper: 'Upper case',
    noteMnemonic: 'BIP-39 English word list; the last word carries a SHA-256 checksum. Write it down offline; do not screenshot it or put it in cloud sync.',
    noteBase32: '160 bits (32 characters) is the TOTP secret format of acuens/otp. RFC 4648, no padding.',
    noteBase58: 'Bitcoin Base58 alphabet, without 0 O I l.',
    noteBase64: 'URL-safe alphabet of RFC 4648 section 5, no = padding.',
    noteUuid: 'RFC 9562 version 4: 122 random bits, version and variant bits set as specified.',
    entropyLabel: 'Entropy', regenerate: 'Regenerate', copy: 'Copy', copied: 'Copied', selected: 'Selected: copy it manually',
    wipe: 'Clear & wipe',
    hPad: 'Physical entropy', padHint: 'Move your mouse here, or swipe with a finger',
    osLabel: 'OS CSPRNG baseline', osReady: '256 bits · ready', osLoading: 'loading…',
    osWiped: 'wiped · reseeded on the next result', osFailed: 'unavailable',
    physLabel: 'Physical mix', samples: 'samples', fpLabel: 'Pool fingerprint',
    padNote: 'Each sample counts for at most 2 bits, only when both time and position change, up to 256 in total. It is a conservative estimate of what was mixed in, not a claim of being safer than the OS generator.',
    selftest: 'Self-test', checks: 'checks', sample: '4096-byte sample',
    ones: 'one bits', shannon: 'bits/byte',
    hNotes: 'How it works, and its limits',
    n1: 'The baseline is the operating system: on load, 64 bytes from crypto.getRandomValues seed the pool, and every result draws 32 more. Without OS randomness the WASM core refuses to output anything.',
    n2: 'Physical entropy is defense in depth: pointer coordinates and time steps are mixed in with SHA-256 and HKDF-SHA256. Should either the OS generator or the physical samples be biased in some unknown way, the output stays indistinguishable from random. It does not make results “safer” than the OS generator.',
    n3: 'Forward ratchet: after every result, the pool key is overwritten by a new HKDF output, so an old result reveals nothing about earlier or later state. The pool fingerprint is a one-way digest, shown only so you can watch the pool change.',
    n4: 'Limits: browser extensions, a compromised system, clipboard history and sync, and screen recording can all see results. “Clear & wipe” zeroes the WASM memory, but JavaScript strings and page text cannot be reliably erased. For keys that matter, use the command-line build on an offline machine.',
    n5: 'Works offline: the page, the WASM module and the fonts are cached by a service worker. No analytics, no third-party resources; the CSP forbids every external connection.',
    n6: 'Command line: one file each for Linux, macOS and Windows, built from the same C core as this page. Every release ships SHA-256 checksums and a GitHub build provenance attestation:',
    releases: 'Downloads and release notes',
    loadError: 'Could not load entropy.wasm. Open this page over http(s) (file:// is not supported) in a browser with WebAssembly.',
    selftestError: 'Self-test failed (check {n}); generation is stopped.',
    genError: 'Generation failed (error {n}).',
    themeLight: 'Light', themeDark: 'Dark'
  }
};

const PASSWORD = 1, MNEMONIC = 2, HEX = 3, BASE32 = 4, BASE58 = 5, BASE64URL = 6, UUID = 7;
const PW_LOWER = 1, PW_UPPER = 2, PW_DIGIT = 4, PW_SYMBOL = 8, PW_NO_AMBIGUOUS = 16, PW_EACH = 32, HEX_UPPER = 64;
const $ = id => document.getElementById(id);

// ---- language and theme, shared with acuens.github.io ----

function initialState() {
  const q = new URLSearchParams(location.search);
  let saved = {};
  try {
    saved = { lang: localStorage.getItem('acuens_card_lang'), theme: localStorage.getItem('acuens_card_theme') };
  } catch (_) { /* storage disabled */ }
  const navLang = (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
  const pick = (v, ok) => ok.includes(v) ? v : null;
  return {
    lang: pick(q.get('lang'), ['zh', 'en']) || pick(saved.lang, ['zh', 'en']) || navLang,
    theme: pick(q.get('theme'), ['light', 'dark']) || pick(saved.theme, ['light', 'dark']) || 'light'
  };
}

const ui = Object.assign(initialState(), {
  mode: PASSWORD, len: 24, classes: PW_LOWER | PW_UPPER | PW_DIGIT | PW_SYMBOL, noAmb: false, each: true,
  sizes: { [MNEMONIC]: 24, [HEX]: 256, [BASE32]: 160, [BASE58]: 256, [BASE64URL]: 256 },
  hexUpper: false
});
const t = key => COPY[ui.lang][key];

// The page is deployed at acuens.github.io/entropy/, next to the site's shared
// ../fonts/ and ../favicon.svg. Served on its own (web/ as the server root), those
// do not exist, so they are only linked when the page is not at the root.
const inSite = /^https?:$/.test(location.protocol) && location.pathname.replace(/[^/]*$/, '') !== '/';
if (inSite) {
  const css = document.createElement('link');
  css.rel = 'stylesheet';
  css.href = 'fonts.css';
  document.head.appendChild(css);
  $('favicon').href = '../favicon.svg';
}
if (location.protocol === 'file:') $('home-link').href = '../index.html';

function syncUrl() {
  try {
    const u = new URL(location.href);
    u.searchParams.set('lang', ui.lang);
    u.searchParams.set('theme', ui.theme);
    history.replaceState(null, '', u.toString());
  } catch (_) { /* file: */ }
}

function renderChrome() {
  document.documentElement.lang = ui.lang === 'zh' ? 'zh-CN' : 'en';
  document.documentElement.setAttribute('data-theme', ui.theme);
  document.title = t('title');
  for (const el of document.querySelectorAll('[data-t]')) el.textContent = t(el.dataset.t);
  $('btn-zh').classList.toggle('active', ui.lang === 'zh');
  $('btn-en').classList.toggle('active', ui.lang === 'en');
  $('btn-theme').textContent = ui.theme === 'light' ? t('themeDark') : t('themeLight');
  try {
    localStorage.setItem('acuens_card_lang', ui.lang);
    localStorage.setItem('acuens_card_theme', ui.theme);
  } catch (_) { /* storage disabled */ }
  syncUrl();
  renderPool();
  renderTech();
  renderResult();
}

function renderControls() {
  for (const b of document.querySelectorAll('#modes button')) {
    const on = Number(b.dataset.mode) === ui.mode;
    b.classList.toggle('active', on);
    b.setAttribute('aria-pressed', String(on));
  }
  for (const o of document.querySelectorAll('.opts')) {
    const m = Number(o.dataset.for);
    o.hidden = m !== ui.mode;
    for (const b of o.querySelectorAll('[data-size] button')) {
      const on = Number(b.dataset.v) === ui.sizes[m];
      b.classList.toggle('active', on);
      b.setAttribute('aria-pressed', String(on));
    }
  }
  $('pw-len').value = String(ui.len);
  $('pw-len-val').textContent = String(ui.len);
}

// ---- WASM ----

const core = {
  w: null, IN: 0, OUT: 0, bytes: 0, sha: '', checks: 0, selftest: null,
  seeded: false, wiped: false, failed: '', text: '', deci: 0, stats: null
};

function mem() { return new Uint8Array(core.w.memory.buffer); }
function u32(off) { return new DataView(core.w.memory.buffer).getUint32(core.OUT + off, true); }
function clearOut(n) { mem().fill(0, core.OUT, core.OUT + n); }
function osBytes(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  mem().set(b, core.IN);
  b.fill(0);
}

async function loadWasm() {
  const res = await fetch('entropy.wasm');
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const buf = await res.arrayBuffer();
  core.bytes = buf.byteLength;
  if (crypto.subtle) {
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
    core.sha = Array.from(d, x => x.toString(16).padStart(2, '0')).join('');
  }
  const { instance } = await WebAssembly.instantiate(buf, {});
  core.w = instance.exports;
  core.w.wasm_init();
  core.IN = core.w.wasm_in_ptr();
  core.OUT = core.w.wasm_out_ptr();
  core.selftest = core.w.wasm_selftest();
  core.checks = u32(0);
  clearOut(4);
}

function seed() {
  osBytes(64);
  core.seeded = core.w.wasm_seed_os(64) === 0;
  core.wiped = false;
}

function params() {
  if (ui.mode === PASSWORD) {
    let f = ui.classes;
    if (ui.noAmb) f |= PW_NO_AMBIGUOUS;
    if (ui.each) f |= PW_EACH;
    return [ui.len, f];
  }
  if (ui.mode === HEX) return [ui.sizes[HEX], ui.hexUpper ? HEX_UPPER : 0];
  return [ui.sizes[ui.mode] || 0, 0];
}

function generate() {
  if (!core.w || core.failed) return;
  if (!core.seeded) seed();
  const [size, flags] = params();
  osBytes(32); // fresh OS bytes for this result only
  const n = core.w.wasm_generate(ui.mode, size, flags, 32);
  if (n < 0) {
    core.failed = t('genError').replace('{n}', String(n));
  } else {
    core.deci = u32(0);
    core.text = new TextDecoder().decode(mem().subarray(core.OUT + 8, core.OUT + 8 + n));
    clearOut(8 + n); // the copy in JS is the only one left
    if (core.w.wasm_stats() === 0) {
      core.stats = [u32(4), u32(8)];
      clearOut(12);
    }
  }
  sinceRegen = 0;
  lastRegen = performance.now();
  renderResult();
  renderPool();
  renderTech();
}

function wipe() {
  if (!core.w) return;
  core.w.wasm_wipe();
  core.seeded = false;
  core.wiped = true;
  core.text = '';
  core.deci = 0;
  core.stats = null;
  clearPad();
  renderResult();
  renderPool();
  renderTech();
}

// ---- rendering ----

function renderResult() {
  const out = $('out');
  out.textContent = '';
  out.classList.toggle('error', Boolean(core.failed));
  if (core.failed) {
    out.textContent = core.failed;
  } else if (core.text && ui.mode === MNEMONIC && core.text.includes(' ')) {
    const ol = document.createElement('ol');
    ol.className = 'words';
    core.text.split(' ').forEach((word, i) => {
      const li = document.createElement('li');
      const n = document.createElement('span');
      n.className = 'n tnum';
      n.textContent = String(i + 1);
      const s = document.createElement('span');
      s.textContent = word;
      li.append(n, s);
      ol.appendChild(li);
    });
    out.appendChild(ol);
  } else {
    out.textContent = core.text;
  }
  $('bits').textContent = core.text ? (core.deci / 10).toFixed(1) + ' bits' : '—';
  const ready = Boolean(core.w) && !core.failed;
  $('btn-gen').disabled = !ready;
  $('btn-copy').disabled = !ready || !core.text;
  $('btn-wipe').disabled = !ready;
}

function renderPool() {
  const os = $('os-state');
  os.className = '';
  if (core.failed && !core.w) {
    os.textContent = t('osFailed');
    os.className = 'bad';
  } else if (core.wiped) {
    os.textContent = t('osWiped');
  } else if (core.seeded) {
    os.textContent = t('osReady');
    os.className = 'ok';
  } else {
    os.textContent = t('osLoading');
  }
  const bits = core.w ? core.w.wasm_phys_bits() : 0;
  const events = core.w ? core.w.wasm_phys_events() : 0;
  $('phys-bar').style.width = (bits / 256 * 100).toFixed(1) + '%';
  $('phys-state').textContent = `${bits} / 256 bits · ${events.toLocaleString(ui.lang === 'zh' ? 'zh-CN' : 'en')} ${t('samples')}`;
  if (core.w && core.seeded) {
    core.w.wasm_pool_fp();
    $('fp').textContent = new TextDecoder().decode(mem().subarray(core.OUT, core.OUT + 16));
    clearOut(16);
  } else {
    $('fp').textContent = '—';
  }
}

function renderTech() {
  const st = $('st');
  if (core.selftest === null) {
    st.textContent = '—';
    st.className = '';
  } else if (core.selftest === 0) {
    st.textContent = `PASS (${core.checks} ${t('checks')})`;
    st.className = 'ok';
  } else {
    st.textContent = `FAIL #${core.selftest}`;
    st.className = 'bad';
  }
  const loc = ui.lang === 'zh' ? 'zh-CN' : 'en';
  $('wasm-size').textContent = core.bytes ? core.bytes.toLocaleString(loc) + (ui.lang === 'zh' ? ' 字节' : ' bytes') : '—';
  $('wasm-sha').textContent = core.sha ? core.sha.slice(0, 16) + '…' : '—';
  $('wasm-sha').title = core.sha;
  $('sample').textContent = core.stats
    ? `${(core.stats[0] / 10).toFixed(1)}% ${t('ones')} · ${(core.stats[1] / 1000).toFixed(3)} ${t('shannon')}`
    : '—';
}

// ---- pointer pad ----

const pad = $('pad');
const pctx = pad.getContext('2d');
let lastT = 0, sinceRegen = 0, lastRegen = 0, frame = 0;
const pending = [];

function sizePad() {
  const dpr = window.devicePixelRatio || 1;
  pad.width = Math.max(1, Math.round(pad.clientWidth * dpr));
  pad.height = Math.max(1, Math.round(pad.clientHeight * dpr));
}

function clearPad() {
  pctx.clearRect(0, 0, pad.width, pad.height);
  $('pad-wrap').classList.remove('used');
  pending.length = 0;
}

function kindOf(type) {
  return type === 'mouse' ? 1 : type === 'touch' ? 2 : type === 'pen' ? 3 : 0;
}

function onPointer(e) {
  if (!core.w || core.failed) return;
  const rect = pad.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  const list = typeof e.getCoalescedEvents === 'function' ? e.getCoalescedEvents() : [];
  for (const ev of list.length ? list : [e]) {
    const x = Math.round((ev.clientX - rect.left) * dpr);
    const y = Math.round((ev.clientY - rect.top) * dpr);
    const dt = lastT ? Math.min(0xffffffff, Math.max(0, Math.round((ev.timeStamp - lastT) * 1000))) : 0;
    lastT = ev.timeStamp;
    core.w.wasm_feed_phys(x, y, dt, kindOf(ev.pointerType)); // C decides the credit (<= 2 bits)
    pending.push(x, y);
    sinceRegen++;
  }
  $('pad-wrap').classList.add('used');
  if (!frame) frame = requestAnimationFrame(drawPad);
  if (sinceRegen >= 48 && performance.now() - lastRegen > 400) generate();
}

function drawPad() {
  frame = 0;
  const dpr = window.devicePixelRatio || 1;
  pctx.globalCompositeOperation = 'destination-out'; // older ink fades out
  pctx.fillStyle = 'rgba(0, 0, 0, 0.05)';
  pctx.fillRect(0, 0, pad.width, pad.height);
  pctx.globalCompositeOperation = 'source-over';
  pctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--ink').trim() || 'rgba(168, 76, 18, 0.55)';
  const r = 1.6 * dpr;
  for (let i = 0; i < pending.length; i += 2) {
    pctx.beginPath();
    pctx.arc(pending[i], pending[i + 1], r, 0, Math.PI * 2);
    pctx.fill();
  }
  pending.length = 0;
  renderPool();
}

function endStroke() {
  lastT = 0;
  if (sinceRegen > 0) generate();
}

pad.addEventListener('pointerdown', e => {
  if (pad.setPointerCapture) pad.setPointerCapture(e.pointerId);
  onPointer(e);
});
pad.addEventListener('pointermove', onPointer);
pad.addEventListener('pointerup', endStroke);
pad.addEventListener('pointercancel', endStroke);
pad.addEventListener('pointerleave', e => { if (e.pointerType === 'mouse') endStroke(); });
new ResizeObserver(sizePad).observe(pad);

// ---- controls ----

$('btn-zh').addEventListener('click', () => { ui.lang = 'zh'; renderChrome(); });
$('btn-en').addEventListener('click', () => { ui.lang = 'en'; renderChrome(); });
$('btn-theme').addEventListener('click', () => {
  ui.theme = ui.theme === 'light' ? 'dark' : 'light';
  renderChrome();
});
for (const b of document.querySelectorAll('#modes button')) {
  b.addEventListener('click', () => {
    ui.mode = Number(b.dataset.mode);
    renderControls();
    generate();
  });
}
for (const o of document.querySelectorAll('.opts')) {
  for (const b of o.querySelectorAll('[data-size] button')) {
    b.addEventListener('click', () => {
      ui.sizes[Number(o.dataset.for)] = Number(b.dataset.v);
      renderControls();
      generate();
    });
  }
}
$('pw-len').addEventListener('input', e => {
  ui.len = Number(e.target.value);
  $('pw-len-val').textContent = String(ui.len);
  generate();
});
const classBoxes = [['pw-lower', PW_LOWER], ['pw-upper', PW_UPPER], ['pw-digit', PW_DIGIT], ['pw-symbol', PW_SYMBOL]];
for (const [id, bit] of classBoxes) {
  $(id).addEventListener('change', e => {
    const next = e.target.checked ? ui.classes | bit : ui.classes & ~bit;
    if (!next) { e.target.checked = true; return; } // keep at least one class
    ui.classes = next;
    generate();
  });
}
$('pw-noamb').addEventListener('change', e => { ui.noAmb = e.target.checked; generate(); });
$('pw-each').addEventListener('change', e => { ui.each = e.target.checked; generate(); });
$('hex-upper').addEventListener('change', e => { ui.hexUpper = e.target.checked; generate(); });
$('btn-gen').addEventListener('click', generate);
$('btn-wipe').addEventListener('click', wipe);
// A mnemonic is shown as a numbered list. Copying a selection of it (Ctrl+C after
// selecting the box) would carry the numbers and line breaks, so a selection of
// more than one word inside the box copies the plain space-separated words.
document.addEventListener('copy', e => {
  if (ui.mode !== MNEMONIC || !core.text || !e.clipboardData) return;
  const sel = getSelection();
  const out = $('out');
  if (!sel || sel.isCollapsed || !out.contains(sel.anchorNode) || !out.contains(sel.focusNode)) return;
  if (!/\s/.test(sel.toString().trim())) return; // a single word: copy it as selected
  e.clipboardData.setData('text/plain', core.text);
  e.preventDefault();
});

// Without the Clipboard API (plain http, older browsers), copy from an off-screen
// read-only textarea holding only the result, then empty and remove it.
function copyFallback(text) {
  const ta = document.createElement('textarea');
  ta.className = 'copy-buffer';
  ta.readOnly = true;
  ta.setAttribute('aria-hidden', 'true');
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
  ta.value = '';
  ta.remove();
  return ok;
}

$('btn-copy').addEventListener('click', async () => {
  if (!core.text) return;
  const btn = $('btn-copy');
  let label = t('copied');
  try {
    await navigator.clipboard.writeText(core.text);
  } catch (_) {
    if (!copyFallback(core.text)) {
      // Last resort: select the box; the copy handler above keeps a mnemonic clean.
      const range = document.createRange();
      range.selectNodeContents($('out'));
      const sel = getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      label = t('selected');
    }
  }
  btn.focus();
  btn.textContent = label;
  setTimeout(() => { btn.textContent = t('copy'); }, 1600);
});

// ---- start ----

renderControls();
renderChrome();
loadWasm().then(() => {
  if (core.selftest !== 0) {
    core.failed = t('selftestError').replace('{n}', String(core.selftest));
    renderResult();
    renderPool();
    renderTech();
    return;
  }
  seed();
  generate();
}).catch(() => {
  core.failed = t('loadError');
  renderResult();
  renderPool();
  renderTech();
});

if ('serviceWorker' in navigator && window.isSecureContext && /^https?:$/.test(location.protocol)) {
  navigator.serviceWorker.register('sw.js').catch(() => { /* offline cache is optional */ });
}
