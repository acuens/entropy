# entropy

[English](README.md) · 中文

离线生成密码、BIP-39 助记词与随机密钥。同一份纯 C99 核心（不依赖 libc、不做动态内存分配），
既编译成浏览器里的 WebAssembly 模块，也编译成 Linux、macOS、Windows 的单文件命令行工具。

**在线试用：** <https://acuens.github.io/entropy/>（加载一次后可离线使用）

- `entropy.wasm`：约 19 KB（硬上限 24,576 字节），**0 个导入**，不含 Emscripten、WASI 或任何
  JavaScript 密码学库。13 个导出，固定 128 KiB 内存且不可增长。
- 命令行版：单个文件，约 50 KB（上限 200 KB），只链接系统 C 库（`libc.so.6`、
  `libSystem.B.dylib`，或 Windows 的 `KERNEL32`、`bcrypt` 与 C 运行时）。
- 网页：对其他站点的请求为 0，严格的内容安全策略（CSP），没有内联脚本，没有统计。
  可作为离线网页应用安装。
- 同一核心提供 7 种输出：密码、BIP-39 助记词（12 或 24 词）、Hex、Base32（RFC 4648，
  即 [acuens/otp](https://github.com/acuens/otp) 的 TOTP 密钥格式）、Base58、Base64url、UUIDv4。

## 随机性从哪里来

**操作系统的 CSPRNG 是安全基线**：浏览器里是 `crypto.getRandomValues`，Linux 是
`getrandom(2)`（不可用时回退到 `/dev/urandom`），macOS 是 `arc4random_buf`，Windows 是
`BCryptGenRandom`。先用 64 字节为熵池播种，之后每次生成再混入 32 个新字节。在系统种子
注入之前，核心拒绝输出任何结果。

页面上的鼠标与触屏轨迹（以及命令行 `--mix-hex` 传入的字节）作为**纵深防御**混入：即使
系统随机数或物理采样有一方存在未知偏差，输出依然与随机不可区分。它们不会让结果比系统
随机数「更随机」，页面也不这样宣称。页面显示的计数是保守估计：每个指针样本最多 2 bit，
且只在时间与位置都变化时计入，总数封顶 256 bit。`--mix-hex` 的字节会被混入，但计 0 bit。

## 密码学设计

所有原语都遵循公开标准，并用官方测试向量验证：SHA-256（FIPS 180-4）、HMAC-SHA256
（RFC 2104、RFC 4231）、HKDF-SHA256（RFC 5869）、ChaCha20（RFC 8439）。

熵池（`src/core/ent_pool.c`）保存 32 字节的 `pool_key`、32 字节的物理样本摘要 `mix_acc`
和一个计数器：

```
播种    pool_key = HKDF-Extract(salt = pool_key, ikm = "OS" || os_bytes)          （至少 32 字节）
样本    mix_acc  = SHA-256("PHYS" || mix_acc || len_le32 || sample)
        pool_key = HKDF-Extract(salt = pool_key, ikm = "MIX" || mix_acc)
生成    prk      = HKDF-Extract(salt = pool_key, ikm = mix_acc || fresh_os)
        okm      = HKDF-Expand(prk, "acuens-entropy-v1|" || mode || counter_le64, 76)
        ChaCha20 密钥 = okm[0..32)，nonce = okm[32..44)，pool_key = okm[44..76)
```

最后一步是前向棘轮：产生本次结果的密钥在结果返回前就被覆盖，任何一个结果都推不出之前
或之后的熵池状态。`prk` 与 `okm` 用完立即清零。页面上的熵池指纹是
`SHA-256("FP" || pool_key || mix_acc)` 的前 8 字节：单向摘要，从不暴露密钥本身。

- **均匀选择**：`ent_uniform_u32` 拒绝小于 `(2^32 − n) mod n` 的值，没有取模偏差。
  对 n = 26、36、58、62、70、94、2048 各抽 200,000 次做卡方检验。
- **密码**：8–128 个字符，取自 a–z、A–Z、0–9 与 `!@#$%^&*()-_=+[]{}.,?`，可剔除
  `0 O 1 l I`。「每类至少一个」先从每个已选类别各取一个字符，其余从全部字母表中取，再用
  无偏的 Fisher–Yates 洗牌打乱全部位置。显示的熵值是这一构造的精确香农熵（不开该选项时
  等于 `长度 × log2(字母表大小)`；默认 24 位时为 152.8 bit，而非 153.0）。公式推导见
  `src/core/ent_format.c`，`test/cross_check.py` 用穷举验证。
- **BIP-39**：128 bit（12 词）或 256 bit（24 词）熵加 SHA-256 校验和。2,048 词英文词表用
  5 bit 符号做前缀增量编码，5,184 字节（原文 13,116 字节）。自检会核对解码后的词表与
  `english.txt` 的 SHA-256（`2f5eed53…24dbda`）一致。
- **Base32** 为 RFC 4648 无填充；**Base64url** 为 RFC 4648 第 5 节无填充；**Base58** 使用
  比特币字母表；**UUIDv4** 按 RFC 9562 设置版本位与变体位。
- **内存**：不做动态分配；密钥、密钥流与缓冲区用 `ent_memzero`（经 `volatile` 指针写零）
  清除。页面上的「清空并擦除」会清零整个 WASM 状态与两个输入输出缓冲区。

## 局限

- 浏览器是很大的攻击面。浏览器扩展、被入侵的系统、剪贴板历史与同步、屏幕录制都可能
  看到结果。
- WASM 内存会被擦除，但 JavaScript 字符串与页面文字无法被可靠擦除；复制过的内容会留在
  剪贴板里。
- 页面上的统计（4,096 字节测试流中 1 比特的占比与字节熵）只能说明生成器在正常工作，
  不能证明随机性。
- 重要的密钥，请在离线设备上用命令行版生成。
- Linux 版需要 glibc 2.34 或更新。macOS 版未经公证，Windows 版没有代码签名；请按下文
  校验后再运行。

## 命令行

```
entropy                                    一个 24 位密码
entropy password -l 32 --no-symbol -n 5    五个不含符号的 32 位密码
entropy mnemonic -w 12                     BIP-39，12 词（默认 24 词）
entropy hex -b 512 --upper                 512 bit 大写十六进制密钥
entropy base32                             160 bit TOTP 密钥（acuens/otp）
entropy base58 -b 128
entropy base64url
entropy uuid -n 3
entropy hex --mix-hex 3f9a01c4 --stats     混入额外字节，统计信息写到 stderr
entropy --selftest                         内置已知答案测试（退出码 0 表示通过）
```

结果写到 stdout，每行一个；`--stats` 与错误信息写到 stderr。选项：`-n 数量`（1–100000）、
`-l 8..128`、`--no-lower`、`--no-upper`、`--no-digit`、`--no-symbol`、`--no-ambiguous`、
`--no-each`、`-w 12|24`、`-b 位数`（hex 128、256、512；base32 160、256；base58 与
base64url 128、256）、`--upper`、`--mix-hex 十六进制`、`--stats`、`--selftest`、
`--version`、`-h`。

## 校验发布文件

发布文件由 GitHub Actions 从公开的标签编译（`.github/workflows/release.yml`），不经过个人
电脑，并附 GitHub 构建溯源证明（SLSA）。每个版本都附 `SHA256SUMS.txt` 与
`acuens-release.json`。

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify entropy-v1.0.0-linux-x86_64 --repo acuens/entropy
chmod +x entropy-v1.0.0-linux-x86_64 && ./entropy-v1.0.0-linux-x86_64 --selftest
```

把 `v1.0.0` 换成你下载的版本。网页底部会显示它实际加载的 `entropy.wasm` 的字节数、
SHA-256 与 `wasm_selftest()` 的结果。

## 从源码构建

需要：编译 WASM 需要支持 wasm32 目标的 clang 与 lld（`wasm-ld`）；命令行版任意 C99 编译器
即可（Windows 上为 MinGW-w64 gcc）；Python 3.8+；测试与审计中运行 WASM 需要 Node.js 或 Bun。

```sh
./build.sh wasm     # build/entropy.wasm，并复制到 web/entropy.wasm
./build.sh cli      # build/entropy（Windows 上为 build/entropy.exe）
./build.sh test     # C 单元测试与 test/cross_check.py（CLI、KAT、WASM）
./build.sh audit    # 体积、导入、导出、链接库、web/ 与隐私审计
./build.sh          # 以上四步
./build.sh serve    # 本地预览 http://127.0.0.1:8000/entropy/
```

`./build.sh test` 包括：

- `test/test_core.c`：FIPS 180-4、RFC 4231、RFC 5869、RFC 8439（2.3.2、2.4.2、A.1）与
  trezor/python-mnemonic 全部 24 组英文 BIP-39 向量；采样器与密码字符位置的卡方检验；
  熵池状态机。
- `test/cross_check.py`（只用 Python 标准库）：独立的 Python 实现在固定场景下必须与原生
  版和 WASM 模块输出完全相同；CLI 生成的 200 + 200 条助记词校验和必须有效；Base32、
  Base64url、Base58、UUID 输出必须能正确解码；逐段解析并检查 WASM 文件结构。
- `test/wasm_node_check.mjs`：在真实的 WebAssembly 引擎中运行模块。

网页应用是 `web/` 下的纯 HTML、CSS 与 JavaScript。部署在官网（`acuens.github.io/entropy/`）
时使用站点共享的字体（`../fonts/`，霞鹜文楷屏幕阅读版，SIL OFL 1.1）；单独运行时使用本机
已安装的字体。

## 目录

```
src/core/   C99 核心：原语、熵池、输出模式、BIP-39、自检
src/wasm_api.c、src/cli.c
web/        index.html、style.css、fonts.css、app.js、sw.js、manifest、图标、entropy.wasm
test/       test_core.c、cross_check.py、wasm_node_check.mjs
tools/      gen_bip39.py（词表压缩）、gen_icon.py（图标）
```

## 许可

MIT，© Acuens。见 [LICENSE](LICENSE)。
