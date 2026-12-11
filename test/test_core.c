/*
 * Unit tests of src/core. The tests use libc and libm; the core uses neither.
 *
 *   build/test_core         run every test (exit 0 when all pass)
 *   build/test_core --kat   print the fixed scenario of test/cross_check.py as JSON
 *
 * Vectors: FIPS 180-4 examples, RFC 4231, RFC 5869 appendix A, RFC 8439 2.3.2,
 * 2.4.2 and A.1, RFC 4648 section 10, BIP-39 vectors.json of trezor/python-mnemonic.
 * SPDX-License-Identifier: MIT
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/core/ent.h"

static int failures, total;

#define CHECK(cond, ...)                                       \
    do {                                                       \
        total++;                                               \
        if (!(cond)) {                                         \
            failures++;                                        \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);        \
            printf(__VA_ARGS__);                               \
            printf("\n");                                      \
        }                                                      \
    } while (0)

static int nibble(char c)
{
    return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
}

static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = strlen(h) / 2, i;
    for (i = 0; i < n; i++) out[i] = (uint8_t)(nibble(h[2 * i]) << 4 | nibble(h[2 * i + 1]));
    return n;
}

static void tohex(const uint8_t *b, size_t n, char *out)
{
    ent_hex_encode(b, n, 0, out);
}

/* RFC 4231 HMAC-SHA-256 test cases 1-7 (case 5: first 128 bits) */
static const struct { const char *key, *data, *mac; } HMAC_4231[] = {
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
     "4869205468657265",
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
    {"4a656665",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
    {"0102030405060708090a0b0c0d0e0f10111213141516171819",
     "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
    {"0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
     "546573742057697468205472756e636174696f6e",
     "a3b6167473100ee06e0c796c2955552b"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"},
};
/* RFC 5869 A.1-A.3 (HKDF-SHA256) */
static const struct { const char *ikm, *salt, *info, *prk, *okm; unsigned len; } HKDF_5869[] = {
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
     "000102030405060708090a0b0c",
     "f0f1f2f3f4f5f6f7f8f9",
     "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", 42},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
     "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
     "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
     "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
     "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87", 82},
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
     "",
     "",
     "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
     "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", 42},
};
/* RFC 8439 A.1 ChaCha20 block function test vectors 1-5 */
static const struct { const char *key, *nonce; unsigned counter; const char *out; } CHACHA_A1[] = {
    {"0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 0,
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"},
    {"0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 1,
     "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"},
    {"0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000000", 1,
     "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0"},
    {"00ff000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 2,
     "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096"},
    {"0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000002", 0,
     "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c78a970e0e955c14f3a88e741b97c286f75f8fc299e8148362fa198a39531bed6d"},
};
/* RFC 8439 2.4.2 */
static const char CHACHA_242_PT[] = "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e";
static const char CHACHA_242_CT[] = "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d";
static const char CHACHA_232_OUT[] = "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e";
/* BIP-39 English vectors, trezor/python-mnemonic vectors.json (entropy, mnemonic) */
static const struct { const char *entropy, *mnemonic; } BIP39_VECTORS[] = {
    {"00000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
    {"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
     "legal winner thank year wave sausage worth useful legal winner thank yellow"},
    {"80808080808080808080808080808080",
     "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"},
    {"ffffffffffffffffffffffffffffffff",
     "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"},
    {"000000000000000000000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent"},
    {"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
     "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will"},
    {"808080808080808080808080808080808080808080808080",
     "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffff",
     "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when"},
    {"0000000000000000000000000000000000000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"},
    {"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
     "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"},
    {"8080808080808080808080808080808080808080808080808080808080808080",
     "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
     "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"},
    {"9e885d952ad362caeb4efe34a8e91bd2",
     "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic"},
    {"6610b25967cdcca9d59875f5cb50b0ea75433311869e930b",
     "gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog"},
    {"68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
     "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length"},
    {"c0ba5a8e914111210f2bd131f3d5e08d",
     "scheme spot photo card baby mountain device kick cradle pact join borrow"},
    {"6d9be1ee6ebd27a258115aad99b7317b9c8d28b6d76431c3",
     "horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave"},
    {"9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
     "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside"},
    {"23db8160a31d3e0dca3688ed941adbf3",
     "cat swing flag economy stadium alone churn speed unique patch report train"},
    {"8197a4a47f0425faeaa69deebc05ca29c0a5b5cc76ceacc0",
     "light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack supply proud access"},
    {"066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad",
     "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform"},
    {"f30f8c1da665478f49b001d94c5fc452",
     "vessel ladder alter error federal sibling chat ability sun glass valve picture"},
    {"c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05",
     "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump"},
    {"f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
     "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"},
};

/* ------------------------------------------------------------------ SHA-256 */

static void test_sha256(void)
{
    static const struct {
        const char *msg;
        const char *hex;
    } v[] = {
        {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
        {"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
         "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"},
    };
    uint8_t d[32], a[1000];
    char hx[65];
    size_t i, k;
    for (i = 0; i < sizeof v / sizeof v[0]; i++) {
        size_t n = strlen(v[i].msg);
        ent_sha256(v[i].msg, n, d);
        tohex(d, 32, hx);
        CHECK(strcmp(hx, v[i].hex) == 0, "SHA-256 vector %u: %s", (unsigned)i, hx);
        for (k = 0; k <= n; k++) { /* every split point of an incremental update */
            ent_sha256_ctx s;
            ent_sha256_init(&s);
            ent_sha256_update(&s, v[i].msg, k);
            ent_sha256_update(&s, v[i].msg + k, n - k);
            ent_sha256_final(&s, d);
            tohex(d, 32, hx);
            if (strcmp(hx, v[i].hex) != 0) break;
        }
        CHECK(k == n + 1, "SHA-256 vector %u split at %u", (unsigned)i, (unsigned)k);
    }
    {
        ent_sha256_ctx s;
        memset(a, 'a', sizeof a);
        ent_sha256_init(&s);
        for (i = 0; i < 1000; i++) ent_sha256_update(&s, a, sizeof a);
        ent_sha256_final(&s, d);
        tohex(d, 32, hx);
        CHECK(strcmp(hx, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0,
              "SHA-256 one million 'a': %s", hx);
    }
}

/* ------------------------------------------------------------------ HMAC, HKDF */

static void test_hmac(void)
{
    uint8_t key[200], data[200], mac[32];
    char hx[65];
    size_t i;
    for (i = 0; i < sizeof HMAC_4231 / sizeof HMAC_4231[0]; i++) {
        size_t kl = unhex(HMAC_4231[i].key, key), dl = unhex(HMAC_4231[i].data, data);
        size_t ml = strlen(HMAC_4231[i].mac) / 2;
        ent_hmac_sha256(key, kl, data, dl, mac);
        tohex(mac, ml, hx);
        CHECK(strcmp(hx, HMAC_4231[i].mac) == 0, "RFC 4231 case %u: %s", (unsigned)i + 1, hx);
    }
}

static void test_hkdf(void)
{
    uint8_t ikm[100], salt[100], info[100], prk[32], okm[100];
    char hx[201];
    size_t i;
    for (i = 0; i < sizeof HKDF_5869 / sizeof HKDF_5869[0]; i++) {
        size_t il = unhex(HKDF_5869[i].ikm, ikm), sl = unhex(HKDF_5869[i].salt, salt), nl = unhex(HKDF_5869[i].info, info);
        ent_hkdf_extract(sl ? salt : NULL, sl, ikm, il, prk);
        tohex(prk, 32, hx);
        CHECK(strcmp(hx, HKDF_5869[i].prk) == 0, "RFC 5869 A.%u PRK: %s", (unsigned)i + 1, hx);
        CHECK(ent_hkdf_expand(prk, info, nl, okm, HKDF_5869[i].len) == ENT_OK, "RFC 5869 A.%u expand", (unsigned)i + 1);
        tohex(okm, HKDF_5869[i].len, hx);
        CHECK(strcmp(hx, HKDF_5869[i].okm) == 0, "RFC 5869 A.%u OKM: %s", (unsigned)i + 1, hx);
    }
    CHECK(ent_hkdf_expand(prk, NULL, 0, okm, 255 * 32 + 1) == ENT_ERR_PARAM, "HKDF refuses L > 255 * HashLen");
}

/* ------------------------------------------------------------------ ChaCha20 */

static void test_chacha20(void)
{
    uint8_t key[32], nonce[12], out[128], pt[128];
    char hx[257];
    size_t i, n;
    ent_stream s;

    for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
    unhex("000000090000004a00000000", nonce);
    ent_chacha20_block(key, 1, nonce, out);
    tohex(out, 64, hx);
    CHECK(strcmp(hx, CHACHA_232_OUT) == 0, "RFC 8439 2.3.2: %s", hx);

    unhex("000000000000004a00000000", nonce);
    n = unhex(CHACHA_242_PT, pt);
    ent_stream_init(&s, key, nonce, 1);
    ent_stream_bytes(&s, out, n);
    for (i = 0; i < n; i++) out[i] ^= pt[i];
    tohex(out, n, hx);
    CHECK(n == 114 && strcmp(hx, CHACHA_242_CT) == 0, "RFC 8439 2.4.2 (sunscreen): %s", hx);

    for (i = 0; i < sizeof CHACHA_A1 / sizeof CHACHA_A1[0]; i++) {
        unhex(CHACHA_A1[i].key, key);
        unhex(CHACHA_A1[i].nonce, nonce);
        ent_chacha20_block(key, CHACHA_A1[i].counter, nonce, out);
        tohex(out, 64, hx);
        CHECK(strcmp(hx, CHACHA_A1[i].out) == 0, "RFC 8439 A.1 #%u: %s", (unsigned)i + 1, hx);
    }

    /* The stream gives the same bytes in any chunking, and u32 reads are little-endian. */
    {
        ent_stream a, b;
        uint8_t x[200], y[200];
        size_t off = 0, step = 1;
        ent_stream_init(&a, key, nonce, 7);
        ent_stream_init(&b, key, nonce, 7);
        ent_stream_bytes(&a, x, sizeof x);
        while (off < sizeof y) {
            size_t t = step < sizeof y - off ? step : sizeof y - off;
            ent_stream_bytes(&b, y + off, t);
            off += t;
            step = step * 3 % 17 + 1;
        }
        CHECK(memcmp(x, y, sizeof x) == 0, "stream chunking");
        ent_stream_init(&b, key, nonce, 7);
        CHECK(ent_stream_u32(&b) == ((uint32_t)x[0] | (uint32_t)x[1] << 8 | (uint32_t)x[2] << 16 | (uint32_t)x[3] << 24),
              "stream u32 is little-endian");
    }
}

/* ------------------------------------------------------------------ BIP-39 */

static void test_bip39(void)
{
    uint8_t ent[32], d[32];
    char txt[ENT_OUT_MAX], w[9], hx[65], bad[ENT_OUT_MAX];
    size_t i;
    uint32_t k;
    int ok = 1;

    ent_bip39_list_digest(d);
    tohex(d, 32, hx);
    CHECK(strcmp(hx, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda") == 0,
          "the 2048 decoded words are english.txt: %s", hx);
    CHECK(ent_bip39_word(0, w) == 7 && strcmp(w, "abandon") == 0, "word 0");
    CHECK(ent_bip39_word(2047, w) == 3 && strcmp(w, "zoo") == 0, "word 2047");
    CHECK(ent_bip39_word(2048, w) == 0, "word 2048 does not exist");
    for (k = 0; k < ENT_BIP39_WORDS; k++) {
        int len = ent_bip39_word(k, w);
        ok &= len >= 3 && len <= 8 && ent_bip39_index(w, (size_t)len) == (int)k;
    }
    CHECK(ok, "index(word(i)) == i for all 2048 words");
    CHECK(ent_bip39_index("abando", 6) == -1 && ent_bip39_index("zzz", 3) == -1 && ent_bip39_index("ab", 2) == -1,
          "non-words are not found");

    for (i = 0; i < sizeof BIP39_VECTORS / sizeof BIP39_VECTORS[0]; i++) {
        size_t n = unhex(BIP39_VECTORS[i].entropy, ent);
        int len = ent_bip39_encode(ent, n, txt, sizeof txt);
        CHECK(len == (int)strlen(BIP39_VECTORS[i].mnemonic) && strcmp(txt, BIP39_VECTORS[i].mnemonic) == 0,
              "BIP-39 vector %u: %s", (unsigned)i, txt);
        CHECK(ent_bip39_check(txt, strlen(txt)) == ENT_OK, "BIP-39 vector %u checks", (unsigned)i);
    }

    /* Invalid mnemonics */
    strcpy(bad, BIP39_VECTORS[0].mnemonic); /* abandon x11 about */
    bad[strlen(bad) - 5] = 0;
    strcat(bad, "abandon"); /* a real word with a wrong checksum */
    CHECK(ent_bip39_check(bad, strlen(bad)) == ENT_ERR_PARAM, "wrong checksum is refused");
    strcpy(bad, BIP39_VECTORS[0].mnemonic);
    CHECK(ent_bip39_check(bad, strlen(bad) - 6) == ENT_ERR_PARAM, "11 words are refused");
    CHECK(ent_bip39_check(bad, strlen(bad) - 1) == ENT_ERR_PARAM, "a truncated word is refused");
    strcpy(bad, "abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    CHECK(ent_bip39_check(bad, strlen(bad)) == ENT_ERR_PARAM, "double space is refused");
    strcpy(bad, "Abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    CHECK(ent_bip39_check(bad, strlen(bad)) == ENT_ERR_PARAM, "upper case is refused");
    strcpy(bad, BIP39_VECTORS[0].mnemonic);
    strcat(bad, " ");
    CHECK(ent_bip39_check(bad, strlen(bad)) == ENT_ERR_PARAM, "trailing space is refused");
    CHECK(ent_bip39_check("", 0) == ENT_ERR_PARAM, "empty is refused");
    CHECK(ent_bip39_encode(ent, 15, txt, sizeof txt) == ENT_ERR_PARAM && ent_bip39_encode(ent, 36, txt, sizeof txt) == ENT_ERR_PARAM,
          "entropy sizes outside 16..32 step 4 are refused");
}

/* ------------------------------------------------------------------ encoders */

static void test_encoders(void)
{
    static const char *const in[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    static const char *const b32[] = {"", "MY", "MZXQ", "MZXW6", "MZXW6YQ", "MZXW6YTB", "MZXW6YTBOI"};
    static const char *const b64[] = {"", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy"};
    char out[200];
    uint8_t b[64];
    size_t i;
    for (i = 0; i < 7; i++) {
        ent_base32_encode((const uint8_t *)in[i], strlen(in[i]), out);
        CHECK(strcmp(out, b32[i]) == 0, "RFC 4648 Base32 \"%s\": %s", in[i], out);
        ent_base64url_encode((const uint8_t *)in[i], strlen(in[i]), out);
        CHECK(strcmp(out, b64[i]) == 0, "RFC 4648 Base64url \"%s\": %s", in[i], out);
    }
    b[0] = 0xfb, b[1] = 0xff, b[2] = 0xbf;
    ent_base64url_encode(b, 3, out);
    CHECK(strcmp(out, "-_-_") == 0, "Base64url uses - and _: %s", out);

    ent_base58_encode((const uint8_t *)"Hello World!", 12, out, sizeof out);
    CHECK(strcmp(out, "2NEpo7TZRRrLZSi2U") == 0, "Base58 Hello World!: %s", out);
    ent_base58_encode((const uint8_t *)"The quick brown fox jumps over the lazy dog.", 44, out, sizeof out);
    CHECK(strcmp(out, "USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z") == 0, "Base58 fox: %s", out);
    unhex("0000287fb4cd", b);
    ent_base58_encode(b, 6, out, sizeof out);
    CHECK(strcmp(out, "11233QC4") == 0, "Base58 leading zeros: %s", out);
    memset(b, 0, 2);
    CHECK(ent_base58_encode(b, 2, out, sizeof out) == 2 && strcmp(out, "11") == 0, "Base58 zeros only");
    CHECK(ent_base58_encode(b, 0, out, sizeof out) == 0 && out[0] == 0, "Base58 empty");
    CHECK(ent_base58_encode(b, 6, out, 3) == 0, "Base58 refuses a short buffer");

    unhex("00ff7a", b);
    ent_hex_encode(b, 3, 0, out);
    CHECK(strcmp(out, "00ff7a") == 0, "hex lower");
    ent_hex_encode(b, 3, 1, out);
    CHECK(strcmp(out, "00FF7A") == 0, "hex upper");

    memset(b, 0xa5, 16);
    ent_uuid4_format(b, out);
    CHECK(strcmp(out, "a5a5a5a5-a5a5-45a5-a5a5-a5a5a5a5a5a5") == 0, "UUIDv4 bits: %s", out);
}

/* ------------------------------------------------------------------ sampling */

/* Regularized upper incomplete gamma Q(a, x): the chi-square p-value is Q(df/2, x/2). */
static double gamma_q(double a, double x)
{
    double gln = lgamma(a), sum, del, ap, b, c, d, h, an;
    int i;
    if (x <= 0) return 1;
    if (x < a + 1) {
        ap = a, sum = del = 1 / a;
        for (i = 0; i < 10000; i++) {
            ap += 1;
            del *= x / ap;
            sum += del;
            if (fabs(del) < fabs(sum) * 1e-15) break;
        }
        return 1 - sum * exp(-x + a * log(x) - gln);
    }
    b = x + 1 - a, c = 1e300, d = 1 / b, h = d;
    for (i = 1; i < 10000; i++) {
        an = -i * (i - a);
        b += 2;
        d = an * d + b;
        if (fabs(d) < 1e-300) d = 1e-300;
        c = b + an / c;
        if (fabs(c) < 1e-300) c = 1e-300;
        d = 1 / d;
        del = d * c;
        h *= del;
        if (fabs(del - 1) < 1e-15) break;
    }
    return exp(-x + a * log(x) - gln) * h;
}

static double chi2_p(const uint32_t *count, uint32_t bins, uint32_t draws)
{
    double e = (double)draws / bins, x = 0;
    uint32_t i;
    for (i = 0; i < bins; i++) x += (count[i] - e) * (count[i] - e) / e;
    return gamma_q((bins - 1) / 2.0, x / 2);
}

static void fixed_stream(ent_stream *s, const char *label)
{
    uint8_t key[32], nonce[12] = {0};
    ent_sha256(label, strlen(label), key);
    ent_stream_init(s, key, nonce, 0);
}

static void test_uniform(void)
{
    static const uint32_t bounds[] = {26, 36, 58, 62, 70, 94, 2048};
    static uint32_t count[2048];
    ent_stream s, r;
    uint32_t i, j;
    CHECK(fabs(gamma_q(1.5, 2.5) - 0.171797) < 1e-5 && fabs(gamma_q(12.5, 10) - 0.746825) < 1e-5,
          "chi-square p-value function");
    for (j = 0; j < sizeof bounds / sizeof bounds[0]; j++) {
        uint32_t bound = bounds[j], out_of_range = 0;
        double p;
        fixed_stream(&s, "acuens-entropy chi-square");
        memset(count, 0, sizeof count);
        for (i = 0; i < 200000; i++) {
            uint32_t v = ent_uniform_u32(&s, bound);
            if (v >= bound)
                out_of_range++;
            else
                count[v]++;
        }
        p = chi2_p(count, bound, 200000);
        printf("  uniform bound %4u: 200000 draws, chi-square p = %.4f\n", (unsigned)bound, p);
        CHECK(out_of_range == 0 && p > 0.001, "bound %u: p = %g, out of range %u", (unsigned)bound, p,
              (unsigned)out_of_range);
    }
    /* Exactly the documented rule: the first r >= (2^32 - bound) % bound, then r % bound. */
    fixed_stream(&s, "rule");
    fixed_stream(&r, "rule");
    for (i = 0; i < 5000; i++) {
        uint32_t bound = i % 7 == 0 ? 0x80000001u : 3u + i * 2654435761u % 100000u, thr = (0u - bound) % bound, v;
        do v = ent_stream_u32(&r); while (v < thr);
        if (ent_uniform_u32(&s, bound) != v % bound) break;
    }
    CHECK(i == 5000, "rejection rule, draw %u", (unsigned)i);
    CHECK(ent_uniform_u32(&s, 1) == 0 && ent_uniform_u32(&s, 0) == 0, "bounds 0 and 1 give 0");
}

/* ------------------------------------------------------------------ passwords */

static int in_set(char c, const char *set)
{
    return c && strchr(set, c) != NULL;
}

static void test_password(void)
{
    static const struct {
        uint32_t len, flags, deci;
    } v[] = {
        /* exact entropy from the Python reference in test/cross_check.py */
        {24, ENT_PW_CLASSES | ENT_PW_EACH, 1528},
        {8, ENT_PW_LOWER | ENT_PW_DIGIT | ENT_PW_EACH, 411},
        {128, ENT_PW_CLASSES | ENT_PW_EACH | ENT_PW_NO_AMBIGUOUS, 8045},
        {32, ENT_PW_CLASSES, 2040},
        {20, ENT_PW_SYMBOL | ENT_PW_EACH, 878},
        {8, ENT_PW_CLASSES | ENT_PW_EACH, 499},
        {16, ENT_PW_UPPER | ENT_PW_DIGIT | ENT_PW_EACH | ENT_PW_NO_AMBIGUOUS, 799},
    };
    static const char *const sets[4] = {"abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789",
                                        "!@#$%^&*()-_=+[]{}.,?"};
    char out[200];
    ent_stream s;
    uint32_t i, j, c, deci;
    fixed_stream(&s, "passwords");
    for (i = 0; i < sizeof v / sizeof v[0]; i++) {
        int ok = 1;
        for (j = 0; j < 300; j++) {
            int n = ent_password(&s, v[i].len, v[i].flags, out, sizeof out, &deci);
            ok &= n == (int)v[i].len && strlen(out) == v[i].len && deci == v[i].deci;
            for (c = 0; c < v[i].len; c++) {
                char ch = out[c];
                int cls = -1, k;
                for (k = 0; k < 4; k++)
                    if (in_set(ch, sets[k])) cls = k;
                ok &= cls >= 0 && (v[i].flags & (1u << cls)) != 0;
                if (v[i].flags & ENT_PW_NO_AMBIGUOUS) ok &= !in_set(ch, "0O1lI");
            }
            if (v[i].flags & ENT_PW_EACH)
                for (c = 0; c < 4; c++)
                    if (v[i].flags & (1u << c)) ok &= strpbrk(out, sets[c]) != NULL;
        }
        CHECK(ok, "password %u x %u flags %#x: classes, length, entropy %u (want %u)", (unsigned)i,
              (unsigned)v[i].len, (unsigned)v[i].flags, (unsigned)deci, (unsigned)v[i].deci);
    }
    CHECK(ent_password(&s, 7, ENT_PW_DEFAULT, out, sizeof out, &deci) == ENT_ERR_PARAM, "length 7 refused");
    CHECK(ent_password(&s, 129, ENT_PW_DEFAULT, out, sizeof out, &deci) == ENT_ERR_PARAM, "length 129 refused");
    CHECK(ent_password(&s, 24, ENT_PW_EACH, out, sizeof out, &deci) == ENT_ERR_PARAM, "no class refused");
    CHECK(ent_password(&s, 24, ENT_PW_DEFAULT, out, 24, &deci) == ENT_ERR_BUFFER, "short buffer refused");

    /* No position bias from the forced characters: with lower + digit and one digit
       forced, every position must hold a digit equally often. */
    {
        uint32_t digits[8] = {0}, total_digits = 0;
        double e, x = 0, p;
        for (j = 0; j < 40000; j++) {
            ent_password(&s, 8, ENT_PW_LOWER | ENT_PW_DIGIT | ENT_PW_EACH, out, sizeof out, &deci);
            for (c = 0; c < 8; c++)
                if (out[c] >= '0' && out[c] <= '9') digits[c]++, total_digits++;
        }
        e = total_digits / 8.0;
        for (c = 0; c < 8; c++) x += (digits[c] - e) * (digits[c] - e) / e;
        p = gamma_q(3.5, x / 2);
        printf("  password positions: %u digits over 8 positions, chi-square p = %.4f\n", (unsigned)total_digits, p);
        CHECK(p > 0.001, "Fisher-Yates position bias, p = %g", p);
    }
}

/* ------------------------------------------------------------------ pool */

static void seed_fixed(ent_ctx *c, uint8_t first)
{
    uint8_t b[64];
    uint32_t i;
    for (i = 0; i < 64; i++) b[i] = (uint8_t)(first + i);
    ent_init(c);
    CHECK(ent_seed_os(c, b, 64) == ENT_OK, "seed");
}

static void test_pool(void)
{
    ent_ctx c, c2;
    char a[ENT_OUT_MAX], b[ENT_OUT_MAX], fp1[17], fp2[17];
    uint8_t buf[64] = {0}, key[32], nonce[12], before[32];
    uint32_t d, m, i;
    ent_stats st;
    int ok;

    ent_init(&c);
    ok = 1;
    for (m = ENT_MODE_PASSWORD; m <= ENT_MODE_UUID; m++)
        ok &= ent_generate(&c, m, 0, ENT_PW_DEFAULT, NULL, 0, a, sizeof a, &d) == ENT_ERR_UNSEEDED;
    CHECK(ok, "no mode generates before the OS seed");
    CHECK(ent_sample_stats(&c, &st) == ENT_ERR_UNSEEDED, "no stats before the OS seed");
    CHECK(ent_derive_stream(&c, NULL, 0, "x", key, nonce) == ENT_ERR_UNSEEDED, "no stream before the OS seed");
    ent_feed_pointer(&c, 1, 2, 3, 1);
    ent_feed_pointer(&c, 5, 9, 3, 1);
    CHECK(c.phys_est_bits == 2 && ent_generate(&c, ENT_MODE_HEX, 0, 0, NULL, 0, a, sizeof a, &d) == ENT_ERR_UNSEEDED,
          "physical samples alone never unlock output");
    CHECK(ent_seed_os(&c, buf, 31) == ENT_ERR_SEED && ent_seed_os(&c, NULL, 64) == ENT_ERR_SEED && !c.os_seeded,
          "seeds under 32 bytes are refused");

    /* Credit rules */
    ent_init(&c);
    CHECK(ent_feed_physical(&c, buf, 4, 100) == 2 && ent_feed_physical(&c, buf, 0, 2) == 0 &&
              ent_feed_physical(&c, buf, 4, 1) == 1 && c.phys_events == 3 && c.phys_est_bits == 3,
          "per-sample credit is capped at 2 bits, empty samples get 0");
    for (i = 0; i < 200; i++) ent_feed_physical(&c, buf, 1, 2);
    CHECK(c.phys_est_bits == 256 && c.phys_events == 203, "credit is capped at 256 bits");
    ent_init(&c);
    CHECK(ent_feed_pointer(&c, 10, 10, 500, 1) == 0, "first pointer sample: no credit");
    CHECK(ent_feed_pointer(&c, 10, 10, 500, 1) == 0, "no movement: no credit");
    CHECK(ent_feed_pointer(&c, 11, 12, 0, 1) == 0, "no time step: no credit");
    CHECK(ent_feed_pointer(&c, 11, 15, 400, 2) == 1, "one axis: 1 bit");
    CHECK(ent_feed_pointer(&c, 14, 18, 400, 2) == 2, "both axes: 2 bits");
    CHECK(c.phys_events == 5 && c.phys_est_bits == 3, "pointer counters");

    /* Determinism of the construction, and the ratchet */
    seed_fixed(&c, 0);
    seed_fixed(&c2, 0);
    ok = 1;
    for (i = 0; i < 50; i++) {
        ent_generate(&c, ENT_MODE_BASE58, 256, 0, NULL, 0, a, sizeof a, &d);
        ent_generate(&c2, ENT_MODE_BASE58, 256, 0, NULL, 0, b, sizeof b, &d);
        ok &= strcmp(a, b) == 0;
    }
    CHECK(ok, "same inputs, same outputs (the pool is a deterministic function of its inputs)");
    ent_pool_fingerprint(&c, fp1);
    memcpy(before, c.pool_key, 32);
    ent_generate(&c, ENT_MODE_HEX, 256, 0, NULL, 0, a, sizeof a, &d);
    ent_generate(&c, ENT_MODE_HEX, 256, 0, NULL, 0, b, sizeof b, &d);
    ent_pool_fingerprint(&c, fp2);
    CHECK(strcmp(a, b) != 0 && strcmp(fp1, fp2) != 0 && memcmp(before, c.pool_key, 32) != 0 && c.gen_counter == 52,
          "each derivation replaces the pool key and changes the fingerprint");
    CHECK(strlen(fp1) == 16 && strspn(fp1, "0123456789abcdef") == 16, "fingerprint is 16 hex digits");

    /* The same physical sample twice still gives two different outputs. */
    seed_fixed(&c, 0);
    ent_feed_physical(&c, (const uint8_t *)"same", 4, 2);
    ent_generate(&c, ENT_MODE_HEX, 256, 0, NULL, 0, a, sizeof a, &d);
    ent_feed_physical(&c, (const uint8_t *)"same", 4, 2);
    ent_generate(&c, ENT_MODE_HEX, 256, 0, NULL, 0, b, sizeof b, &d);
    CHECK(strcmp(a, b) != 0, "repeated physical input, different outputs");

    /* Every input matters: OS seed, physical sample, fresh bytes, domain. */
    seed_fixed(&c, 0);
    seed_fixed(&c2, 1);
    ent_generate(&c, ENT_MODE_HEX, 256, 0, NULL, 0, a, sizeof a, &d);
    ent_generate(&c2, ENT_MODE_HEX, 256, 0, NULL, 0, b, sizeof b, &d);
    CHECK(strcmp(a, b) != 0, "a different OS seed changes the output");
    seed_fixed(&c, 0);
    seed_fixed(&c2, 0);
    ent_feed_pointer(&c2, 1, 1, 1, 1);
    ent_generate(&c, ENT_MODE_HEX, 256, 0, NULL, 0, a, sizeof a, &d);
    ent_generate(&c2, ENT_MODE_HEX, 256, 0, NULL, 0, b, sizeof b, &d);
    CHECK(strcmp(a, b) != 0, "a physical sample changes the output");
    seed_fixed(&c, 0);
    seed_fixed(&c2, 0);
    ent_generate(&c, ENT_MODE_HEX, 256, 0, buf, 32, a, sizeof a, &d);
    ent_generate(&c2, ENT_MODE_HEX, 256, 0, NULL, 0, b, sizeof b, &d);
    CHECK(strcmp(a, b) != 0, "fresh OS bytes change the output");
    seed_fixed(&c, 0);
    seed_fixed(&c2, 0);
    ent_generate(&c, ENT_MODE_HEX, 128, 0, NULL, 0, a, sizeof a, &d);
    ent_generate(&c2, ENT_MODE_BASE58, 128, 0, NULL, 0, b, sizeof b, &d);
    {
        uint8_t x[16], y[32];
        size_t n = 0;
        unhex(a, x);
        /* decode Base58 by hand to compare the raw bytes of both modes */
        memset(y, 0, sizeof y);
        for (i = 0; b[i]; i++) {
            const char *al = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
            uint32_t carry = (uint32_t)(strchr(al, b[i]) - al), k;
            for (k = 0; k < 16; k++) {
                carry += (uint32_t)y[15 - k] * 58;
                y[15 - k] = (uint8_t)carry;
                carry >>= 8;
            }
        }
        n = memcmp(x, y, 16) != 0;
        CHECK(n == 1, "domain separation: hex and base58 draw different bytes");
    }

    /* Parameters */
    seed_fixed(&c, 0);
    CHECK(ent_generate(&c, 0, 0, 0, NULL, 0, a, sizeof a, &d) == ENT_ERR_PARAM &&
              ent_generate(&c, 8, 0, 0, NULL, 0, a, sizeof a, &d) == ENT_ERR_PARAM,
          "unknown modes refused");
    {
        static const uint32_t bad[][2] = {{ENT_MODE_PASSWORD, 7},  {ENT_MODE_PASSWORD, 129}, {ENT_MODE_MNEMONIC, 18},
                                          {ENT_MODE_HEX, 64},      {ENT_MODE_BASE32, 128},   {ENT_MODE_BASE58, 512},
                                          {ENT_MODE_BASE64URL, 160}};
        ok = 1;
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++)
            ok &= ent_generate(&c, bad[i][0], bad[i][1], ENT_PW_DEFAULT, NULL, 0, a, sizeof a, &d) == ENT_ERR_PARAM;
        CHECK(ok, "unsupported sizes refused");
    }
    CHECK(ent_generate(&c, ENT_MODE_HEX, 0, 0, NULL, 0, a, 100, &d) == ENT_ERR_BUFFER, "short buffer refused");
    CHECK(c.gen_counter == 0, "refused requests do not touch the pool");

    /* Every mode: shape and entropy */
    {
        static const struct {
            uint32_t mode, size, flags;
            int len;
            uint32_t deci;
        } v[] = {
            {ENT_MODE_PASSWORD, 0, ENT_PW_DEFAULT, 24, 1528}, {ENT_MODE_MNEMONIC, 12, 0, -1, 1280},
            {ENT_MODE_MNEMONIC, 0, 0, -1, 2560},             {ENT_MODE_HEX, 0, 0, 64, 2560},
            {ENT_MODE_HEX, 512, ENT_HEX_UPPER, 128, 5120},   {ENT_MODE_BASE32, 0, 0, 32, 1600},
            {ENT_MODE_BASE32, 256, 0, 52, 2560},             {ENT_MODE_BASE58, 0, 0, -1, 2560},
            {ENT_MODE_BASE64URL, 0, 0, 43, 2560},            {ENT_MODE_BASE64URL, 128, 0, 22, 1280},
            {ENT_MODE_UUID, 0, 0, 36, 1220},
        };
        for (i = 0; i < sizeof v / sizeof v[0]; i++) {
            int n = ent_generate(&c, v[i].mode, v[i].size, v[i].flags, buf, 32, a, sizeof a, &d);
            CHECK(n > 0 && (v[i].len < 0 || n == v[i].len) && (int)strlen(a) == n && d == v[i].deci,
                  "mode %u size %u: %s (%u)", (unsigned)v[i].mode, (unsigned)v[i].size, a, (unsigned)d);
            if (v[i].mode == ENT_MODE_MNEMONIC) CHECK(ent_bip39_check(a, strlen(a)) == ENT_OK, "generated mnemonic checks");
        }
    }
    ok = 1;
    for (i = 0; i < 1000; i++) {
        ent_generate(&c, ENT_MODE_UUID, 0, 0, NULL, 0, a, sizeof a, &d);
        ok &= strlen(a) == 36 && a[8] == '-' && a[13] == '-' && a[18] == '-' && a[23] == '-' && a[14] == '4' &&
              in_set(a[19], "89ab") && strspn(a, "0123456789abcdef-") == 36;
        ent_generate(&c, ENT_MODE_BASE32, 256, 0, NULL, 0, b, sizeof b, &d);
        ok &= strlen(b) == 52 && strspn(b, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == 52 && !strchr(b, '=');
    }
    CHECK(ok, "1000 UUIDv4: version 4, variant 10xx; 1000 Base32: no padding");

    CHECK(ent_sample_stats(&c, &st) == ENT_OK && st.bytes == 4096 && st.ones_permille >= 470 &&
              st.ones_permille <= 530 && st.shannon_milli >= 7900 && st.shannon_milli <= 8000,
          "stats: %u per mille ones, %u millibits per byte", (unsigned)st.ones_permille, (unsigned)st.shannon_milli);
    printf("  stats sample: %u.%u%% ones, %u.%03u bits/byte\n", (unsigned)st.ones_permille / 10,
           (unsigned)st.ones_permille % 10, (unsigned)st.shannon_milli / 1000, (unsigned)st.shannon_milli % 1000);

    /* Wipe */
    ent_wipe(&c);
    ok = 1;
    for (i = 0; i < sizeof c; i++) ok &= ((const uint8_t *)&c)[i] == 0;
    CHECK(ok, "ent_wipe zeroes the whole context");
    CHECK(ent_generate(&c, ENT_MODE_UUID, 0, 0, NULL, 0, a, sizeof a, &d) == ENT_ERR_UNSEEDED, "wiped pool refuses output");
    memset(buf, 0x5a, sizeof buf);
    ent_memzero(buf, sizeof buf);
    ok = 1;
    for (i = 0; i < sizeof buf; i++) ok &= buf[i] == 0;
    CHECK(ok, "ent_memzero");
}

/* ------------------------------------------------------------------ log2 and self-test */

static void test_misc(void)
{
    double x, worst = 0;
    int i;
    for (x = 1e-300; x < 1e300; x *= 1.37) {
        double e = fabs(ent_log2(x) - log2(x));
        if (e > worst) worst = e;
    }
    for (i = 1; i < 5000; i++) {
        double e = fabs(ent_log2(i) - log2(i));
        if (e > worst) worst = e;
    }
    CHECK(worst < 1e-12 && fabs(ent_log2(4.9e-320) - log2(4.9e-320)) < 1e-9, "ent_log2 error %g", worst);
    CHECK(ent_selftest() == 0, "ent_selftest returned %d", ent_selftest());
    CHECK(ent_selftest_count() == 16, "self-test count");
}

/* ------------------------------------------------------------------ KAT for cross_check.py */

static void json_str(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        putchar(*s);
    }
    putchar('"');
}

static int print_kat(void)
{
    static const struct {
        uint32_t mode, size, flags, fresh;
    } cases[] = {
        {ENT_MODE_HEX, 256, 0, 1},
        {ENT_MODE_PASSWORD, 24, ENT_PW_CLASSES | ENT_PW_EACH, 1},
        {ENT_MODE_PASSWORD, 8, ENT_PW_LOWER | ENT_PW_DIGIT | ENT_PW_EACH, 1},
        {ENT_MODE_PASSWORD, 128, ENT_PW_CLASSES | ENT_PW_EACH | ENT_PW_NO_AMBIGUOUS, 0},
        {ENT_MODE_PASSWORD, 32, ENT_PW_CLASSES, 1},
        {ENT_MODE_PASSWORD, 20, ENT_PW_SYMBOL | ENT_PW_EACH, 1},
        {ENT_MODE_MNEMONIC, 12, 0, 1},
        {ENT_MODE_MNEMONIC, 24, 0, 0},
        {ENT_MODE_HEX, 128, 0, 1},
        {ENT_MODE_HEX, 256, ENT_HEX_UPPER, 1},
        {ENT_MODE_HEX, 512, 0, 0},
        {ENT_MODE_BASE32, 160, 0, 1},
        {ENT_MODE_BASE32, 256, 0, 1},
        {ENT_MODE_BASE58, 128, 0, 1},
        {ENT_MODE_BASE58, 256, 0, 0},
        {ENT_MODE_BASE64URL, 128, 0, 1},
        {ENT_MODE_BASE64URL, 256, 0, 1},
        {ENT_MODE_UUID, 0, 0, 1},
    };
    ent_ctx c;
    ent_stats st;
    uint8_t seed[64], fresh[32], label[7] = {'k', 'a', 't', 0, 0, 0, 0};
    char out[ENT_OUT_MAX], fp[17];
    uint32_t i, d;
    ent_init(&c);
    printf("{\"credits\": [");
    for (i = 0; i < 10; i++)
        printf("%s%u", i ? ", " : "",
               (unsigned)ent_feed_pointer(&c, (int32_t)(100 + 7 * i), (int32_t)(50 + (i * i) % 13), i == 3 ? 0 : 1000 + 37 * i,
                                          1 + i % 3));
    for (i = 0; i < 64; i++) seed[i] = (uint8_t)i;
    ent_seed_os(&c, seed, 64);
    ent_pool_fingerprint(&c, fp);
    printf("], \"phys_bits\": %u, \"phys_events\": %u, \"fp0\": \"%s\", \"cases\": [\n", (unsigned)c.phys_est_bits,
           (unsigned)c.phys_events, fp);
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int n;
        label[3] = (uint8_t)i, label[4] = (uint8_t)(i >> 8), label[5] = (uint8_t)(i >> 16), label[6] = (uint8_t)(i >> 24);
        ent_sha256(label, 7, fresh);
        n = ent_generate(&c, cases[i].mode, cases[i].size, cases[i].flags, cases[i].fresh ? fresh : NULL,
                         cases[i].fresh ? 32 : 0, out, sizeof out, &d);
        if (n < 0) return 1;
        ent_pool_fingerprint(&c, fp);
        printf(" {\"out\": ");
        json_str(out);
        printf(", \"deci\": %u, \"fp\": \"%s\"}%s\n", (unsigned)d, fp, i + 1 < sizeof cases / sizeof cases[0] ? "," : "");
    }
    if (ent_sample_stats(&c, &st) != ENT_OK) return 1;
    printf("], \"stats\": [%u, %u]}\n", (unsigned)st.ones_permille, (unsigned)st.shannon_milli);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--kat") == 0) return print_kat();
    test_sha256();
    test_hmac();
    test_hkdf();
    test_chacha20();
    test_bip39();
    test_encoders();
    test_uniform();
    test_password();
    test_pool();
    test_misc();
    printf("test_core: %d checks, %d failed\n", total, failures);
    return failures ? 1 : 0;
}
