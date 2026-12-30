/*
 * tkv_ed25519.c — 纯 C ed25519 验签/签名（无外部依赖）
 * 算法同 TweetNaCl 的参考实现（16 位 limb 域算术），常量由 gen 脚本算出。
 */
#include "tkv_ed25519.h"

#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

typedef unsigned char u8;
typedef unsigned long long u64;
typedef long long i64;

typedef i64 gf[16];

#include "tkv_ed25519_consts.h"

static const gf ed_gf0 = {0};
static const gf ed_gf1 = {1};

/* ---------------- SHA-512 ---------------- */

typedef struct {
    uint64_t h[8];
    uint64_t len_lo, len_hi;
    unsigned char buf[128];
    size_t buflen;
} sha512_ctx;

static uint64_t ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static void sha512_block(sha512_ctx *c, const unsigned char *p)
{
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        uint64_t v = 0;
        for (int k = 0; k < 8; k++) v = (v << 8) | p[i * 8 + k];
        w[i] = v;
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint64_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + SHA512_K[i] + w[i];
        uint64_t S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha512_init(sha512_ctx *c)
{
    for (int i = 0; i < 8; i++) c->h[i] = SHA512_IV[i];
    c->len_lo = c->len_hi = 0;
    c->buflen = 0;
}

static void sha512_update(sha512_ctx *c, const void *data, size_t n)
{
    const unsigned char *p = (const unsigned char *)data;
    uint64_t add = (uint64_t)n;
    c->len_lo += add;
    if (c->len_lo < add) c->len_hi++;
    while (n > 0) {
        size_t take = 128 - c->buflen;
        if (take > n) take = n;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        n -= take;
        if (c->buflen == 128) {
            sha512_block(c, c->buf);
            c->buflen = 0;
        }
    }
}

static void sha512_final(sha512_ctx *c, unsigned char out[64])
{
    uint64_t bits_lo = c->len_lo << 3;
    uint64_t bits_hi = (c->len_hi << 3) | (c->len_lo >> 61);
    unsigned char pad[256];
    size_t padlen;
    memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    size_t rem = c->buflen;
    size_t need = (rem < 112) ? (112 - rem) : (240 - rem);
    padlen = need; /* 含 0x80 的零填充 */
    sha512_update(c, pad, padlen);
    unsigned char lenb[16];
    for (int i = 0; i < 8; i++) lenb[i] = (unsigned char)(bits_hi >> (56 - 8 * i));
    for (int i = 0; i < 8; i++) lenb[8 + i] = (unsigned char)(bits_lo >> (56 - 8 * i));
    sha512_update(c, lenb, 16);
    for (int i = 0; i < 8; i++)
        for (int k = 0; k < 8; k++) out[i * 8 + k] = (unsigned char)(c->h[i] >> (56 - 8 * k));
}

void tkv_sha512(const unsigned char *data, size_t n, unsigned char out[64])
{
    sha512_ctx c;
    sha512_init(&c);
    sha512_update(&c, data, n);
    sha512_final(&c, out);
}

int tkv_random_bytes(unsigned char *out, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, out + off, n - off);
        if (r <= 0) continue;
        off += (size_t)r;
    }
    close(fd);
    return 0;
}

/* ---------------- 域算术 ---------------- */

static void ed_set25519(gf o, const gf a)
{
    for (int i = 0; i < 16; i++) o[i] = a[i];
}

static void ed_car25519(gf o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        i64 c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void ed_sel25519(gf p, gf q, int b)
{
    i64 c = ~(i64)(b - 1);
    for (int i = 0; i < 16; i++) {
        i64 t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void ed_pack25519(u8 *o, const gf n)
{
    gf m, t;
    ed_set25519(t, n);
    ed_car25519(t); ed_car25519(t); ed_car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        ed_sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (u8)(t[i] & 0xff);
        o[2 * i + 1] = (u8)(t[i] >> 8);
    }
}

static int ed_neq25519(const gf a, const gf b)
{
    u8 c[32], d[32];
    ed_pack25519(c, a);
    ed_pack25519(d, b);
    return memcmp(c, d, 32) != 0;
}

static int ed_par25519(const gf a)
{
    u8 d[32];
    ed_pack25519(d, a);
    return d[0] & 1;
}

static void ed_unpack25519(gf o, const u8 *n)
{
    for (int i = 0; i < 16; i++) o[i] = n[2 * i] + ((i64)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void ed_A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void ed_Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }

static void ed_M(gf o, const gf a, const gf b)
{
    i64 t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    ed_car25519(o);
    ed_car25519(o);
}

static void ed_S(gf o, const gf a) { ed_M(o, a, a); }

static void ed_inv25519(gf o, const gf i)
{
    gf c;
    ed_set25519(c, i);
    for (int a = 253; a >= 0; a--) {
        ed_S(c, c);
        if (a != 2 && a != 4) ed_M(c, c, i);
    }
    ed_set25519(o, c);
}

static void ed_pow2523(gf o, const gf i)
{
    gf c;
    ed_set25519(c, i);
    for (int a = 250; a >= 0; a--) {
        ed_S(c, c);
        if (a != 1) ed_M(c, c, i);
    }
    ed_set25519(o, c);
}

/* 预解码常量（懒加载） */
static gf ed_D, ed_D2, ed_I, ed_X, ed_Y;
static int ed_consts_ready = 0;

static void ed_init_consts(void)
{
    if (ed_consts_ready) return;
    ed_unpack25519(ed_D, ED_D);
    ed_unpack25519(ed_D2, ED_D2);
    ed_unpack25519(ed_I, ED_I);
    ed_unpack25519(ed_X, ED_BX);
    ed_unpack25519(ed_Y, ED_BY);
    ed_consts_ready = 1;
}

static void ed_add(gf p[4], gf q[4])
{
    gf a, b, c, d, t, e, f, g, h;
    ed_Z(a, p[1], p[0]);
    ed_Z(t, q[1], q[0]);
    ed_M(a, a, t);
    ed_A(b, p[0], p[1]);
    ed_A(t, q[0], q[1]);
    ed_M(b, b, t);
    ed_M(c, p[3], q[3]);
    ed_M(c, c, ed_D2);
    ed_M(d, p[2], q[2]);
    ed_A(d, d, d);
    ed_Z(e, b, a);
    ed_Z(f, d, c);
    ed_A(g, d, c);
    ed_A(h, b, a);
    ed_M(p[0], e, f);
    ed_M(p[1], h, g);
    ed_M(p[2], g, f);
    ed_M(p[3], e, h);
}

static void ed_cswap(gf p[4], gf q[4], u8 b)
{
    for (int i = 0; i < 4; i++) ed_sel25519(p[i], q[i], b);
}

static void ed_pack(u8 *r, gf p[4])
{
    gf tx, ty, zi;
    ed_inv25519(zi, p[2]);
    ed_M(tx, p[0], zi);
    ed_M(ty, p[1], zi);
    ed_pack25519(r, ty);
    r[31] ^= (u8)(ed_par25519(tx) << 7);
}

static void ed_scalarmult(gf p[4], gf q[4], const u8 *s)
{
    ed_set25519(p[0], ed_gf0);
    ed_set25519(p[1], ed_gf1);
    ed_set25519(p[2], ed_gf1);
    ed_set25519(p[3], ed_gf0);
    for (int i = 255; i >= 0; i--) {
        u8 b = (u8)((s[i / 8] >> (i & 7)) & 1);
        ed_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_cswap(p, q, b);
    }
}

static void ed_scalarbase(gf p[4], const u8 *s)
{
    gf q[4];
    ed_set25519(q[0], ed_X);
    ed_set25519(q[1], ed_Y);
    ed_set25519(q[2], ed_gf1);
    ed_M(q[3], ed_X, ed_Y);
    ed_scalarmult(p, q, s);
}

static int ed_unpackneg(gf r[4], const u8 p[32])
{
    gf t, chk, num, den, den2, den4, den6;
    ed_set25519(r[2], ed_gf1);
    ed_unpack25519(r[1], p);
    ed_S(num, r[1]);
    ed_M(den, num, ed_D);
    ed_Z(num, num, r[2]);
    ed_A(den, r[2], den);

    ed_S(den2, den);
    ed_S(den4, den2);
    ed_M(den6, den4, den2);
    ed_M(t, den6, num);
    ed_M(t, t, den);

    ed_pow2523(t, t);
    ed_M(t, t, num);
    ed_M(t, t, den);
    ed_M(t, t, den);
    ed_M(r[0], t, den);

    ed_S(chk, r[0]);
    ed_M(chk, chk, den);
    if (ed_neq25519(chk, num)) ed_M(r[0], r[0], ed_I);

    ed_S(chk, r[0]);
    ed_M(chk, chk, den);
    if (ed_neq25519(chk, num)) return -1;

    if (ed_par25519(r[0]) == (p[31] >> 7)) ed_Z(r[0], ed_gf0, r[0]);

    ed_M(r[3], r[0], r[1]);
    return 0;
}

static void ed_modL(u8 *r, i64 x[64])
{
    for (int i = 63; i >= 32; i--) {
        i64 carry = 0;
        int j;
        for (j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * ED_LLIMB[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    i64 carry = 0;
    for (int j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * ED_LLIMB[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; j++) x[j] -= carry * ED_LLIMB[j];
    for (int i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (u8)(x[i] & 255);
    }
}

static void ed_reduce(u8 *r)
{
    i64 x[64];
    for (int i = 0; i < 64; i++) x[i] = (i64)(u64)r[i];
    for (int i = 0; i < 64; i++) r[i] = 0;
    ed_modL(r, x);
}

/* ---------------- 对外接口 ---------------- */

void tkv_ed25519_pubkey(unsigned char *pk, const unsigned char *seed)
{
    u8 d[64];
    gf p[4];
    ed_init_consts();
    tkv_sha512(seed, 32, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
    ed_scalarbase(p, d);
    ed_pack(pk, p);
}

int tkv_ed25519_sign(unsigned char *sig, const unsigned char *msg, size_t n,
                     const unsigned char *seed)
{
    u8 d[64], h[64], r[64], pk[32];
    i64 x[64];
    gf p[4];
    ed_init_consts();

    tkv_sha512(seed, 32, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    /* pk = [d]B */
    ed_scalarbase(p, d);
    ed_pack(pk, p);

    /* r = SHA512(d[32..64] || msg) mod L */
    sha512_ctx c;
    sha512_init(&c);
    sha512_update(&c, d + 32, 32);
    sha512_update(&c, msg, n);
    sha512_final(&c, r);
    ed_reduce(r);

    /* R = [r]B */
    ed_scalarbase(p, r);
    ed_pack(sig, p);

    /* h = SHA512(R || A || msg) mod L */
    sha512_init(&c);
    sha512_update(&c, sig, 32);
    sha512_update(&c, pk, 32);
    sha512_update(&c, msg, n);
    sha512_final(&c, h);
    ed_reduce(h);

    /* S = (r + h * a) mod L */
    for (int i = 0; i < 64; i++) x[i] = 0;
    for (int i = 0; i < 32; i++) x[i] = r[i];
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 32; j++) x[i + j] += (i64)h[i] * (i64)d[j];
    ed_modL(sig + 32, x);
    return 0;
}

int tkv_ed25519_verify(const unsigned char *sig, const unsigned char *msg, size_t n,
                       const unsigned char *pk)
{
    u8 h[64], t[32];
    gf p[4], q[4];
    ed_init_consts();

    if (ed_unpackneg(q, pk)) return 0;

    sha512_ctx c;
    sha512_init(&c);
    sha512_update(&c, sig, 32);    /* R */
    sha512_update(&c, pk, 32);     /* A */
    sha512_update(&c, msg, n);     /* M */
    sha512_final(&c, h);
    ed_reduce(h);

    ed_scalarmult(p, q, h);
    ed_scalarbase(q, sig + 32);    /* [S]B */
    ed_add(p, q);                  /* [S]B - [h]A  (q 已是 -A) */
    ed_pack(t, p);

    return memcmp(t, sig, 32) == 0;
}
