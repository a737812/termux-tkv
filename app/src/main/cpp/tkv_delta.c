/*
 * tkv_delta.c — 块级二进制 delta（4KB 块 + SHA-256 索引，块内字节校验防哈希碰撞）
 */
#include "tkv_delta.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define D_BS 4096

/* ---- 本地 sha256（与 cli 内实现一致，独立一份避免跨 TU 依赖） ---- */
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t bl; } d_sha_t;
static const uint32_t D_SHA_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

static uint32_t drotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void d_sha_block(d_sha_t *c, const unsigned char *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) | ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = drotr(w[i-15], 7) ^ drotr(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = drotr(w[i-2], 17) ^ drotr(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = drotr(e,6) ^ drotr(e,11) ^ drotr(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + D_SHA_K[i] + w[i];
        uint32_t S0 = drotr(a,2) ^ drotr(a,13) ^ drotr(a,22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

static void d_sha_init(d_sha_t *c)
{
    c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372; c->h[3]=0xa54ff53a;
    c->h[4]=0x510e527f; c->h[5]=0x9b05688c; c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
    c->len = 0; c->bl = 0;
}

static void d_sha_update(d_sha_t *c, const void *data, size_t n)
{
    const unsigned char *p = (const unsigned char *)data;
    c->len += n;
    while (n) {
        size_t take = 64 - c->bl;
        if (take > n) take = n;
        memcpy(c->buf + c->bl, p, take);
        c->bl += take; p += take; n -= take;
        if (c->bl == 64) { d_sha_block(c, c->buf); c->bl = 0; }
    }
}

static void d_sha_final(d_sha_t *c, unsigned char out[32])
{
    uint64_t bits = c->len * 8;
    unsigned char pad[72];
    size_t padlen = (c->bl < 56) ? (56 - c->bl) : (120 - c->bl);
    memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    d_sha_update(c, pad, padlen);
    unsigned char lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - 8 * i));
    d_sha_update(c, lb, 8);
    for (int i = 0; i < 8; i++) {
        out[i*4] = (unsigned char)(c->h[i] >> 24);
        out[i*4+1] = (unsigned char)(c->h[i] >> 16);
        out[i*4+2] = (unsigned char)(c->h[i] >> 8);
        out[i*4+3] = (unsigned char)c->h[i];
    }
}

static void d_sha256(const void *data, size_t n, unsigned char out[32])
{
    d_sha_t c;
    d_sha_init(&c);
    d_sha_update(&c, data, n);
    d_sha_final(&c, out);
}

/* ---- 小工具 ---- */
static unsigned char *read_all(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "delta: open %s: %s\n", path, strerror(errno)); return NULL; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    if (sz && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *len_out = (size_t)sz;
    return buf;
}

static uint64_t hash64(const unsigned char *p, size_t n)
{
    unsigned char h[32];
    d_sha256(p, n, h);
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | h[i];
    return v;
}

static int wr(FILE *f, const void *p, size_t n) { return fwrite(p, 1, n, f) == n ? 0 : -1; }
static int wr32(FILE *f, uint32_t v) { unsigned char b[4] = {(unsigned char)v, (unsigned char)(v>>8), (unsigned char)(v>>16), (unsigned char)(v>>24)}; return wr(f, b, 4); }
static int wr64(FILE *f, uint64_t v) { unsigned char b[8]; for (int i=0;i<8;i++) b[i]=(unsigned char)(v>>(8*i)); return wr(f, b, 8); }

/* ---- 内容定义分块（FastCDC 风格 gear 滚动哈希） ---- */
#define CDC_MIN 2048
#define CDC_MAX 65536
#define CDC_MASK 0xFFFULL /* 平均 4KB */

static uint64_t g_gear[256];
static int g_gear_ready;

static uint64_t splitmix64(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static void gear_init(void)
{
    if (g_gear_ready) return;
    for (int i = 0; i < 256; i++) g_gear[i] = splitmix64((uint64_t)i + 0x12345ULL);
    g_gear_ready = 1;
}

static size_t cdc_len(const unsigned char *b, size_t n, size_t pos)
{
    if (n - pos <= CDC_MIN) return n - pos;
    uint64_t h = 0;
    size_t i = pos + CDC_MIN;
    size_t maxend = pos + CDC_MAX;
    if (maxend > n) maxend = n;
    for (; i < maxend; i++) {
        h = (h << 1) + g_gear[b[i]];
        if ((h & CDC_MASK) == 0) return i - pos + 1;
    }
    return maxend - pos;
}

typedef struct {
    uint64_t off;
    uint32_t len;
    unsigned char hash[32];
} chunk_t;

/* ---- 创建 ---- */
int tkv_delta_create(const char *oldpath, const char *newpath, const char *outpath,
                     long *out_old, long *out_new, long *out_delta)
{
    size_t osz = 0, nsz = 0;
    unsigned char *ob = read_all(oldpath, &osz);
    if (!ob) return -1;
    unsigned char *nb = read_all(newpath, &nsz);
    if (!nb) { free(ob); return -1; }
    gear_init();

    /* 1) 对旧文件做内容定义分块并建哈希索引 */
    size_t ocap = osz / CDC_MIN + 16;
    chunk_t *och = (chunk_t *)malloc(ocap * sizeof(chunk_t));
    if (!och) { free(ob); free(nb); return -1; }
    size_t noch = 0;
    for (size_t pos = 0; pos < osz;) {
        size_t l = cdc_len(ob, osz, pos);
        if (noch >= ocap) break;
        och[noch].off = pos;
        och[noch].len = (uint32_t)l;
        d_sha256(ob + pos, l, och[noch].hash);
        noch++;
        pos += l;
    }
    size_t hcap = 16;
    while (hcap < noch * 2 + 8) hcap <<= 1;
    int32_t *htab = (int32_t *)malloc(hcap * sizeof(int32_t));
    if (!htab) { free(och); free(ob); free(nb); return -1; }
    for (size_t i = 0; i < hcap; i++) htab[i] = -1;
    for (size_t c = 0; c < noch; c++) {
        uint64_t k = 0;
        for (int i = 0; i < 8; i++) k = (k << 8) | och[c].hash[i];
        size_t slot = (size_t)(k & (hcap - 1));
        while (htab[slot] != -1) slot = (slot + 1) & (hcap - 1);
        htab[slot] = (int32_t)c;
    }

    /* 2) 写头 */
    FILE *out = fopen(outpath, "wb");
    if (!out) {
        fprintf(stderr, "delta: create %s failed\n", outpath);
        free(htab); free(och); free(ob); free(nb);
        return -1;
    }
    unsigned char magic[8] = {'T','K','V','D','1',0,0,0};
    unsigned char nsha[32];
    d_sha256(nb, nsz, nsha);
    wr(out, magic, 8);
    wr32(out, CDC_MIN);
    wr64(out, (uint64_t)osz);
    wr64(out, (uint64_t)nsz);
    wr(out, nsha, 32);
    long nops_pos = ftell(out);
    wr32(out, 0);
    uint32_t nops = 0;

    /* 3) 切成新文件分块：命中旧块 -> copy（并向后贪婪延长），否则 -> literal */
    unsigned char *lit = (unsigned char *)malloc((size_t)CDC_MAX * 2);
    size_t litlen = 0;
    if (!lit) { fclose(out); free(htab); free(och); free(ob); free(nb); return -1; }

    size_t pos = 0;
    while (pos < nsz) {
        size_t clen = cdc_len(nb, nsz, pos);
        unsigned char h[32];
        d_sha256(nb + pos, clen, h);
        uint64_t k = 0;
        for (int i = 0; i < 8; i++) k = (k << 8) | h[i];
        size_t slot = (size_t)(k & (hcap - 1));
        int hit = -1;
        while (htab[slot] != -1) {
            const chunk_t *c = &och[htab[slot]];
            if (memcmp(c->hash, h, 32) == 0 && c->len == clen &&
                memcmp(ob + c->off, nb + pos, clen) == 0) {
                hit = htab[slot];
                break;
            }
            slot = (slot + 1) & (hcap - 1);
        }
        if (hit >= 0) {
            uint64_t off = och[hit].off;
            size_t len = clen;
            /* 向后延长：逐字节区间比较（4KB 步进） */
            while (pos + len < nsz && off + len < osz) {
                size_t step = 4096;
                if (pos + len + step > nsz) step = nsz - (pos + len);
                if (off + len + step > osz) step = (osz - off - len) < step ? (size_t)(osz - off - len) : step;
                if (step == 0) break;
                if (memcmp(ob + off + len, nb + pos + len, step) != 0) break;
                len += step;
            }
            if (litlen) {
                unsigned char op = 1;
                wr(out, &op, 1); wr32(out, (uint32_t)litlen); wr64(out, 0);
                wr(out, lit, litlen);
                nops++;
                litlen = 0;
            }
            unsigned char op = 0;
            wr(out, &op, 1); wr32(out, (uint32_t)len); wr64(out, off);
            nops++;
            pos += len;
        } else {
            if (litlen + clen > (size_t)CDC_MAX * 2) {
                unsigned char op = 1;
                wr(out, &op, 1); wr32(out, (uint32_t)litlen); wr64(out, 0);
                wr(out, lit, litlen);
                nops++;
                litlen = 0;
            }
            memcpy(lit + litlen, nb + pos, clen);
            litlen += clen;
            pos += clen;
        }
    }
    if (litlen) {
        unsigned char op = 1;
        wr(out, &op, 1); wr32(out, (uint32_t)litlen); wr64(out, 0);
        wr(out, lit, litlen);
        nops++;
    }
    long endpos = ftell(out);
    fseek(out, nops_pos, SEEK_SET);
    wr32(out, nops);
    fseek(out, 0, SEEK_END);
    fclose(out);

    if (out_old) *out_old = (long)osz;
    if (out_new) *out_new = (long)nsz;
    if (out_delta) *out_delta = (long)endpos;
    free(lit); free(htab); free(och); free(ob); free(nb);
    return 0;
}

/* ---- 应用 ---- */
int tkv_delta_apply(const char *oldpath, const char *deltapath, const char *outpath)
{
    size_t dsz = 0, osz = 0;
    unsigned char *db = read_all(deltapath, &dsz);
    if (!db) return -1;
    unsigned char *ob = read_all(oldpath, &osz);
    if (!ob) { free(db); return -1; }

    if (dsz < 8 + 4 + 8 + 8 + 32 + 4 || memcmp(db, "TKVD1\0\0\0", 8) != 0) {
        fprintf(stderr, "delta: bad header (not TKVD1)\n");
        free(db); free(ob); return -1;
    }
    size_t p = 8;
    uint32_t bs = (uint32_t)db[p] | ((uint32_t)db[p+1] << 8) | ((uint32_t)db[p+2] << 16) | ((uint32_t)db[p+3] << 24);
    p += 4;
    uint64_t old_size = 0, new_size = 0;
    for (int i = 0; i < 8; i++) old_size |= (uint64_t)db[p+i] << (8*i);
    p += 8;
    for (int i = 0; i < 8; i++) new_size |= (uint64_t)db[p+i] << (8*i);
    p += 8;
    unsigned char nsha[32];
    memcpy(nsha, db + p, 32);
    p += 32;
    uint32_t nops = (uint32_t)db[p] | ((uint32_t)db[p+1] << 8) | ((uint32_t)db[p+2] << 16) | ((uint32_t)db[p+3] << 24);
    p += 4;
    (void)bs;
    if (old_size != osz) {
        fprintf(stderr, "delta: base file size mismatch (expected %llu, got %zu)\n",
                (unsigned long long)old_size, osz);
        free(db); free(ob); return -1;
    }

    unsigned char *nb = (unsigned char *)malloc((size_t)new_size + 1);
    if (!nb) { free(db); free(ob); return -1; }
    size_t wpos = 0;
    int ok = 1;
    for (uint32_t i = 0; i < nops && ok; i++) {
        if (p + 13 > dsz) { ok = 0; break; }
        unsigned char op = db[p];
        uint32_t len = (uint32_t)db[p+1] | ((uint32_t)db[p+2] << 8) | ((uint32_t)db[p+3] << 16) | ((uint32_t)db[p+4] << 24);
        uint64_t off = 0;
        for (int k = 0; k < 8; k++) off |= (uint64_t)db[p+5+k] << (8*k);
        p += 13;
        if (wpos + len > new_size) { ok = 0; break; }
        if (op == 0) {
            if (off + len > osz) { ok = 0; break; }
            memcpy(nb + wpos, ob + off, len);
        } else {
            if (p + len > dsz) { ok = 0; break; }
            memcpy(nb + wpos, db + p, len);
            p += len;
        }
        wpos += len;
    }
    if (!ok || wpos != new_size) {
        fprintf(stderr, "delta: malformed or truncated delta\n");
        free(nb); free(db); free(ob); return -1;
    }
    unsigned char h[32];
    d_sha256(nb, (size_t)new_size, h);
    if (memcmp(h, nsha, 32) != 0) {
        fprintf(stderr, "delta: sha256 verification failed (corrupt delta or wrong base)\n");
        free(nb); free(db); free(ob); return -1;
    }
    FILE *f = fopen(outpath, "wb");
    if (!f) { fprintf(stderr, "delta: write %s failed\n", outpath); free(nb); free(db); free(ob); return -1; }
    if (new_size && fwrite(nb, 1, (size_t)new_size, f) != (size_t)new_size) {
        fclose(f); free(nb); free(db); free(ob); return -1;
    }
    fclose(f);
    free(nb); free(db); free(ob);
    return 0;
}
