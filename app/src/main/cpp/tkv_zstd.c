/*
 * tkv_zstd.c — 自包含 Zstandard (RFC 8878) 解码器，供 squashfs 用户态读取器使用
 * （不依赖 libzstd）。实现范围：
 *   - 帧头（单段/窗口描述、字典 ID 跳过、FCS、内容校验和跳过）
 *   - Raw / RLE / Compressed 块
 *   - 文字区：Raw / RLE / Huffman Compressed / Treeless（1 流与 4 流），
 *     Huffman 描述（直接权重 & FSE 压缩权重）
 *   - 序列区：预定义 / RLE / FSE 压缩 / Repeat 四种分布模式，
 *     LL(36) / ML(53) / OF(0..31) 码表，重复偏移历史
 * 不做校验和验证（squashfs 块完整性由层 digest 保证）。
 */
#include "tkv_zstd.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define Z_BLOCK_MAX (128 * 1024)

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int hb32(uint32_t x)
{
    int r = 0;
    while (x >>= 1) r++;
    return r;
}

/* ------------------------------ 反向位流（序列/Huffman 流共用） ------------------------------ */
/* zstd 位流按 LSB->MSB 写入，解码时从末尾向前读；
 * 最后一个字节的最高置位比特是结束标记（不读），其下为有效比特。 */
typedef struct {
    const unsigned char *b;
    long pos; /* 剩余可用比特数（0..） */
} bitrev;

static int bitrev_init(bitrev *r, const unsigned char *b, size_t n)
{
    if (n == 0) return -1;
    size_t k = n;
    while (k > 0 && b[k - 1] == 0) k--;
    if (k == 0) return -1;
    unsigned char last = b[k - 1];
    int h = 7;
    while (h > 0 && !((last >> h) & 1)) h--;
    r->b = b;
    r->pos = (long)(k - 1) * 8 + h;
    return 0;
}

static inline unsigned bit_at(const bitrev *r, long idx)
{
    return (unsigned)((r->b[idx >> 3] >> (idx & 7)) & 1);
}

/* 读 n 比特（n<=32），从高位端开始，先读到的比特是结果的最高位；不足部分按 0 补 */
static uint32_t bitrev_read_pad(bitrev *r, int n)
{
    uint32_t v = 0;
    for (int i = 0; i < n; i++) {
        v <<= 1;
        if (r->pos > 0) {
            r->pos--;
            v |= bit_at(r, r->pos);
        }
    }
    return v;
}

/* 预看 n 比特（不消耗）；n<=32 */
static uint32_t bitrev_peek(const bitrev *r, int n)
{
    uint32_t v = 0;
    for (int i = 0; i < n; i++) {
        v <<= 1;
        long p = r->pos - 1 - i;
        if (p >= 0) v |= bit_at(r, p);
    }
    return v;
}

/* ------------------------------ 正向位流（FSE 分布表描述用） ------------------------------ */
typedef struct {
    const unsigned char *b;
    size_t n;
    size_t pos; /* 比特游标 */
} bitfwd;

static uint32_t bitfwd_peek(const bitfwd *f, int k)
{
    uint32_t v = 0;
    for (int i = 0; i < k; i++) {
        size_t p = f->pos + (size_t)i;
        if ((p >> 3) < f->n && ((f->b[p >> 3] >> (p & 7)) & 1)) v |= 1u << i;
    }
    return v;
}

/* ------------------------------ FSE 解码表 ------------------------------ */

typedef struct {
    int accLog;
    uint16_t size;
    uint8_t sym[1024];
    uint8_t nb[1024];
    uint16_t base[1024];
    int valid;
} fsetab;

static void fse_build(fsetab *t, const short *norm, int nsym, int accLog)
{
    uint16_t tableSym[1024];
    int tableSize = 1 << accLog;
    int highThreshold = tableSize - 1;
    int symbolNext[256];
    memset(t, 0, sizeof *t);
    memset(symbolNext, 0, sizeof symbolNext);

    for (int s = 0; s < nsym; s++) {
        int n = norm[s];
        symbolNext[s] = n < 0 ? 1 : n;
        if (n == -1 && highThreshold >= 0) tableSym[highThreshold--] = (uint16_t)s;
    }
    int step = (tableSize >> 1) + (tableSize >> 3) + 3;
    int mask = tableSize - 1;
    int pos = 0;
    for (int s = 0; s < nsym; s++) {
        int n = norm[s];
        if (n <= 0) continue;
        for (int i = 0; i < n; i++) {
            tableSym[pos] = (uint16_t)s;
            pos = (pos + step) & mask;
            while (pos > highThreshold) pos = (pos + step) & mask;
        }
    }
    for (int u = 0; u < tableSize; u++) {
        int s = tableSym[u];
        int ns = symbolNext[s]++;
        int nb = accLog - hb32((uint32_t)ns);
        t->sym[u] = (uint8_t)s;
        t->nb[u] = (uint8_t)nb;
        t->base[u] = (uint16_t)((ns << nb) - tableSize);
    }
    t->accLog = accLog;
    t->size = (uint16_t)tableSize;
    t->valid = 1;
}

/* 解析 FSE 分布表；返回消耗字节数，失败 -1 */
static int fse_read_table(const unsigned char *p, size_t n, short *norm, int maxSym,
                          int maxAccLog, int *nsymOut, int *accLogOut)
{
    bitfwd f = { p, n, 0 };
    if (n < 1) return -1;
    int accLog = (int)bitfwd_peek(&f, 4) + 5;
    f.pos += 4;
    if (accLog > maxAccLog) return -1;
    memset(norm, 0, sizeof(short) * (size_t)(maxSym + 1));
    int remaining = (1 << accLog) + 1;
    int threshold = 1 << accLog;
    int nbBits = accLog + 1;
    int charnum = 0;
    int previous0 = 0;
    for (;;) {
        if (previous0) {
            for (;;) {
                uint32_t v = bitfwd_peek(&f, 2);
                f.pos += 2;
                charnum += (int)v;
                if (charnum > maxSym) return -1;
                if (v != 3) break;
            }
            previous0 = 0;
        }
        if (charnum > maxSym) return -1;
        int max = (2 * threshold - 1) - remaining;
        uint32_t low = bitfwd_peek(&f, nbBits - 1);
        int count;
        if (low < (uint32_t)max) {
            count = (int)low;
            f.pos += (size_t)(nbBits - 1);
        } else {
            uint32_t v = bitfwd_peek(&f, nbBits);
            count = (int)v;
            if (count >= threshold) count -= max;
            f.pos += (size_t)nbBits;
        }
        count--; /* 额外精度：-1 表示“小于 1” */
        remaining -= count < 0 ? -count : count;
        if (remaining < 1) return -1;
        norm[charnum++] = (short)count;
        previous0 = (count == 0);
        if (remaining < threshold) {
            if (remaining <= 1) break;
            nbBits = hb32((uint32_t)remaining) + 1;
            threshold = 1 << (nbBits - 1);
        }
        if (charnum > maxSym) return -1;
    }
    if (remaining != 1) return -1;
    int used = (int)((f.pos + 7) / 8);
    if (used > (int)n) return -1;
    *nsymOut = charnum;
    *accLogOut = accLog;
    return used;
}

/* ------------------------------ Huffman 表 ------------------------------ */

typedef struct {
    int maxBits;
    uint8_t len[2048];
    uint8_t sym[2048];
    int valid;
} huftab;

#define HUF_MAXBITS 11

/* 由权重数组建表；nweights 个权重（对应 symbol 0..nweights-1），必要时补最后一个符号。
 * 返回 0/-1 */
static int huf_build(huftab *t, const uint8_t *w, int nw)
{
    if (nw <= 0 || nw > 256) return -1;
    uint32_t weightTotal = 0;
    for (int i = 0; i < nw; i++) {
        if (w[i] > HUF_MAXBITS) return -1;
        if (w[i] > 0) weightTotal += 1u << (w[i] - 1);
    }
    if (weightTotal == 0) return -1;
    int maxBits = hb32(weightTotal) + 1;
    if (maxBits > HUF_MAXBITS) return -1;
    uint32_t rest = (1u << maxBits) - weightTotal;
    if (rest == 0 || (rest & (rest - 1)) != 0) return -1;
    int lastWeight = hb32(rest) + 1;
    if (lastWeight > maxBits) return -1;
    uint8_t weights[257];
    memcpy(weights, w, (size_t)nw);
    int nsym = nw;
    if (nsym >= 257) return -1;
    weights[nsym++] = (uint8_t)lastWeight;
    memset(t, 0, sizeof *t);
    t->maxBits = maxBits;
    uint32_t next = 0;
    /* 长度按从长到短处理（即权重从小到大） */
    for (int wt = 1; wt <= maxBits; wt++) {
        int len = maxBits + 1 - wt;
        for (int s = 0; s < nsym; s++) {
            if (weights[s] != wt) continue;
            if (len > maxBits) return -1;
            uint32_t code = next;
            uint32_t shift = (uint32_t)(maxBits - len);
            if (code >= (1u << len)) return -1;
            uint32_t base = code << shift;
            uint32_t cnt = 1u << shift;
            for (uint32_t i = 0; i < cnt; i++) {
                if (base + i >= (1u << maxBits)) return -1;
                t->len[base + i] = (uint8_t)len;
                t->sym[base + i] = (uint8_t)s;
            }
            next++;
        }
        next >>= 1;
    }
    t->valid = 1;
    return 0;
}

/* 解析 Huffman_Tree_Description，返回消耗字节数，-1 失败 */
static int huf_read_desc(const unsigned char *p, size_t n, huftab *t)
{
    if (n < 1) return -1;
    unsigned header = p[0];
    if (header >= 128) {
        int nw = (int)header - 127;
        int nb = (nw + 1) / 2;
        if ((size_t)(1 + nb) > n) return -1;
        uint8_t w[128];
        for (int i = 0; i < nw; i++) {
            unsigned char b = p[1 + i / 2];
            w[i] = (uint8_t)((i & 1) ? (b & 0xF) : (b >> 4));
        }
        if (huf_build(t, w, nw) < 0) return -1;
        return 1 + nb;
    }
    /* FSE 压缩权重 */
    int csize = (int)header;
    if (csize < 1 || (size_t)(1 + csize) > n) return -1;
    const unsigned char *src = p + 1;
    short norm[32];
    int nsym = 0, accLog = 0;
    int used = fse_read_table(src, (size_t)csize, norm, 15, 6, &nsym, &accLog);
    if (used < 0 || used >= csize) return -1;
    fsetab ft;
    int maxs = 0;
    for (int i = 0; i < nsym; i++) if (norm[i] != 0) maxs = i;
    fse_build(&ft, norm, maxs + 1, accLog);
    /* 两个状态交错的 FSE 反向位流 */
    bitrev br;
    const unsigned char *bs = src + used;
    size_t bsn = (size_t)(csize - used);
    if (bitrev_init(&br, bs, bsn) < 0) return -1;
    uint8_t w[256];
    int nw = 0;
    int st1 = (int)bitrev_read_pad(&br, accLog);
    int st2 = (int)bitrev_read_pad(&br, accLog);
    if (st1 >= ft.size || st2 >= ft.size) return -1;
    for (;;) {
        if (nw >= 256) return -1;
        w[nw++] = ft.sym[st1];
        int nb = ft.nb[st1];
        int overflow = nb > br.pos;
        st1 = ft.base[st1] + (int)bitrev_read_pad(&br, nb);
        if (overflow) {
            if (nw >= 256) return -1;
            w[nw++] = ft.sym[st2];
            break;
        }
        if (nw >= 256) return -1;
        w[nw++] = ft.sym[st2];
        nb = ft.nb[st2];
        overflow = nb > br.pos;
        st2 = ft.base[st2] + (int)bitrev_read_pad(&br, nb);
        if (overflow) {
            if (nw >= 256) return -1;
            w[nw++] = ft.sym[st1];
            break;
        }
    }
    if (huf_build(t, w, nw) < 0) return -1;
    return 1 + csize;
}

/* 解一个 Huffman 流到 dst（正好 dn 个符号） */
static int huf_decode_stream(const huftab *t, const unsigned char *src, size_t sn,
                             unsigned char *dst, size_t dn)
{
    if (sn == 0) return dn == 0 ? 0 : -1;
    bitrev r;
    if (bitrev_init(&r, src, sn) < 0) return -1;
    for (size_t i = 0; i < dn; i++) {
        uint32_t v = bitrev_peek(&r, t->maxBits);
        int len = t->len[v];
        if (len == 0 || (long)len > r.pos) return -1;
        dst[i] = t->sym[v];
        r.pos -= len;
    }
    if (r.pos != 0) return -1;
    return 0;
}

/* ------------------------------ 状态（跨块保留重复表 / 偏移历史） ------------------------------ */

typedef struct {
    huftab huf;
    fsetab ll, of, ml;
    uint32_t rep[3];
    size_t frameStart; /* 当前帧在输出缓冲里的起点（限制跨帧回引） */
} zdec;

static const short LL_DEF[] = {
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1
};
static const short ML_DEF[] = {
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1,
    -1, -1, -1, -1, -1
};
static const short OF_DEF[] = {
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1
};

static const uint32_t LL_BASE[36] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096,
    8192, 16384, 32768, 65536
};
static const uint8_t LL_BITS[36] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 15, 16
};
static const uint32_t ML_BASE[53] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
    4099, 8195, 16387, 32771, 65539
};
static const uint8_t ML_BITS[53] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16
};

/* ------------------------------ 块解码 ------------------------------ */

/* 文字区；输出文字缓冲与消耗长度 */
static int zstd_literals(const unsigned char *p, size_t n, unsigned char *litbuf,
                         size_t litcap, size_t *litlen, size_t *used, zdec *z)
{
    if (n < 1) return -1;
    unsigned b0 = p[0];
    unsigned type = b0 & 3;
    unsigned fmt = (b0 >> 2) & 3;
    if (type == 0 || type == 1) {
        size_t regen, hsz;
        if (fmt == 0 || fmt == 2) {
            regen = b0 >> 3;
            hsz = 1;
        } else if (fmt == 1) {
            if (n < 2) return -1;
            regen = (b0 >> 4) + ((size_t)p[1] << 4);
            hsz = 2;
        } else {
            if (n < 3) return -1;
            regen = (b0 >> 4) + ((size_t)p[1] << 4) + ((size_t)p[2] << 12);
            hsz = 3;
        }
        if (regen > litcap) return -1;
        if (type == 0) {
            if (hsz + regen > n) return -1;
            memcpy(litbuf, p + hsz, regen);
            *litlen = regen;
            *used = hsz + regen;
        } else {
            if (hsz + 1 > n) return -1;
            memset(litbuf, p[hsz], regen);
            *litlen = regen;
            *used = hsz + 1;
        }
        return 0;
    }
    /* 压缩 / Treeless */
    size_t regen, csize, hsz;
    int four = 0;
    if (fmt == 0 || fmt == 1) {
        if (n < 3) return -1;
        uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
        v >>= 4;
        regen = v & 0x3FF;
        csize = (v >> 10) & 0x3FF;
        hsz = 3;
        four = (fmt == 1);
    } else if (fmt == 2) {
        if (n < 4) return -1;
        uint32_t v = le32(p) >> 4;
        regen = v & 0x3FFF;
        csize = (v >> 14) & 0x3FFF;
        hsz = 4;
        four = 1;
    } else {
        uint64_t v = 0;
        if (n < 5) return -1;
        for (int i = 0; i < 5; i++) v |= (uint64_t)p[i] << (8 * i);
        v >>= 4;
        regen = (size_t)(v & 0x3FFFF);
        csize = (size_t)((v >> 18) & 0x3FFFF);
        hsz = 5;
        four = 1;
    }
    if (hsz + csize > n || regen > litcap) return -1;
    const unsigned char *src = p + hsz;
    size_t slen = csize;
    if (type == 2) {
        int td = huf_read_desc(src, slen, &z->huf);
        if (td < 0) return -1;
        src += td;
        slen -= (size_t)td;
    } else if (!z->huf.valid) {
        return -1;
    }
    if (regen == 0) {
        *litlen = 0;
        *used = hsz + csize;
        return 0;
    }
    if (!four) {
        if (huf_decode_stream(&z->huf, src, slen, litbuf, regen) < 0) return -1;
    } else {
        if (slen < 6) return -1;
        size_t s1 = (size_t)src[0] | ((size_t)src[1] << 8);
        size_t s2 = (size_t)src[2] | ((size_t)src[3] << 8);
        size_t s3 = (size_t)src[4] | ((size_t)src[5] << 8);
        const unsigned char *sd = src + 6;
        size_t rem = slen - 6;
        if (s1 + s2 + s3 > rem) return -1;
        size_t s4 = rem - s1 - s2 - s3;
        size_t seg = (regen + 3) / 4;
        size_t lens[4] = { seg, seg, seg, regen - 3 * seg };
        size_t csz[4] = { s1, s2, s3, s4 };
        size_t off = 0, outp = 0;
        for (int i = 0; i < 4; i++) {
            if (lens[i] > 0) {
                if (huf_decode_stream(&z->huf, sd + off, csz[i], litbuf + outp, lens[i]) < 0) return -1;
            }
            off += csz[i];
            outp += lens[i];
        }
    }
    *litlen = regen;
    *used = hsz + csize;
    return 0;
}

/* 解一个 Compressed_Block，输出到 dst（容量 dcap），返回输出字节数，-1 失败 */
static long zstd_block(zdec *z, const unsigned char *blk, size_t bn,
                       unsigned char *dst, size_t op, size_t dcap,
                       unsigned char *litbuf, size_t litcap)
{
    size_t litlen = 0, litused = 0;
    if (zstd_literals(blk, bn, litbuf, litcap, &litlen, &litused, z) < 0) return -1;
    if (litused > bn) return -1;
    const unsigned char *sp = blk + litused;
    size_t sn = bn - litused;
    if (sn < 1) return -1;
    size_t blkstart = op;

    /* Number_of_Sequences */
    size_t q = 0;
    uint32_t nseq;
    unsigned b0 = sp[q++];
    if (b0 == 0) {
        /* 没有序列：输出全部文字 */
        if (q != sn) return -1;
        if (op + litlen > dcap) return -1;
        memcpy(dst + op, litbuf, litlen);
        return (long)litlen;
    } else if (b0 < 128) {
        nseq = b0;
    } else if (b0 < 255) {
        if (q >= sn) return -1;
        nseq = ((uint32_t)(b0 - 128) << 8) + sp[q++];
    } else {
        if (q + 2 > sn) return -1;
        nseq = (uint32_t)sp[q] + ((uint32_t)sp[q + 1] << 8) + 0x7F00;
        q += 2;
    }
    if (q >= sn) return -1;
    unsigned modes = sp[q++];
    if (modes & 3) return -1;
    int llmode = (modes >> 6) & 3;
    int ofmode = (modes >> 4) & 3;
    int mlmode = (modes >> 2) & 3;

    /* 三张表：LL、OF、ML */
    const int maxSym[3] = { 35, 31, 52 };
    const int maxLog[3] = { 9, 8, 9 };
    fsetab *tabs[3] = { &z->ll, &z->of, &z->ml };
    int modesArr[3] = { llmode, ofmode, mlmode };
    const short *defs[3] = { LL_DEF, OF_DEF, ML_DEF };
    const int defN[3] = { 36, 29, 53 };
    const int defLog[3] = { 6, 5, 6 };
    for (int t = 0; t < 3; t++) {
        int mode = modesArr[t];
        if (mode == 0) {
            fse_build(tabs[t], defs[t], defN[t], defLog[t]);
        } else if (mode == 1) {
            if (q >= sn) return -1;
            uint8_t s = sp[q++];
            if ((int)s > maxSym[t]) return -1;
            memset(tabs[t], 0, sizeof *tabs[t]);
            tabs[t]->accLog = 0;
            tabs[t]->size = 1;
            tabs[t]->sym[0] = s;
            tabs[t]->nb[0] = 0;
            tabs[t]->base[0] = 0;
            tabs[t]->valid = 1;
        } else if (mode == 2) {
            short norm[64];
            int nsym = 0, acc = 0;
            int used = fse_read_table(sp + q, sn - q, norm, maxSym[t], maxLog[t], &nsym, &acc);
            if (used < 0) return -1;
            int maxs = 0;
            for (int i = 0; i < nsym; i++) if (norm[i] != 0) maxs = i;
            fse_build(tabs[t], norm, maxs + 1, acc);
            q += (size_t)used;
        } else {
            if (!tabs[t]->valid) return -1; /* Repeat 但此前没有表 */
        }
    }
    if (q > sn) return -1;
    const unsigned char *bs = sp + q;
    size_t bsn = sn - q;
    bitrev br;
    if (bitrev_init(&br, bs, bsn) < 0) return -1;

    int stLL = (int)bitrev_read_pad(&br, z->ll.accLog);
    int stOF = (int)bitrev_read_pad(&br, z->of.accLog);
    int stML = (int)bitrev_read_pad(&br, z->ml.accLog);
    if (stLL >= z->ll.size || stOF >= z->of.size || stML >= z->ml.size) return -1;

    size_t litpos = 0;
    for (uint32_t i = 0; i < nseq; i++) {
        int llc = z->ll.sym[stLL];
        int ofc = z->of.sym[stOF];
        int mlc = z->ml.sym[stML];
        if (ofc > 31) return -1;
        /* 读取顺序：Offset bits、Match_Length bits、Literals_Length bits */
        uint32_t ofv = (1u << ofc) + bitrev_read_pad(&br, ofc);
        if (mlc > 52) return -1;
        uint32_t ml = ML_BASE[mlc] + bitrev_read_pad(&br, ML_BITS[mlc]);
        uint32_t ll = LL_BASE[llc] + bitrev_read_pad(&br, LL_BITS[llc]);

        if (i != nseq - 1) {
            int nb;
            nb = z->ll.nb[stLL];
            stLL = z->ll.base[stLL] + (int)bitrev_read_pad(&br, nb);
            nb = z->ml.nb[stML];
            stML = z->ml.base[stML] + (int)bitrev_read_pad(&br, nb);
            nb = z->of.nb[stOF];
            stOF = z->of.base[stOF] + (int)bitrev_read_pad(&br, nb);
            if (stLL >= z->ll.size || stML >= z->ml.size || stOF >= z->of.size) return -1;
        }

        /* 重复偏移解析 */
        uint32_t offset;
        if (ofv > 3) {
            offset = ofv - 3;
            z->rep[2] = z->rep[1];
            z->rep[1] = z->rep[0];
            z->rep[0] = offset;
        } else if (ll == 0) {
            if (ofv == 1) {
                offset = z->rep[1];
                uint32_t t = z->rep[1];
                z->rep[1] = z->rep[0];
                z->rep[0] = t;
            } else if (ofv == 2) {
                offset = z->rep[2];
                uint32_t t = z->rep[2];
                z->rep[2] = z->rep[1];
                z->rep[1] = z->rep[0];
                z->rep[0] = t;
            } else {
                offset = z->rep[0] - 1;
                if (offset == 0) return -1;
                z->rep[2] = z->rep[1];
                z->rep[1] = z->rep[0];
                z->rep[0] = offset;
            }
        } else {
            if (ofv == 1) {
                offset = z->rep[0];
            } else if (ofv == 2) {
                offset = z->rep[1];
                uint32_t t = z->rep[1];
                z->rep[1] = z->rep[0];
                z->rep[0] = t;
            } else {
                offset = z->rep[2];
                uint32_t t = z->rep[2];
                z->rep[2] = z->rep[1];
                z->rep[1] = z->rep[0];
                z->rep[0] = t;
            }
        }

        if (litpos + ll > litlen) return -1;
        if (op + ll > dcap) return -1;
        memcpy(dst + op, litbuf + litpos, ll);
        op += ll;
        litpos += ll;
        if (offset == 0 || offset > op - z->frameStart) return -1;
        if (op + ml > dcap) return -1;
        for (uint32_t k = 0; k < ml; k++) {
            dst[op] = dst[op - offset];
            op++;
        }
    }
    if (br.pos != 0) return -1;
    size_t rest = litlen - litpos;
    if (op + rest > dcap) return -1;
    memcpy(dst + op, litbuf + litpos, rest);
    op += rest;
    return (long)(op - blkstart);
}

long tkv_zstd_decompress(const unsigned char *src, size_t slen, unsigned char *dst, size_t dcap)
{
    unsigned char *litbuf = (unsigned char *)malloc(Z_BLOCK_MAX);
    if (!litbuf) return -1;
    size_t ip = 0, op = 0;
    zdec z;
    memset(&z, 0, sizeof z);

    while (ip < slen) {
        if (slen - ip < 4) { free(litbuf); return -1; }
        uint32_t magic = le32(src + ip);
        if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) {
            /* 可跳过帧 */
            if (slen - ip < 8) { free(litbuf); return -1; }
            uint32_t sz = le32(src + ip + 4);
            ip += 8;
            if (sz > slen - ip) { free(litbuf); return -1; }
            ip += sz;
            continue;
        }
        if (magic != 0xFD2FB528u) { free(litbuf); return -1; }
        ip += 4;
        if (ip >= slen) { free(litbuf); return -1; }
        unsigned d = src[ip++];
        int fcsFlag = (int)(d >> 6);
        int single = (int)((d >> 5) & 1);
        int unused = (int)((d >> 4) & 1);
        int reserved = (int)((d >> 3) & 1);
        int checksum = (int)((d >> 2) & 1);
        int didFlag = (int)(d & 3);
        if (unused || reserved) { free(litbuf); return -1; }
        uint64_t window = 0;
        if (!single) {
            if (ip >= slen) { free(litbuf); return -1; }
            unsigned wd = src[ip++];
            int exp = wd >> 3, mant = wd & 7;
            uint64_t base = 1ULL << (10 + exp);
            window = base + (base / 8) * (uint64_t)mant;
        }
        int didSize = didFlag == 0 ? 0 : (didFlag == 1 ? 1 : (didFlag == 2 ? 2 : 4));
        if ((size_t)(slen - ip) < (size_t)didSize) { free(litbuf); return -1; }
        ip += (size_t)didSize;
        int fcsSize = 0;
        if (fcsFlag == 0) fcsSize = single ? 1 : 0;
        else if (fcsFlag == 1) fcsSize = 2;
        else if (fcsFlag == 2) fcsSize = 4;
        else fcsSize = 8;
        if ((size_t)(slen - ip) < (size_t)fcsSize) { free(litbuf); return -1; }
        uint64_t fcs = 0;
        for (int i = 0; i < fcsSize; i++) fcs |= (uint64_t)src[ip + (size_t)i] << (8 * i);
        ip += (size_t)fcsSize;
        if (fcsSize == 2) fcs += 256;
        if (single) window = fcs;
        (void)window;
        size_t frameStart = op;
        /* 新帧重置重复表/偏移历史/文字表 */
        memset(&z, 0, sizeof z);
        z.frameStart = op;
        z.rep[0] = 1;
        z.rep[1] = 4;
        z.rep[2] = 8;

        for (;;) {
            if (slen - ip < 3) { free(litbuf); return -1; }
            uint32_t bh = (uint32_t)src[ip] | ((uint32_t)src[ip + 1] << 8) | ((uint32_t)src[ip + 2] << 16);
            ip += 3;
            int last = (int)(bh & 1);
            int btype = (int)((bh >> 1) & 3);
            size_t bsize = bh >> 3;
            if (btype == 1) {
                /* RLE 块：内容只有 1 字节，Block_Size 是重复次数 */
                if (slen - ip < 1 || bsize > Z_BLOCK_MAX) { free(litbuf); return -1; }
                if (op + bsize > dcap) { free(litbuf); return -1; }
                memset(dst + op, src[ip], bsize);
                op += bsize;
                ip += 1;
            } else if (btype == 0) {
                if (bsize > slen - ip || bsize > Z_BLOCK_MAX) { free(litbuf); return -1; }
                if (op + bsize > dcap) { free(litbuf); return -1; }
                memcpy(dst + op, src + ip, bsize);
                op += bsize;
                ip += bsize;
            } else if (btype == 2) {
                if (bsize > slen - ip || bsize > Z_BLOCK_MAX) { free(litbuf); return -1; }
                long got = zstd_block(&z, src + ip, bsize, dst, op, dcap, litbuf, Z_BLOCK_MAX);
                if (got < 0) { free(litbuf); return -1; }
                op += (size_t)got;
                ip += bsize;
            } else {
                free(litbuf);
                return -1;
            }
            if (last) break;
        }
        if (checksum) {
            if (slen - ip < 4) { free(litbuf); return -1; }
            /* 直接跳过 4 字节校验和（不验证，见文件头说明） */
            ip += 4;
        }
        if (fcs != 0 && op - frameStart != fcs) { free(litbuf); return -1; }
    }
    free(litbuf);
    return (long)op;
}

int tkv_zstd_uncompressed_size(const unsigned char *src, size_t slen, uint64_t *out)
{
    size_t i = 0;
    uint64_t total = 0;
    while (i < slen) {
        if (slen - i < 4) return -1;
        uint32_t magic = le32(src + i);
        if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) {
            if (slen - i < 8) return -1;
            uint32_t sz = le32(src + i + 4);
            i += 8;
            if (sz > slen - i) return -1;
            i += sz;
            continue;
        }
        if (magic != 0xFD2FB528u) return -1;
        i += 4;
        if (i >= slen) return -1;
        unsigned d = src[i++];
        int fcsFlag = (int)(d >> 6);
        int single = (int)((d >> 5) & 1);
        if (((d >> 4) & 1) || ((d >> 3) & 1)) return -1;
        if (!single) {
            if (i >= slen) return -1;
            i += 1;
        }
        int didFlag = (int)(d & 3);
        int didSize = didFlag == 0 ? 0 : (didFlag == 1 ? 1 : (didFlag == 2 ? 2 : 4));
        if (slen - i < (size_t)didSize) return -1;
        i += (size_t)didSize;
        int fcsSize = fcsFlag == 0 ? (single ? 1 : 0) : (fcsFlag == 1 ? 2 : (fcsFlag == 2 ? 4 : 8));
        if (fcsSize == 0) return -1; /* 流式帧未声明内容大小 */
        if (slen - i < (size_t)fcsSize) return -1;
        uint64_t fcs = 0;
        for (int k = 0; k < fcsSize; k++) fcs |= (uint64_t)src[i + (size_t)k] << (8 * k);
        i += (size_t)fcsSize;
        if (fcsSize == 2) fcs += 256;
        total += fcs;
        /* 跳过各块 */
        for (;;) {
            if (slen - i < 3) return -1;
            uint32_t bh = (uint32_t)src[i] | ((uint32_t)src[i + 1] << 8) | ((uint32_t)src[i + 2] << 16);
            i += 3;
            int last = (int)(bh & 1);
            int btype = (int)((bh >> 1) & 3);
            size_t bsize = bh >> 3;
            if (btype == 3) return -1;
            size_t take = btype == 1 ? 1 : bsize;
            if (take > slen - i) return -1;
            i += take;
            if (last) break;
        }
        if ((d >> 2) & 1) {
            if (slen - i < 4) return -1;
            i += 4;
        }
    }
    *out = total;
    return 0;
}
