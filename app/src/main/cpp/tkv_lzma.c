/*
 * tkv_lzma.c — 自包含 XZ（LZMA2）解码器，供 squashfs 用户态读取器使用（不依赖 liblzma）
 *
 * 仅实现 squashfs -comp xz 用到的部分：单块 XZ 流 + LZMA2 过滤链（LZMA2 内部支持
 * 未压缩块 / LZMA 压缩块 / 字典-状态-属性复位）。校验和不强制校验（squashfs 块边界
 * 由层 digest 保证完整性），但流头 magic 与块头 CRC32 会校验。
 */
#include "tkv_lzma.h"

#include <stdint.h>
#include <string.h>
#include <zlib.h>

/* ------------------------------ 通用小工具 ------------------------------ */

static uint32_t rl32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* XZ 变长整数（VLI，小端 base128，最多 9 字节） */
static int vli(const unsigned char *p, size_t n, size_t *pos, uint64_t *out)
{
    uint64_t v = 0;
    int shift = 0;
    while (*pos < n && shift <= 56) {
        unsigned char b = p[(*pos)++];
        v |= (uint64_t)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) { *out = v; return 0; }
    }
    return -1;
}

/* ------------------------------ LZMA 状态 ------------------------------ */

#define LCLP_PROBS 0x300

typedef struct {
    /* 概率表（索引常量见下） */
    uint16_t probs[1847 + 0x300 * 16];
    /* range coder */
    uint32_t range, code;
    const unsigned char *in, *in_end;
    int in_err;
    /* 状态 */
    unsigned state;
    uint32_t rep0, rep1, rep2, rep3;
    int lc, lp, pb;
    uint32_t dict_start; /* 上次字典复位时的输出位置（用于距离校验） */
} lzma_t;

#define P_IS_MATCH      0    /* [12][16] */
#define P_IS_REP        192  /* [12] */
#define P_IS_REP_G0     204  /* [12] */
#define P_IS_REP_G1     216  /* [12] */
#define P_IS_REP_G2     228  /* [12] */
#define P_IS_REP0_LONG  240  /* [12][16] */
#define P_POS_SLOT      432  /* [4][64] */
#define P_SPEC_POS      688  /* [115] */
#define P_ALIGN         803  /* [16] */
#define P_LEN           819  /* 514 */
#define P_REP_LEN       1333 /* 514 */
#define P_LITERAL       1847

static void lzma_init_probs(lzma_t *z, int lc, int lp, int pb)
{
    z->lc = lc;
    z->lp = lp;
    z->pb = pb;
    size_t n = (size_t)P_LITERAL + ((size_t)LCLP_PROBS << (lc + lp));
    if (n > sizeof z->probs / sizeof z->probs[0]) n = sizeof z->probs / sizeof z->probs[0];
    for (size_t i = 0; i < n; i++) z->probs[i] = 1024;
}

static void lzma_reset_state(lzma_t *z)
{
    z->state = 0;
    z->rep0 = z->rep1 = z->rep2 = z->rep3 = 0;
}

static inline int rc_norm(lzma_t *z)
{
    if (z->range < (1u << 24)) {
        if (z->in >= z->in_end) { z->in_err = 1; return -1; }
        z->range <<= 8;
        z->code = (z->code << 8) | *z->in++;
    }
    return 0;
}

static inline unsigned rc_bit(lzma_t *z, uint16_t *p)
{
    uint32_t bound = (z->range >> 11) * *p;
    unsigned bit;
    if (z->code < bound) {
        z->range = bound;
        *p = (uint16_t)(*p + ((2048 - *p) >> 5));
        bit = 0;
    } else {
        z->range -= bound;
        z->code -= bound;
        *p = (uint16_t)(*p - (*p >> 5));
        bit = 1;
    }
    rc_norm(z);
    return bit;
}

static inline uint32_t rc_direct(lzma_t *z, int nbits)
{
    uint32_t res = 0;
    while (nbits-- > 0) {
        z->range >>= 1;
        uint32_t t = 0;
        if (z->code >= z->range) {
            z->code -= z->range;
            t = 1;
        }
        res = (res << 1) | t;
        rc_norm(z);
    }
    return res;
}

static uint32_t rc_tree(lzma_t *z, uint16_t *probs, int nbits)
{
    uint32_t m = 1;
    for (int i = 0; i < nbits; i++) m = (m << 1) | rc_bit(z, &probs[m]);
    return m - (1u << nbits);
}

static uint32_t rc_rev_tree(lzma_t *z, uint16_t *probs, int nbits)
{
    uint32_t m = 1, sym = 0;
    for (int i = 0; i < nbits; i++) {
        uint32_t bit = rc_bit(z, &probs[m]);
        m = (m << 1) | bit;
        sym |= bit << i;
    }
    return sym;
}

static uint32_t decode_len(lzma_t *z, uint16_t *base, uint32_t pos_state)
{
    if (!rc_bit(z, &base[0])) {
        return 2 + rc_tree(z, base + 2 + pos_state * 8, 3);
    }
    if (!rc_bit(z, &base[1])) {
        return 10 + rc_tree(z, base + 2 + 128 + pos_state * 8, 3);
    }
    return 18 + rc_tree(z, base + 2 + 256, 8);
}

/* 解码一个 LZMA 压缩块到 dst（从 *op 开始，最多到 op_end），成功 0，失败 -1 */
static int lzma_decode_chunk(lzma_t *z, unsigned char *dst, size_t *op_io, size_t op_end)
{
    size_t op = *op_io;
    const uint32_t pos_mask = (1u << z->pb) - 1;
    const uint32_t lp_mask = (1u << z->lp) - 1;
    const uint32_t lc_shift = 8 - (uint32_t)z->lc;

    while (op < op_end) {
        if (z->in_err) { *op_io = op; return -1; }
        uint32_t pos_state = (uint32_t)(op - z->dict_start) & pos_mask;
        uint32_t pos_state2 = (uint32_t)op & pos_mask;
        (void)pos_state2;
        unsigned st = z->state;
        if (!rc_bit(z, &z->probs[P_IS_MATCH + (st << 4) + pos_state])) {
            /* literal */
            uint32_t prev = op > z->dict_start ? dst[op - 1] : 0;
            uint32_t off = ((uint32_t)(op & lp_mask) << z->lc) + (prev >> lc_shift);
            uint16_t *probs = &z->probs[P_LITERAL + (size_t)off * 0x300];
            uint32_t symbol = 1;
            if (st < 7) {
                while (symbol < 0x100) symbol = (symbol << 1) | rc_bit(z, &probs[symbol]);
            } else {
                /* matched literal：距离 rep0（0 基）处的字节作为预测 */
                if (z->rep0 + 1 > op - z->dict_start) return -1;
                uint32_t match_byte = dst[op - z->rep0 - 1];
                for (int i = 7; i >= 0; i--) {
                    uint32_t match_bit = (match_byte >> i) & 1;
                    uint32_t bit = rc_bit(z, &probs[(1 + match_bit) * 0x100 + symbol]);
                    symbol = (symbol << 1) | bit;
                    if (match_bit != bit) {
                        /* 失配后回落到普通文字树（prob 区 0）继续解剩余位 */
                        while (symbol < 0x100) symbol = (symbol << 1) | rc_bit(z, &probs[symbol]);
                        break;
                    }
                }
            }
            dst[op++] = (unsigned char)symbol;
            z->state = st < 4 ? 0u : (st < 10 ? st - 3 : st - 6);
            continue;
        }
        if (rc_bit(z, &z->probs[P_IS_REP + st])) {
            /* rep match */
            if (!rc_bit(z, &z->probs[P_IS_REP_G0 + st])) {
                if (!rc_bit(z, &z->probs[P_IS_REP0_LONG + (st << 4) + pos_state])) {
                    /* short rep：拷贝 rep0 的一个字节 */
                    if (z->rep0 + 1 > op - z->dict_start) return -1;
                    dst[op] = dst[op - z->rep0 - 1];
                    op++;
                    z->state = st < 7 ? 9u : 11u;
                    continue;
                }
            } else {
                uint32_t d;
                if (!rc_bit(z, &z->probs[P_IS_REP_G1 + st])) {
                    d = z->rep1;
                    z->rep1 = z->rep0;
                    z->rep0 = d;
                } else if (!rc_bit(z, &z->probs[P_IS_REP_G2 + st])) {
                    d = z->rep2;
                    z->rep2 = z->rep1;
                    z->rep1 = z->rep0;
                    z->rep0 = d;
                } else {
                    d = z->rep3;
                    z->rep3 = z->rep2;
                    z->rep2 = z->rep1;
                    z->rep1 = z->rep0;
                    z->rep0 = d;
                }
            }
            uint32_t len = decode_len(z, &z->probs[P_REP_LEN], pos_state);
            z->state = st < 7 ? 8u : 11u;
            if (z->rep0 + 1 > op - z->dict_start || op + len > op_end) return -1;
            for (uint32_t i = 0; i < len; i++) {
                dst[op] = dst[op - z->rep0 - 1];
                op++;
            }
            continue;
        }
        /* normal match */
        uint32_t len = decode_len(z, &z->probs[P_LEN], pos_state);
        z->state = st < 7 ? 7u : 10u;
        uint32_t lps = len - 2;
        if (lps > 3) lps = 3;
        uint32_t pos_slot = rc_tree(z, &z->probs[P_POS_SLOT + lps * 64], 6);
        uint32_t dist;
        if (pos_slot < 4) {
            dist = pos_slot;
        } else {
            int nbits = (int)(pos_slot >> 1) - 1;
            dist = (2u | (pos_slot & 1u)) << nbits;
            if (pos_slot < 14) {
                dist += rc_rev_tree(z, &z->probs[P_SPEC_POS + dist - pos_slot], nbits);
            } else {
                dist += rc_direct(z, nbits - 4) << 4;
                dist += rc_rev_tree(z, &z->probs[P_ALIGN], 4);
            }
        }
        /* 普通匹配后 rep 历史整体右移（忘了这步会让后续 rep 复制取到错误距离） */
        z->rep3 = z->rep2;
        z->rep2 = z->rep1;
        z->rep1 = z->rep0;
        z->rep0 = dist;
        if (dist + 1 > op - z->dict_start || op + len > op_end) return -1;
        for (uint32_t i = 0; i < len; i++) {
            dst[op] = dst[op - dist - 1];
            op++;
        }
    }
    *op_io = op;
    return 0;
}

/* 从 src 解一个 LZMA2 流；返回输出长度（写入 dst），-1 失败 */
static long lzma2_decode(const unsigned char *src, size_t slen, unsigned char *dst, size_t dcap)
{
    lzma_t z;
    memset(&z, 0, sizeof z);
    size_t ip = 0, op = 0;
    int have_props = 0;

    while (1) {
        if (ip >= slen) return -1;
        unsigned c = src[ip++];
        if (c == 0x00) break; /* 结束标记 */
        if (c < 0x80) {
            /* 未压缩块：c=1 复位字典，c=2 不复位 */
            if (ip + 2 > slen) return -1;
            size_t usize = ((size_t)src[ip] << 8) + src[ip + 1] + 1; /* LZMA2 尺寸字段为大端 */
            ip += 2;
            if (ip + usize > slen || op + usize > dcap) return -1;
            if (c == 1) {
                z.dict_start = (uint32_t)op;
                lzma_reset_state(&z);
                have_props = 0;
            }
            memcpy(dst + op, src + ip, usize);
            ip += usize;
            op += usize;
            continue;
        }
        /* 压缩块 */
        if (c <= 0x7F) return -1; /* 保留 */
        if (ip + 4 > slen) return -1;
        size_t usize = ((size_t)(c & 0x1F) << 16) + ((size_t)src[ip] << 8) + src[ip + 1] + 1;
        ip += 2;
        size_t csize = ((size_t)src[ip] << 8) + src[ip + 1] + 1;
        ip += 2;
        int new_props = 0, reset_state = 0, reset_dict = 0;
        if (c >= 0xE0) { reset_dict = 1; reset_state = 1; new_props = 1; }
        else if (c >= 0xC0) { reset_state = 1; new_props = 1; }
        else if (c >= 0xA0) { reset_state = 1; }
        if (new_props) {
            if (ip >= slen) return -1;
            unsigned d = src[ip++];
            if (d >= 9 * 5 * 5) return -1;
            int pb = (int)(d / (9 * 5));
            int rem = (int)(d % (9 * 5));
            int lp = rem / 9;
            int lc = rem % 9;
            lzma_init_probs(&z, lc, lp, pb);
            have_props = 1;
        }
        if (ip + csize > slen) return -1;
        if (!have_props) return -1;
        if (reset_dict) { z.dict_start = (uint32_t)op; }
        if (reset_state) {
            lzma_reset_state(&z);
            /* LZMA2 的状态复位包含概率表复位（属性/字典保留），漏了会在续块里错位 */
            lzma_init_probs(&z, z.lc, z.lp, z.pb);
            /* range coder 初始化：5 字节，首字节必须为 0 */
            if (csize < 5 || src[ip] != 0) return -1;
            z.code = ((uint32_t)src[ip + 1] << 24) | ((uint32_t)src[ip + 2] << 16) |
                     ((uint32_t)src[ip + 3] << 8) | (uint32_t)src[ip + 4];
            z.in = src + ip + 5;
            z.in_end = src + ip + csize;
            z.range = 0xFFFFFFFFu;
            z.in_err = 0;
        } else {
            /* 同一 LZMA2 流里连续压缩块共用 range coder 状态，继续喂数据 */
            z.in = src + ip;
            z.in_end = src + ip + csize;
            z.in_err = 0;
        }
        size_t want = op + usize;
        if (want > dcap) return -1;
        if (lzma_decode_chunk(&z, dst, &op, want) < 0) return -1;
        if (op != want) return -1;
        ip += csize;
    }
    return (long)op;
}

/* ------------------------------ XZ 容器 ------------------------------ */

static int xz_vli_at(const unsigned char *p, size_t n, size_t *pos, uint64_t *out)
{
    return vli(p, n, pos, out);
}

long tkv_xz_decompress(const unsigned char *src, size_t slen, unsigned char *dst, size_t dcap)
{
    static const unsigned char magic[6] = { 0xFD, '7', 'z', 'X', 'Z', 0x00 };
    if (slen < 12 || memcmp(src, magic, 6) != 0) return -1;
    /* stream flags: [6]=0, [7]=check id; [8..11] = CRC32(flags) */
    if (src[6] != 0) return -1;
    int check = src[7] & 0x0F;
    if (check != 0 && check != 1 && check != 4 && check != 10) return -1;
    uint32_t crc = (uint32_t)crc32(0L, src + 6, 2);
    if (crc != rl32(src + 8)) return -1;

    size_t pos = 12;
    if (pos >= slen) return -1;
    unsigned hb = src[pos];
    if (hb == 0) return -1; /* 空流 / index */
    size_t hdr_size = ((size_t)hb + 1) * 4;
    if (pos + hdr_size > slen) return -1;
    size_t hdr_end = pos + hdr_size;
    /* 块头 CRC32：覆盖整个块头（含 size 字节），不含 CRC 自身 */
    if (crc32(0L, src + pos, hdr_size - 4) != rl32(src + pos + hdr_size - 4)) return -1;
    size_t q = pos + 1;
    unsigned flags = src[q++];
    if (flags & 0x3C) return -1; /* 保留位必须 0 */
    unsigned nfilters = (flags & 0x03) + 1;
    uint64_t csize = 0, usize = 0;
    if (flags & 0x40) { if (vli(src, hdr_end - 4, &q, &csize) < 0) return -1; }
    if (flags & 0x80) { if (vli(src, hdr_end - 4, &q, &usize) < 0) return -1; }
    /* 过滤器链：当前只接受单过滤器 LZMA2 (0x21) */
    if (nfilters != 1) return -1;
    uint64_t fid = 0, psize = 0;
    if (vli(src, hdr_end - 4, &q, &fid) < 0) return -1;
    if (vli(src, hdr_end - 4, &q, &psize) < 0) return -1;
    if (fid != 0x21 || psize != 1 || q >= hdr_end - 4) return -1;
    q++; /* dict size props（本解码器用输出缓冲区做字典，无需按 dictSize 截断） */

    const unsigned char *data = src + hdr_end;
    size_t avail = slen - hdr_end;
    if (csize && csize < avail) avail = (size_t)csize;
    long out = lzma2_decode(data, avail, dst, dcap);
    if (out < 0) return -1;
    if (usize && (uint64_t)out != usize) return -1;
    return out;
}

int tkv_xz_uncompressed_size(const unsigned char *src, size_t slen, uint64_t *out)
{
    /* 流尾 12 字节：magic YZ、stream flags、CRC32、Backward Size（LE32，单位 4 字节） */
    if (slen < 24) return -1;
    const unsigned char *f = src + slen - 12;
    /* 流尾 12 字节布局：[CRC32 4][Backward Size 4][Stream Flags 2]['Y''Z' 2] */
    if (f[10] != 'Y' || f[11] != 'Z') return -1;
    uint32_t back = rl32(f + 4);
    size_t index_size = ((size_t)back + 1) * 4;
    if (index_size + 12 > slen) return -1;
    const unsigned char *idx = src + slen - 12 - index_size;
    size_t q = 0;
    if (idx[0] != 0x00) return -1;
    q = 1;
    uint64_t nrec = 0;
    if (xz_vli_at(idx, index_size - 4, &q, &nrec) < 0 || nrec > 100000) return -1;
    uint64_t total = 0;
    for (uint64_t i = 0; i < nrec; i++) {
        uint64_t unp = 0, unc = 0;
        if (xz_vli_at(idx, index_size - 4, &q, &unp) < 0) return -1;
        if (xz_vli_at(idx, index_size - 4, &q, &unc) < 0) return -1;
        if (total + unc < total) return -1;
        total += unc;
    }
    *out = total;
    return 0;
}
