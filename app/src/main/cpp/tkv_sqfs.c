/*
 * tkv_sqfs.c — squashfs 4.0 只读用户态解析器
 *
 * 支持：gzip（1）、xz/LZMA2（4）、lz4（5）、zstd（6）与未压缩块；基本/扩展 inode；
 *       目录/文件/符号链接；文件 fragment。lzma（2）/lzo（3）不支持（报错并说明）。
 */
#include "tkv_sqfs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#include "tkv_lzma.h"
#include "tkv_zstd.h"

#define SQ_MAGIC 0x73717368U
#define SQ_METADATA_SIZE 8192
#define SQ_COMPRESSED_BIT 0x01000000U /* 数据块：置位=未压缩 */
#define SQ_META_UNCOMPRESSED 0x8000U  /* 元数据块头：置位=未压缩 */
#define SQ_INVALID_FRAG 0xFFFFFFFFU
#define SQ_INVALID_XATTR 0xFFFFFFFFU

/* inode 类型 */
#define SQ_DIR 1
#define SQ_REG 2
#define SQ_SYMLINK 3
#define SQ_LDIR 8
#define SQ_LREG 9
#define SQ_LSYMLINK 10

struct tkv_sqfs {
    int fd;
    uint32_t magic, inodes, mkfs_time, block_size, fragments;
    uint16_t compression, block_log, flags, no_ids, s_major, s_minor;
    uint64_t root_inode, bytes_used, id_table_start, xattr_id_table_start;
    uint64_t inode_table_start, dir_table_start, frag_table_start, lookup_table_start;
    /* 元数据块单块缓存 */
    uint64_t cache_off;
    unsigned char cache[SQ_METADATA_SIZE];
    int cache_len;
    int cache_clen;
    int cache_valid;
};

typedef struct {
    tkv_sqfs *s;
    uint64_t file_off; /* 当前元数据块在文件里的绝对偏移 */
    int pos;
} mcur;

static uint16_t r16(const unsigned char *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t r32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t r64(const unsigned char *p)
{
    return (uint64_t)r32(p) | ((uint64_t)r32(p + 4) << 32);
}

/* LZ4 块格式解压（squashfs -comp lz4 用的就是 raw lz4 block） */
static long sq_lz4_decompress(const unsigned char *src, size_t slen,
                              unsigned char *dst, size_t dcap)
{
    size_t ip = 0, op = 0;
    while (ip < slen) {
        unsigned token = src[ip++];
        size_t lit = token >> 4;
        if (lit == 15) {
            unsigned b;
            do {
                if (ip >= slen) return -1;
                b = src[ip++];
                lit += b;
            } while (b == 255);
        }
        if (ip + lit > slen || op + lit > dcap) return -1;
        memcpy(dst + op, src + ip, lit);
        ip += lit;
        op += lit;
        if (ip >= slen) break;
        if (ip + 2 > slen) return -1;
        size_t off = (size_t)src[ip] | ((size_t)src[ip + 1] << 8);
        ip += 2;
        if (off == 0 || off > op) return -1;
        size_t ml = token & 0x0F;
        if (ml == 15) {
            unsigned b;
            do {
                if (ip >= slen) return -1;
                b = src[ip++];
                ml += b;
            } while (b == 255);
        }
        ml += 4;
        if (op + ml > dcap) return -1;
        for (size_t i = 0; i < ml; i++) {
            dst[op] = dst[op - off];
            op++;
        }
    }
    return (long)op;
}

static int sq_decompress_raw(tkv_sqfs *s, unsigned char *dst, size_t dcap,
                             const unsigned char *src, size_t slen, size_t *outlen)
{
    if (s->compression == 1) {
        uLongf dl = (uLongf)dcap;
        if (uncompress(dst, &dl, src, (uLong)slen) != Z_OK) return -1;
        *outlen = (size_t)dl;
        return 0;
    }
    if (s->compression == 5) { /* LZ4 */
        long dl = sq_lz4_decompress(src, slen, dst, dcap);
        if (dl < 0) return -1;
        *outlen = (size_t)dl;
        return 0;
    }
    if (s->compression == 4) { /* xz (LZMA2 流) */
        long dl = tkv_xz_decompress(src, slen, dst, dcap);
        if (dl < 0) return -1;
        *outlen = (size_t)dl;
        return 0;
    }
    if (s->compression == 6) { /* zstd */
        long dl = tkv_zstd_decompress(src, slen, dst, dcap);
        if (dl < 0) return -1;
        *outlen = (size_t)dl;
        return 0;
    }
    return -1;
}

static const char *comp_name(uint16_t c)
{
    switch (c) {
    case 1: return "gzip";
    case 2: return "lzma";
    case 3: return "lzo";
    case 4: return "xz";
    case 5: return "lz4";
    case 6: return "zstd";
    default: return "?";
    }
}

static int sq_read_meta_block(tkv_sqfs *s, uint64_t off, int *len_out)
{
    if (s->cache_valid && s->cache_off == off) {
        *len_out = s->cache_len;
        return 0;
    }
    unsigned char hdr[2];
    if (pread(s->fd, hdr, 2, (off_t)off) != 2) return -1;
    uint16_t h = r16(hdr);
    int len = h & 0x7fff;
    if (len == 0) { *len_out = 0; return 0; }
    unsigned char raw[SQ_METADATA_SIZE];
    if (len > SQ_METADATA_SIZE) return -1;
    if (pread(s->fd, raw, (size_t)len, (off_t)(off + 2)) != len) return -1;
    s->cache_clen = len;
    if (h & SQ_META_UNCOMPRESSED) {
        memcpy(s->cache, raw, (size_t)len);
        s->cache_len = len;
    } else {
        size_t ul = 0;
        if (sq_decompress_raw(s, s->cache, SQ_METADATA_SIZE, raw, (size_t)len, &ul) < 0) {
            fprintf(stderr, "sqfs: unsupported/failed compression '%s'\n", comp_name(s->compression));
            return -1;
        }
        s->cache_len = (int)ul;
    }
    s->cache_off = off;
    s->cache_valid = 1;
    *len_out = s->cache_len;
    return 0;
}

static int mcur_seek(mcur *c, uint64_t block_off_abs, int pos)
{
    int len = 0;
    if (sq_read_meta_block(c->s, block_off_abs, &len) < 0) return -1;
    c->file_off = block_off_abs;
    c->pos = pos;
    return 0;
}

/* 读 n 字节（可跨元数据块） */
static int mcur_read(mcur *c, unsigned char *out, size_t n)
{
    size_t got = 0;
    int len = 0;
    if (mcur_seek(c, c->file_off ? c->file_off : 0, c->pos) < 0) return -1;
    while (got < n) {
        if (sq_read_meta_block(c->s, c->file_off, &len) < 0) return -1;
        if (c->pos >= len) {
            /* 跨块：移动到下一个元数据块 */
            unsigned char hdr[2];
            uint64_t next = c->file_off + 2 + (uint64_t)c->s->cache_clen;
            if (pread(c->s->fd, hdr, 2, (off_t)next) != 2) return -1;
            uint16_t h = r16(hdr);
            if ((h & 0x7fff) == 0) return -1;
            c->file_off = next;
            c->pos = 0;
            continue;
        }
        size_t take = (size_t)(len - c->pos);
        if (take > n - got) take = n - got;
        memcpy(out + got, c->s->cache + c->pos, take);
        c->pos += (int)take;
        got += take;
    }
    return 0;
}

static int mcur_read_u32(mcur *c, uint32_t *v)
{
    unsigned char b[4];
    if (mcur_read(c, b, 4) < 0) return -1;
    *v = r32(b);
    return 0;
}

/* ---------------- 打开 ---------------- */

tkv_sqfs *tkv_sqfs_open(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "sqfs: open %s: %s\n", path, strerror(errno));
        return NULL;
    }
    unsigned char sb[96];
    if (pread(fd, sb, 96, 0) != 96) {
        fprintf(stderr, "sqfs: short superblock\n");
        close(fd);
        return NULL;
    }
    tkv_sqfs *s = (tkv_sqfs *)calloc(1, sizeof *s);
    if (!s) { close(fd); return NULL; }
    s->fd = fd;
    s->magic = r32(sb);
    if (s->magic != SQ_MAGIC) {
        fprintf(stderr, "sqfs: bad magic 0x%08x (not squashfs)\n", s->magic);
        free(s);
        close(fd);
        return NULL;
    }
    s->inodes = r32(sb + 4);
    s->mkfs_time = r32(sb + 8);
    s->block_size = r32(sb + 12);
    s->fragments = r32(sb + 16);
    s->compression = r16(sb + 20);
    s->block_log = r16(sb + 22);
    s->flags = r16(sb + 24);
    s->no_ids = r16(sb + 26);
    s->s_major = r16(sb + 28);
    s->s_minor = r16(sb + 30);
    s->root_inode = r64(sb + 32);
    s->bytes_used = r64(sb + 40);
    s->id_table_start = r64(sb + 48);
    s->xattr_id_table_start = r64(sb + 56);
    s->inode_table_start = r64(sb + 64);
    s->dir_table_start = r64(sb + 72);
    s->frag_table_start = r64(sb + 80);
    s->lookup_table_start = r64(sb + 88);
    if (s->s_major != 4) {
        fprintf(stderr, "sqfs: unsupported version %u.%u\n", s->s_major, s->s_minor);
        tkv_sqfs_close(s);
        return NULL;
    }
    if (s->compression != 1 && s->compression != 4 && s->compression != 5 && s->compression != 6) {
        fprintf(stderr, "sqfs: compression '%s' not supported in user-space reader (gzip/xz/lz4/zstd only)\n",
                comp_name(s->compression));
        tkv_sqfs_close(s);
        return NULL;
    }
    return s;
}

void tkv_sqfs_close(tkv_sqfs *s)
{
    if (!s) return;
    if (s->fd >= 0) close(s->fd);
    free(s);
}

void tkv_sqfs_info(tkv_sqfs *s)
{
    printf("squashfs %u.%u  compression=%s  block=%u (log %u)  inodes=%u  fragments=%u\n",
           s->s_major, s->s_minor, comp_name(s->compression), s->block_size, s->block_log,
           s->inodes, s->fragments);
    printf("  size=%llu  inode_table=@%llu  dir_table=@%llu  frag_table=@%llu  root_inode_ref=0x%llx\n",
           (unsigned long long)s->bytes_used, (unsigned long long)s->inode_table_start,
           (unsigned long long)s->dir_table_start, (unsigned long long)s->frag_table_start,
           (unsigned long long)s->root_inode);
}

/* ---------------- inode ---------------- */

typedef struct {
    uint16_t type, mode, uid_idx, gid_idx;
    uint32_t mtime, ino;
    /* dir */
    uint32_t dir_start_block, dir_offset, nlink;
    uint32_t dir_size; /* file_size - 3 */
    /* reg */
    uint64_t blocks_start, file_size;
    uint32_t frag_index, frag_offset;
    uint32_t *block_sizes;
    int nblocks;
    /* symlink */
    char *target;
} sq_inode;

static void sq_inode_free(sq_inode *i)
{
    free(i->block_sizes);
    free(i->target);
    memset(i, 0, sizeof *i);
}

/* 读 inode：ref = (block_off_in_table << 16) | offset_in_block */
static int sq_inode_read(tkv_sqfs *s, uint64_t ref, sq_inode *out)
{
    memset(out, 0, sizeof *out);
    mcur c;
    c.s = s;
    if (mcur_seek(&c, s->inode_table_start + (ref >> 16), (int)(ref & 0xffff)) < 0) return -1;
    unsigned char h[16];
    if (mcur_read(&c, h, 16) < 0) return -1;
    out->type = r16(h);
    out->mode = r16(h + 2);
    out->uid_idx = r16(h + 4);
    out->gid_idx = r16(h + 6);
    out->mtime = r32(h + 8);
    out->ino = r32(h + 12);

    unsigned char b[64];
    switch (out->type) {
    case SQ_DIR:
    case SQ_LDIR: {
        if (out->type == SQ_DIR) {
            if (mcur_read(&c, b, 16) < 0) return -1;
            out->dir_start_block = r32(b);
            out->nlink = r32(b + 4);
            out->dir_size = r16(b + 8);  /* file_size */
            out->dir_offset = r16(b + 10);
            out->dir_size = (out->dir_size >= 3) ? out->dir_size - 3 : 0;
        } else {
            if (mcur_read(&c, b, 24) < 0) return -1;
            out->nlink = r32(b);
            out->dir_size = r32(b + 4);
            out->dir_start_block = r32(b + 8);
            /* parent = r32(b+12), index_count = r16(b+16), offset = r16(b+18), xattr = r32(b+20) */
            out->dir_offset = r16(b + 18);
            out->dir_size = (out->dir_size >= 3) ? out->dir_size - 3 : 0;
        }
        return 0;
    }
    case SQ_REG:
    case SQ_LREG: {
        uint32_t frag = 0;
        if (out->type == SQ_REG) {
            if (mcur_read(&c, b, 16) < 0) return -1;
            out->blocks_start = r32(b);
            frag = r32(b + 4);
            out->frag_offset = r32(b + 8);
            out->file_size = r32(b + 12);
        } else {
            if (mcur_read(&c, b, 40) < 0) return -1;
            out->blocks_start = r64(b);
            out->file_size = r64(b + 8);
            /* sparse = r64(b+16), nlink = r32(b+24) */
            frag = r32(b + 28);
            out->frag_offset = r32(b + 32);
            /* xattr = r32(b+36) */
        }
        out->frag_index = frag;
        if (frag == SQ_INVALID_FRAG) {
            out->nblocks = (int)((out->file_size + s->block_size - 1) / s->block_size);
        } else {
            out->nblocks = (int)(out->file_size / s->block_size);
        }
        if (out->nblocks < 0 || out->nblocks > 1 << 20) return -1;
        if (out->nblocks > 0) {
            out->block_sizes = (uint32_t *)calloc((size_t)out->nblocks, 4);
            if (!out->block_sizes) return -1;
            for (int i = 0; i < out->nblocks; i++) {
                if (mcur_read_u32(&c, &out->block_sizes[i]) < 0) {
                    sq_inode_free(out);
                    return -1;
                }
            }
        }
        return 0;
    }
    case SQ_SYMLINK:
    case SQ_LSYMLINK: {
        uint32_t tsize;
        if (mcur_read(&c, b, 8) < 0) return -1; /* nlink, target_size */
        tsize = r32(b + 4);
        if (tsize > 4096) return -1;
        out->target = (char *)calloc(tsize + 1, 1);
        if (!out->target) return -1;
        if (tsize && mcur_read(&c, (unsigned char *)out->target, tsize) < 0) {
            sq_inode_free(out);
            return -1;
        }
        return 0;
    }
    default:
        /* 设备/FIFO/SOCK：保留基本信息，调用方处理 */
        return 0;
    }
}

/* 遍历目录项。回调返回非 0 则停止。 */
typedef int (*sq_dir_cb)(void *ud, const char *name, uint64_t inode_ref, uint16_t type);

static int sq_dir_iter(tkv_sqfs *s, const sq_inode *d, sq_dir_cb cb, void *ud)
{
    mcur c;
    c.s = s;
    if (mcur_seek(&c, s->dir_table_start + d->dir_start_block, (int)d->dir_offset) < 0) return -1;
    uint32_t left = d->dir_size;
    while (left >= 12) {
        unsigned char h[12];
        if (mcur_read(&c, h, 12) < 0) return -1;
        left -= 12;
        uint32_t count = r32(h);
        uint32_t start_block = r32(h + 4);
        uint32_t ino_base = r32(h + 8);
        (void)ino_base;
        for (uint32_t i = 0; i <= count; i++) {
            unsigned char e[8];
            if (mcur_read(&c, e, 8) < 0) return -1;
            left -= 8;
            uint16_t off = r16(e);
            uint16_t nsize = r16(e + 6);
            uint16_t type = r16(e + 4);
            uint16_t nlen = (uint16_t)(nsize + 1);
            if (nlen > 255) return -1;
            char name[260];
            if (mcur_read(&c, (unsigned char *)name, nlen) < 0) return -1;
            name[nlen] = 0;
            left -= nlen;
            if ((nlen == 1 && name[0] == '.') || (nlen == 2 && name[0] == '.' && name[1] == '.'))
                continue; /* 镜像里存的 . 与 .. 条目：不对外暴露，避免递归自指 */
            uint64_t ref = ((uint64_t)start_block << 16) | off;
            if (cb(ud, name, ref, type) != 0) return 0;
        }
    }
    return 0;
}

/* ---------------- 路径解析 ---------------- */

struct find_ctx {
    const char *want;
    uint64_t ref;
    uint16_t type;
    int found;
};

static int find_cb(void *ud, const char *name, uint64_t ref, uint16_t type)
{
    struct find_ctx *f = (struct find_ctx *)ud;
    if (strcmp(name, f->want) == 0) {
        f->ref = ref;
        f->type = type;
        f->found = 1;
        return 1;
    }
    return 0;
}

/* 解析镜像内绝对路径 -> inode（同时返回 inode ref） */
static int sq_lookup_ref(tkv_sqfs *s, const char *vpath, sq_inode *out, uint64_t *ref_out)
{
    uint64_t ref = s->root_inode;
    if (!vpath || !*vpath || strcmp(vpath, "/") == 0) {
        if (ref_out) *ref_out = ref;
        return sq_inode_read(s, ref, out);
    }
    const char *p = vpath;
    while (*p == '/') p++;
    sq_inode cur;
    if (sq_inode_read(s, ref, &cur) < 0) return -1;
    while (*p) {
        const char *e = strchr(p, '/');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == 0) { p = e ? e + 1 : p + l; continue; }
        if (l > 255) { sq_inode_free(&cur); return -1; }
        if (cur.type != SQ_DIR && cur.type != SQ_LDIR) { sq_inode_free(&cur); return -1; }
        char comp[260];
        memcpy(comp, p, l);
        comp[l] = 0;
        struct find_ctx fc = {comp, 0, 0, 0};
        sq_dir_iter(s, &cur, find_cb, &fc);
        sq_inode_free(&cur);
        if (!fc.found) return -1;
        ref = fc.ref;
        if (sq_inode_read(s, ref, &cur) < 0) return -1;
        p = e ? e + 1 : p + l;
    }
    *out = cur;
    if (ref_out) *ref_out = ref;
    return 0;
}

static int sq_lookup(tkv_sqfs *s, const char *vpath, sq_inode *out)
{
    return sq_lookup_ref(s, vpath, out, NULL);
}

/* ---------------- 文件数据 ---------------- */

static uint64_t sq_frag_block(tkv_sqfs *s, uint32_t idx, uint32_t *size_out)
{
    /* 片段表：frag_table_start 指向 u64 指针表；每 512 个片段一块，条目 16 字节
     * { u64 start_block; u32 size; u32 unused; } */
    uint64_t pblock_idx = idx / 512;
    unsigned char pe[8];
    if (pread(s->fd, pe, 8, (off_t)(s->frag_table_start + pblock_idx * 8)) != 8) return 0;
    uint64_t meta_off = r64(pe);
    int len = 0;
    if (sq_read_meta_block(s, meta_off, &len) < 0) return 0;
    int eoff = (int)(idx % 512) * 16;
    if (eoff + 16 > len) return 0;
    uint64_t start = r64(s->cache + eoff);
    uint32_t sz = r32(s->cache + eoff + 8);
    if (size_out) *size_out = sz;
    return start;
}

static int sq_decompress_block(tkv_sqfs *s, unsigned char *dst, size_t dstcap,
                               const unsigned char *src, size_t srclen, size_t *outlen)
{
    return sq_decompress_raw(s, dst, dstcap, src, srclen, outlen);
}

static int sq_read_file(tkv_sqfs *s, sq_inode *in, int outfd)
{
    unsigned char *cbuf = (unsigned char *)malloc(s->block_size);
    unsigned char *dbuf = (unsigned char *)malloc(s->block_size);
    if (!cbuf || !dbuf) { free(cbuf); free(dbuf); return -1; }

    uint64_t foff = in->blocks_start;
    uint64_t remain = in->file_size;
    int rc = 0;

    for (int i = 0; i < in->nblocks && remain > 0; i++) {
        uint32_t bsz = in->block_sizes[i];
        int uncompressed = (bsz & SQ_COMPRESSED_BIT) != 0;
        uint32_t clen = bsz & ~SQ_COMPRESSED_BIT;
        if (clen > s->block_size) { rc = -1; break; }
        if (pread(s->fd, cbuf, clen, (off_t)foff) != (ssize_t)clen) { rc = -1; break; }
        foff += clen;
        size_t ulen = 0;
        unsigned char *src;
        if (uncompressed) {
            src = cbuf;
            ulen = clen;
        } else {
            if (sq_decompress_block(s, dbuf, s->block_size, cbuf, clen, &ulen) < 0) { rc = -1; break; }
            src = dbuf;
        }
        size_t w = (size_t)(ulen < remain ? ulen : remain);
        if (outfd >= 0 && write(outfd, src, w) != (ssize_t)w) { rc = -1; break; }
        remain -= w;
    }

    if (rc == 0 && remain > 0 && in->frag_index != SQ_INVALID_FRAG) {
        uint32_t fsz = 0;
        uint64_t fstart = sq_frag_block(s, in->frag_index, &fsz);
        if (!fstart) { rc = -1; }
        else {
            int uncompressed = (fsz & SQ_COMPRESSED_BIT) != 0;
            uint32_t clen = fsz & ~SQ_COMPRESSED_BIT;
            unsigned char *sc = (unsigned char *)malloc(clen);
            unsigned char *sd = (unsigned char *)malloc(s->block_size);
            if (!sc || !sd || clen > s->block_size || pread(s->fd, sc, clen, (off_t)fstart) != (ssize_t)clen) {
                rc = -1;
            } else {
                size_t ulen = 0;
                unsigned char *src;
                if (uncompressed) { src = sc; ulen = clen; }
                else if (sq_decompress_block(s, sd, s->block_size, sc, clen, &ulen) < 0) { rc = -1; src = NULL; }
                else src = sd;
                if (rc == 0) {
                    size_t off = in->frag_offset;
                    if (off + remain > ulen) rc = -1;
                    else if (outfd >= 0 && write(outfd, src + off, (size_t)remain) != (ssize_t)remain) rc = -1;
                }
            }
            free(sc);
            free(sd);
        }
    }
    free(cbuf);
    free(dbuf);
    return rc;
}

/* ---------------- ls ---------------- */

static void mode_str(uint16_t type, uint16_t mode, char out[12])
{
    memset(out, '-', 10);
    out[10] = 0;
    switch (type) {
    case SQ_DIR: case SQ_LDIR: out[0] = 'd'; break;
    case SQ_SYMLINK: case SQ_LSYMLINK: out[0] = 'l'; break;
    default: out[0] = '-'; break;
    }
    if (mode & 0400) out[1] = 'r';
    if (mode & 0200) out[2] = 'w';
    if (mode & 0100) out[3] = 'x';
    if (mode & 0040) out[4] = 'r';
    if (mode & 0020) out[5] = 'w';
    if (mode & 0010) out[6] = 'x';
    if (mode & 0004) out[7] = 'r';
    if (mode & 0002) out[8] = 'w';
    if (mode & 0001) out[9] = 'x';
}

struct ls_ctx {
    tkv_sqfs *s;
    const char *prefix;
};

static int ls_cb(void *ud, const char *name, uint64_t ref, uint16_t type)
{
    struct ls_ctx *l = (struct ls_ctx *)ud;
    sq_inode in;
    if (sq_inode_read(l->s, ref, &in) < 0) {
        printf("%s%s\n", l->prefix, name);
        return 0;
    }
    char ms[12];
    mode_str(type, in.mode, ms);
    if (in.type == SQ_DIR || in.type == SQ_LDIR)
        printf("%s %8s %s%s/\n", ms, "-", l->prefix, name);
    else if (in.type == SQ_SYMLINK || in.type == SQ_LSYMLINK)
        printf("%s %8s %s%s -> %s\n", ms, "-", l->prefix, name, in.target ? in.target : "?");
    else
        printf("%s %8lld %s%s\n", ms, (long long)in.file_size, l->prefix, name);
    sq_inode_free(&in);
    return 0;
}

int tkv_sqfs_ls(tkv_sqfs *s, const char *vdir)
{
    sq_inode d;
    if (sq_lookup(s, vdir ? vdir : "/", &d) < 0) {
        fprintf(stderr, "sqfs: path not found: %s\n", vdir ? vdir : "/");
        return -1;
    }
    if (d.type != SQ_DIR && d.type != SQ_LDIR) {
        char ms[12];
        mode_str(d.type, d.mode, ms);
        if (d.type == SQ_SYMLINK || d.type == SQ_LSYMLINK)
            printf("%s %8s %s -> %s\n", ms, "-", vdir, d.target ? d.target : "?");
        else
            printf("%s %8lld %s\n", ms, (long long)d.file_size, vdir);
        sq_inode_free(&d);
        return 0;
    }
    struct ls_ctx l = {s, ""};
    sq_dir_iter(s, &d, ls_cb, &l);
    sq_inode_free(&d);
    return 0;
}

int tkv_sqfs_cat(tkv_sqfs *s, const char *vpath, int outfd)
{
    sq_inode in;
    if (sq_lookup(s, vpath, &in) < 0) {
        fprintf(stderr, "sqfs: path not found: %s\n", vpath);
        return -1;
    }
    if (in.type != SQ_REG && in.type != SQ_LREG) {
        fprintf(stderr, "sqfs: not a regular file: %s\n", vpath);
        sq_inode_free(&in);
        return -1;
    }
    int rc = sq_read_file(s, &in, outfd);
    sq_inode_free(&in);
    return rc;
}

/* ---------------- extract ---------------- */

static int mkdirs(const char *path)
{
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", path);
    for (size_t i = 1; i < strlen(tmp); i++) {
        if (tmp[i] == '/') {
            tmp[i] = 0;
            mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST) return -1;
    return 0;
}

static int sq_extract_node(tkv_sqfs *s, uint64_t ref, const char *dst);

struct ext_ctx {
    tkv_sqfs *s;
    const char *dst;
};

static int ext_cb(void *ud, const char *name, uint64_t ref, uint16_t type)
{
    struct ext_ctx *e = (struct ext_ctx *)ud;
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", e->dst, name);
    return sq_extract_node(e->s, ref, path) < 0 ? 1 : 0;
}

static int sq_extract_node(tkv_sqfs *s, uint64_t ref, const char *dst)
{
    sq_inode in;
    if (sq_inode_read(s, ref, &in) < 0) return -1;
    int rc = 0;
    if (in.type == SQ_DIR || in.type == SQ_LDIR) {
        if (mkdirs(dst) < 0) rc = -1;
        struct ext_ctx e = {s, dst};
        if (rc == 0) sq_dir_iter(s, &in, ext_cb, &e);
    } else if (in.type == SQ_REG || in.type == SQ_LREG) {
        int fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) rc = -1;
        else {
            rc = sq_read_file(s, &in, fd);
            close(fd);
            chmod(dst, in.mode & 0777);
        }
    } else if (in.type == SQ_SYMLINK || in.type == SQ_LSYMLINK) {
        unlink(dst);
        if (in.target && symlink(in.target, dst) < 0) rc = -1;
    }
    sq_inode_free(&in);
    return rc;
}

int tkv_sqfs_extract(tkv_sqfs *s, const char *vpath, const char *destdir)
{
    sq_inode in;
    uint64_t ref = 0;
    if (sq_lookup_ref(s, vpath ? vpath : "/", &in, &ref) < 0) {
        fprintf(stderr, "sqfs: path not found: %s\n", vpath ? vpath : "/");
        return -1;
    }
    int rc = 0;
    if (in.type == SQ_DIR || in.type == SQ_LDIR) {
        if (mkdirs(destdir) < 0) { sq_inode_free(&in); return -1; }
        struct ext_ctx e = {s, destdir};
        sq_dir_iter(s, &in, ext_cb, &e);
    } else {
        char path[2048];
        const char *base = vpath ? strrchr(vpath, '/') : NULL;
        base = base ? base + 1 : (vpath ? vpath : "root");
        mkdirs(destdir);
        snprintf(path, sizeof path, "%s/%s", destdir, base);
        rc = sq_extract_node(s, ref, path) < 0 ? -1 : 0;
    }
    sq_inode_free(&in);
    return rc;
}
