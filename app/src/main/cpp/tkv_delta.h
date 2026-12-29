#ifndef TKV_DELTA_H
#define TKV_DELTA_H

#include <stddef.h>
#include <stdint.h>

/* 块级二进制 delta（类似 bsdiff 的简化版，固定 4KB 块 + SHA-256 索引）
 * 容器格式（小端）:
 *   "TKVD1\0\0\0" (8B)
 *   u32 block_size
 *   u64 old_size
 *   u64 new_size
 *   u8  new_sha256[32]
 *   u32 nops
 *   nops × { u8 op; u32 len; u64 off; }   op 0=copy(old[off..off+len)) 1=literal(后跟 len 字节)
 */

int tkv_delta_create(const char *oldpath, const char *newpath, const char *outpath,
                     long *out_old, long *out_new, long *out_delta);
int tkv_delta_apply(const char *oldpath, const char *deltapath, const char *outpath);

#endif
