#ifndef TKV_LZMA_H
#define TKV_LZMA_H

#include <stddef.h>
#include <stdint.h>

/* 用户态 XZ（LZMA2）解压：输入一个完整 XZ 流（squashfs -comp xz 的块格式），
 * 输出到 dst（容量 dcap）。成功返回输出长度（>=0），失败 -1。 */
long tkv_xz_decompress(const unsigned char *src, size_t slen, unsigned char *dst, size_t dcap);

/* 从 XZ 流尾部 index 求总解压大小（供写入 mmap 输出文件用），成功 0 */
int tkv_xz_uncompressed_size(const unsigned char *src, size_t slen, uint64_t *out);

#endif
