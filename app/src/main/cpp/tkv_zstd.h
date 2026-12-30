#ifndef TKV_ZSTD_H
#define TKV_ZSTD_H

#include <stddef.h>
#include <stdint.h>

/* 用户态 Zstandard（RFC 8878）解压：支持单/多帧、原始/RLE/压缩块、
 * 预定义与压缩 FSE 表、Huffman 文字（1/4 流）。不校验 xxHash64 校验和。
 * 成功返回输出字节数，失败 -1。 */
long tkv_zstd_decompress(const unsigned char *src, size_t slen, unsigned char *dst, size_t dcap);

/* 扫描各帧头，累加 Frame_Content_Size（缺 FCS 的流式帧返回 -1），成功 0 */
int tkv_zstd_uncompressed_size(const unsigned char *src, size_t slen, uint64_t *out);

#endif
