#ifndef TKV_SQFS_H
#define TKV_SQFS_H

#include <stddef.h>
#include <stdint.h>

/* squashfs 4.0 只读用户态解析器（支持 gzip/zlib 压缩与未压缩块）
 * 不依赖内核 squashfs 支持，可直接读取 mksquashfs 生成的镜像。 */

typedef struct tkv_sqfs tkv_sqfs;

tkv_sqfs *tkv_sqfs_open(const char *path);
void tkv_sqfs_close(tkv_sqfs *s);
void tkv_sqfs_info(tkv_sqfs *s);
/* 列出目录（vdir 为镜像内绝对路径，NULL 为 /） */
int tkv_sqfs_ls(tkv_sqfs *s, const char *vdir);
/* 输出文件内容到 fd，返回 0/失败 -1 */
int tkv_sqfs_cat(tkv_sqfs *s, const char *vpath, int outfd);
/* 把 vpath（文件或目录，NULL 为 /）解包到 destdir */
int tkv_sqfs_extract(tkv_sqfs *s, const char *vpath, const char *destdir);

#endif
