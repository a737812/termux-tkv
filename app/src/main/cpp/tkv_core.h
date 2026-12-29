#ifndef TKV_CORE_H
#define TKV_CORE_H

#include <stddef.h>

#define TKV_MAX_LAYERS 128
#define TKV_PATH_MAX 1024

typedef struct {
    char root[TKV_PATH_MAX];                         /* rootfs 目录 */
    char data[TKV_PATH_MAX];                         /* 可写 COW 层 */
    char layers[TKV_MAX_LAYERS][TKV_PATH_MAX];       /* 只读层（高优先 -> 低优先，含 base） */
    int nlayers;
} tkv_layers;

/* policy.c */
int tkv_layers_open(tkv_layers *L, const char *rootfs);
int tkv_layers_summary(tkv_layers *L, char *out, size_t n);
int tkv_canon(const char *cwd, const char *path, char *out, size_t n);
int tkv_resolve_read(tkv_layers *L, const char *vpath, char *out, size_t n);
int tkv_resolve_write(tkv_layers *L, const char *vpath, char *out, size_t n);
int tkv_layer_relbase(tkv_layers *L, const char *hostpath, char *vout, size_t n);
int tkv_is_host_direct(tkv_layers *L, const char *path);

/* 能力 */
int tkv_nof_available(void);
int tkv_has_mntns(void);
int tkv_has_userns(void);

/* nof.c : L1 零 ptrace 虚拟根 */
int tkv_nof_run(tkv_layers *L, char *const argv[], char *const envp[],
                const char *display_root);

/* ns.c : L0 命名空间 (root) */
int tkv_ns_run(tkv_layers *L, char *const argv[], char *const envp[]);

#endif
