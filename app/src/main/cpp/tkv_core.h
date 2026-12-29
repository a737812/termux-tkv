#ifndef TKV_CORE_H
#define TKV_CORE_H

#include <stddef.h>

/* 架构常量（seccomp arch 校验必须按 ABI 分派，写错会被内核直接 SIGSYS 杀掉） */
#if defined(__aarch64__)
#define TKV_AUDIT_ARCH 0xc00000b7U
#define TKV_ARCH_STR "aarch64"
#elif defined(__arm__)
#define TKV_AUDIT_ARCH 0x40000028U
#define TKV_ARCH_STR "arm"
#elif defined(__x86_64__)
#define TKV_AUDIT_ARCH 0xc000003eU
#define TKV_ARCH_STR "x86_64"
#elif defined(__i386__)
#define TKV_AUDIT_ARCH 0x40000003U
#define TKV_ARCH_STR "i386"
#else
#error "tkv: unsupported arch"
#endif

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
int tkv_wh_has(tkv_layers *L, const char *vpath);
void tkv_wh_set(tkv_layers *L, const char *vpath, int on);
void tkv_merge_dir(tkv_layers *L, const char *vpath);

/* 能力 */
int tkv_nof_available(void);
int tkv_has_mntns(void);
int tkv_has_userns(void);

/* nof.c : L1 零 ptrace 虚拟根 */
int tkv_nof_run(tkv_layers *L, char *const argv[], char *const envp[],
                const char *display_root);

/* ptrace.c : L2 ptrace 回退（无 seccomp 的旧内核） */
int tkv_ptrace_run(tkv_layers *L, char *const argv[], char *const envp[]);

/* ns.c : L0 命名空间 (root) */
int tkv_ns_run(tkv_layers *L, char *const argv[], char *const envp[]);

#endif
