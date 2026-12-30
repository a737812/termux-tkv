#ifndef TKV_CORE_H
#define TKV_CORE_H

#include <stddef.h>

/* 架构常量（seccomp arch 校验必须按 ABI 分派，写错会被内核直接 SIGSYS 杀掉） */
#if defined(__aarch64__)
#define TKV_AUDIT_ARCH 0xc00000b7U
#define TKV_ARCH_STR "aarch64"
#define TKV_COMPAT_AUDIT_ARCH 0x40000028U /* 32-bit ARM (compat) */
#define TKV_COMPAT_STR "arm(32)"
#elif defined(__arm__)
#define TKV_AUDIT_ARCH 0x40000028U
#define TKV_ARCH_STR "arm"
#define TKV_COMPAT_AUDIT_ARCH 0U
#elif defined(__x86_64__)
#define TKV_AUDIT_ARCH 0xc000003eU
#define TKV_ARCH_STR "x86_64"
#define TKV_COMPAT_AUDIT_ARCH 0x40000003U /* i386 (compat) */
#define TKV_COMPAT_STR "i386"
#elif defined(__i386__)
#define TKV_AUDIT_ARCH 0x40000003U
#define TKV_ARCH_STR "i386"
#define TKV_COMPAT_AUDIT_ARCH 0U
#else
#error "tkv: unsupported arch"
#endif

#define TKV_MAX_LAYERS 128
#define TKV_PATH_MAX 4096

typedef struct {
    char root[TKV_PATH_MAX];                        /* rootfs 目录 */
    char data[TKV_PATH_MAX];                        /* 可写 COW 层 */
    char *layers[TKV_MAX_LAYERS];                   /* 只读层（堆分配，高优先 -> 低优先，含 base） */
    int nlayers;
    /* whiteout 内存缓存（.wh 文件位于 rootfs/.wh，不在虚拟根内，guest 不可见） */
    char **wh;
    int nwh;
    long long wh_stamp;
    int wh_loaded;
} tkv_layers;

/* tkv_core.c */
int tkv_layers_open(tkv_layers *L, const char *rootfs);
void tkv_layers_close(tkv_layers *L);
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

/* L1 : seccomp USER_NOTIF 虚拟根 */
int tkv_nof_run(tkv_layers *L, char *const argv[], char *const envp[],
                const char *display_root);

/* ptrace.c : L2 ptrace 回退（无 seccomp 的旧内核） */
int tkv_ptrace_run(tkv_layers *L, char *const argv[], char *const envp[]);

/* ns.c : L0 命名空间 (root / 非特权 user+pid+mount ns) */
int tkv_ns_run(tkv_layers *L, char *const argv[], char *const envp[]);

#endif
