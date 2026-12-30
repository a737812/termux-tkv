/*
 * tkv_ptrace.c — L2 后端：ptrace 系统调用拦截（老内核无 seccomp USER_NOTIF 时兜底）
 *
 * 与 L1 共用同一个 Policy 引擎（tkv_resolve_read / tkv_resolve_write / tkv_merge_dir /
 * tkv_wh_set），差别只在拦截手段：L1 用 seccomp USER_NOTIF（零 ptrace、热 syscall 直通），
 * L2 用 PTRACE_SYSCALL 停住每个 syscall，只改写路径类参数，其余原样放行。
 *
 * 支持 x86_64 / aarch64 / arm(32) 三套寄存器布局。
 * 限制：不做 getcwd/readlink(/proc/self/cwd) 的宿主路径回写；readdir 合并靠按需 merge_dir。
 */
#define _GNU_SOURCE
#include "tkv_core.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
/* 老 NDK 的 <sys/ptrace.h> 可能没有这些枚举/宏，给数值兜底 */
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#endif
#ifndef PTRACE_SETREGSET
#define PTRACE_SETREGSET 0x4205
#endif
#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif
#ifndef PTRACE_O_TRACEFORK
#define PTRACE_O_TRACEFORK 0x00000002
#endif
#ifndef PTRACE_O_TRACEVFORK
#define PTRACE_O_TRACEVFORK 0x00000004
#endif
#ifndef PTRACE_O_TRACECLONE
#define PTRACE_O_TRACECLONE 0x00000008
#endif
#ifndef PTRACE_O_TRACEEXEC
#define PTRACE_O_TRACEEXEC 0x00000010
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL 0x00100000
#endif

/* ---------------- 寄存器布局 ---------------- */
#if defined(__x86_64__)
struct tkv_regs {
    unsigned long long r15, r14, r13, r12, rbp, rbx, r11, r10, r9, r8,
        rax, rcx, rdx, rsi, rdi, orig_rax, rip, cs, eflags, rsp, ss,
        fs_base, gs_base, ds, es, fs, gs;
};
#define PT_ARCH "x86_64"
static unsigned long long pt_nr(struct tkv_regs *r) { return r->orig_rax; }
static void pt_setnr(struct tkv_regs *r, long long v) { r->orig_rax = (unsigned long long)v; }
static unsigned long long pt_arg(struct tkv_regs *r, int i)
{
    switch (i) {
    case 0: return r->rdi;
    case 1: return r->rsi;
    case 2: return r->rdx;
    case 3: return r->r10;
    case 4: return r->r8;
    default: return r->r9;
    }
}
static void pt_setarg(struct tkv_regs *r, int i, unsigned long long v)
{
    switch (i) {
    case 0: r->rdi = v; break;
    case 1: r->rsi = v; break;
    case 2: r->rdx = v; break;
    case 3: r->r10 = v; break;
    case 4: r->r8 = v; break;
    default: r->r9 = v; break;
    }
}
static unsigned long long pt_sp(struct tkv_regs *r) { return r->rsp; }
static long long pt_ret(struct tkv_regs *r) { return (long long)r->rax; }
#elif defined(__aarch64__)
struct tkv_regs {
    unsigned long long regs[31];
    unsigned long long sp, pc, pstate;
};
#define PT_ARCH "aarch64"
static unsigned long long pt_nr(struct tkv_regs *r) { return r->regs[8]; }
static void pt_setnr(struct tkv_regs *r, long long v) { r->regs[8] = (unsigned long long)v; }
static unsigned long long pt_arg(struct tkv_regs *r, int i) { return i < 6 ? r->regs[i] : 0; }
static void pt_setarg(struct tkv_regs *r, int i, unsigned long long v) { if (i < 6) r->regs[i] = v; }
static unsigned long long pt_sp(struct tkv_regs *r) { return r->sp; }
static long long pt_ret(struct tkv_regs *r) { return (long long)r->regs[0]; }
#elif defined(__arm__)
struct tkv_regs { unsigned long uregs[18]; };
#define PT_ARCH "arm"
static unsigned long long pt_nr(struct tkv_regs *r) { return r->uregs[7]; }
static void pt_setnr(struct tkv_regs *r, long long v) { r->uregs[7] = (unsigned long)v; }
static unsigned long long pt_arg(struct tkv_regs *r, int i) { return i < 7 ? r->uregs[i] : 0; }
static void pt_setarg(struct tkv_regs *r, int i, unsigned long long v) { if (i < 7) r->uregs[i] = (unsigned long)v; }
static unsigned long long pt_sp(struct tkv_regs *r) { return r->uregs[13]; }
static long long pt_ret(struct tkv_regs *r) { return (long)r->uregs[0]; }
#else
#error "tkv_ptrace: unsupported arch"
#endif

/* ---------------- syscall 号（用头文件里的 __NR_*，缺失就跳过） ---------------- */
typedef enum {
    K_NONE = 0,
    K_OPEN,      /* path=a0, flags=a1 */
    K_OPENAT,    /* dirfd=a0, path=a1, flags=a2 */
    K_OPENAT2,   /* dirfd=a0, path=a1, how=a2, size=a3 */
    K_PATH_RO,   /* path=a0 */
    K_PATH_WR,   /* path=a0 */
    K_AT_RO,     /* dirfd=a0, path=a1 */
    K_AT_WR,     /* dirfd=a0, path=a1 */
    K_UNLINK_AT, /* dirfd=a0, path=a1（成功后记 whiteout） */
    K_UNLINK,    /* path=a0 */
    K_AT2_WR,    /* dirfd=a0, path=a1, dirfd=a2, path=a3 */
    K_PATH2_WR,  /* path=a0, path=a1 */
    K_LINKAT,    /* dirfd=a0, path=a1, dirfd=a2, path=a3 */
    K_EXEC,      /* path=a0 */
    K_EXECAT,    /* dirfd=a0, path=a1 */
    K_GETCWD,    /* 返回时把宿主路径改回虚拟路径 */
    K_READLINK,  /* path=a0, buf=a1, size=a2 */
    K_READLINKAT,/* dirfd=a0, path=a1, buf=a2, size=a3 */
    K_ENOSYS     /* 直接跳过 syscall 返回 -ENOSYS */
} pt_kind;

typedef struct { int nr; pt_kind kind; } pt_sys;

static const pt_sys PT_SYS[] = {
#ifdef __NR_open
    { __NR_open, K_OPEN },
#endif
#ifdef __NR_openat
    { __NR_openat, K_OPENAT },
#endif
#ifdef __NR_openat2
    { __NR_openat2, K_OPENAT2 },
#endif
#ifdef __NR_stat
    { __NR_stat, K_PATH_RO },
#endif
#ifdef __NR_lstat
    { __NR_lstat, K_PATH_RO },
#endif
#ifdef __NR_access
    { __NR_access, K_PATH_RO },
#endif
#ifdef __NR_chdir
    { __NR_chdir, K_PATH_RO },
#endif
#ifdef __NR_newfstatat
    { __NR_newfstatat, K_AT_RO },
#endif
#ifdef __NR_statx
    { __NR_statx, K_AT_RO },
#endif
#ifdef __NR_faccessat
    { __NR_faccessat, K_AT_RO },
#endif
#ifdef __NR_faccessat2
    { __NR_faccessat2, K_AT_RO },
#endif
#ifdef __NR_readlink
    { __NR_readlink, K_READLINK },
#endif
#ifdef __NR_readlinkat
    { __NR_readlinkat, K_READLINKAT },
#endif
#ifdef __NR_unlink
    { __NR_unlink, K_UNLINK },
#endif
#ifdef __NR_unlinkat
    { __NR_unlinkat, K_UNLINK_AT },
#endif
#ifdef __NR_mkdir
    { __NR_mkdir, K_PATH_WR },
#endif
#ifdef __NR_mkdirat
    { __NR_mkdirat, K_AT_WR },
#endif
#ifdef __NR_rmdir
    { __NR_rmdir, K_UNLINK },
#endif
#ifdef __NR_rename
    { __NR_rename, K_PATH2_WR },
#endif
#ifdef __NR_renameat
    { __NR_renameat, K_AT2_WR },
#endif
#ifdef __NR_renameat2
    { __NR_renameat2, K_AT2_WR },
#endif
#ifdef __NR_link
    { __NR_link, K_PATH2_WR },
#endif
#ifdef __NR_linkat
    { __NR_linkat, K_LINKAT },
#endif
#ifdef __NR_symlink
    { __NR_symlink, K_PATH2_WR },
#endif
#ifdef __NR_symlinkat
    { __NR_symlinkat, K_AT_WR },
#endif
#ifdef __NR_mknod
    { __NR_mknod, K_PATH_WR },
#endif
#ifdef __NR_mknodat
    { __NR_mknodat, K_AT_WR },
#endif
#ifdef __NR_chmod
    { __NR_chmod, K_PATH_WR },
#endif
#ifdef __NR_fchmodat
    { __NR_fchmodat, K_AT_WR },
#endif
#ifdef __NR_chown
    { __NR_chown, K_PATH_WR },
#endif
#ifdef __NR_lchown
    { __NR_lchown, K_PATH_WR },
#endif
#ifdef __NR_fchownat
    { __NR_fchownat, K_AT_WR },
#endif
#ifdef __NR_truncate
    { __NR_truncate, K_PATH_WR },
#endif
#ifdef __NR_utimes
    { __NR_utimes, K_PATH_WR },
#endif
#ifdef __NR_utimensat
    { __NR_utimensat, K_AT_WR },
#endif
#ifdef __NR_statfs
    { __NR_statfs, K_PATH_RO },
#endif
#ifdef __NR_execve
    { __NR_execve, K_EXEC },
#endif
#ifdef __NR_execveat
    { __NR_execveat, K_EXECAT },
#endif
#ifdef __NR_getcwd
    { __NR_getcwd, K_GETCWD },
#endif
    { 0, K_NONE }
};

/* ---------------- 低级内存/寄存器操作 ---------------- */

static int pt_get_regs(pid_t pid, struct tkv_regs *r)
{
    struct iovec iov = { r, sizeof *r };
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == 0 ? 0 : -1;
}

static int pt_set_regs(pid_t pid, struct tkv_regs *r)
{
    struct iovec iov = { r, sizeof *r };
    return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == 0 ? 0 : -1;
}

static int pt_read_mem(pid_t pid, unsigned long long addr, void *buf, size_t n)
{
#ifdef __NR_process_vm_readv
    struct iovec l = { buf, n }, rr = { (void *)(uintptr_t)addr, n };
    long k = syscall(__NR_process_vm_readv, pid, &l, 1UL, &rr, 1UL, 0UL);
    if (k == (long)n) return 0;
#endif
    /* 回退：PTRACE_PEEKDATA */
    unsigned char *o = (unsigned char *)buf;
    for (size_t off = 0; off < n; off += 8) {
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(addr + off), 0);
        if (w == -1 && errno) return -1;
        memcpy(o + off, &w, (n - off < 8) ? n - off : 8);
    }
    return 0;
}

static int pt_write_mem(pid_t pid, unsigned long long addr, const void *buf, size_t n)
{
#ifdef __NR_process_vm_writev
    struct iovec l = { (void *)buf, n }, rr = { (void *)(uintptr_t)addr, n };
    long k = syscall(__NR_process_vm_writev, pid, &l, 1UL, &rr, 1UL, 0UL);
    if (k == (long)n) return 0;
#endif
    const unsigned char *s = (const unsigned char *)buf;
    for (size_t off = 0; off < n; off += 8) {
        unsigned long long word = 0;
        size_t take = (n - off < 8) ? n - off : 8;
        if (take < 8) {
            errno = 0;
            long old = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(addr + off), 0);
            if (old == -1 && errno) return -1;
            memcpy(&word, &old, 8);
        }
        memcpy(&word, s + off, take);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)(addr + off), (void *)(uintptr_t)word) != 0) return -1;
    }
    return 0;
}

static int pt_read_str(pid_t pid, unsigned long long addr, char *out, size_t n)
{
    if (!addr) return -1;
    size_t off = 0;
    while (off + 1 < n) {
        size_t chunk = n - 1 - off;
        if (chunk > 256) chunk = 256;
        /* 逐块读，遇到 NUL 即止 */
        if (pt_read_mem(pid, addr + off, out + off, chunk) < 0) {
            /* 跨页边界失败时退 1 字节试探 */
            if (chunk == 1) return -1;
            for (size_t k = 0; k < chunk; k++) {
                if (pt_read_mem(pid, addr + off + k, out + off + k, 1) < 0) return -1;
                if (out[off + k] == 0) return 0;
            }
            off += chunk;
            continue;
        }
        size_t k = 0;
        while (k < chunk && out[off + k] != 0) k++;
        if (k < chunk) { out[off + k] = 0; return 0; }
        off += chunk;
    }
    out[n - 1] = 0;
    return 0;
}

/* ---------------- 状态 ---------------- */
typedef struct {
    pid_t pid;
    int in_sc;
    int wh_pending;
    char wh_path[TKV_PATH_MAX];
    unsigned long long getcwd_buf;
    unsigned long long getcwd_len;
    unsigned long long rl_buf;
    unsigned long long rl_len;
} pt_proc;

#define PT_MAX_PROC 128
static pt_proc g_procs[PT_MAX_PROC];

static pt_proc *proc_of(pid_t pid)
{
    for (int i = 0; i < PT_MAX_PROC; i++)
        if (g_procs[i].pid == pid) return &g_procs[i];
    for (int i = 0; i < PT_MAX_PROC; i++) {
        if (g_procs[i].pid == 0) {
            memset(&g_procs[i], 0, sizeof g_procs[i]);
            g_procs[i].pid = pid;
            return &g_procs[i];
        }
    }
    return &g_procs[0];
}

static void proc_del(pid_t pid)
{
    for (int i = 0; i < PT_MAX_PROC; i++)
        if (g_procs[i].pid == pid) { memset(&g_procs[i], 0, sizeof g_procs[i]); return; }
}

/* ---------------- 路径解析 ---------------- */

static int pt_passthrough(const char *p)
{
    static const char *pfx[] = { "/proc", "/sys", "/dev", "/apex", "/system", "/vendor",
                                 "/product", "/odm", "/linkerconfig", NULL };
    for (int i = 0; pfx[i]; i++) {
        size_t l = strlen(pfx[i]);
        if (strncmp(p, pfx[i], l) == 0 && (p[l] == '/' || p[l] == 0)) return 1;
    }
    return 0;
}

static int flags_writable(int flags)
{
    int acc = flags & O_ACCMODE;
    if (acc == O_WRONLY || acc == O_RDWR) return 1;
#if defined(O_CREAT)
    if (flags & O_CREAT) return 1;
#endif
#if defined(O_TRUNC)
    if (flags & O_TRUNC) return 1;
#endif
#if defined(O_APPEND)
    if (flags & O_APPEND) return 1;
#endif
    return 0;
}

/*
 * 把 guest 路径翻译为宿主路径。
 * 返回 1 = 需要改写（out 为宿主路径；vout 为虚拟路径）；
 * 返回 0 = 不需要改写（passthrough / 宿主路径 / cwd 不在 rootfs）；
 */
static int pt_translate(tkv_layers *L, pid_t pid, int dirfd, const char *gpath, int wr,
                        char *out, size_t outn, char *vout, size_t vn)
{
    char abs[TKV_PATH_MAX];
    if (gpath[0] == '/') {
        if (pt_passthrough(gpath)) return 0;
        if (tkv_is_host_direct(L, gpath)) return 0;
        snprintf(abs, sizeof abs, "%s", gpath);
    } else {
        char base[TKV_PATH_MAX];
        if (dirfd == AT_FDCWD) {
            char lp[64], link[TKV_PATH_MAX];
            snprintf(lp, sizeof lp, "/proc/%d/cwd", (int)pid);
            ssize_t l = readlink(lp, link, sizeof link - 1);
            if (l <= 0) return 0;
            link[l] = 0;
            if (tkv_layer_relbase(L, link, base, sizeof base) < 0) return 0;
        } else {
            char lp[64], link[TKV_PATH_MAX];
            snprintf(lp, sizeof lp, "/proc/%d/fd/%d", (int)pid, dirfd);
            ssize_t l = readlink(lp, link, sizeof link - 1);
            if (l <= 0) return 0;
            link[l] = 0;
            if (tkv_layer_relbase(L, link, base, sizeof base) < 0) return 0;
        }
        snprintf(abs, sizeof abs, "%s/%s", base, gpath);
    }
    char vpath[TKV_PATH_MAX], host[TKV_PATH_MAX];
    if (tkv_canon("/", abs, vpath, sizeof vpath) < 0) return 0;

    /* 目标若是目录：先把只读层目录项合并进 data 层（readdir 才能看到完整内容） */
    for (int i = 0; i < L->nlayers; i++) {
        char cand[TKV_PATH_MAX];
        snprintf(cand, sizeof cand, "%s%s", L->layers[i], vpath);
        struct stat st;
        if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode)) {
            tkv_merge_dir(L, vpath);
            break;
        }
    }

    if (wr) {
        if (tkv_resolve_write(L, vpath, host, sizeof host) < 0) return 0;
    } else {
        if (tkv_resolve_read(L, vpath, host, sizeof host) < 0) {
            /* 不存在：指向 data 层同名路径 -> 内核自然返回 ENOENT */
            snprintf(host, sizeof host, "%s%s", L->data, vpath);
        }
    }
    if (strcmp(host, gpath) == 0) return 0;
    snprintf(out, outn, "%s", host);
    if (vout) snprintf(vout, vn, "%s", vpath);
    return 1;
}

/* 在 guest 栈上写新路径并改写参数寄存器 */
static int pt_set_path(pid_t pid, struct tkv_regs *r, int argno, const char *host)
{
    size_t len = strlen(host) + 1;
    if (len > 900) return -1;
    unsigned long long sp = pt_sp(r);
    unsigned long long scratch = (sp & ~0xFULL) - 0x600ULL - ((len + 15) & ~0xFULL);
    if (pt_write_mem(pid, scratch, host, len) < 0) return -1;
    pt_setarg(r, argno, scratch);
    return pt_set_regs(pid, r);
}

/* ---------------- 单个 syscall 处理 ---------------- */

static void pt_handle_entry(tkv_layers *L, pid_t pid, pt_proc *pc, struct tkv_regs *r)
{
    unsigned long long nr = pt_nr(r);
    const pt_sys *s = NULL;
    for (int i = 0; PT_SYS[i].nr; i++) {
        if ((unsigned long long)PT_SYS[i].nr == nr) { s = &PT_SYS[i]; break; }
    }
    if (!s) return;
    char gpath[TKV_PATH_MAX], host[TKV_PATH_MAX], vpath[TKV_PATH_MAX];

    switch (s->kind) {
    case K_ENOSYS:
        pt_setnr(r, -1);
        pt_set_regs(pid, r);
        return;
    case K_OPEN: {
        if (pt_read_str(pid, pt_arg(r, 0), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        int wr = flags_writable((int)pt_arg(r, 1));
        if (pt_translate(L, pid, AT_FDCWD, gpath, wr, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 0, host);
        return;
    }
    case K_OPENAT: {
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        int wr = flags_writable((int)pt_arg(r, 2));
        if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, wr, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 1, host);
        return;
    }
    case K_OPENAT2: {
        /* struct open_how { u64 flags, u64 mode, u64 resolve; } */
        unsigned char how[24];
        if (pt_arg(r, 3) < 24) return;
        if (pt_read_mem(pid, pt_arg(r, 2), how, sizeof how) < 0) return;
        unsigned long long flags = 0;
        for (int i = 0; i < 8; i++) flags |= (unsigned long long)how[i] << (8 * i);
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        int wr = flags_writable((int)flags);
        if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, wr, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 1, host);
        return;
    }
    case K_READLINK: {
        if (pt_read_str(pid, pt_arg(r, 0), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        pc->rl_buf = pt_arg(r, 1);
        pc->rl_len = pt_arg(r, 2);
        if (pt_translate(L, pid, AT_FDCWD, gpath, 0, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 0, host);
        return;
    }
    case K_READLINKAT: {
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        pc->rl_buf = pt_arg(r, 2);
        pc->rl_len = pt_arg(r, 3);
        if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, 0, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 1, host);
        return;
    }
    case K_PATH_RO:
    case K_PATH_WR: {
        if (pt_read_str(pid, pt_arg(r, 0), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        if (pt_translate(L, pid, AT_FDCWD, gpath, s->kind == K_PATH_WR, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 0, host);
        if (s->kind == K_PATH_WR) return;
        return;
    }
    case K_UNLINK: {
        if (pt_read_str(pid, pt_arg(r, 0), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        pc->wh_pending = 0;
        if (pt_translate(L, pid, AT_FDCWD, gpath, 1, host, sizeof host, vpath, sizeof vpath)) {
            if (pt_set_path(pid, r, 0, host) == 0) {
                pc->wh_pending = 1;
                snprintf(pc->wh_path, sizeof pc->wh_path, "%s", vpath);
            }
        }
        return;
    }
    case K_UNLINK_AT: {
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        pc->wh_pending = 0;
        if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, 1, host, sizeof host, vpath, sizeof vpath)) {
            if (pt_set_path(pid, r, 1, host) == 0) {
                pc->wh_pending = 1;
                snprintf(pc->wh_path, sizeof pc->wh_path, "%s", vpath);
            }
        }
        return;
    }
    case K_AT_RO:
    case K_AT_WR: {
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, s->kind == K_AT_WR, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 1, host);
        return;
    }
    case K_AT2_WR: {
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) == 0 && gpath[0]) {
            if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, 1, host, sizeof host, vpath, sizeof vpath))
                pt_set_path(pid, r, 1, host);
        }
        if (pt_read_str(pid, pt_arg(r, 3), gpath, sizeof gpath) == 0 && gpath[0]) {
            if (pt_translate(L, pid, (int)pt_arg(r, 2), gpath, 1, host, sizeof host, vpath, sizeof vpath))
                pt_set_path(pid, r, 3, host);
        }
        return;
    }
    case K_PATH2_WR: {
        if (pt_read_str(pid, pt_arg(r, 0), gpath, sizeof gpath) == 0 && gpath[0]) {
            if (pt_translate(L, pid, AT_FDCWD, gpath, 1, host, sizeof host, vpath, sizeof vpath))
                pt_set_path(pid, r, 0, host);
        }
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) == 0 && gpath[0]) {
            if (pt_translate(L, pid, AT_FDCWD, gpath, 1, host, sizeof host, vpath, sizeof vpath))
                pt_set_path(pid, r, 1, host);
        }
        return;
    }
    case K_LINKAT: {
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) == 0 && gpath[0]) {
            if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, 0, host, sizeof host, vpath, sizeof vpath))
                pt_set_path(pid, r, 1, host);
        }
        if (pt_read_str(pid, pt_arg(r, 3), gpath, sizeof gpath) == 0 && gpath[0]) {
            if (pt_translate(L, pid, (int)pt_arg(r, 2), gpath, 1, host, sizeof host, vpath, sizeof vpath))
                pt_set_path(pid, r, 3, host);
        }
        return;
    }
    case K_EXEC: {
        if (pt_read_str(pid, pt_arg(r, 0), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        if (pt_translate(L, pid, AT_FDCWD, gpath, 0, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 0, host);
        return;
    }
    case K_EXECAT: {
        if (pt_read_str(pid, pt_arg(r, 1), gpath, sizeof gpath) < 0 || !gpath[0]) return;
        if (pt_translate(L, pid, (int)pt_arg(r, 0), gpath, 0, host, sizeof host, vpath, sizeof vpath))
            pt_set_path(pid, r, 1, host);
        return;
    }
    case K_GETCWD: {
        pc->getcwd_buf = pt_arg(r, 0);
        pc->getcwd_len = pt_arg(r, 1);
        return;
    }
    default:
        return;
    }
}

static void pt_handle(tkv_layers *L, pid_t pid)
{
    pt_proc *pc = proc_of(pid);
    struct tkv_regs r;
    if (pt_get_regs(pid, &r) < 0) return;
    if (!pc->in_sc) {
        /* syscall 进入 */
        pc->in_sc = 1;
        pt_handle_entry(L, pid, pc, &r);
    } else {
        /* syscall 返回 */
        pc->in_sc = 0;
        if (pc->wh_pending) {
            pc->wh_pending = 0;
            if (pt_ret(&r) == 0) tkv_wh_set(L, pc->wh_path, 1);
        }
        if (pc->rl_buf) {
            unsigned long long buf = pc->rl_buf, blen = pc->rl_len;
            pc->rl_buf = 0;
            if (blen > 1) {
                char cur[TKV_PATH_MAX], virt[TKV_PATH_MAX];
                size_t l = (size_t)blen;
                if (l > sizeof cur - 1) l = sizeof cur - 1;
                if (pt_read_mem(pid, buf, cur, l) == 0 && l > 0 && cur[0] == '/') {
                    cur[l] = 0;
                    if (tkv_layer_relbase(L, cur, virt, sizeof virt) == 0) {
                        size_t vl = strlen(virt);
                        if (vl > blen) vl = (size_t)blen;
                        pt_write_mem(pid, buf, virt, vl);
                        #if defined(__x86_64__)
                        r.rax = (unsigned long long)vl;
                        #elif defined(__aarch64__)
                        r.regs[0] = vl;
                        #else
                        r.uregs[0] = (unsigned long)vl;
                        #endif
                        pt_set_regs(pid, &r);
                    }
                }
            }
        }
        if (pc->getcwd_buf) {
            unsigned long long buf = pc->getcwd_buf, blen = pc->getcwd_len;
            pc->getcwd_buf = 0;
            if (pt_ret(&r) > 0 && blen > 1) {
                char cur[TKV_PATH_MAX], virt[TKV_PATH_MAX];
                if (pt_read_str(pid, buf, cur, sizeof cur) == 0 && cur[0] == '/') {
                    if (tkv_layer_relbase(L, cur, virt, sizeof virt) == 0) {
                        size_t vl = strlen(virt) + 1;
                        if (vl <= blen) {
                            pt_write_mem(pid, buf, virt, vl);
                            /* 返回值 = 虚拟路径长度 + 1（与 getcwd 语义一致） */
                            #if defined(__x86_64__)
                            r.rax = vl;
                            #elif defined(__aarch64__)
                            r.regs[0] = vl;
                            #else
                            r.uregs[0] = (unsigned long)vl;
                            #endif
                            pt_set_regs(pid, &r);
                        }
                    }
                }
            }
        }
    }
}

/* ---------------- 入口 ---------------- */
int tkv_ptrace_run(tkv_layers *L, char *const argv[], char *const envp[])
{
    memset(g_procs, 0, sizeof g_procs);
    pid_t child = fork();
    if (child < 0) {
        perror("tkv: fork");
        return -1;
    }
    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) _exit(126);
        raise(SIGSTOP);
        execve(argv[0], argv, envp);
        _exit(127);
    }

    int st = 0;
    if (waitpid(child, &st, 0) < 0) return -1;
    if (ptrace(PTRACE_SETOPTIONS, child, 0,
               (void *)(long)(PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
                              PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL)) < 0) {
        perror("tkv: ptrace SETOPTIONS");
    }
    proc_of(child);
    ptrace(PTRACE_SYSCALL, child, 0, 0);

    int main_exit = 0;
    for (;;) {
        pid_t p = waitpid(-1, &st, __WALL);
        if (p < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (WIFEXITED(st)) {
            if (p == child) main_exit = WEXITSTATUS(st);
            proc_del(p);
            continue;
        }
        if (WIFSIGNALED(st)) {
            if (p == child) main_exit = 128 + WTERMSIG(st);
            proc_del(p);
            continue;
        }
        if (!WIFSTOPPED(st)) continue;
        int sig = WSTOPSIG(st);
        int ev = st >> 16;
        if (sig == (SIGTRAP | 0x80)) {
            pt_handle(L, p);
            ptrace(PTRACE_SYSCALL, p, 0, 0);
        } else if (sig == SIGTRAP && ev != 0) {
            ptrace(PTRACE_SYSCALL, p, 0, 0);
        } else if (sig == SIGSTOP) {
            ptrace(PTRACE_SYSCALL, p, 0, 0);
        } else {
            ptrace(PTRACE_SYSCALL, p, 0, sig);
        }
    }
    return main_exit;
}
