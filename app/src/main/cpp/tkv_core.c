/*
 * TKV core: 分层 Policy 引擎 + L1 seccomp USER_NOTIF 监督（零 ptrace 虚拟根）
 */
#define _GNU_SOURCE
#include "tkv_core.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>

/* 32 位 ARM (armeabi-v7a) 上 syscall 名字不同 */
#if defined(SYS_newfstatat)
#define TKV_NR_NEWFSTATAT SYS_newfstatat
#elif defined(__NR_newfstatat)
#define TKV_NR_NEWFSTATAT __NR_newfstatat
#elif defined(__NR_fstatat64)
#define TKV_NR_NEWFSTATAT __NR_fstatat64
#else
#define TKV_NR_NEWFSTATAT 0
#endif

#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_REMOVEDIR
#define AT_REMOVEDIR 0x200
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

/* ============================ 工具 ============================ */

/* bionic 的 realpath fortify 要求输出缓冲区 >= PATH_MAX；用 NULL 让 libc 自己 malloc */
static int tkv_realpath(const char *path, char *out, size_t n)
{
    char *rp = realpath(path, NULL);
    if (!rp) return -1;
    snprintf(out, n, "%s", rp);
    free(rp);
    return 0;
}

static int tkv_mkdirs(const char *path)
{
    char tmp[TKV_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof tmp) return -1;
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = 0;
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST) { /* ignore */ }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST) return -1;
    return 0;
}

static void tkv_parent_of(const char *path, char *out, size_t n)
{
    snprintf(out, n, "%s", path);
    char *sl = strrchr(out, '/');
    if (sl) *sl = 0;
}

static int tkv_copyfile(const char *src, const char *dst, mode_t mode)
{
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return -1;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode ? (mode & 07777) : 0644);
    if (out < 0) { close(in); return -1; }
    char buf[65536];
    ssize_t n;
    int rc = 0;
    while ((n = read(in, buf, sizeof buf)) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w <= 0) { rc = -1; break; }
            off += w;
        }
        if (rc < 0) break;
    }
    close(in);
    close(out);
    if (rc == 0) chmod(dst, mode & 07777);
    return rc;
}

/* ============================ 层表 ============================ */

int tkv_layers_open(tkv_layers *L, const char *rootfs)
{
    memset(L, 0, sizeof *L);
    char rp[TKV_PATH_MAX];
    if (tkv_realpath(rootfs, rp, sizeof rp) == 0) snprintf(L->root, sizeof L->root, "%s", rp);
    else snprintf(L->root, sizeof L->root, "%s", rootfs);

    snprintf(L->data, sizeof L->data, "%s/data", L->root);
    tkv_mkdirs(L->data);

    char lp[TKV_PATH_MAX];
    snprintf(lp, sizeof lp, "%s/layers.list", L->root);
    FILE *f = fopen(lp, "r");
    if (f) {
        char line[TKV_PATH_MAX];
        while (fgets(line, sizeof line, f) && L->nlayers < TKV_MAX_LAYERS - 1) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' ')) line[--l] = 0;
            if (l == 0 || line[0] == '#') continue;
            char dir[TKV_PATH_MAX], rp2[TKV_PATH_MAX];
            snprintf(dir, sizeof dir, "%s/layers/%s", L->root, line);
            struct stat st;
            if (stat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
                if (tkv_realpath(dir, rp2, sizeof rp2) == 0) snprintf(L->layers[L->nlayers], TKV_PATH_MAX, "%s", rp2);
                else snprintf(L->layers[L->nlayers], TKV_PATH_MAX, "%s", dir);
                L->nlayers++;
            }
        }
        fclose(f);
    }
    char base[TKV_PATH_MAX], brp[TKV_PATH_MAX];
    snprintf(base, sizeof base, "%s/base", L->root);
    struct stat st;
    if (stat(base, &st) == 0 && S_ISDIR(st.st_mode) && L->nlayers < TKV_MAX_LAYERS) {
        if (tkv_realpath(base, brp, sizeof brp) == 0) snprintf(L->layers[L->nlayers], TKV_PATH_MAX, "%s", brp);
        else snprintf(L->layers[L->nlayers], TKV_PATH_MAX, "%s", base);
        L->nlayers++;
    }
    return 0;
}

int tkv_layers_summary(tkv_layers *L, char *out, size_t n)
{
    int off = 0;
    off += snprintf(out + off, n > (size_t)off ? n - off : 0, "root : %s\n", L->root);
    off += snprintf(out + off, n > (size_t)off ? n - off : 0, "data : %s\n", L->data);
    off += snprintf(out + off, n > (size_t)off ? n - off : 0, "layers (top->bottom):\n");
    for (int i = 0; i < L->nlayers; i++) {
        const char *nm = strrchr(L->layers[i], '/');
        off += snprintf(out + off, n > (size_t)off ? n - off : 0, "  [%d] %s\n", i, nm ? nm + 1 : L->layers[i]);
    }
    return off;
}

/* ============================ 路径规范化 ============================ */

int tkv_canon(const char *cwd, const char *path, char *out, size_t n)
{
    char full[TKV_PATH_MAX * 2];
    if (path[0] == '/') snprintf(full, sizeof full, "%s", path);
    else snprintf(full, sizeof full, "%s/%s", (cwd && cwd[0]) ? cwd : "/", path);

    char *parts[256];
    int depth = 0;
    char *save = NULL;
    char *tok = strtok_r(full, "/", &save);
    while (tok && depth < 256) {
        if (strcmp(tok, ".") == 0) {
            /* skip */
        } else if (strcmp(tok, "..") == 0) {
            if (depth > 0) depth--;
        } else {
            parts[depth++] = tok;
        }
        tok = strtok_r(NULL, "/", &save);
    }
    if (n < 2) return -1;
    size_t p = 0;
    out[p++] = '/';
    for (int i = 0; i < depth; i++) {
        size_t l = strlen(parts[i]);
        if (p + l + 2 >= n) return -1;
        if (p > 1) out[p++] = '/';
        memcpy(out + p, parts[i], l);
        p += l;
    }
    out[p] = 0;
    return 0;
}

/* ============================ whiteout ============================ */

static int tkv_wh_has(tkv_layers *L, const char *vpath)
{
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.wh", L->data);
    FILE *f = fopen(p, "r");
    if (!f) return 0;
    char line[TKV_PATH_MAX];
    int r = 0;
    while (fgets(line, sizeof line, f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (strcmp(line, vpath) == 0) { r = 1; break; }
    }
    fclose(f);
    return r;
}

static void tkv_wh_set(tkv_layers *L, const char *vpath, int on)
{
    char p[TKV_PATH_MAX], tmp[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.wh", L->data);
    snprintf(tmp, sizeof tmp, "%s/.wh.tmp", L->data);
    FILE *in = fopen(p, "r");
    FILE *out = fopen(tmp, "w");
    if (!out) { if (in) fclose(in); return; }
    int found = 0;
    if (in) {
        char line[TKV_PATH_MAX];
        while (fgets(line, sizeof line, in)) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
            if (strcmp(line, vpath) == 0) { found = 1; continue; }
            fprintf(out, "%s\n", line);
        }
        fclose(in);
    }
    if (on && !found) fprintf(out, "%s\n", vpath);
    fclose(out);
    rename(tmp, p);
}

/* -------------------- 目录合并（readdir 要能看到只读层的条目） -------------------- */
static void tkv_join_vp(const char *vp, const char *name, char *out, size_t n)
{
    if (strcmp(vp, "/") == 0) snprintf(out, n, "/%s", name);
    else snprintf(out, n, "%s/%s", vp, name);
}

static void tkv_merge_dir(tkv_layers *L, const char *vpath)
{
    char dhost[TKV_PATH_MAX];
    struct stat st;
    snprintf(dhost, sizeof dhost, "%s%s", L->data, vpath);
    if (tkv_mkdirs(dhost) < 0) return;

    for (int i = 0; i < L->nlayers; i++) {
        char src[TKV_PATH_MAX];
        snprintf(src, sizeof src, "%s%s", L->layers[i], vpath);
        if (stat(src, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        DIR *d = opendir(src);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char label[TKV_PATH_MAX], child[TKV_PATH_MAX], srcc[TKV_PATH_MAX];
            tkv_join_vp(vpath, de->d_name, label, sizeof label);
            if (tkv_wh_has(L, label)) continue;
            snprintf(child, sizeof child, "%s/%s", dhost, de->d_name);
            struct stat cst;
            if (lstat(child, &cst) == 0) continue; /* data 层或更高层已有 -> 优先 */
            snprintf(srcc, sizeof srcc, "%s/%s", src, de->d_name);
            if (lstat(srcc, &cst) != 0) continue;
            if (S_ISDIR(cst.st_mode)) {
                tkv_merge_dir(L, label);           /* 子目录同样合并 */
            } else {
                symlink(srcc, child);              /* 只读引用；写时 resolve_write 会断开并 copy */
            }
        }
        closedir(d);
    }
}

/* ============================ 读/写解析 ============================ */

int tkv_resolve_read(tkv_layers *L, const char *vpath, char *out, size_t n)
{
    if (tkv_wh_has(L, vpath)) { errno = ENOENT; return -1; }
    char p[TKV_PATH_MAX];
    struct stat st;
    snprintf(p, sizeof p, "%s%s", L->data, vpath);
    if (lstat(p, &st) == 0) { snprintf(out, n, "%s", p); return 0; }
    for (int i = 0; i < L->nlayers; i++) {
        snprintf(p, sizeof p, "%s%s", L->layers[i], vpath);
        if (lstat(p, &st) == 0) { snprintf(out, n, "%s", p); return 0; }
    }
    errno = ENOENT;
    return -1;
}

/* 返回 data 层里的可写路径，必要时从只读层 copy-up */
int tkv_resolve_write(tkv_layers *L, const char *vpath, char *out, size_t n)
{
    char host[TKV_PATH_MAX], src[TKV_PATH_MAX], parent[TKV_PATH_MAX];
    struct stat st;
    snprintf(host, sizeof host, "%s%s", L->data, vpath);
    if (lstat(host, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            /* merge 生成的只读 symlink：写之前断开，把真实文件复制一份进 data 层（COW） */
            struct stat st2;
            if (stat(host, &st2) == 0 && S_ISREG(st2.st_mode)) {
                char tmp[TKV_PATH_MAX];
                snprintf(tmp, sizeof tmp, "%s.co.%d", host, (int)getpid());
                if (tkv_copyfile(host, tmp, st2.st_mode & 07777) == 0 && rename(tmp, host) == 0) {
                    /* ok */
                } else {
                    unlink(tmp);
                }
            }
        }
        snprintf(out, n, "%s", host);
        return 0;
    }

    int found = 0;
    if (!tkv_wh_has(L, vpath)) {
        for (int i = 0; i < L->nlayers; i++) {
            snprintf(src, sizeof src, "%s%s", L->layers[i], vpath);
            if (lstat(src, &st) == 0) { found = 1; break; }
        }
    }
    tkv_parent_of(host, parent, sizeof parent);
    tkv_mkdirs(parent);
    if (found) {
        if (S_ISDIR(st.st_mode)) {
            mkdir(host, st.st_mode & 07777);
        } else if (S_ISLNK(st.st_mode)) {
            char lb[TKV_PATH_MAX];
            ssize_t l = readlink(src, lb, sizeof lb - 1);
            if (l > 0) { lb[l] = 0; symlink(lb, host); }
        } else if (S_ISREG(st.st_mode)) {
            tkv_copyfile(src, host, st.st_mode & 07777);
        }
    }
    snprintf(out, n, "%s", host);
    return 0;
}

/* host 路径 -> 虚拟路径（在层内时返回 0） */
int tkv_layer_relbase(tkv_layers *L, const char *hostpath, char *vout, size_t n)
{
    char cand[TKV_PATH_MAX];
    const char *bases[TKV_MAX_LAYERS + 1];
    int nb = 0;
    bases[nb++] = L->data;
    for (int i = 0; i < L->nlayers; i++) bases[nb++] = L->layers[i];
    for (int i = 0; i < nb; i++) {
        size_t bl = strlen(bases[i]);
        if (strncmp(hostpath, bases[i], bl) == 0 && (hostpath[bl] == '/' || hostpath[bl] == 0)) {
            if (hostpath[bl] == 0) snprintf(cand, sizeof cand, "/");
            else snprintf(cand, sizeof cand, "%s", hostpath + bl);
            snprintf(vout, n, "%s", cand);
            return 0;
        }
    }
    return -1;
}

int tkv_is_host_direct(tkv_layers *L, const char *path)
{
    size_t rl = strlen(L->root);
    if (strncmp(path, L->root, rl) == 0 && (path[rl] == '/' || path[rl] == 0)) return 1;
    if (strncmp(path, "/data/", 6) != 0 && strncmp(path, "/tmp/", 5) != 0) return 0;
    struct stat st;
    char rp[TKV_PATH_MAX];
    if (lstat(path, &st) == 0 && tkv_realpath(path, rp, sizeof rp) == 0) {
        if (strncmp(rp, L->root, rl) == 0 && (rp[rl] == '/' || rp[rl] == 0)) return 1;
    }
    return 0;
}

/* ============================ 能力探测 ============================ */

#define TKV_SECCOMP_SET_MODE_FILTER 1
#define TKV_SECCOMP_GET_ACTION_AVAIL 2
#define TKV_RET_USER_NOTIF 0x7fc00000U

int tkv_nof_available(void)
{
#if defined(__NR_seccomp)
    uint32_t act = TKV_RET_USER_NOTIF;
    long r = syscall(__NR_seccomp, TKV_SECCOMP_GET_ACTION_AVAIL, 0UL, &act);
    return r == 0 ? 1 : 0;
#else
    return 0;
#endif
}

static int tkv_wait_ok(pid_t p)
{
    int st = 0;
    if (waitpid(p, &st, 0) < 0) return 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int tkv_try_unshare(int flag)
{
    pid_t p = fork();
    if (p < 0) return 0;
    if (p == 0) {
        int r = unshare(flag);
        _exit(r == 0 ? 0 : 1);
    }
    return tkv_wait_ok(p);
}

int tkv_has_mntns(void) { return tkv_try_unshare(CLONE_NEWNS); }
int tkv_has_userns(void) { return tkv_try_unshare(CLONE_NEWUSER); }

/* ============================ seccomp 定义 ============================ */

struct tkv_sd { int nr; uint32_t arch; uint64_t ip; uint64_t args[6]; };
struct tkv_notif { uint64_t id; uint32_t pid; uint32_t flags; struct tkv_sd data; };
struct tkv_notif_resp { uint64_t id; int64_t val; int32_t error; uint32_t flags; };
struct tkv_notif_addfd { uint64_t id; uint32_t flags; uint32_t srcfd; uint32_t newfd; uint32_t newfd_flags; };
struct tkv_sf { unsigned short code; unsigned char jt; unsigned char jf; unsigned int k; };
struct tkv_sfprog { unsigned short len; struct tkv_sf *filter; };

#define TKV_NOTIF_RECV  _IOWR('!', 0, struct tkv_notif)
#define TKV_NOTIF_SEND  _IOWR('!', 1, struct tkv_notif_resp)
#define TKV_NOTIF_ADDFD _IOWR('!', 3, struct tkv_notif_addfd)

#define TKV_RET_KILL_PROCESS 0x80000000U
#define TKV_RET_ALLOW 0x7fff0000U
#define TKV_FLAG_CONTINUE 1U
#define TKV_FILTER_FLAG_NEW_LISTENER (1UL << 3)

#define TKV_BPF_LD_ABS 0x20
#define TKV_BPF_JEQ_K  0x15
#define TKV_BPF_RET_K  0x06

/*
 * AUDIT_ARCH = EM_<machine> | __AUDIT_ARCH_64BIT(0x80000000) | __AUDIT_ARCH_LE(0x40000000)
 * 必须与本机 ABI 一致，否则 BPF 的 JEQ arch 不匹配 -> RET KILL_PROCESS 直接杀进程。
 * （armeabi-v7a 曾因走 #else 拿到 x86_64 的 0xc000003e，导致 seccomp 一装好就被杀）
 */
#if defined(__aarch64__)
#define TKV_AUDIT_ARCH 0xc00000b7U   /* AUDIT_ARCH_AARCH64 */
#elif defined(__arm__)
#define TKV_AUDIT_ARCH 0x40000028U   /* AUDIT_ARCH_ARM (32-bit LE) */
#elif defined(__x86_64__)
#define TKV_AUDIT_ARCH 0xc000003eU   /* AUDIT_ARCH_X86_64 */
#elif defined(__i386__)
#define TKV_AUDIT_ARCH 0x40000003U   /* AUDIT_ARCH_I386 */
#else
#error "tkv: unsupported arch for seccomp filter"
#endif

static int tkv_build_filter(struct tkv_sf *f)
{
    static const int nrs[] = {
#ifdef SYS_open
        SYS_open,
#endif
        SYS_openat,
#ifdef SYS_openat2
        SYS_openat2,
#endif
#ifdef SYS_stat
        SYS_stat, SYS_lstat,
#endif
        TKV_NR_NEWFSTATAT,
#ifdef SYS_statx
        SYS_statx,
#endif
#ifdef SYS_access
        SYS_access,
#endif
#ifdef SYS_faccessat
        SYS_faccessat,
#endif
#ifdef SYS_faccessat2
        SYS_faccessat2,
#endif
#ifdef SYS_readlink
        SYS_readlink,
#endif
#ifdef SYS_readlinkat
        SYS_readlinkat,
#endif
        SYS_chdir, SYS_fchdir,
#ifdef SYS_unlink
        SYS_unlink,
#endif
        SYS_unlinkat, SYS_mkdirat, SYS_renameat,
#ifdef SYS_renameat2
        SYS_renameat2,
#endif
        SYS_fchmodat, SYS_execve
#ifdef SYS_execveat
        , SYS_execveat
#endif
    };
    const int K = (int)(sizeof nrs / sizeof nrs[0]);
    int n = 0;
    f[n] = (struct tkv_sf){ TKV_BPF_LD_ABS, 0, 0, (unsigned)offsetof(struct tkv_sd, arch) };
    n++;
    f[n] = (struct tkv_sf){ TKV_BPF_JEQ_K, 1, 0, TKV_AUDIT_ARCH };
    n++;
    f[n] = (struct tkv_sf){ TKV_BPF_RET_K, 0, 0, TKV_RET_KILL_PROCESS };
    n++;
    f[n] = (struct tkv_sf){ TKV_BPF_LD_ABS, 0, 0, (unsigned)offsetof(struct tkv_sd, nr) };
    n++;
    int notif_idx = n + K + 1; /* after K jumps + allow */
    for (int i = 0; i < K; i++) {
        int jt = notif_idx - (n + 1);
        f[n] = (struct tkv_sf){ TKV_BPF_JEQ_K, (unsigned char)jt, 0, (unsigned)nrs[i] };
        n++;
    }
    f[n] = (struct tkv_sf){ TKV_BPF_RET_K, 0, 0, TKV_RET_ALLOW };
    n++;
    f[n] = (struct tkv_sf){ TKV_BPF_RET_K, 0, 0, TKV_RET_USER_NOTIF };
    n++;
    return n;
}

static int tkv_install_filter(void)
{
#if defined(__NR_seccomp)
    struct tkv_sf f[320];
    int n = tkv_build_filter(f);
    struct tkv_sfprog prog = { (unsigned short)n, f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    return (int)syscall(__NR_seccomp, TKV_SECCOMP_SET_MODE_FILTER,
                        TKV_FILTER_FLAG_NEW_LISTENER, &prog);
#else
    return -1;
#endif
}

/* ============================ 监督进程 ============================ */

typedef struct {
    tkv_layers *L;
    char cwd[TKV_PATH_MAX];
    int listener;
} tkv_sup;

static int tkv_send_fd(int sock, int fd)
{
    char b = 'F';
    struct iovec iov = { &b, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof cbuf;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    return sendmsg(sock, &mh, 0) < 0 ? -1 : 0;
}

static int tkv_recv_fd(int sock)
{
    char b;
    struct iovec iov = { &b, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof cbuf;
    if (recvmsg(sock, &mh, 0) <= 0) return -1;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    if (!cm) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cm), sizeof(int));
    return fd;
}

static int tkv_read_guest(pid_t pid, unsigned long addr, char *buf, size_t n)
{
    if (!addr) return -1;
    size_t got = 0;
    while (got + 1 < n) {
        struct iovec l = { buf + got, n - 1 - got };
        struct iovec r = { (void *)(addr + got), n - 1 - got };
        ssize_t k = process_vm_readv(pid, &l, 1, &r, 1, 0);
        if (k <= 0) return -1;
        if (memchr(buf + got, 0, (size_t)k)) return 0;
        got += (size_t)k;
    }
    buf[n - 1] = 0;
    return 0;
}

static int tkv_write_guest(pid_t pid, unsigned long addr, const void *src, size_t n)
{
    struct iovec l = { (void *)src, n };
    struct iovec r = { (void *)addr, n };
    return process_vm_writev(pid, &l, 1, &r, 1, 0) == (ssize_t)n ? 0 : -1;
}

static int tkv_rerr(int l, uint64_t id, int err)
{
    struct tkv_notif_resp r;
    memset(&r, 0, sizeof r);
    r.id = id;
    r.error = -err;
    return (int)ioctl(l, TKV_NOTIF_SEND, &r);
}

static int tkv_rval(int l, uint64_t id, int64_t val)
{
    struct tkv_notif_resp r;
    memset(&r, 0, sizeof r);
    r.id = id;
    r.val = val;
    return (int)ioctl(l, TKV_NOTIF_SEND, &r);
}

static int tkv_rcont(int l, uint64_t id)
{
    struct tkv_notif_resp r;
    memset(&r, 0, sizeof r);
    r.id = id;
    r.flags = TKV_FLAG_CONTINUE;
    return (int)ioctl(l, TKV_NOTIF_SEND, &r);
}

/*
 * 解析 guest 的 (dirfd, gpath)
 * 返回 2 = host 直接路径（hout 已填，CONTINUE 即可）
 * 返回 0 = 已虚拟化解析（vout 虚拟路径 / hout 宿主路径）
 * 返回 -1 = 不存在 / 失败
 */
static int tkv_is_passthrough(const char *p)
{
    static const char *pfx[] = { "/proc", "/sys", "/dev", "/apex", "/system", "/vendor",
                                 "/product", "/odm", "/linkerconfig", NULL };
    for (int i = 0; pfx[i]; i++) {
        size_t l = strlen(pfx[i]);
        if (strncmp(p, pfx[i], l) == 0 && (p[l] == '/' || p[l] == 0)) return 1;
    }
    return 0;
}

static int tkv_locate(tkv_sup *S, pid_t pid, int dirfd, const char *gpath,
                      char *vout, size_t vsz, char *hout, size_t hsz, int wr)
{
    char abs[TKV_PATH_MAX];
    if (gpath[0] == '/') {
        if (tkv_is_passthrough(gpath)) { snprintf(hout, hsz, "%s", gpath); return 2; }
        if (tkv_is_host_direct(S->L, gpath)) { snprintf(hout, hsz, "%s", gpath); return 2; }
        snprintf(abs, sizeof abs, "%s", gpath);
    } else {
        char base[TKV_PATH_MAX];
        if (dirfd == AT_FDCWD) {
            snprintf(base, sizeof base, "%s", S->cwd);
        } else {
            char lp[64], link[TKV_PATH_MAX];
            snprintf(lp, sizeof lp, "/proc/%d/fd/%d", (int)pid, dirfd);
            ssize_t l = readlink(lp, link, sizeof link - 1);
            if (l <= 0) return -1;
            link[l] = 0;
            if (tkv_layer_relbase(S->L, link, base, sizeof base) < 0) {
                snprintf(hout, hsz, "%s/%s", link, gpath);
                return 2;
            }
        }
        snprintf(abs, sizeof abs, "%s/%s", base, gpath);
    }
    if (tkv_canon("/", abs, vout, vsz) < 0) return -1;
    if (tkv_is_passthrough(vout)) { snprintf(hout, hsz, "%s", vout); return 2; }
    if (wr) {
        tkv_resolve_write(S->L, vout, hout, hsz);
        return 0;
    }
    if (tkv_resolve_read(S->L, vout, hout, hsz) < 0) return -1;
    return 0;
}

static int tkv_handle(tkv_sup *S, struct tkv_notif *req)
{
    int l = S->listener;
    pid_t pid = (pid_t)req->pid;
    int nr = req->data.nr;
    uint64_t *a = req->data.args;
    char g[TKV_PATH_MAX], v[TKV_PATH_MAX], h[TKV_PATH_MAX];

    /* ---- open / openat ---- */
    if (nr == SYS_openat
#ifdef SYS_open
        || nr == SYS_open
#endif
        ) {
        int dirfd = (nr == SYS_openat) ? (int)a[0] : AT_FDCWD;
        int pidx = (nr == SYS_openat) ? 1 : 0;
        int flags = (int)a[pidx + 1];
        int mode = (int)a[pidx + 2];
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int wr = ((flags & O_ACCMODE) != O_RDONLY) || (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0;
        int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, wr);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        {
            struct stat dst;
            if (lstat(h, &dst) == 0 && S_ISDIR(dst.st_mode)) {
                /* 目录：先把只读层的条目合并进 data 层，否则 readdir 看不到 base 里的文件 */
                tkv_merge_dir(S->L, v);
                tkv_resolve_read(S->L, v, h, sizeof h);
            }
        }
        int hfd = open(h, flags | O_CLOEXEC, mode);
        if (hfd < 0) return tkv_rerr(l, req->id, errno);
        struct tkv_notif_addfd add;
        memset(&add, 0, sizeof add);
        add.id = req->id;
        add.flags = 0;
        add.srcfd = (uint32_t)hfd;
        add.newfd = 0;
        add.newfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;
        int nfd = (int)ioctl(l, TKV_NOTIF_ADDFD, &add);
        int e = errno;
        close(hfd);
        if (nfd < 0) return tkv_rerr(l, req->id, e);
        return tkv_rval(l, req->id, nfd);
    }

#ifdef SYS_openat2
    if (nr == SYS_openat2) return tkv_rerr(l, req->id, ENOSYS); /* 让 glibc 回落 openat */
#endif

    /* ---- stat 家族 ---- */
    if (nr == TKV_NR_NEWFSTATAT
#ifdef SYS_stat
        || nr == SYS_stat || nr == SYS_lstat
#endif
        ) {
        int dirfd, pidx, bufidx, flags = 0;
        if (nr == TKV_NR_NEWFSTATAT) {
            dirfd = (int)a[0];
            pidx = 1;
            bufidx = 2;
            flags = (int)a[3];
        } else {
            dirfd = AT_FDCWD;
            pidx = 0;
            bufidx = 1;
#ifdef SYS_lstat
            if (nr == SYS_lstat) flags = AT_SYMLINK_NOFOLLOW;
#endif
        }
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (g[0] == 0) {
            if (flags & AT_EMPTY_PATH) {
                /* fstat(fd)：用 /proc/<pid>/fd/<fd> 拿到 guest fd 指向的真实对象再 stat */
                char lp[64], link[TKV_PATH_MAX];
                snprintf(lp, sizeof lp, "/proc/%d/fd/%d", (int)pid, dirfd);
                ssize_t ll = readlink(lp, link, sizeof link - 1);
                if (ll <= 0) return tkv_rerr(l, req->id, EBADF);
                link[ll] = 0;
                struct stat st2;
                int rc2 = (flags & AT_SYMLINK_NOFOLLOW) ? lstat(link, &st2) : stat(link, &st2);
                if (rc2 < 0) return tkv_rerr(l, req->id, errno);
                if (tkv_write_guest(pid, a[bufidx], &st2, sizeof st2) < 0) return tkv_rerr(l, req->id, EFAULT);
                return tkv_rval(l, req->id, 0);
            }
            return tkv_rerr(l, req->id, ENOENT);
        }
        int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 0);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        struct stat st;
        int rc = (flags & AT_SYMLINK_NOFOLLOW) ? lstat(h, &st) : stat(h, &st);
        if (rc < 0) return tkv_rerr(l, req->id, errno);
        if (tkv_write_guest(pid, a[bufidx], &st, sizeof st) < 0) return tkv_rerr(l, req->id, EFAULT);
        return tkv_rval(l, req->id, 0);
    }

#ifdef SYS_statx
    if (nr == SYS_statx) {
        /* 让 glibc 回落 newfstatat */
        return tkv_rerr(l, req->id, ENOSYS);
    }
#endif

    /* ---- access 家族 ---- */
    if (nr == SYS_faccessat
#ifdef SYS_faccessat2
        || nr == SYS_faccessat2
#endif
#ifdef SYS_access
        || nr == SYS_access
#endif
        ) {
        int dirfd, pidx, mode;
#ifdef SYS_access
        if (nr == SYS_access) { dirfd = AT_FDCWD; pidx = 0; }
        else
#endif
        { dirfd = (int)a[0]; pidx = 1; }
        mode = (int)a[pidx + 1];
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 0);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        if (access(h, mode) < 0) return tkv_rerr(l, req->id, errno);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- readlink ---- */
    if (nr == SYS_readlinkat
#ifdef SYS_readlink
        || nr == SYS_readlink
#endif
        ) {
        int dirfd, pidx;
        if (nr == SYS_readlinkat) { dirfd = (int)a[0]; pidx = 1; }
        else { dirfd = AT_FDCWD; pidx = 0; }
        unsigned long bufaddr = (unsigned long)a[pidx + 1];
        int bufsiz = (int)a[pidx + 2];
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 0);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        char lb[TKV_PATH_MAX];
        ssize_t n = readlink(h, lb, sizeof lb - 1);
        if (n < 0) return tkv_rerr(l, req->id, errno);
        if (n > bufsiz) n = bufsiz;
        if (tkv_write_guest(pid, bufaddr, lb, (size_t)n) < 0) return tkv_rerr(l, req->id, EFAULT);
        return tkv_rval(l, req->id, n);
    }

    /* ---- chdir / fchdir ---- */
    if (nr == SYS_chdir) {
        if (tkv_read_guest(pid, a[0], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        char nv[TKV_PATH_MAX];
        if (tkv_layer_relbase(S->L, g, nv, sizeof nv) == 0) {
            snprintf(S->cwd, sizeof S->cwd, "%s", nv);
            return tkv_rval(l, req->id, 0);
        }
        tkv_canon(S->cwd, g, nv, sizeof nv);
        if (strcmp(nv, "/") != 0) {
            char tmp[TKV_PATH_MAX];
            if (tkv_resolve_read(S->L, nv, tmp, sizeof tmp) < 0) {
                /* 目录也可能只存在于 data */
                char d[TKV_PATH_MAX];
                snprintf(d, sizeof d, "%s%s", S->L->data, nv);
                struct stat st;
                if (stat(d, &st) != 0 || !S_ISDIR(st.st_mode)) return tkv_rerr(l, req->id, ENOENT);
            }
        }
        snprintf(S->cwd, sizeof S->cwd, "%s", nv);
        return tkv_rval(l, req->id, 0);
    }
    if (nr == SYS_fchdir) return tkv_rval(l, req->id, 0);

    /* ---- unlink / unlinkat ---- */
    if (nr == SYS_unlinkat
#ifdef SYS_unlink
        || nr == SYS_unlink
#endif
        ) {
        int dirfd, pidx, flags;
#ifdef SYS_unlink
        if (nr == SYS_unlink) { dirfd = AT_FDCWD; pidx = 0; flags = 0; }
        else
#endif
        { dirfd = (int)a[0]; pidx = 1; flags = (int)a[2]; }
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (tkv_canon(S->cwd, g, v, sizeof v) < 0) return tkv_rerr(l, req->id, EINVAL);
        char dh[TKV_PATH_MAX];
        snprintf(dh, sizeof dh, "%s%s", S->L->data, v);
        struct stat st;
        int rc = 0;
        if (lstat(dh, &st) == 0) {
            rc = (flags & AT_REMOVEDIR) ? rmdir(dh) : unlink(dh);
        } else {
            char rh[TKV_PATH_MAX];
            if (tkv_resolve_read(S->L, v, rh, sizeof rh) < 0) return tkv_rerr(l, req->id, ENOENT);
        }
        if (rc < 0) return tkv_rerr(l, req->id, errno);
        tkv_wh_set(S->L, v, 1);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- mkdirat ---- */
    if (nr == SYS_mkdirat) {
        int dirfd = (int)a[0];
        int mode = (int)a[2];
        if (tkv_read_guest(pid, a[1], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 1);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, EINVAL);
        if (mkdir(h, mode) < 0) return tkv_rerr(l, req->id, errno);
        tkv_wh_set(S->L, v, 0);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- rename / renameat / renameat2 ---- */
    if (nr == SYS_renameat
#ifdef SYS_renameat2
        || nr == SYS_renameat2
#endif
        ) {
        char g2[TKV_PATH_MAX], v2[TKV_PATH_MAX], h2[TKV_PATH_MAX];
        if (tkv_read_guest(pid, a[1], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (tkv_read_guest(pid, a[3], g2, sizeof g2) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r1 = tkv_locate(S, pid, (int)a[0], g, v, sizeof v, h, sizeof h, 1);
        if (r1 != 0) return tkv_rerr(l, req->id, EINVAL);
        int r2 = tkv_locate(S, pid, (int)a[2], g2, v2, sizeof v2, h2, sizeof h2, 1);
        if (r2 != 0) return tkv_rerr(l, req->id, EINVAL);
        char src[TKV_PATH_MAX];
        if (tkv_resolve_read(S->L, v, src, sizeof src) < 0) return tkv_rerr(l, req->id, ENOENT);
        if (rename(h, h2) < 0) return tkv_rerr(l, req->id, errno);
        tkv_wh_set(S->L, v, 1);
        tkv_wh_set(S->L, v2, 0);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- fchmodat ---- */
    if (nr == SYS_fchmodat) {
        if (tkv_read_guest(pid, a[1], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, (int)a[0], g, v, sizeof v, h, sizeof h, 1);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        if (chmod(h, (mode_t)a[2]) < 0) return tkv_rerr(l, req->id, errno);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- execve：host 真实路径直通，虚拟路径交给 LD_PRELOAD interposer ---- */
#ifdef SYS_execveat
    if (nr == SYS_execveat) return tkv_rerr(l, req->id, ENOSYS);
#endif
    if (nr == SYS_execve) {
        if (tkv_read_guest(pid, a[0], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        struct stat st;
        if (g[0] == '/' && stat(g, &st) == 0) return tkv_rcont(l, req->id);
        return tkv_rerr(l, req->id, ENOENT);
    }

    return tkv_rcont(l, req->id);
}

int tkv_nof_run(tkv_layers *L, char *const argv[], char *const envp[],
                const char *display_root)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(sv[0]); close(sv[1]); return -1; }

    if (pid == 0) {
        close(sv[0]);
        int lfd = tkv_install_filter();
        if (lfd < 0) {
            dprintf(2, "tkv: seccomp filter failed: %s\n", strerror(errno));
            _exit(126);
        }
        if (tkv_send_fd(sv[1], lfd) < 0) _exit(125);
        char go = 0;
        if (read(sv[1], &go, 1) != 1) _exit(125);
        close(sv[1]);
        close(lfd);
        execve(argv[0], argv, envp);
        dprintf(2, "tkv: exec %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }

    close(sv[1]);
    int lfd = tkv_recv_fd(sv[0]);
    if (lfd < 0) {
        close(sv[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        return 125;
    }
    write(sv[0], "G", 1);
    close(sv[0]);

    tkv_sup S;
    memset(&S, 0, sizeof S);
    S.L = L;
    S.listener = lfd;
    snprintf(S.cwd, sizeof S.cwd, "/");
    (void)display_root;

    for (;;) {
        struct pollfd pfd;
        pfd.fd = lfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 50);
        if (pr > 0) {
            struct tkv_notif req;
            memset(&req, 0, sizeof req);
            if (ioctl(lfd, TKV_NOTIF_RECV, &req) == 0) {
                tkv_handle(&S, &req);
            }
        }
        int st = 0;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            close(lfd);
            if (WIFEXITED(st)) return WEXITSTATUS(st);
            if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
            return 0;
        }
    }
}
