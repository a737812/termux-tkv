/*
 * TKV core: 分层 Policy 引擎 + L1 seccomp USER_NOTIF 监督（零 ptrace 虚拟根）
 */
#define _GNU_SOURCE
#include "tkv_core.h"
#include "tkv_seccomp.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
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

static int tkv_rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char c[TKV_PATH_MAX];
                snprintf(c, sizeof c, "%s/%s", path, de->d_name);
                tkv_rm_rf(c);
            }
            closedir(d);
        }
        return rmdir(path);
    }
    return unlink(path);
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

void tkv_layers_close(tkv_layers *L)
{
    for (int i = 0; i < L->nlayers; i++) {
        free(L->layers[i]);
        L->layers[i] = NULL;
    }
    L->nlayers = 0;
    for (int i = 0; i < L->nwh; i++) free(L->wh[i]);
    free(L->wh);
    L->wh = NULL;
    L->nwh = 0;
    L->wh_loaded = 0;
}

int tkv_layers_open(tkv_layers *L, const char *rootfs)
{
    memset(L, 0, sizeof *L);
    char rp[TKV_PATH_MAX];
    if (tkv_realpath(rootfs, rp, sizeof rp) == 0) snprintf(L->root, sizeof L->root, "%s", rp);
    else snprintf(L->root, sizeof L->root, "%s", rootfs);

    snprintf(L->data, sizeof L->data, "%s/data", L->root);
    tkv_mkdirs(L->data);

    char layerroot[TKV_PATH_MAX];
    snprintf(layerroot, sizeof layerroot, "%s/layers/", L->root);
    size_t lrl = strlen(layerroot);

    char lp[TKV_PATH_MAX];
    snprintf(lp, sizeof lp, "%s/layers.list", L->root);
    FILE *f = fopen(lp, "r");
    if (f) {
        char line[TKV_PATH_MAX];
        while (fgets(line, sizeof line, f) && L->nlayers < TKV_MAX_LAYERS - 1) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' ')) line[--l] = 0;
            if (l == 0 || line[0] == '#') continue;
            if (strchr(line, '/') || strstr(line, "..")) continue; /* 层名不能带路径 */
            char dir[TKV_PATH_MAX], rp2[TKV_PATH_MAX];
            snprintf(dir, sizeof dir, "%s/%s", layerroot, line);
            struct stat st;
            if (stat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
                const char *use = dir;
                if (tkv_realpath(dir, rp2, sizeof rp2) == 0) use = rp2;
                if (strncmp(use, layerroot, lrl) != 0) continue; /* 必须落在 layers 目录内 */
                L->layers[L->nlayers] = strdup(use);
                if (L->layers[L->nlayers]) L->nlayers++;
            }
        }
        fclose(f);
    }
    char base[TKV_PATH_MAX], brp[TKV_PATH_MAX];
    snprintf(base, sizeof base, "%s/base", L->root);
    struct stat st;
    if (stat(base, &st) == 0 && S_ISDIR(st.st_mode) && L->nlayers < TKV_MAX_LAYERS) {
        const char *use = base;
        if (tkv_realpath(base, brp, sizeof brp) == 0) use = brp;
        L->layers[L->nlayers] = strdup(use);
        if (L->layers[L->nlayers]) L->nlayers++;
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
    int fl;
    if (path[0] == '/') fl = snprintf(full, sizeof full, "%s", path);
    else fl = snprintf(full, sizeof full, "%s/%s", (cwd && cwd[0]) ? cwd : "/", path);
    if (fl < 0 || (size_t)fl >= sizeof full) return -1;

    if (n < 2) return -1;
    size_t p = 0;
    out[p++] = '/';
    const char *s = full;
    while (*s) {
        while (*s == '/') s++;
        if (!*s) break;
        const char *e = s;
        while (*e && *e != '/') e++;
        size_t l = (size_t)(e - s);
        if (l == 1 && s[0] == '.') {
            /* skip */
        } else if (l == 2 && s[0] == '.' && s[1] == '.') {
            if (p > 1) {
                p--;
                while (p > 1 && out[p - 1] != '/') p--;
                if (p > 1) p--;
            }
        } else {
            if (p + l + 2 >= n) return -1;
            if (p > 1) out[p++] = '/';
            memcpy(out + p, s, l);
            p += l;
        }
        s = e;
    }
    out[p] = 0;
    return 0;
}

/* ============================ whiteout ============================ */

/* .wh 文件放在 rootfs/.wh（不在 data 层内，guest 读不到） */

static void tkv_wh_clear_cache(tkv_layers *L)
{
    for (int i = 0; i < L->nwh; i++) free(L->wh[i]);
    free(L->wh);
    L->wh = NULL;
    L->nwh = 0;
    L->wh_loaded = 0;
}

static long long tkv_wh_file_stamp(const char *p)
{
    struct stat st;
    if (stat(p, &st) != 0) return -1;
    return (long long)st.st_mtime * 1000000000LL + (long long)st.st_size;
}

static void tkv_wh_load(tkv_layers *L)
{
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.wh", L->root);
    long long st = tkv_wh_file_stamp(p);
    if (L->wh_loaded && st == L->wh_stamp) return;
    tkv_wh_clear_cache(L);
    L->wh_loaded = 1;
    L->wh_stamp = st;
    if (st < 0) return;
    FILE *f = fopen(p, "r");
    if (!f) return;
    char line[TKV_PATH_MAX];
    int cap = 0;
    while (fgets(line, sizeof line, f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (l == 0) continue;
        if (L->nwh == cap) {
            int nc = cap ? cap * 2 : 32;
            char **nw = (char **)realloc(L->wh, sizeof(char *) * (size_t)nc);
            if (!nw) break;
            L->wh = nw;
            cap = nc;
        }
        L->wh[L->nwh] = strdup(line);
        if (L->wh[L->nwh]) L->nwh++;
    }
    fclose(f);
}

/* 前缀匹配：rmdir /usr/share 后，/usr/share/doc/x 也被隐藏 */
int tkv_wh_has(tkv_layers *L, const char *vpath)
{
    tkv_wh_load(L);
    for (int i = 0; i < L->nwh; i++) {
        const char *e = L->wh[i];
        size_t el = strlen(e);
        if (strncmp(vpath, e, el) == 0 && (vpath[el] == 0 || vpath[el] == '/')) return 1;
    }
    return 0;
}

static int tkv_wh_match(const char *entry, const char *vpath)
{
    size_t el = strlen(vpath);
    return strncmp(entry, vpath, el) == 0 && (entry[el] == 0 || entry[el] == '/');
}

void tkv_wh_set(tkv_layers *L, const char *vpath, int on)
{
    char p[TKV_PATH_MAX], tmp[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.wh", L->root);
    snprintf(tmp, sizeof tmp, "%s/.wh.tmp", L->root);
    FILE *in = fopen(p, "r");
    FILE *out = fopen(tmp, "w");
    if (!out) { if (in) fclose(in); return; }
    int found = 0;
    if (in) {
        char line[TKV_PATH_MAX];
        while (fgets(line, sizeof line, in)) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
            if (l == 0) continue;
            if (strcmp(line, vpath) == 0) {
                found = 1;
                if (on) {
                    /* 重新删除：丢弃子项冗余记录，只保留本条 */
                    continue;
                }
                continue; /* 取消删除：去掉本条 */
            }
            if (tkv_wh_match(line, vpath)) {
                if (!on) continue; /* 取消删除：连同子项记录一起去掉 */
                if (strcmp(line, vpath) != 0 && strncmp(line, vpath, strlen(vpath)) == 0) continue; /* 已有父级掩盖，子项冗余 */
            }
            fprintf(out, "%s\n", line);
        }
        fclose(in);
    }
    if (on && !found) fprintf(out, "%s\n", vpath);
    fclose(out);
    rename(tmp, p);
    tkv_wh_clear_cache(L);
}

/* -------------------- 目录合并（readdir 要能看到只读层的条目） -------------------- */
static void tkv_join_vp(const char *vp, const char *name, char *out, size_t n)
{
    if (strcmp(vp, "/") == 0) snprintf(out, n, "/%s", name);
    else snprintf(out, n, "%s/%s", vp, name);
}

void tkv_merge_dir(tkv_layers *L, const char *vpath)
{
    char dhost[TKV_PATH_MAX];
    struct stat st;
    if (snprintf(dhost, sizeof dhost, "%s%s", L->data, vpath) >= (int)sizeof dhost) return;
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
                /* 只建目录本身（惰性一层）：内容等该子目录被打开时再合并，
                 * 避免每次 openat 到目录就递归整棵子树 */
                mkdir(child, cst.st_mode & 07777 ? (cst.st_mode & 07777) : 0755);
            } else {
                symlink(srcc, child); /* 只读引用；写时 resolve_write 会断开并 copy */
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

/* ---------------- syscall op 表（含 32 位 compat ABI） ---------------- */

enum {
    OP_NONE = 0,
    OP_OPEN, OP_OPENAT, OP_OPENAT2, OP_STAT, OP_LSTAT, OP_NEWFSTATAT, OP_STATX,
    OP_ACCESS, OP_FACCESSAT, OP_FACCESSAT2,
    OP_READLINK, OP_READLINKAT, OP_CHDIR, OP_FCHDIR,
    OP_UNLINK, OP_UNLINKAT, OP_MKDIRAT, OP_RENAMEAT, OP_RENAMEAT2,
    OP_FCHMODAT, OP_EXECVE, OP_EXECVEAT,
    OP_MKDIR, OP_RMDIR, OP_RENAME, OP_SYMLINK, OP_LINK, OP_GETCWD
};

typedef struct { int op; int nr; } tkv_sysdef;

static const tkv_sysdef TK_SYS_NATIVE[] = {
#ifdef SYS_open
    { OP_OPEN, SYS_open },
#endif
    { OP_OPENAT, SYS_openat },
#ifdef SYS_openat2
    { OP_OPENAT2, SYS_openat2 },
#endif
#ifdef SYS_stat
    { OP_STAT, SYS_stat },
    { OP_LSTAT, SYS_lstat },
#endif
    { OP_NEWFSTATAT, TKV_NR_NEWFSTATAT },
#ifdef SYS_statx
    { OP_STATX, SYS_statx },
#endif
#ifdef SYS_access
    { OP_ACCESS, SYS_access },
#endif
#ifdef SYS_faccessat
    { OP_FACCESSAT, SYS_faccessat },
#endif
#ifdef SYS_faccessat2
    { OP_FACCESSAT2, SYS_faccessat2 },
#endif
#ifdef SYS_readlink
    { OP_READLINK, SYS_readlink },
#endif
#ifdef SYS_readlinkat
    { OP_READLINKAT, SYS_readlinkat },
#endif
    { OP_CHDIR, SYS_chdir },
    { OP_FCHDIR, SYS_fchdir },
#ifdef SYS_unlink
    { OP_UNLINK, SYS_unlink },
#endif
    { OP_UNLINKAT, SYS_unlinkat },
    { OP_MKDIRAT, SYS_mkdirat },
    { OP_RENAMEAT, SYS_renameat },
#ifdef SYS_renameat2
    { OP_RENAMEAT2, SYS_renameat2 },
#endif
    { OP_FCHMODAT, SYS_fchmodat },
#ifdef SYS_mkdir
    { OP_MKDIR, SYS_mkdir },
#endif
#ifdef SYS_rmdir
    { OP_RMDIR, SYS_rmdir },
#endif
#ifdef SYS_rename
    { OP_RENAME, SYS_rename },
#endif
#ifdef SYS_symlink
    { OP_SYMLINK, SYS_symlink },
#endif
#ifdef SYS_link
    { OP_LINK, SYS_link },
#endif
    { OP_EXECVE, SYS_execve },
#ifdef SYS_execveat
    { OP_EXECVEAT, SYS_execveat },
#endif
#ifdef SYS_getcwd
    { OP_GETCWD, SYS_getcwd },
#endif
};
#define TK_SYS_NATIVE_N ((int)(sizeof TK_SYS_NATIVE / sizeof TK_SYS_NATIVE[0]))

#if TKV_COMPAT_AUDIT_ARCH != 0
/* 32 位 compat ABI 的 syscall 号（arm32 EABI / i386）：
 * 64 位 app 里 exec 32 位 ELF 时 arch 是 compat，必须照样虚拟化而不是杀进程 */
static const tkv_sysdef TK_SYS_COMPAT[] = {
#if defined(__aarch64__)
    { OP_OPEN, 5 }, { OP_OPENAT, 322 }, { OP_OPENAT2, 437 },
    { OP_STAT, 106 }, { OP_LSTAT, 107 }, { OP_NEWFSTATAT, 327 }, { OP_STATX, 397 },
    { OP_ACCESS, 33 }, { OP_FACCESSAT, 334 }, { OP_FACCESSAT2, 439 },
    { OP_READLINK, 85 }, { OP_READLINKAT, 332 }, { OP_CHDIR, 12 }, { OP_FCHDIR, 133 },
    { OP_UNLINK, 10 }, { OP_UNLINKAT, 328 }, { OP_MKDIRAT, 323 },
    { OP_RENAMEAT, 329 }, { OP_RENAMEAT2, 382 }, { OP_FCHMODAT, 333 },
    { OP_MKDIR, 39 }, { OP_RMDIR, 40 }, { OP_RENAME, 38 }, { OP_SYMLINK, 83 }, { OP_LINK, 9 },
    { OP_EXECVE, 11 }, { OP_EXECVEAT, 387 }, { OP_GETCWD, 183 },
#elif defined(__x86_64__)
    { OP_OPEN, 5 }, { OP_OPENAT, 295 }, { OP_OPENAT2, 437 },
    { OP_STAT, 106 }, { OP_LSTAT, 107 }, { OP_NEWFSTATAT, 262 }, { OP_STATX, 383 },
    { OP_ACCESS, 33 }, { OP_FACCESSAT, 307 }, { OP_FACCESSAT2, 439 },
    { OP_READLINK, 85 }, { OP_READLINKAT, 305 }, { OP_CHDIR, 12 }, { OP_FCHDIR, 133 },
    { OP_UNLINK, 10 }, { OP_UNLINKAT, 301 }, { OP_MKDIRAT, 296 },
    { OP_RENAMEAT, 302 }, { OP_RENAMEAT2, 353 }, { OP_FCHMODAT, 306 },
    { OP_MKDIR, 39 }, { OP_RMDIR, 40 }, { OP_RENAME, 38 }, { OP_SYMLINK, 83 }, { OP_LINK, 9 },
    { OP_EXECVE, 11 }, { OP_EXECVEAT, 358 }, { OP_GETCWD, 183 },
#endif
};
#define TK_SYS_COMPAT_N ((int)(sizeof TK_SYS_COMPAT / sizeof TK_SYS_COMPAT[0]))
#endif

static int tkv_sysop(uint32_t arch, int nr)
{
    if (arch == TKV_AUDIT_ARCH) {
        for (int i = 0; i < TK_SYS_NATIVE_N; i++)
            if (TK_SYS_NATIVE[i].nr == nr) return TK_SYS_NATIVE[i].op;
        return OP_NONE;
    }
#if TKV_COMPAT_AUDIT_ARCH != 0
    if (arch == TKV_COMPAT_AUDIT_ARCH) {
        for (int i = 0; i < TK_SYS_COMPAT_N; i++)
            if (TK_SYS_COMPAT[i].nr == nr) return TK_SYS_COMPAT[i].op;
        return OP_NONE;
    }
#endif
    return OP_NONE;
}

/* 每个 syscall 号一条 JEQ + 末尾 RET ALLOW + RET USER_NOTIF；带容量/跳转距离检查 */
static int tkv_emit_block(struct tkv_sock_filter *f, int n, int cap,
                          const tkv_sysdef *t, int K)
{
    if (K <= 0 || K > 250) return -1;
    if (n + K + 2 > cap) return -1;
    int j0 = n;
    for (int i = 0; i < K; i++) {
        f[n].code = TKV_BPF_JEQ_K;
        f[n].jt = 0;
        f[n].jf = 0;
        f[n].k = (uint32_t)t[i].nr;
        n++;
    }
    f[n].code = TKV_BPF_RET_K; f[n].jt = 0; f[n].jf = 0; f[n].k = TKV_RET_ALLOW; n++;
    int notif = n;
    f[n].code = TKV_BPF_RET_K; f[n].jt = 0; f[n].jf = 0; f[n].k = TKV_RET_USER_NOTIF; n++;
    for (int i = 0; i < K; i++) {
        int jt = notif - (j0 + i + 1);
        if (jt < 0 || jt > 255) return -1;
        f[j0 + i].jt = (uint8_t)jt;
    }
    return n;
}

static int tkv_build_filter(struct tkv_sock_filter *f, int cap)
{
    if (cap < 16) return -1;
    int n = 0;
    f[n].code = TKV_BPF_LD_ABS; f[n].jt = 0; f[n].jf = 0;
    f[n].k = (uint32_t)offsetof(struct tkv_sd, arch); n++;
    int jeq_native = n;
    f[n].code = TKV_BPF_JEQ_K; f[n].jt = 0; f[n].jf = 0; f[n].k = TKV_AUDIT_ARCH; n++;
    int jeq_compat = -1;
#if TKV_COMPAT_AUDIT_ARCH != 0
    jeq_compat = n;
    f[n].code = TKV_BPF_JEQ_K; f[n].jt = 0; f[n].jf = 0; f[n].k = TKV_COMPAT_AUDIT_ARCH; n++;
#endif
    /* 未知 arch：放行（不杀），虚拟化不生效但进程能跑 */
    f[n].code = TKV_BPF_RET_K; f[n].jt = 0; f[n].jf = 0; f[n].k = TKV_RET_ALLOW; n++;

    int native_block = n;
    f[n].code = TKV_BPF_LD_ABS; f[n].jt = 0; f[n].jf = 0;
    f[n].k = (uint32_t)offsetof(struct tkv_sd, nr); n++;
    n = tkv_emit_block(f, n, cap, TK_SYS_NATIVE, TK_SYS_NATIVE_N);
    if (n < 0) return -1;
    {
        int jt = native_block - (jeq_native + 1);
        if (jt < 0 || jt > 255) return -1;
        f[jeq_native].jt = (uint8_t)jt;
    }
#if TKV_COMPAT_AUDIT_ARCH != 0
    int compat_block = n;
    f[n].code = TKV_BPF_LD_ABS; f[n].jt = 0; f[n].jf = 0;
    f[n].k = (uint32_t)offsetof(struct tkv_sd, nr); n++;
    n = tkv_emit_block(f, n, cap, TK_SYS_COMPAT, TK_SYS_COMPAT_N);
    if (n < 0) return -1;
    {
        int jt = compat_block - (jeq_compat + 1);
        if (jt < 0 || jt > 255) return -1;
        f[jeq_compat].jt = (uint8_t)jt;
    }
#endif
    return n;
}

static int tkv_install_filter(void)
{
#if defined(__NR_seccomp)
    struct tkv_sock_filter f[512];
    int n = tkv_build_filter(f, 512);
    if (n <= 0) { errno = E2BIG; return -1; }
    struct tkv_sock_fprog prog = { (unsigned short)n, f };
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
    char shim[TKV_PATH_MAX];      /* 宿主可执行（tkv-cli 自身），供 exec 别名脚本当 #! 解释器 */
    char aliasdir[TKV_PATH_MAX];  /* <root>/.tkvexec：短名别名（symlink / shim 脚本 + 映射） */
    unsigned alias_seq;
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
    if (!addr || n == 0) return -1;
    size_t got = 0;
    while (got + 1 < n) {
        size_t max = n - 1 - got;
        /* 不跨页读：先读到当前页边界（跨页 EFAULT 的常见原因） */
        size_t page_left = 4096 - ((addr + got) & 4095);
        size_t chunk = max < page_left ? max : page_left;
        struct iovec l = { buf + got, chunk };
        struct iovec r = { (void *)(addr + got), chunk };
        ssize_t k = process_vm_readv(pid, &l, 1, &r, 1, 0);
        if (k <= 0) {
            /* 整块失败：退回单字节试探（首/尾字节可能落在不可读页） */
            if (chunk > 1) {
                struct iovec l1 = { buf + got, 1 };
                struct iovec r1 = { (void *)(addr + got), 1 };
                k = process_vm_readv(pid, &l1, 1, &r1, 1, 0);
            }
            if (k <= 0) return -1;
        }
        if (memchr(buf + got, 0, (size_t)k)) return 0;
        got += (size_t)k;
    }
    buf[n - 1] = 0;
    return 0;
}

static int tkv_write_guest(pid_t pid, unsigned long addr, const void *src, size_t n)
{
    const char *p = (const char *)src;
    size_t done = 0;
    while (done < n) {
        size_t page_left = 4096 - ((addr + done) & 4095);
        size_t chunk = (n - done) < page_left ? (n - done) : page_left;
        struct iovec l = { (void *)(p + done), chunk };
        struct iovec r = { (void *)(addr + done), chunk };
        ssize_t k = process_vm_writev(pid, &l, 1, &r, 1, 0);
        if (k <= 0) return -1;
        done += (size_t)k;
    }
    return 0;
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
    /* 可选：TKV_PASSTHROUGH="/lib:/usr/lib" 追加宿主直通前缀（宿主动态库目录等；
     * 仅宿主环境（如测试）需要让 shim 的 libc 可见，Android 上无需设置） */
    static char extra[1024];
    static int loaded = 0;
    if (!loaded) {
        loaded = 1;
        const char *e = getenv("TKV_PASSTHROUGH");
        if (e && *e) snprintf(extra, sizeof extra, "%s", e);
    }
    const char *q = extra;
    while (*q) {
        const char *c = strchr(q, ':');
        size_t l = c ? (size_t)(c - q) : strlen(q);
        if (l > 0 && strncmp(p, q, l) == 0 && (p[l] == '/' || p[l] == 0)) return 1;
        if (!c) break;
        q = c + 1;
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
        if (S->shim[0] && strcmp(gpath, S->shim) == 0) { snprintf(hout, hsz, "%s", gpath); return 2; }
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
            /* pipe:[123] / socket:[..] / anon_inode:.. 之类不是目录，不能拿来做路径拼接 */
            if (link[0] != '/') return -1;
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

/* 32 位 compat 任务的 struct stat 布局（arm/i386 的 stat64，96 字节） */
static void tkv_stat_to_compat(unsigned char out[96], const struct stat *st)
{
    uint64_t v64;
    uint32_t v32;
    memset(out, 0, 96);
#define W64(o, val) do { v64 = (uint64_t)(val); memcpy(out + (o), &v64, 8); } while (0)
#define W32(o, val) do { v32 = (uint32_t)(val); memcpy(out + (o), &v32, 4); } while (0)
    W64(0, st->st_dev);
    W32(12, st->st_ino);
    W32(16, st->st_mode);
    W32(20, st->st_nlink);
    W32(24, st->st_uid);
    W32(28, st->st_gid);
    W64(32, st->st_rdev);
    W64(44, (uint64_t)st->st_size);
    W32(52, st->st_blksize);
    W64(56, (uint64_t)st->st_blocks);
    W32(64, st->st_atim.tv_sec);
    W32(68, st->st_atim.tv_nsec);
    W32(72, st->st_mtim.tv_sec);
    W32(76, st->st_mtim.tv_nsec);
    W32(80, st->st_ctim.tv_sec);
    W32(84, st->st_ctim.tv_nsec);
    W64(88, st->st_ino);
#undef W64
#undef W32
}

/* statx 结构（256 字节，架构无关） */
struct tkv_statx_ts { int64_t tv_sec; uint32_t tv_nsec; int32_t __res; };
struct tkv_statx {
    uint32_t stx_mask, stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink, stx_uid, stx_gid;
    uint16_t stx_mode, __spare0;
    uint64_t stx_ino, stx_size, stx_blocks, stx_attributes_mask;
    struct tkv_statx_ts stx_atime, stx_btime, stx_ctime, stx_mtime;
    uint32_t stx_rdev_major, stx_rdev_minor, stx_dev_major, stx_dev_minor;
    uint64_t __spare2[14];
};

static void tkv_fill_statx(struct tkv_statx *sx, const struct stat *st)
{
    memset(sx, 0, sizeof *sx);
    sx->stx_mask = 0x7ff; /* STATX_BASIC_STATS */
    sx->stx_blksize = (uint32_t)st->st_blksize;
    sx->stx_nlink = (uint32_t)st->st_nlink;
    sx->stx_uid = (uint32_t)st->st_uid;
    sx->stx_gid = (uint32_t)st->st_gid;
    sx->stx_mode = (uint16_t)st->st_mode;
    sx->stx_ino = (uint64_t)st->st_ino;
    sx->stx_size = (uint64_t)st->st_size;
    sx->stx_blocks = (uint64_t)st->st_blocks;
    sx->stx_atime.tv_sec = (int64_t)st->st_atim.tv_sec;
    sx->stx_atime.tv_nsec = (uint32_t)st->st_atim.tv_nsec;
    sx->stx_mtime.tv_sec = (int64_t)st->st_mtim.tv_sec;
    sx->stx_mtime.tv_nsec = (uint32_t)st->st_mtim.tv_nsec;
    sx->stx_ctime.tv_sec = (int64_t)st->st_ctim.tv_sec;
    sx->stx_ctime.tv_nsec = (uint32_t)st->st_ctim.tv_nsec;
    sx->stx_btime.tv_sec = (int64_t)st->st_ctim.tv_sec;
    sx->stx_btime.tv_nsec = (uint32_t)st->st_ctim.tv_nsec;
    sx->stx_rdev_major = (uint32_t)((st->st_rdev >> 8) & 0xfff);
    sx->stx_rdev_minor = (uint32_t)((st->st_rdev & 0xff) | ((st->st_rdev >> 12) & 0xfff00));
    sx->stx_dev_major = (uint32_t)((st->st_dev >> 8) & 0xfff);
    sx->stx_dev_minor = (uint32_t)((st->st_dev & 0xff) | ((st->st_dev >> 12) & 0xfff00));
}

static int tkv_handle_open(tkv_sup *S, struct tkv_notif *req, int dirfd, int pidx,
                           int flags, int mode)
{
    int l = S->listener;
    pid_t pid = (pid_t)req->pid;
    uint64_t *a = req->data.args;
    char g[TKV_PATH_MAX], v[TKV_PATH_MAX], h[TKV_PATH_MAX];
    if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
    int wr = ((flags & O_ACCMODE) != O_RDONLY) || (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0;
    int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, wr);
    if (r == 2) return tkv_rcont(l, req->id);
    if (r < 0) return tkv_rerr(l, req->id, ENOENT);
    {
        struct stat dst;
        if (lstat(h, &dst) == 0 && S_ISDIR(dst.st_mode)) {
            tkv_merge_dir(S->L, v);
            tkv_resolve_read(S->L, v, h, sizeof h);
        } else if (lstat(h, &dst) != 0 && (flags & O_CREAT)) {
            /* 新建文件：清掉同路径的 whiteout，否则新建后读不到 */
            tkv_wh_set(S->L, v, 0);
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

struct tkv_open_how { uint64_t flags, mode, resolve; };

/* ============================ execve 虚拟化 ============================ */
/*
 * 内核的 execve 在 seccomp USER_NOTIF 里不能改参数，只能改写 tracee 里的路径字符串
 * （process_vm_writev，新串必须 <= 原串长度+1）。
 * 因此监督进程给每个虚拟路径在 <root>/.tkvexec 里建短名别名，并把 tracee 的路径
 * 覆写成该短名（相对路径，tracee 的宿主 cwd 固定在这个目录）：
 *  - 静态 ELF（或 PT_INTERP 宿主直通的动态 ELF）：别名 = symlink 指向真实宿主文件，
 *    内核直接 exec，argv/语义原样；
 *  - 动态 ELF（虚拟 PT_INTERP）/ #! 脚本：别名 = `#!<tkv-cli 绝对路径> ~<n>` 小脚本，
 *    内核起 tkv-cli 的 shim 模式，由 shim 读 ~<n>.map 按 ld.so / 解释器规则 exec 宿主文件。
 */

static void tkv_alias_cleanup(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return;
    time_t now = time(NULL);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '~') continue;
        char p[TKV_PATH_MAX];
        snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(p, &st) == 0 && now - st.st_mtime > 5) unlink(p);
    }
    closedir(d);
}

/* 在别名目录里创建短名（<= maxlen 字节）shim 脚本别名：
 * 内容 `#!<shim 绝对路径> <别名绝对路径>`；返回名字长度，失败 -1。
 * 可选参数用绝对路径：shim 进程里 open(map) 走虚拟化系统调用时，绝对路径落在 rootfs 下
 * 属于宿主直通（tkv_is_host_direct），才能正确读到映射文件。 */
static int tkv_alias_create(tkv_sup *S, size_t maxlen, char *name, size_t n)
{
    static const char b62[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (maxlen < 2) return -1;
    if (maxlen > 60) maxlen = 60; /* 短名，足够用 */
    for (int attempt = 0; attempt < 4096; attempt++) {
        unsigned v = ++S->alias_seq;
        char tail[64];
        int tl = 0;
        do {
            tail[tl++] = b62[v % 62];
            v /= 62;
        } while (v && tl < (int)sizeof tail - 1);
        if ((size_t)tl + 1 > maxlen) continue; /* 序号太长，继续找能放下的 */
        char nm[96];
        nm[0] = '~';
        for (int i = 0; i < tl; i++) nm[1 + i] = tail[tl - 1 - i];
        nm[1 + tl] = 0;
        char p[TKV_PATH_MAX];
        snprintf(p, sizeof p, "%s/%s", S->aliasdir, nm);
        int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
        if (fd < 0) {
            if (errno == EEXIST) continue;
            return -1;
        }
        /* Linux shebang 行上限 256 字节（BINPRM_BUF_SIZE）；留出余量 */
        char body[TKV_PATH_MAX + 128];
        int bl = snprintf(body, sizeof body, "#!%s %s\n", S->shim, p);
        if (bl <= 0 || bl >= 250) {
            /* 宿主路径过长：无法写 shebang，返回 ENAMETOOLONG 由调用方转报 */
            close(fd);
            unlink(p);
            errno = ENAMETOOLONG;
            return -1;
        }
        ssize_t w = write(fd, body, (size_t)bl);
        close(fd);
        if (w != bl) { unlink(p); return -1; }
        snprintf(name, n, "%s", nm);
        return 1 + tl;
    }
    return -1;
}

#define TK_EXEC_NONEXEC 0
#define TK_EXEC_STATIC  1
#define TK_EXEC_DYNAMIC 2
#define TK_EXEC_SCRIPT  3

/* 分类宿主可执行文件；dynamic 时 interp 返回 PT_INTERP，script 时返回 #! 解释器与可选参数 */
static int tkv_classify_exec(const char *h, char *interp, size_t in, char *iarg, size_t ia)
{
    int fd = open(h, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return TK_EXEC_NONEXEC;
    unsigned char hdr[64];
    ssize_t n = read(fd, hdr, sizeof hdr);
    if (n < 4) { close(fd); return TK_EXEC_NONEXEC; }
    interp[0] = 0;
    iarg[0] = 0;
    if (hdr[0] == '#' && hdr[1] == '!') {
        /* 读第一行（内核 BINPRM_BUF_SIZE 上限内）*/
        unsigned char line[256];
        ssize_t ln = pread(fd, line, sizeof line, 0);
        close(fd);
        if (ln < 3) return TK_EXEC_NONEXEC;
        ssize_t i = 2;
        while (i < ln && (line[i] == ' ' || line[i] == '\t')) i++;
        ssize_t s = i;
        while (i < ln && line[i] != ' ' && line[i] != '\t' && line[i] != '\n') i++;
        size_t il = (size_t)(i - s);
        if (il == 0 || il >= in) return TK_EXEC_NONEXEC;
        memcpy(interp, line + s, il);
        interp[il] = 0;
        while (i < ln && (line[i] == ' ' || line[i] == '\t')) i++;
        ssize_t a = i;
        while (i < ln && line[i] != '\n' && line[i] != '\r') i++;
        while (i > a && (line[i - 1] == ' ' || line[i - 1] == '\t')) i--;
        size_t al = (size_t)(i - a);
        if (al >= ia) al = ia - 1;
        memcpy(iarg, line + a, al);
        iarg[al] = 0;
        return TK_EXEC_SCRIPT;
    }
    if (memcmp(hdr, "\x7f" "ELF", 4) != 0) { close(fd); return TK_EXEC_NONEXEC; }
    if (hdr[4] == 1) { /* ELF32 */
        if (n < 52) { close(fd); return TK_EXEC_NONEXEC; }
        uint32_t phoff;
        uint16_t pe, pn;
        memcpy(&phoff, hdr + 28, 4);
        memcpy(&pe, hdr + 42, 2);
        memcpy(&pn, hdr + 44, 2);
        if (pe < 32 || pn > 64) { close(fd); return TK_EXEC_NONEXEC; }
        for (int k = 0; k < pn; k++) {
            unsigned char ph[32];
            if (pread(fd, ph, 32, (off_t)(phoff + (uint32_t)k * pe)) != 32) break;
            uint32_t pt;
            memcpy(&pt, ph, 4);
            if (pt == 3) {
                uint32_t po, pf;
                memcpy(&po, ph + 4, 4);
                memcpy(&pf, ph + 16, 4);
                if (pf >= in) pf = (uint32_t)(in - 1);
                ssize_t r = pread(fd, interp, pf, (off_t)po);
                close(fd);
                if (r > 0) { interp[r] = 0; return TK_EXEC_DYNAMIC; }
                return TK_EXEC_STATIC;
            }
        }
        close(fd);
        return TK_EXEC_STATIC;
    }
    if (hdr[4] != 2 || n < 64) { close(fd); return TK_EXEC_NONEXEC; }
    uint64_t phoff;
    uint16_t pe, pn;
    memcpy(&phoff, hdr + 32, 8);
    memcpy(&pe, hdr + 54, 2);
    memcpy(&pn, hdr + 56, 2);
    if (pe < 56 || pn > 64) { close(fd); return TK_EXEC_NONEXEC; }
    for (int k = 0; k < pn; k++) {
        unsigned char ph[56];
        if (pread(fd, ph, 56, (off_t)(phoff + (uint64_t)k * pe)) != 56) break;
        uint32_t pt;
        memcpy(&pt, ph, 4);
        if (pt == 3) {
            uint64_t po, pf;
            memcpy(&po, ph + 8, 8);
            memcpy(&pf, ph + 32, 8);
            if (pf >= in) pf = in - 1;
            ssize_t r = pread(fd, interp, (size_t)pf, (off_t)po);
            close(fd);
            if (r > 0) { interp[r] = 0; return TK_EXEC_DYNAMIC; }
            return TK_EXEC_STATIC;
        }
    }
    close(fd);
    return TK_EXEC_STATIC;
}

/* 在 tracee 内存里把 argv[0] 读出来（compat 32 位进程的指针是 4 字节） */
static int tkv_guest_argv0(pid_t pid, unsigned long argv_ptr, int is_compat, char *out, size_t n)
{
    if (!argv_ptr) return -1;
    unsigned long p0 = 0;
    if (is_compat) {
        uint32_t v = 0;
        if (tkv_read_guest(pid, argv_ptr, (char *)&v, sizeof v + 1) < 0) return -1;
        p0 = v;
    } else if (tkv_read_guest(pid, argv_ptr, (char *)&p0, sizeof p0 + 1) < 0) {
        return -1;
    }
    if (!p0) return -1;
    return tkv_read_guest(pid, p0, out, n);
}

static int tkv_write_exec_map(const char *mapfile, const char *key, const char *val)
{
    FILE *f = fopen(mapfile, "a");
    if (!f) return -1;
    int r = fprintf(f, "%s=%s\n", key, val) < 0 ? -1 : 0;
    fclose(f);
    return r;
}

static int tkv_handle_exec(tkv_sup *S, struct tkv_notif *req, int op)
{
    int l = S->listener;
    pid_t pid = (pid_t)req->pid;
    uint64_t *a = req->data.args;
    int is_compat = (req->data.arch != TKV_AUDIT_ARCH);
    int dirfd = (op == OP_EXECVE) ? AT_FDCWD : (int)a[0];
    int pidx = (op == OP_EXECVE) ? 0 : 1;
    int vpidx = (op == OP_EXECVE) ? 1 : 2;
    int eidx = (op == OP_EXECVE) ? 2 : 3;

    char g[TKV_PATH_MAX], v[TKV_PATH_MAX], h[TKV_PATH_MAX];
    if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);

    if (g[0] == 0) {
        /* execveat(fd, "", argv, envp, AT_EMPTY_PATH)：fd 已是宿主文件，直通 */
        if (op == OP_EXECVEAT && ((int)a[eidx + 1] & AT_EMPTY_PATH)) return tkv_rcont(l, req->id);
        return tkv_rerr(l, req->id, ENOENT);
    }

    int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 0);
    if (r == 2) return tkv_rcont(l, req->id); /* 宿主直通（/system 等、或已经是宿主路径） */
    if (r < 0) {
        /* 兼容：宿主绝对路径直接存在（LD_PRELOAD interposer 等已替我们解析过） */
        struct stat st;
        if (g[0] == '/' && stat(g, &st) == 0) return tkv_rcont(l, req->id);
        return tkv_rerr(l, req->id, ENOENT);
    }

    struct stat hst;
    if (stat(h, &hst) < 0) return tkv_rerr(l, req->id, ENOENT);
    if (!S_ISREG(hst.st_mode)) return tkv_rerr(l, req->id, EACCES);
    if (access(h, X_OK) != 0) return tkv_rerr(l, req->id, EACCES);

    char interp[TKV_PATH_MAX], iarg[256];
    int kind = tkv_classify_exec(h, interp, sizeof interp, iarg, sizeof iarg);
    if (kind == TK_EXEC_NONEXEC) return tkv_rerr(l, req->id, ENOEXEC);

    /* 动态 ELF 的 PT_INTERP 若宿主直通（如 /system/bin/linker64），内核自己就能加载 */
    char ldhost[TKV_PATH_MAX];
    ldhost[0] = 0;
    if (kind == TK_EXEC_DYNAMIC) {
        char lv[TKV_PATH_MAX];
        int lr = tkv_locate(S, pid, AT_FDCWD, interp, lv, sizeof lv, ldhost, sizeof ldhost, 0);
        if (lr == 2) {
            kind = TK_EXEC_STATIC; /* symlink 直通即可 */
        } else if (lr == 0) {
            struct stat lst;
            if (stat(ldhost, &lst) < 0) return tkv_rerr(l, req->id, ENOENT);
        } else {
            return tkv_rerr(l, req->id, ENOENT);
        }
    }

    size_t glen = strlen(g) + 1;
    size_t maxname = glen - 1;
    if (maxname > 60) maxname = 60;
    char name[96];

    tkv_alias_cleanup(S->aliasdir);

    /* 统一走 shim：argv0 必须在覆写路径串之前从 tracee 读走（path 与 argv[0] 常共用缓冲区） */
    char argv0[TKV_PATH_MAX];
    if (tkv_guest_argv0(pid, a[vpidx], is_compat, argv0, sizeof argv0) < 0) snprintf(argv0, sizeof argv0, "%s", g);

    char interph[TKV_PATH_MAX], ildhost[TKV_PATH_MAX], ldpath[TKV_PATH_MAX];
    ildhost[0] = 0;
    ldpath[0] = 0;
    interph[0] = 0;
    const char *mode = "static";
    if (kind == TK_EXEC_SCRIPT) {
        mode = "script";
        char iv[TKV_PATH_MAX];
        int ir = tkv_locate(S, pid, AT_FDCWD, interp, iv, sizeof iv, interph, sizeof interph, 0);
        if (ir < 0) return tkv_rerr(l, req->id, ENOENT);
        struct stat ist;
        if (stat(interph, &ist) < 0 || !S_ISREG(ist.st_mode)) return tkv_rerr(l, req->id, ENOENT);
        /* 解释器本身可能是动态 ELF：把它的 PT_INTERP 也解析成宿主路径 */
        char iinterp[TKV_PATH_MAX], diarg[256];
        int ik = tkv_classify_exec(interph, iinterp, sizeof iinterp, diarg, sizeof diarg);
        if (ik == TK_EXEC_SCRIPT) return tkv_rerr(l, req->id, ELOOP);
        if (ik == TK_EXEC_DYNAMIC) {
            char dv[TKV_PATH_MAX];
            int dr = tkv_locate(S, pid, AT_FDCWD, iinterp, dv, sizeof dv, ildhost, sizeof ildhost, 0);
            if (dr < 0) return tkv_rerr(l, req->id, ENOENT);
        }
    } else if (kind == TK_EXEC_DYNAMIC) {
        mode = "elf";
        snprintf(ldpath, sizeof ldpath, "%s", ldhost);
    }

    int nl = tkv_alias_create(S, maxname, name, sizeof name);
    if (nl < 0) return tkv_rerr(l, req->id, errno == ENAMETOOLONG ? ENAMETOOLONG : EAGAIN);

    char mapfile[TKV_PATH_MAX];
    snprintf(mapfile, sizeof mapfile, "%s/%s.map", S->aliasdir, name);
    unlink(mapfile);

    int mrc = 0;
    mrc |= tkv_write_exec_map(mapfile, "mode", mode);
    mrc |= tkv_write_exec_map(mapfile, "argv0", argv0);
    if (kind == TK_EXEC_SCRIPT) {
        mrc |= tkv_write_exec_map(mapfile, "interp", interph);
        mrc |= tkv_write_exec_map(mapfile, "iarg", iarg);
        mrc |= tkv_write_exec_map(mapfile, "script", v); /* 规范化后的虚拟路径，给解释器当脚本参数 */
        if (ildhost[0]) mrc |= tkv_write_exec_map(mapfile, "ild", ildhost);
    } else if (kind == TK_EXEC_DYNAMIC) {
        mrc |= tkv_write_exec_map(mapfile, "ld", ldpath);
        mrc |= tkv_write_exec_map(mapfile, "prog", h);
    } else {
        mrc |= tkv_write_exec_map(mapfile, "prog", h);
    }
    if (mrc != 0) { unlink(mapfile); return tkv_rerr(l, req->id, EIO); }

    uint64_t id = req->id;
    if (ioctl(l, TKV_NOTIF_ID_VALID, &id) < 0) return -1;
    if (tkv_write_guest(pid, a[pidx], name, (size_t)nl + 1) < 0) return tkv_rerr(l, req->id, EFAULT);
    return tkv_rcont(l, req->id);
}

static int tkv_handle(tkv_sup *S, struct tkv_notif *req)
{
    int l = S->listener;
    pid_t pid = (pid_t)req->pid;
    int op = tkv_sysop(req->data.arch, req->data.nr);
    int is_compat = (req->data.arch != TKV_AUDIT_ARCH);
    uint64_t *a = req->data.args;
    char g[TKV_PATH_MAX], v[TKV_PATH_MAX], h[TKV_PATH_MAX];

    if (op == OP_NONE) return tkv_rcont(l, req->id);

    /* ---- open / openat / openat2 ---- */
    if (op == OP_OPEN || op == OP_OPENAT) {
        int dirfd = (op == OP_OPENAT) ? (int)a[0] : AT_FDCWD;
        int pidx = (op == OP_OPENAT) ? 1 : 0;
        return tkv_handle_open(S, req, dirfd, pidx, (int)a[pidx + 1], (int)a[pidx + 2]);
    }
    if (op == OP_OPENAT2) {
        /* 真正实现 openat2：读 open_how{flags,mode,resolve}，不再冒充 ENOSYS */
        struct tkv_open_how how;
        if (a[3] < sizeof how) return tkv_rerr(l, req->id, EINVAL);
        if (tkv_read_guest(pid, a[2], (char *)&how, sizeof how) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (how.resolve & ~0x3fULL) return tkv_rerr(l, req->id, EINVAL);
        return tkv_handle_open(S, req, (int)a[0], 1, (int)how.flags, (int)how.mode);
    }

    /* ---- stat 家族 ---- */
    if (op == OP_NEWFSTATAT || op == OP_STAT || op == OP_LSTAT) {
        int dirfd, pidx, bufidx, flags = 0;
        if (op == OP_NEWFSTATAT) {
            dirfd = (int)a[0];
            pidx = 1;
            bufidx = 2;
            flags = (int)a[3];
        } else {
            dirfd = AT_FDCWD;
            pidx = 0;
            bufidx = 1;
            if (op == OP_LSTAT) flags = AT_SYMLINK_NOFOLLOW;
        }
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (g[0] == 0) {
            if (flags & AT_EMPTY_PATH) {
                char lp[64], link[TKV_PATH_MAX];
                snprintf(lp, sizeof lp, "/proc/%d/fd/%d", (int)pid, dirfd);
                ssize_t ll = readlink(lp, link, sizeof link - 1);
                if (ll <= 0) return tkv_rerr(l, req->id, EBADF);
                link[ll] = 0;
                if (link[0] != '/') return tkv_rerr(l, req->id, EBADF);
                struct stat st2;
                if (stat(link, &st2) < 0) return tkv_rerr(l, req->id, errno);
                if (is_compat) {
                    unsigned char tmp[96];
                    tkv_stat_to_compat(tmp, &st2);
                    if (tkv_write_guest(pid, a[bufidx], tmp, sizeof tmp) < 0) return tkv_rerr(l, req->id, EFAULT);
                } else {
                    if (tkv_write_guest(pid, a[bufidx], &st2, sizeof st2) < 0) return tkv_rerr(l, req->id, EFAULT);
                }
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
        if (is_compat) {
            unsigned char tmp[96];
            tkv_stat_to_compat(tmp, &st);
            if (tkv_write_guest(pid, a[bufidx], tmp, sizeof tmp) < 0) return tkv_rerr(l, req->id, EFAULT);
        } else {
            if (tkv_write_guest(pid, a[bufidx], &st, sizeof st) < 0) return tkv_rerr(l, req->id, EFAULT);
        }
        return tkv_rval(l, req->id, 0);
    }

    if (op == OP_STATX) {
        if (tkv_read_guest(pid, a[1], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int nflags = (int)a[2];
        if (g[0] == 0) return tkv_rerr(l, req->id, ENOENT);
        int r = tkv_locate(S, pid, (int)a[0], g, v, sizeof v, h, sizeof h, 0);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        struct stat st;
        int rc = (nflags & AT_SYMLINK_NOFOLLOW) ? lstat(h, &st) : stat(h, &st);
        if (rc < 0) return tkv_rerr(l, req->id, errno);
        struct tkv_statx sx;
        tkv_fill_statx(&sx, &st);
        if (tkv_write_guest(pid, a[4], &sx, sizeof sx) < 0) return tkv_rerr(l, req->id, EFAULT);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- access 家族 ---- */
    if (op == OP_FACCESSAT || op == OP_FACCESSAT2 || op == OP_ACCESS) {
        int dirfd, pidx;
        if (op == OP_ACCESS) { dirfd = AT_FDCWD; pidx = 0; }
        else { dirfd = (int)a[0]; pidx = 1; }
        int mode = (int)a[pidx + 1];
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 0);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        if (access(h, mode) < 0) return tkv_rerr(l, req->id, errno);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- readlink ---- */
    if (op == OP_READLINKAT || op == OP_READLINK) {
        int dirfd, pidx;
        if (op == OP_READLINKAT) { dirfd = (int)a[0]; pidx = 1; }
        else { dirfd = AT_FDCWD; pidx = 0; }
        unsigned long bufaddr = (unsigned long)a[pidx + 1];
        int bufsiz = (int)a[pidx + 2];
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        /* /proc/self/cwd（及 /proc/<pid>/cwd）要返回虚拟 cwd，而不是宿主路径 */
        {
            char canonp[TKV_PATH_MAX];
            if (g[0] == '/' && tkv_canon("/", g, canonp, sizeof canonp) == 0) {
                char pidp[64];
                snprintf(pidp, sizeof pidp, "/proc/%d/cwd", (int)pid);
                if (strcmp(canonp, "/proc/self/cwd") == 0 || strcmp(canonp, "/proc/thread-self/cwd") == 0 ||
                    strcmp(canonp, pidp) == 0) {
                    size_t nl = strlen(S->cwd);
                    if (bufsiz > 0 && (size_t)bufsiz < nl) nl = (size_t)bufsiz;
                    if (tkv_write_guest(pid, bufaddr, S->cwd, nl) < 0) return tkv_rerr(l, req->id, EFAULT);
                    return tkv_rval(l, req->id, (int64_t)nl);
                }
            }
        }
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
    if (op == OP_CHDIR) {
        if (tkv_read_guest(pid, a[0], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        char nv[TKV_PATH_MAX];
        if (tkv_layer_relbase(S->L, g, nv, sizeof nv) == 0) {
            snprintf(S->cwd, sizeof S->cwd, "%s", nv);
            return tkv_rval(l, req->id, 0);
        }
        if (tkv_canon(S->cwd, g, nv, sizeof nv) < 0) return tkv_rerr(l, req->id, ENAMETOOLONG);
        if (strcmp(nv, "/") != 0) {
            char tmp[TKV_PATH_MAX];
            if (tkv_resolve_read(S->L, nv, tmp, sizeof tmp) < 0) {
                char d[TKV_PATH_MAX];
                snprintf(d, sizeof d, "%s%s", S->L->data, nv);
                struct stat st;
                if (stat(d, &st) != 0 || !S_ISDIR(st.st_mode)) return tkv_rerr(l, req->id, ENOENT);
            }
        }
        snprintf(S->cwd, sizeof S->cwd, "%s", nv);
        return tkv_rval(l, req->id, 0);
    }
    if (op == OP_FCHDIR) {
        char lp[64], link[TKV_PATH_MAX];
        snprintf(lp, sizeof lp, "/proc/%d/fd/%d", (int)pid, (int)a[0]);
        ssize_t ll = readlink(lp, link, sizeof link - 1);
        if (ll <= 0) return tkv_rerr(l, req->id, EBADF);
        link[ll] = 0;
        char nv[TKV_PATH_MAX];
        if (link[0] == '/' && tkv_layer_relbase(S->L, link, nv, sizeof nv) == 0) {
            snprintf(S->cwd, sizeof S->cwd, "%s", nv);
        }
        return tkv_rval(l, req->id, 0);
    }

    /* ---- unlink / unlinkat / rmdir ---- */
    if (op == OP_UNLINKAT || op == OP_UNLINK || op == OP_RMDIR) {
        int dirfd, pidx, flags;
        if (op == OP_UNLINK) { dirfd = AT_FDCWD; pidx = 0; flags = 0; }
        else if (op == OP_RMDIR) { dirfd = AT_FDCWD; pidx = 0; flags = AT_REMOVEDIR; }
        else { dirfd = (int)a[0]; pidx = 1; flags = (int)a[2]; }
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int lr = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 1);
        if (lr == 2) return tkv_rcont(l, req->id);
        if (lr < 0) return tkv_rerr(l, req->id, ENOENT);
        char dh[TKV_PATH_MAX], src[TKV_PATH_MAX];
        snprintf(dh, sizeof dh, "%s%s", S->L->data, v);
        struct stat st;
        int exists_data = (lstat(dh, &st) == 0);
        int exists_layer = (tkv_resolve_read(S->L, v, src, sizeof src) == 0);
        if (!exists_data && !exists_layer) return tkv_rerr(l, req->id, ENOENT);
        struct stat tgt;
        if (exists_data) { stat(dh, &tgt); } else { stat(src, &tgt); }
        if (flags & AT_REMOVEDIR) {
            if (!S_ISDIR(tgt.st_mode)) return tkv_rerr(l, req->id, ENOTDIR);
            if (exists_data) tkv_rm_rf(dh); /* 连同合并出来的子项一起移除 */
        } else {
            if (S_ISDIR(tgt.st_mode)) return tkv_rerr(l, req->id, EISDIR);
            if (exists_data && unlink(dh) < 0) return tkv_rerr(l, req->id, errno);
        }
        tkv_wh_set(S->L, v, 1);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- mkdir / mkdirat ---- */
    if (op == OP_MKDIRAT || op == OP_MKDIR) {
        int dirfd = (op == OP_MKDIR) ? AT_FDCWD : (int)a[0];
        int pidx = (op == OP_MKDIR) ? 0 : 1;
        int mode = (int)a[pidx + 1];
        if (tkv_read_guest(pid, a[pidx], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, dirfd, g, v, sizeof v, h, sizeof h, 1);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, EINVAL);
        if (mkdir(h, mode) < 0) return tkv_rerr(l, req->id, errno);
        tkv_wh_set(S->L, v, 0);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- rename / renameat / renameat2 ---- */
    if (op == OP_RENAMEAT || op == OP_RENAMEAT2 || op == OP_RENAME) {
        char g2[TKV_PATH_MAX], v2[TKV_PATH_MAX], h2[TKV_PATH_MAX];
        int d1 = (op == OP_RENAME) ? AT_FDCWD : (int)a[0];
        int i1 = (op == OP_RENAME) ? 0 : 1;
        int d2 = (op == OP_RENAME) ? AT_FDCWD : (int)a[2];
        int i2 = (op == OP_RENAME) ? 1 : 3;
        if (tkv_read_guest(pid, a[i1], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (tkv_read_guest(pid, a[i2], g2, sizeof g2) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r1 = tkv_locate(S, pid, d1, g, v, sizeof v, h, sizeof h, 1);
        if (r1 != 0) return tkv_rerr(l, req->id, EINVAL);
        int r2 = tkv_locate(S, pid, d2, g2, v2, sizeof v2, h2, sizeof h2, 1);
        if (r2 != 0) return tkv_rerr(l, req->id, EINVAL);
        if (rename(h, h2) < 0) return tkv_rerr(l, req->id, errno);
        tkv_wh_set(S->L, v, 1);
        tkv_wh_set(S->L, v2, 0);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- fchmodat ---- */
    if (op == OP_FCHMODAT) {
        if (tkv_read_guest(pid, a[1], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, (int)a[0], g, v, sizeof v, h, sizeof h, 1);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, ENOENT);
        if (chmod(h, (mode_t)a[2]) < 0) return tkv_rerr(l, req->id, errno);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- symlink / link ---- */
    if (op == OP_SYMLINK) {
        char tgt[TKV_PATH_MAX];
        if (tkv_read_guest(pid, a[0], tgt, sizeof tgt) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (tkv_read_guest(pid, a[1], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r = tkv_locate(S, pid, AT_FDCWD, g, v, sizeof v, h, sizeof h, 1);
        if (r == 2) return tkv_rcont(l, req->id);
        if (r < 0) return tkv_rerr(l, req->id, EINVAL);
        if (symlink(tgt, h) < 0) return tkv_rerr(l, req->id, errno);
        tkv_wh_set(S->L, v, 0);
        return tkv_rval(l, req->id, 0);
    }
    if (op == OP_LINK) {
        char g2[TKV_PATH_MAX], v2[TKV_PATH_MAX], h2[TKV_PATH_MAX];
        if (tkv_read_guest(pid, a[0], g, sizeof g) < 0) return tkv_rerr(l, req->id, EFAULT);
        if (tkv_read_guest(pid, a[1], g2, sizeof g2) < 0) return tkv_rerr(l, req->id, EFAULT);
        int r1 = tkv_locate(S, pid, AT_FDCWD, g, v, sizeof v, h, sizeof h, 0);
        if (r1 != 0) return tkv_rerr(l, req->id, ENOENT);
        int r2 = tkv_locate(S, pid, AT_FDCWD, g2, v2, sizeof v2, h2, sizeof h2, 1);
        if (r2 != 0) return tkv_rerr(l, req->id, EINVAL);
        if (link(h, h2) < 0) return tkv_rerr(l, req->id, errno);
        tkv_wh_set(S->L, v2, 0);
        return tkv_rval(l, req->id, 0);
    }

    /* ---- getcwd：返回虚拟路径而非宿主路径 ---- */
    if (op == OP_GETCWD) {
        size_t nl = strlen(S->cwd) + 1;
        if (a[1] < nl) return tkv_rerr(l, req->id, ERANGE);
        if (tkv_write_guest(pid, a[0], S->cwd, nl) < 0) return tkv_rerr(l, req->id, EFAULT);
        return tkv_rval(l, req->id, (int64_t)nl);
    }

    /* ---- execve / execveat：宿主路径直通，虚拟路径在 seccomp 侧改写（静态 ELF / 动态 ELF / #! 脚本全覆盖） ---- */
    if (op == OP_EXECVE || op == OP_EXECVEAT) return tkv_handle_exec(S, req, op);

    return tkv_rcont(l, req->id);
}

int tkv_nof_run(tkv_layers *L, char *const argv[], char *const envp[],
                const char *display_root)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return -1;

    /* execve 别名目录 + shim（tkv-cli 自身）绝对路径 */
    char aliasdir[TKV_PATH_MAX], shim[TKV_PATH_MAX];
    snprintf(aliasdir, sizeof aliasdir, "%s/.tkvexec", L->root);
    tkv_mkdirs(aliasdir);
    shim[0] = 0;
    ssize_t sl = readlink("/proc/self/exe", shim, sizeof shim - 1);
    if (sl > 0) shim[sl] = 0;
    else shim[0] = 0;

    pid_t pid = fork();
    if (pid < 0) { close(sv[0]); close(sv[1]); return -1; }

    if (pid == 0) {
        close(sv[0]);
        /* 宿主 cwd 固定到别名目录：路径覆写成相对短名后 execve 才能解析到别名（须在装 filter 前 chdir） */
        if (chdir(aliasdir) != 0) { /* 继续：此时 execve 别名会解析失败 */ }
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
    snprintf(S.aliasdir, sizeof S.aliasdir, "%s", aliasdir);
    snprintf(S.shim, sizeof S.shim, "%s", shim);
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
