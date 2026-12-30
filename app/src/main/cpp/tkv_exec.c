/*
 * LD_PRELOAD exec interposer
 *
 * 无 root（L1）时，rootfs 里动态 ELF 的 PT_INTERP 是虚拟路径（/lib/ld-linux-*.so），
 * 内核加载 interp 是内部动作、不经过 syscall 拦截 → 直接 execve 会 ENOENT。
 * 本库把 exec* 调用改写成 `ld.so <program> <args...>` 的等价启动形式。
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TKV_PMAX 1024
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

typedef int (*execve_fn)(const char *, char *const [], char *const []);

static int tkv_resolve(const char *vpath, char *out, size_t n)
{
    const char *root = getenv("TKV_ROOTFS");
    if (!root || !*root) return -1;
    struct stat st;
    const char *data = getenv("TKV_DATA");
    if (data && *data) {
        snprintf(out, n, "%s%s", data, vpath);
        if (lstat(out, &st) == 0) return 0;
    }
    char lp[TKV_PMAX];
    snprintf(lp, sizeof lp, "%s/layers.list", root);
    FILE *f = fopen(lp, "r");
    if (f) {
        char line[128];
        while (fgets(line, sizeof line, f)) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
            if (!l) continue;
            snprintf(out, n, "%s/layers/%s%s", root, line, vpath);
            if (lstat(out, &st) == 0) {
                fclose(f);
                return 0;
            }
        }
        fclose(f);
    }
    snprintf(out, n, "%s/base%s", root, vpath);
    if (lstat(out, &st) == 0) return 0;
    return -1;
}

static int tkv_elf_interp(const char *path, char *interp, size_t n)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    unsigned char hdr[64];
    if (read(fd, hdr, sizeof hdr) != (ssize_t)sizeof hdr) {
        close(fd);
        return 0;
    }
    if (memcmp(hdr, "\x7f" "ELF", 4) != 0) {
        close(fd);
        return 0;
    }
    if (hdr[4] == 1) { /* ELF32 (armeabi-v7a) */
        uint32_t phoff32;
        uint16_t pe32, pn32;
        memcpy(&phoff32, hdr + 28, 4);
        memcpy(&pe32, hdr + 42, 2);
        memcpy(&pn32, hdr + 44, 2);
        if (pe32 < 32 || pn32 > 64) { close(fd); return 0; }
        for (int i = 0; i < pn32; i++) {
            unsigned char ph[32];
            if (pread(fd, ph, 32, (off_t)(phoff32 + (uint32_t)i * pe32)) != 32) break;
            uint32_t p_type;
            memcpy(&p_type, ph, 4);
            if (p_type == 3) {
                uint32_t p_offset, p_filesz;
                memcpy(&p_offset, ph + 4, 4);
                memcpy(&p_filesz, ph + 16, 4);
                if (p_filesz >= n) p_filesz = (uint32_t)(n - 1);
                ssize_t k = pread(fd, interp, p_filesz, (off_t)p_offset);
                if (k > 0) { interp[k] = 0; close(fd); return 1; }
            }
        }
        close(fd);
        return 0;
    }
    if (hdr[4] != 2) {
        close(fd);
        return 0;
    }
    uint64_t phoff;
    uint16_t phentsize, phnum;
    memcpy(&phoff, hdr + 32, 8);
    memcpy(&phentsize, hdr + 54, 2);
    memcpy(&phnum, hdr + 56, 2);
    if (phentsize < 56 || phnum > 64) {
        close(fd);
        return 0;
    }
    for (int i = 0; i < phnum; i++) {
        unsigned char ph[56];
        if (pread(fd, ph, 56, (off_t)(phoff + (uint64_t)i * phentsize)) != 56) break;
        uint32_t p_type;
        memcpy(&p_type, ph, 4);
        if (p_type == 3) { /* PT_INTERP */
            uint64_t p_offset, p_filesz;
            memcpy(&p_offset, ph + 8, 8);
            memcpy(&p_filesz, ph + 32, 8);
            if (p_filesz >= n) p_filesz = n - 1;
            ssize_t k = pread(fd, interp, (size_t)p_filesz, (off_t)p_offset);
            if (k > 0) {
                interp[k] = 0;
                close(fd);
                return 1;
            }
        }
    }
    close(fd);
    return 0;
}

static execve_fn real_execve(void)
{
    static execve_fn real = NULL;
    if (!real) real = (execve_fn)dlsym(RTLD_NEXT, "execve");
    return real;
}

static int tkv_do_exec(const char *path, char *const argv[], char *const envp[])
{
    execve_fn real = real_execve();
    if (!real) return -1;
    if (!path) return real(path, argv, envp);

    char host[TKV_PMAX];
    const char *target = path;
    if (path[0] == '/') {
        struct stat st;
        if (stat(path, &st) != 0 && tkv_resolve(path, host, sizeof host) == 0) {
            target = host;
        }
    }

    char interp[256];
    if (tkv_elf_interp(target, interp, sizeof interp)) {
        char ldhost[TKV_PMAX];
        if (tkv_resolve(interp, ldhost, sizeof ldhost) == 0) {
            int n = 0;
            while (argv && argv[n]) n++;
            char **na = (char **)malloc(sizeof(char *) * (size_t)(n + 3));
            if (na) {
                na[0] = ldhost;
                na[1] = (char *)target;
                for (int i = 1; i <= n; i++) na[i + 1] = argv[i];
                int r = real(ldhost, na, envp);
                int e = errno;
                free(na);
                errno = e;
                return r;
            }
        }
    }
    return real(target, argv, envp);
}

int execve(const char *path, char *const argv[], char *const envp[])
{
    return tkv_do_exec(path, argv, envp);
}

int execv(const char *path, char *const argv[])
{
    extern char **environ;
    return tkv_do_exec(path, argv, environ);
}

int execvp(const char *file, char *const argv[])
{
    extern char **environ;
    if (!file || !file[0]) return tkv_do_exec(file, argv, environ);
    if (strchr(file, '/')) return tkv_do_exec(file, argv, environ);
    const char *pth = getenv("PATH");
    if (pth) {
        const char *p = pth;
        while (*p) {
            const char *e = strchr(p, ':');
            size_t l = e ? (size_t)(e - p) : strlen(p);
            if (l > 0 && l < TKV_PMAX - 2) {
                char cand[TKV_PMAX];
                memcpy(cand, p, l);
                cand[l] = '/';
                snprintf(cand + l + 1, sizeof cand - l - 1, "%s", file);
                if (access(cand, X_OK) == 0) return tkv_do_exec(cand, argv, environ);
            }
            if (!e) break;
            p = e + 1;
        }
    }
    return tkv_do_exec(file, argv, environ);
}

int posix_spawn(void *pid, const char *path, const void *fa, const void *attr,
                char *const argv[], char *const envp[])
{
    static int (*real)(void *, const char *, const void *, const void *,
                       char *const[], char *const[]) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "posix_spawn");
    if (!real) return ENOSYS;

    char host[TKV_PMAX];
    const char *target = path;
    struct stat st;
    if (path && path[0] == '/' && stat(path, &st) != 0 && tkv_resolve(path, host, sizeof host) == 0) {
        target = host;
    }
    char interp[256];
    if (target && tkv_elf_interp(target, interp, sizeof interp)) {
        char ldhost[TKV_PMAX];
        if (tkv_resolve(interp, ldhost, sizeof ldhost) == 0) {
            int n = 0;
            while (argv && argv[n]) n++;
            char **na = (char **)malloc(sizeof(char *) * (size_t)(n + 3));
            if (na) {
                na[0] = ldhost;
                na[1] = (char *)target;
                for (int i = 1; i <= n; i++) na[i + 1] = argv[i];
                int r = real(pid, ldhost, fa, attr, na, envp);
                free(na);
                return r;
            }
        }
    }
    return real(pid, target, fa, attr, argv, envp);
}

typedef int (*execveat_fn)(int, const char *, char *const[], char *const[], int);

static execveat_fn real_execveat(void)
{
    static execveat_fn real = NULL;
    if (!real) real = (execveat_fn)dlsym(RTLD_NEXT, "execveat");
    return real;
}

/* execveat 也必须走同一套改写，否则动态 ELF 的 PT_INTERP 在虚拟根里找不到 */
int execveat(int dirfd, const char *path, char *const argv[], char *const envp[], int flags)
{
    execveat_fn rex = real_execveat();
    if (!rex) {
        errno = ENOSYS;
        return -1;
    }
    if (path && (!(flags & AT_EMPTY_PATH)) && (path[0] == '/' || dirfd == AT_FDCWD)) {
        if (!(flags & AT_EMPTY_PATH) && path[0] == '/') {
            char host[TKV_PMAX];
            const char *target = path;
            struct stat st;
            if (stat(path, &st) != 0 && tkv_resolve(path, host, sizeof host) == 0) target = host;
            char interp[256];
            if (tkv_elf_interp(target, interp, sizeof interp)) {
                char ldhost[TKV_PMAX];
                if (tkv_resolve(interp, ldhost, sizeof ldhost) == 0) {
                    int n = 0;
                    while (argv && argv[n]) n++;
                    char **na = (char **)malloc(sizeof(char *) * (size_t)(n + 3));
                    if (na) {
                        na[0] = ldhost;
                        na[1] = (char *)target;
                        for (int i = 1; i <= n; i++) na[i + 1] = argv[i];
                        int r = rex(AT_FDCWD, ldhost, na, envp, flags & ~AT_EMPTY_PATH);
                        int e = errno;
                        free(na);
                        errno = e;
                        return r;
                    }
                }
            }
            return rex(AT_FDCWD, target, argv, envp, flags & ~AT_EMPTY_PATH);
        }
    }
    return rex(dirfd, path, argv, envp, flags);
}
