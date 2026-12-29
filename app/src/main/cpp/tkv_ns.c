/*
 * TKV L0 backend: mount/user/pid/net namespace + overlayfs + pivot_root
 *   - root 路线：unshare(NEWNS|NEWPID|NEWNET|NEWIPC|NEWUTS)
 *   - 非特权路线：unshare(NEWUSER|NEWNS|NEWPID|NEWNET|...) + uid/gid_map
 * 成功后：新 PID namespace 里 mount 自己的 /proc（guest 看不到宿主进程）
 * 任一挂载失败都做清理（umount/rmdir）后返回 -1，由调用者回退 L1。
 */
#define _GNU_SOURCE
#include "tkv_core.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>

#ifndef MS_PRIVATE
#define MS_PRIVATE 0x40000
#endif
#ifndef MS_REC
#define MS_REC 0x4000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif

static void build_lowerdir(tkv_layers *L, char *out, size_t n)
{
    size_t off = 0;
    out[0] = 0;
    for (int i = 0; i < L->nlayers; i++) {
        int k = snprintf(out + off, off < n ? n - off : 0, "%s%s",
                         i ? ":" : "", L->layers[i]);
        if (k < 0) break;
        off += (size_t)k;
        if (off >= n) break;
    }
}

static int write_file(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}

static int setup_user_ns(void)
{
    char buf[96];
    write_file("/proc/self/setgroups", "deny");
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)getuid());
    if (write_file("/proc/self/uid_map", buf) < 0) return -1;
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)getgid());
    if (write_file("/proc/self/gid_map", buf) < 0) return -1;
    return 0;
}

/* 在 pid namespace 的 init 进程里：挂 overlay → pivot_root → 挂 /proc → exec */
static int ns_mount_and_exec(tkv_layers *L, char *const argv[], char *const envp[])
{
    char merged[TKV_PATH_MAX], work[TKV_PATH_MAX], lower[8192], opts[12288];
    snprintf(merged, sizeof merged, "%s/merged", L->root);
    mkdir(merged, 0755);
    snprintf(work, sizeof work, "%s/.work", L->root);
    mkdir(work, 0755);
    build_lowerdir(L, lower, sizeof lower);
    snprintf(opts, sizeof opts, "lowerdir=%s,upperdir=%s,workdir=%s", lower, L->data, work);

    if (mount("overlay", merged, "overlay", 0, opts) < 0) {
        dprintf(2, "tkv: overlay mount: %s (fallback bind)\n", strerror(errno));
        const char *src = L->nlayers > 0 ? L->layers[L->nlayers - 1] : L->data;
        if (mount(src, merged, NULL, MS_BIND | MS_REC, NULL) < 0) {
            dprintf(2, "tkv: bind mount: %s\n", strerror(errno));
            rmdir(merged);
            return -1;
        }
    }
    if (chdir(merged) < 0) {
        umount2(merged, MNT_DETACH);
        return -1;
    }
    if (mkdir(".old", 0755) < 0 && errno != EEXIST) { /* keep going */ }
    if (syscall(SYS_pivot_root, ".", ".old") == 0) {
        if (chdir("/") < 0) return -1;
        if (umount2("/.old", MNT_DETACH) < 0) {
            dprintf(2, "tkv: umount /.old: %s\n", strerror(errno));
        }
        rmdir("/.old");
    } else {
        if (chroot(merged) < 0 || chdir("/") < 0) {
            dprintf(2, "tkv: pivot_root/chroot: %s\n", strerror(errno));
            umount2(merged, MNT_DETACH);
            return -1;
        }
    }
    /* 新 PID namespace 的 /proc：guest 只能看到自己 namespace 里的进程 */
    mkdir("/proc", 0555);
    if (mount("proc", "/proc", "proc", 0, NULL) < 0) {
        dprintf(2, "tkv: mount /proc: %s\n", strerror(errno));
    }
    mkdir("/sys", 0555);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    execve(argv[0], argv, envp);
    dprintf(2, "tkv: ns exec %s: %s\n", argv[0], strerror(errno));
    return -1;
}

/* 返回：>=0 结果码（正常路径其实不会返回，exec 在那之前）；<0 失败 */
static int ns_setup(tkv_layers *L, char *const argv[], char *const envp[])
{
    int base = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS;
    int have_ns = 0;
    if (unshare(base | CLONE_NEWNET) == 0) have_ns = 1;
    else if (unshare(base) == 0) have_ns = 1;
    else {
        /* 非特权：先建 user namespace 再建其余 namespace */
        if (unshare(CLONE_NEWUSER | base | CLONE_NEWNET) == 0) have_ns = 1;
        else if (unshare(CLONE_NEWUSER | base) == 0) have_ns = 1;
        if (!have_ns) {
            dprintf(2, "tkv: unshare failed: %s\n", strerror(errno));
            return -1;
        }
        if (setup_user_ns() < 0) {
            dprintf(2, "tkv: userns uid_map: %s\n", strerror(errno));
            return -1;
        }
    }
    (void)have_ns;
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

    /* unshare(CLONE_NEWPID) 只影响之后的子进程：fork 出 pidns 的 PID 1 */
    pid_t p2 = fork();
    if (p2 < 0) return -1;
    if (p2 == 0) {
        int rc = ns_mount_and_exec(L, argv, envp);
        _exit(rc < 0 ? 127 : rc);
    }
    int st = 0;
    if (waitpid(p2, &st, 0) < 0) return -1;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 127) return -1;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 1;
}

int tkv_ns_run(tkv_layers *L, char *const argv[], char *const envp[])
{
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        int rc = ns_setup(L, argv, envp);
        int code = rc < 0 ? -1 : rc;
        ssize_t w = write(pfd[1], &code, sizeof code);
        (void)w;
        close(pfd[1]);
        _exit(rc < 0 ? 127 : rc);
    }
    close(pfd[1]);
    int code = -1;
    ssize_t r = read(pfd[0], &code, sizeof code);
    close(pfd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (r != (ssize_t)sizeof code || code < 0) return -1;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 1;
}
