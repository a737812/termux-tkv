/*
 * TKV L0 backend: mount/user namespace + overlayfs + pivot_root（需要 root / CAP_SYS_ADMIN）
 * 在 fork 出来的子进程里调用；失败返回 -1 由调用者回退 L1。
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

#ifndef MS_PRIVATE
#define MS_PRIVATE 0x40000
#endif
#ifndef MS_REC
#define MS_REC 0x4000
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

int tkv_ns_run(tkv_layers *L, char *const argv[], char *const envp[])
{
    if (unshare(CLONE_NEWNS) < 0) {
        dprintf(2, "tkv: unshare(CLONE_NEWNS): %s\n", strerror(errno));
        return -1;
    }
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

    char merged[TKV_PATH_MAX], work[TKV_PATH_MAX], lower[4096], opts[6144];
    snprintf(merged, sizeof merged, "%s/merged", L->root);
    mkdir(merged, 0755);
    snprintf(work, sizeof work, "%s/.work", L->root);
    mkdir(work, 0755);
    build_lowerdir(L, lower, sizeof lower);
    snprintf(opts, sizeof opts, "lowerdir=%s,upperdir=%s,workdir=%s", lower, L->data, work);

    if (mount("overlay", merged, "overlay", 0, opts) < 0) {
        dprintf(2, "tkv: overlay mount: %s\n", strerror(errno));
        /* 退化：只 bind 最底层 */
        const char *src = L->nlayers > 0 ? L->layers[L->nlayers - 1] : L->data;
        if (mount(src, merged, NULL, MS_BIND | MS_REC, NULL) < 0) {
            dprintf(2, "tkv: bind mount: %s\n", strerror(errno));
            return -1;
        }
    }
    if (chdir(merged) < 0) return -1;

    mkdir(".old", 0755);
    if (syscall(SYS_pivot_root, ".", ".old") == 0) {
        if (chdir("/") < 0) return -1;
        umount2("/.old", MNT_DETACH);
        rmdir("/.old");
    } else {
        if (chroot(merged) < 0) {
            dprintf(2, "tkv: chroot: %s\n", strerror(errno));
            return -1;
        }
        if (chdir("/") < 0) return -1;
    }
    execve(argv[0], argv, envp);
    dprintf(2, "tkv: ns exec %s: %s\n", argv[0], strerror(errno));
    return -1;
}
