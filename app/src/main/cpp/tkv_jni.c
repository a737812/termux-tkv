/*
 * io.termux · TKV native layer (M1)
 *
 * - PTY + fork/exec（bionic 没有 forkpty，自研；/dev/ptmx + TIOCSPTLCK + TIOCSCTTY）
 * - TKV 三档后端能力探测（L0 NS / L1 NOF / L2 PT）
 */
#define _GNU_SOURCE
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/utsname.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sched.h>
#include <sys/ptrace.h>
#include <android/log.h>

#define TAG "tkvjni"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

#ifndef TIOCSPTLCK
#define TIOCSPTLCK 0x40045431
#endif
#ifndef TIOCGPTN
#define TIOCGPTN 0x80045430
#endif
#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif

/* 自建 BPF/seccomp ABI 结构，避免依赖 NDK 的 linux/*.h 版本差异 */
struct tkv_sock_filter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};
struct tkv_sock_fprog {
    unsigned short len;
    struct tkv_sock_filter *filter;
};
#define TKV_BPF_RET_K 0x06
#define TKV_SECCOMP_RET_ALLOW 0x7fff0000U
#define TKV_SECCOMP_SET_MODE_FILTER 1
#define TKV_SECCOMP_GET_ACTION_AVAIL 2
#define TKV_SECCOMP_RET_USER_NOTIF 0x7fc00000U

static char **to_cstr_array(JNIEnv *env, jobjectArray arr, int *out_n)
{
    *out_n = 0;
    if (arr == NULL) return NULL;
    jsize n = (*env)->GetArrayLength(env, arr);
    char **res = (char **)calloc((size_t)n + 1, sizeof(char *));
    if (!res) return NULL;
    for (jsize i = 0; i < n; i++) {
        jstring js = (jstring)(*env)->GetObjectArrayElement(env, arr, i);
        const char *u = js ? (*env)->GetStringUTFChars(env, js, NULL) : NULL;
        res[i] = strdup(u ? u : "");
        if (u) (*env)->ReleaseStringUTFChars(env, js, u);
        if (js) (*env)->DeleteLocalRef(env, js);
    }
    res[n] = NULL;
    *out_n = (int)n;
    return res;
}

static void free_cstr_array(char **a, int n)
{
    if (!a) return;
    for (int i = 0; i < n; i++) free(a[i]);
    free(a);
}

static int wait_exit_ok(pid_t p)
{
    int st = 0;
    if (waitpid(p, &st, 0) < 0) return 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/*
 * 返回值 jintArray{masterFd, pid}；失败 {-1, -1}
 */
JNIEXPORT jintArray JNICALL
Java_io_termux_NativeTerm_spawn(JNIEnv *env, jclass cls, jstring jexe,
                                jobjectArray jargv, jobjectArray jenvp,
                                jstring jcwd, jint rows, jint cols)
{
    jintArray out = (*env)->NewIntArray(env, 2);
    jint res[2] = { -1, -1 };
    if (!out) return NULL;

    const char *exe = jexe ? (*env)->GetStringUTFChars(env, jexe, NULL) : NULL;
    const char *cwd = jcwd ? (*env)->GetStringUTFChars(env, jcwd, NULL) : NULL;
    int argc = 0, envc = 0;
    char **argv = to_cstr_array(env, jargv, &argc);
    char **envp = to_cstr_array(env, jenvp, &envc);

    if (!exe || !argv || argc == 0) {
        LOGE("spawn: bad args");
        goto done;
    }

    int master = open("/dev/ptmx", O_RDWR | O_CLOEXEC);
    if (master < 0) {
        LOGE("open /dev/ptmx: %s", strerror(errno));
        goto done;
    }
    int unlock = 0;
    if (ioctl(master, TIOCSPTLCK, &unlock) < 0) {
        LOGE("TIOCSPTLCK: %s", strerror(errno));
        close(master);
        goto done;
    }
    unsigned int ptn = 0;
    if (ioctl(master, TIOCGPTN, &ptn) < 0) {
        LOGE("TIOCGPTN: %s", strerror(errno));
        close(master);
        goto done;
    }
    char spath[64];
    snprintf(spath, sizeof(spath), "/dev/pts/%u", ptn);

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        LOGE("fork: %s", strerror(errno));
        close(master);
        goto done;
    }
    if (pid == 0) {
        /* child：只用 async-signal-safe 调用 */
        setsid();
        int sfd = open(spath, O_RDWR);
        if (sfd < 0) _exit(126);
        ioctl(sfd, TIOCSCTTY, (void *)0);
        dup2(sfd, 0);
        dup2(sfd, 1);
        dup2(sfd, 2);
        if (sfd > 2) close(sfd);
        close(master);
        if (cwd && cwd[0]) chdir(cwd);
        if (envp && envc > 0) {
            execve(exe, argv, envp);
        } else {
            execv(exe, argv);
        }
        _exit(127);
    }

    res[0] = master;
    res[1] = (jint)pid;
    LOGI("spawn: pid=%d masterFd=%d exe=%s", (int)pid, master, exe);

done:
    if (exe) (*env)->ReleaseStringUTFChars(env, jexe, exe);
    if (cwd) (*env)->ReleaseStringUTFChars(env, jcwd, cwd);
    free_cstr_array(argv, argc);
    free_cstr_array(envp, envc);
    (*env)->SetIntArrayRegion(env, out, 0, 2, res);
    return out;
}

JNIEXPORT jint JNICALL
Java_io_termux_NativeTerm_resize(JNIEnv *env, jclass cls, jint fd, jint rows, jint cols)
{
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    return (jint)ioctl((int)fd, TIOCSWINSZ, &ws);
}

/* ---------- TKV 三档能力探测 ---------- */

static int try_unshare(int flag)
{
    pid_t p = fork();
    if (p < 0) return 0;
    if (p == 0) {
        int r = unshare(flag);
        _exit(r == 0 ? 0 : 1);
    }
    return wait_exit_ok(p);
}

static int probe_user_notif(void)
{
#if defined(__NR_seccomp)
    uint32_t action = TKV_SECCOMP_RET_USER_NOTIF;
    long r = syscall(__NR_seccomp, TKV_SECCOMP_GET_ACTION_AVAIL, 0UL, &action);
    return r == 0 ? 1 : 0;
#else
    return 0;
#endif
}

static int probe_seccomp_filter(void)
{
#if defined(__NR_seccomp)
    pid_t p = fork();
    if (p < 0) return 0;
    if (p == 0) {
        struct tkv_sock_filter f;
        f.code = TKV_BPF_RET_K;
        f.jt = 0;
        f.jf = 0;
        f.k = TKV_SECCOMP_RET_ALLOW;
        struct tkv_sock_fprog prog;
        prog.len = 1;
        prog.filter = &f;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(2);
        long r = syscall(__NR_seccomp, TKV_SECCOMP_SET_MODE_FILTER, 0UL, &prog);
        _exit(r == 0 ? 0 : 1);
    }
    return wait_exit_ok(p);
#else
    return 0;
#endif
}

static int probe_ptrace(void)
{
    pid_t p = fork();
    if (p < 0) return 0;
    if (p == 0) {
        if (ptrace(PTRACE_TRACEME, 0, (void *)0, (void *)0) != 0) _exit(2);
        raise(SIGSTOP);
        _exit(0);
    }
    int st = 0;
    if (waitpid(p, &st, 0) < 0) return 0;
    if (WIFSTOPPED(st)) {
        ptrace(PTRACE_CONT, p, (void *)0, (void *)0);
        if (waitpid(p, &st, 0) < 0) return 0;
        return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 1 : 0;
    }
    return 0;
}

JNIEXPORT jstring JNICALL
Java_io_termux_NativeTerm_probe(JNIEnv *env, jclass cls)
{
    struct utsname u;
    memset(&u, 0, sizeof(u));
    uname(&u);

    int nof = probe_user_notif();
    int filter = probe_seccomp_filter();
    int mntns = try_unshare(CLONE_NEWNS);
    int userns = try_unshare(CLONE_NEWUSER);
    int ptrace_ok = probe_ptrace();

    char buf[512];
    snprintf(buf, sizeof(buf),
             "nof=%d;filter=%d;mntns=%d;userns=%d;ptrace=%d;uid=%d;release=%s;machine=%s",
             nof, filter, mntns, userns, ptrace_ok, (int)geteuid(),
             u.release, u.machine);
    return (*env)->NewStringUTF(env, buf);
}
