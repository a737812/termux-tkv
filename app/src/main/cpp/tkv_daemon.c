/*
 * tkv_daemon.c — tkvd 会话守护进程 + 本地客户端（协议见 tkv_daemon.h）
 *
 * 独立于 App Activity/进程生命周期运行（App 前台服务用 ProcessBuilder 拉起）。
 * 会话由 PTY 托管，子进程退出用 pidfd_open + poll 监视（无 pidfd 的内核回退
 * 到周期性 waitpid(WNOHANG)）；输出写入 256KB 环形缓冲，客户端可随时 ATTACH
 * 回放快照并继续接收实时输出。
 */
#define _GNU_SOURCE
#include "tkv_daemon.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef TIOCGPTN
#define TIOCGPTN 0x80045430
#endif
#ifndef TIOCSPTLCK
#define TIOCSPTLCK 0x40045431
#endif

#define MAX_SESSIONS 32
#define MAX_CLIENTS 32
#define MAX_SERVICES 16

typedef struct {
    int used;
    uint32_t sid;
    pid_t pid;
    int master;
    int pidfd;
    int alive;
    int exit_code;
    uint32_t rows, cols;
    unsigned char ring[TKVDP_RING];
    uint32_t rstart, rlen;
    char name[128];
} session_t;

typedef struct {
    int fd;
    unsigned char *in;
    size_t inlen, incap;
    uint64_t attached; /* 按 session 槽位 bitmask */
} client_t;

typedef struct {
    int used;
    char name[64];
    int lfd;
    char *argv[32];
} service_t;

typedef struct {
    int lfd;
    int sock_isset;
    session_t sess[MAX_SESSIONS];
    client_t cli[MAX_CLIENTS];
    service_t svc[MAX_SERVICES];
    uint32_t next_sid;
} daemon_t;

/* ------------------------------ 小工具 ------------------------------ */

static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static int write_all(int fd, const void *buf, size_t n)
{
    const unsigned char *p = (const unsigned char *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int send_frame(int fd, uint8_t type, const void *payload, uint32_t len)
{
    unsigned char hdr[TKVDP_FRAME_HDR];
    hdr[0] = type;
    wr32(hdr + 1, len);
    if (write_all(fd, hdr, sizeof hdr) < 0) return -1;
    if (len > 0 && write_all(fd, payload, len) < 0) return -1;
    return 0;
}

/* 阻塞读一帧（客户端用，payload 由 malloc 分配，调用方 free） */
static int recv_frame(int fd, uint8_t *type, unsigned char **payload, uint32_t *len)
{
    unsigned char hdr[TKVDP_FRAME_HDR];
    size_t got = 0;
    while (got < sizeof hdr) {
        ssize_t r = read(fd, hdr + got, sizeof hdr - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    *type = hdr[0];
    *len = rd32(hdr + 1);
    if (*len > 16u * 1024u * 1024u) return -1;
    unsigned char *p = NULL;
    if (*len > 0) {
        p = (unsigned char *)malloc(*len);
        if (!p) return -1;
        size_t g = 0;
        while (g < *len) {
            ssize_t r = read(fd, p + g, *len - g);
            if (r < 0) {
                if (errno == EINTR) continue;
                free(p);
                return -1;
            }
            if (r == 0) { free(p); return -1; }
            g += (size_t)r;
        }
    }
    *payload = p;
    return 0;
}

static void sock_addr_init(struct sockaddr_un *a, socklen_t *alen, const char *path)
{
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    snprintf(a->sun_path, sizeof a->sun_path, "%s", path);
    *alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1);
}

static int mkdirs(const char *path)
{
    char tmp[512];
    size_t l = strlen(path);
    if (l == 0 || l >= sizeof tmp) return -1;
    memcpy(tmp, path, l + 1);
    for (size_t i = 1; i < l; i++) {
        if (tmp[i] == '/') {
            tmp[i] = 0;
            if (mkdir(tmp, 0700) < 0 && errno != EEXIST) { /* ignore */ }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0700) < 0 && errno != EEXIST) return -1;
    return 0;
}

static int pidfd_open_compat(pid_t pid)
{
#ifdef __NR_pidfd_open
    int fd = (int)syscall(__NR_pidfd_open, pid, 0);
    if (fd >= 0) {
        int fl = fcntl(fd, F_GETFD);
        if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
    return fd;
#else
    (void)pid;
    return -1;
#endif
}

/* ------------------------------ 会话管理 ------------------------------ */

static session_t *session_by_sid(daemon_t *D, uint32_t sid, int *slot_out)
{
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (D->sess[i].used && D->sess[i].sid == sid) {
            if (slot_out) *slot_out = i;
            return &D->sess[i];
        }
    }
    return NULL;
}

static void session_ring_push(session_t *s, const unsigned char *b, size_t n)
{
    if (n > 65536) n = 65536; /* 单次读入最多 64KB，见 daemon_serve */
    if (n >= TKVDP_RING) {
        size_t skip = n - TKVDP_RING;
        s->rstart = 0;
        s->rlen = TKVDP_RING;
        for (size_t i = 0; i < TKVDP_RING; i++) s->ring[i] = b[skip + i];
        return;
    }
    for (size_t i = 0; i < n; i++) {
        s->ring[(s->rstart + s->rlen) % TKVDP_RING] = b[i];
        if (s->rlen < TKVDP_RING) s->rlen++;
        else s->rstart = (s->rstart + 1) % TKVDP_RING;
    }
}

static void broadcast_output(daemon_t *D, session_t *s, int slot, const unsigned char *b, size_t n)
{
    unsigned char hdr[8];
    wr32(hdr, s->sid);
    wr32(hdr + 4, (uint32_t)n);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        client_t *c = &D->cli[i];
        if (c->fd < 0 || !((c->attached >> slot) & 1)) continue;
        /* 输出帧 = [type][len][sid][payload] */
        unsigned char fh[TKVDP_FRAME_HDR];
        fh[0] = TKVDP_D_OUTPUT;
        wr32(fh + 1, (uint32_t)(8 + n));
        if (write_all(c->fd, fh, sizeof fh) < 0 || write_all(c->fd, hdr, sizeof hdr) < 0 ||
            (n > 0 && write_all(c->fd, b, n) < 0)) {
            /* 客户端断线：关闭并标记 */
            close(c->fd);
            c->fd = -1;
        }
    }
}

static void broadcast_exit(daemon_t *D, session_t *s, int slot, int code)
{
    unsigned char pl[8];
    wr32(pl, s->sid);
    wr32(pl + 4, (uint32_t)code);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        client_t *c = &D->cli[i];
        if (c->fd < 0) continue;
        if (((c->attached >> slot) & 1) && send_frame(c->fd, TKVDP_D_EXIT, pl, sizeof pl) < 0) {
            close(c->fd);
            c->fd = -1;
            continue;
        }
        c->attached &= ~(1ULL << slot);
    }
}

static int exec_with_path(const char *file, char *const argv[], char *const envp[])
{
    if (strchr(file, '/')) {
        execve(file, argv, envp);
        return -1;
    }
    const char *path = NULL;
    for (int i = 0; envp && envp[i]; i++) {
        if (strncmp(envp[i], "PATH=", 5) == 0) { path = envp[i] + 5; break; }
    }
    if (!path || !*path) path = "/system/bin:/system/xbin:/usr/bin:/bin";
    const char *p = path;
    while (*p) {
        const char *c = strchr(p, ':');
        size_t l = c ? (size_t)(c - p) : strlen(p);
        if (l > 0 && l < 400) {
            char buf[512];
            snprintf(buf, sizeof buf, "%.*s/%s", (int)l, p, file);
            execve(buf, argv, envp);
        }
        if (!c) break;
        p = c + 1;
    }
    return -1;
}

static int spawn_session(daemon_t *D, session_t *s, char **argv, char **envp,
                         const char *cwd, int rows, int cols)
{
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0) return -1;
    int unlock = 0;
    if (ioctl(master, TIOCSPTLCK, &unlock) < 0) { close(master); return -1; }
    int ptn = -1;
    if (ioctl(master, TIOCGPTN, &ptn) < 0) { close(master); return -1; }
    char pts[64];
    snprintf(pts, sizeof pts, "/dev/pts/%d", ptn);
    struct winsize ws;
    memset(&ws, 0, sizeof ws);
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ioctl(master, TIOCSWINSZ, &ws);

    int slave = open(pts, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (slave < 0) { close(master); return -1; }

    pid_t pid = fork();
    if (pid < 0) { close(slave); close(master); return -1; }
    if (pid == 0) {
        /* 子进程：会话首进程 + 控制终端 */
        setsid();
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0);
        dup2(slave, 1);
        dup2(slave, 2);
        if (slave > 2) close(slave);
        close(master);
        if (cwd && *cwd && chdir(cwd) != 0) { /* 保持父目录 */ }
        exec_with_path(argv[0], argv, envp);
        dprintf(2, "tkvd: exec %s: %s\r\n", argv[0], strerror(errno));
        _exit(127);
    }
    close(slave);
    int fl = fcntl(master, F_GETFL);
    if (fl >= 0) fcntl(master, F_SETFL, fl | O_NONBLOCK);

    memset(s, 0, sizeof *s);
    s->used = 1;
    s->sid = ++D->next_sid;
    s->pid = pid;
    s->master = master;
    s->pidfd = pidfd_open_compat(pid);
    s->alive = 1;
    s->rows = (uint32_t)ws.ws_row;
    s->cols = (uint32_t)ws.ws_col;
    snprintf(s->name, sizeof s->name, "%s", argv[0]);
    return 0;
}

/* 标记会话结束并广播 EXIT */
static void finish_session(daemon_t *D, int slot, int code)
{
    session_t *s = &D->sess[slot];
    if (!s->alive) return;
    s->alive = 0;
    s->exit_code = code;
    if (s->master >= 0) { close(s->master); s->master = -1; }
    if (s->pidfd >= 0) { close(s->pidfd); s->pidfd = -1; }
    broadcast_exit(D, s, slot, code);
}

static int reap_session(daemon_t *D, int slot)
{
    session_t *s = &D->sess[slot];
    int st = 0;
    pid_t w = waitpid(s->pid, &st, WNOHANG);
    if (w == s->pid) {
        int code = 0;
        if (WIFEXITED(st)) code = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) code = 128 + WTERMSIG(st);
        finish_session(D, slot, code);
        return 1;
    }
    return 0;
}

/* ------------------------------ 服务端处理帧 ------------------------------ */

static int parse_str_list(const unsigned char *p, uint32_t len, size_t *off,
                          char **out, int max, int *count)
{
    int n = 0;
    while (*off < len) {
        const unsigned char *s = p + *off;
        size_t avail = len - *off;
        const unsigned char *z = (const unsigned char *)memchr(s, 0, avail);
        if (!z) return -1;
        size_t sl = (size_t)(z - s);
        *off += sl + 1;
        if (sl == 0) break;
        if (n >= max) return -1;
        char *dup = (char *)malloc(sl + 1);
        if (!dup) return -1;
        memcpy(dup, s, sl);
        dup[sl] = 0;
        out[n++] = dup;
    }
    *count = n;
    return 0;
}

static void free_list(char **a, int n)
{
    for (int i = 0; i < n; i++) free(a[i]);
}

static void handle_frame(daemon_t *D, client_t *c, uint8_t type, const unsigned char *pl, uint32_t len)
{
    switch (type) {
    case TKVDP_C_HELLO: {
        if (len != 4 || memcmp(pl, "TKV1", 4) != 0) {
            send_frame(c->fd, TKVDP_D_ERR, "bad hello", 9);
            return;
        }
        send_frame(c->fd, TKVDP_D_OK, NULL, 0);
        return;
    }
    case TKVDP_C_PING:
        send_frame(c->fd, TKVDP_D_PONG, NULL, 0);
        return;
    case TKVDP_C_NEW: {
        if (len < 12) { send_frame(c->fd, TKVDP_D_ERR, "short new", 9); return; }
        uint32_t rows = rd32(pl), cols = rd32(pl + 4);
        size_t off = 8;
        /* cwd：单个 NUL 结尾字符串 */
        const unsigned char *z = (const unsigned char *)memchr(pl + off, 0, len - off);
        if (!z) { send_frame(c->fd, TKVDP_D_ERR, "bad new", 7); return; }
        size_t cwdlen = (size_t)(z - (pl + off));
        char cwd[512];
        if (cwdlen >= sizeof cwd) cwdlen = sizeof cwd - 1;
        memcpy(cwd, pl + off, cwdlen);
        cwd[cwdlen] = 0;
        off += (size_t)(z - (pl + off)) + 1;
        int nc = 1; (void)nc;
        char *argv[64], *envp[128];
        int na = 0, ne = 0;
        if (parse_str_list(pl, len, &off, argv, 64, &na) < 0 || na == 0 ||
            parse_str_list(pl, len, &off, envp, 128, &ne) < 0) {
            free_list(argv, na); free_list(envp, ne);
            send_frame(c->fd, TKVDP_D_ERR, "bad new args", 12);
            return;
        }
        int slot = -1;
        for (int i = 0; i < MAX_SESSIONS; i++) {
            if (!D->sess[i].used || !D->sess[i].alive) { slot = i; break; }
        }
        if (slot < 0) {
            free_list(argv, na); free_list(envp, ne);
            send_frame(c->fd, TKVDP_D_ERR, "too many sessions", 17);
            return;
        }
        char *argv2[66];
        for (int i = 0; i < na; i++) argv2[i] = argv[i];
        argv2[na] = NULL;
        static char empty_env[] = "PATH=/system/bin:/system/xbin:/usr/bin:/bin";
        if (ne == 0) envp[ne++] = empty_env;
        envp[ne] = NULL;
        /* 清空该槽旧会话 */
        if (D->sess[slot].used) {
            if (D->sess[slot].master >= 0) close(D->sess[slot].master);
            if (D->sess[slot].pidfd >= 0) close(D->sess[slot].pidfd);
            for (int i = 0; i < MAX_CLIENTS; i++) D->cli[i].attached &= ~(1ULL << slot);
        }
        if (spawn_session(D, &D->sess[slot], argv2, envp, cwd, (int)rows, (int)cols) < 0) {
            free_list(argv, na); free_list(envp, ne);
            send_frame(c->fd, TKVDP_D_ERR, "spawn failed", 12);
            return;
        }
        unsigned char r[4];
        wr32(r, D->sess[slot].sid);
        send_frame(c->fd, TKVDP_D_OK, r, 4);
        free_list(argv, na); free_list(envp, ne);
        return;
    }
    case TKVDP_C_ATTACH: {
        if (len < 4) { send_frame(c->fd, TKVDP_D_ERR, "short attach", 12); return; }
        uint32_t sid = rd32(pl);
        int slot = -1;
        session_t *s = session_by_sid(D, sid, &slot);
        if (!s) { send_frame(c->fd, TKVDP_D_ERR, "no such session", 15); return; }
        unsigned char *buf = (unsigned char *)malloc(8 + s->rlen);
        if (!buf) { send_frame(c->fd, TKVDP_D_ERR, "oom", 3); return; }
        wr32(buf, s->sid);
        wr32(buf + 4, s->rlen);
        for (uint32_t i = 0; i < s->rlen; i++) buf[8 + i] = s->ring[(s->rstart + i) % TKVDP_RING];
        if (send_frame(c->fd, TKVDP_D_SNAPSHOT, buf, 8 + s->rlen) < 0) {
            free(buf);
            return;
        }
        free(buf);
        c->attached |= (1ULL << slot);
        if (!s->alive) {
            unsigned char ex[8];
            wr32(ex, s->sid);
            wr32(ex + 4, (uint32_t)s->exit_code);
            send_frame(c->fd, TKVDP_D_EXIT, ex, 8);
            c->attached &= ~(1ULL << slot);
        }
        return;
    }
    case TKVDP_C_DETACH: {
        if (len < 4) return;
        int slot = -1;
        if (session_by_sid(D, rd32(pl), &slot)) c->attached &= ~(1ULL << slot);
        send_frame(c->fd, TKVDP_D_OK, NULL, 0);
        return;
    }
    case TKVDP_C_INPUT: {
        if (len < 8) { send_frame(c->fd, TKVDP_D_ERR, "short input", 11); return; }
        int slot = -1;
        session_t *s = session_by_sid(D, rd32(pl), &slot);
        if (!s || !s->alive) { send_frame(c->fd, TKVDP_D_ERR, "no such session", 15); return; }
        uint32_t n = rd32(pl + 4);
        if (8u + n > len) { send_frame(c->fd, TKVDP_D_ERR, "bad input len", 13); return; }
        size_t off = 0;
        while (off < n) {
            ssize_t w = write(s->master, pl + 8 + off, n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN) { usleep(1000); continue; }
                break;
            }
            off += (size_t)w;
        }
        return; /* 输入不单独回执，避免与输出交错 */
    }
    case TKVDP_C_RESIZE: {
        if (len < 12) { send_frame(c->fd, TKVDP_D_ERR, "short resize", 12); return; }
        int slot = -1;
        session_t *s = session_by_sid(D, rd32(pl), &slot);
        if (!s) { send_frame(c->fd, TKVDP_D_ERR, "no such session", 15); return; }
        s->rows = rd32(pl + 4);
        s->cols = rd32(pl + 8);
        struct winsize ws;
        memset(&ws, 0, sizeof ws);
        ws.ws_row = (unsigned short)s->rows;
        ws.ws_col = (unsigned short)s->cols;
        if (s->master >= 0) ioctl(s->master, TIOCSWINSZ, &ws);
        send_frame(c->fd, TKVDP_D_OK, NULL, 0);
        return;
    }
    case TKVDP_C_LIST: {
        unsigned char out[4 + MAX_SESSIONS * (7 * 4 + 128)];
        size_t off = 4;
        uint32_t cnt = 0;
        for (int i = 0; i < MAX_SESSIONS; i++) {
            session_t *s = &D->sess[i];
            if (!s->used) continue;
            uint32_t nl = (uint32_t)strlen(s->name);
            if (off + 28 + nl > sizeof out) break;
            wr32(out + off, s->sid); off += 4;
            wr32(out + off, (uint32_t)s->pid); off += 4;
            wr32(out + off, (uint32_t)(s->alive ? 1 : 0)); off += 4;
            wr32(out + off, s->rows); off += 4;
            wr32(out + off, s->cols); off += 4;
            wr32(out + off, s->rlen); off += 4;
            wr32(out + off, nl); off += 4;
            memcpy(out + off, s->name, nl); off += nl;
            cnt++;
        }
        wr32(out, cnt);
        send_frame(c->fd, TKVDP_D_LIST, out, (uint32_t)off);
        return;
    }
    case TKVDP_C_KILL: {
        if (len < 4) return;
        int slot = -1;
        session_t *s = session_by_sid(D, rd32(pl), &slot);
        if (!s) { send_frame(c->fd, TKVDP_D_ERR, "no such session", 15); return; }
        if (s->alive) {
            kill(-s->pid, SIGHUP);
            kill(s->pid, SIGHUP);
            kill(s->pid, SIGKILL);
            reap_session(D, slot);
        }
        send_frame(c->fd, TKVDP_D_OK, NULL, 0);
        return;
    }
    case TKVDP_C_SERVICE: {
        size_t off = 0;
        char *items[32];
        int n = 0;
        if (parse_str_list(pl, len, &off, items, 32, &n) < 0 || n < 2) {
            free_list(items, n);
            send_frame(c->fd, TKVDP_D_ERR, "bad service", 11);
            return;
        }
        int sidx = -1;
        for (int i = 0; i < MAX_SERVICES; i++) {
            if (D->svc[i].used && strcmp(D->svc[i].name, items[0]) == 0) { sidx = i; break; }
            if (sidx < 0 && !D->svc[i].used) sidx = i;
        }
        if (sidx < 0) { free_list(items, n); send_frame(c->fd, TKVDP_D_ERR, "too many services", 17); return; }
        char sockdir[512], spath[600];
        {
            const char *hf = getenv("HOME");
            if (!hf || !*hf) hf = "/data/data/io.termux/files";
            snprintf(sockdir, sizeof sockdir, "%s/run/svc", hf);
        }
        const char *e = getenv("TKV_DAEMON_SOCK");
        if (e && *e) snprintf(sockdir, sizeof sockdir, "%s.svc", e);
        mkdirs(sockdir);
        snprintf(spath, sizeof spath, "%s/%s.sock", sockdir, items[0]);
        unlink(spath);
        int lf = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        struct sockaddr_un a;
        socklen_t al;
        if (lf < 0) { free_list(items, n); send_frame(c->fd, TKVDP_D_ERR, "socket failed", 13); return; }
        sock_addr_init(&a, &al, spath);
        if (bind(lf, (struct sockaddr *)&a, al) < 0 || listen(lf, 8) < 0) {
            close(lf);
            free_list(items, n);
            send_frame(c->fd, TKVDP_D_ERR, "bind failed", 11);
            return;
        }
        chmod(spath, 0600);
        service_t *sv = &D->svc[sidx];
        memset(sv, 0, sizeof *sv);
        sv->used = 1;
        sv->lfd = lf;
        snprintf(sv->name, sizeof sv->name, "%s", items[0]);
        for (int i = 1; i < n && i <= 31; i++) sv->argv[i - 1] = items[i];
        sv->argv[n - 1] = NULL;
        free(items[0]);
        send_frame(c->fd, TKVDP_D_OK, NULL, 0);
        return;
    }
    default:
        send_frame(c->fd, TKVDP_D_ERR, "unknown type", 12);
        return;
    }
}

/* 解析客户端输入缓冲里的完整帧；返回消耗字节 */
static int client_consume(daemon_t *D, client_t *c)
{
    size_t off = 0;
    while (c->inlen - off >= TKVDP_FRAME_HDR) {
        uint8_t t = c->in[off];
        uint32_t l = rd32(c->in + off + 1);
        if (l > 4u * 1024u * 1024u) {
            close(c->fd);
            c->fd = -1;
            return -1;
        }
        if (c->inlen - off < (size_t)TKVDP_FRAME_HDR + l) break;
        handle_frame(D, c, t, c->in + off + TKVDP_FRAME_HDR, l);
        off += (size_t)TKVDP_FRAME_HDR + l;
        if (c->fd < 0) break;
    }
    if (off > 0) {
        memmove(c->in, c->in + off, c->inlen - off);
        c->inlen -= off;
    }
    return 0;
}

/* ------------------------------ 服务端主循环 ------------------------------ */

static volatile sig_atomic_t g_daemon_stop = 0;
static void on_term(int sig)
{
    (void)sig;
    g_daemon_stop = 1;
}

static int daemon_serve(void)
{
    char sock[256], svcdir[256];
    const char *e = getenv("TKV_DAEMON_SOCK");
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/data/data/io.termux/files";
    if (e && *e) snprintf(sock, sizeof sock, "%s", e);
    else {
        char rdir[256];
        snprintf(rdir, sizeof rdir, "%s/run", home);
        mkdirs(rdir);
        snprintf(sock, sizeof sock, "%s/tkvd.sock", rdir);
    }
    snprintf(svcdir, sizeof svcdir, "%s.svc", sock);

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);

    daemon_t *D = (daemon_t *)calloc(1, sizeof *D);
    if (!D) return 1;
    D->lfd = -1;
    for (int i = 0; i < MAX_CLIENTS; i++) D->cli[i].fd = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) { D->sess[i].master = -1; D->sess[i].pidfd = -1; }

    unlink(sock);
    int lf = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lf < 0) { perror("tkvd: socket"); free(D); return 1; }
    struct sockaddr_un a;
    socklen_t al;
    sock_addr_init(&a, &al, sock);
    if (bind(lf, (struct sockaddr *)&a, al) < 0 || listen(lf, 16) < 0) {
        perror("tkvd: bind/listen");
        close(lf);
        free(D);
        return 1;
    }
    chmod(sock, 0600);
    D->lfd = lf;

    while (!g_daemon_stop) {
        struct pollfd pfds[2 + MAX_CLIENTS + 2 * MAX_SESSIONS + MAX_SERVICES];
        int kind[2 + MAX_CLIENTS + 2 * MAX_SESSIONS + MAX_SERVICES];
        int idx[2 + MAX_CLIENTS + 2 * MAX_SESSIONS + MAX_SERVICES];
        int n = 0;
        pfds[n].fd = lf; pfds[n].events = POLLIN; pfds[n].revents = 0; kind[n] = 0; idx[n] = 0; n++;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (D->cli[i].fd < 0) continue;
            pfds[n].fd = D->cli[i].fd; pfds[n].events = POLLIN; pfds[n].revents = 0;
            kind[n] = 1; idx[n] = i; n++;
        }
        for (int i = 0; i < MAX_SERVICES; i++) {
            if (!D->svc[i].used) continue;
            pfds[n].fd = D->svc[i].lfd; pfds[n].events = POLLIN; pfds[n].revents = 0;
            kind[n] = 4; idx[n] = i; n++;
        }
        for (int i = 0; i < MAX_SESSIONS; i++) {
            session_t *s = &D->sess[i];
            if (!s->used || !s->alive) continue;
            if (s->master >= 0) {
                pfds[n].fd = s->master; pfds[n].events = POLLIN; pfds[n].revents = 0;
                kind[n] = 2; idx[n] = i; n++;
            }
            if (s->pidfd >= 0) {
                pfds[n].fd = s->pidfd; pfds[n].events = POLLIN; pfds[n].revents = 0;
                kind[n] = 3; idx[n] = i; n++;
            }
        }
        int pr = poll(pfds, (nfds_t)n, 50);
        if (pr < 0 && errno != EINTR) break;
        if (pr > 0) {
            for (int k = 0; k < n; k++) {
                if (!pfds[k].revents) continue;
                if (kind[k] == 0) {
                    /* 新客户端 */
                    int cf = accept(lf, NULL, NULL);
                    if (cf >= 0) {
                        fcntl(cf, F_SETFD, FD_CLOEXEC);
                        int slot = -1;
                        for (int i = 0; i < MAX_CLIENTS; i++) if (D->cli[i].fd < 0) { slot = i; break; }
                        if (slot < 0) close(cf);
                        else {
                            memset(&D->cli[slot], 0, sizeof D->cli[slot]);
                            D->cli[slot].fd = cf;
                        }
                    }
                } else if (kind[k] == 1) {
                    client_t *c = &D->cli[idx[k]];
                    if (c->fd < 0) continue;
                    if (c->inlen + 65536 > c->incap) {
                        size_t nc = c->incap ? c->incap * 2 : 65536;
                        unsigned char *nb = (unsigned char *)realloc(c->in, nc);
                        if (!nb) { close(c->fd); c->fd = -1; continue; }
                        c->in = nb;
                        c->incap = nc;
                    }
                    ssize_t r = read(c->fd, c->in + c->inlen, c->incap - c->inlen);
                    if (r <= 0) {
                        if (r < 0 && (errno == EAGAIN || errno == EINTR)) continue;
                        close(c->fd);
                        c->fd = -1;
                        continue;
                    }
                    c->inlen += (size_t)r;
                    client_consume(D, c);
                } else if (kind[k] == 2) {
                    session_t *s = &D->sess[idx[k]];
                    unsigned char buf[65536];
                    ssize_t r = read(s->master, buf, sizeof buf);
                    if (r > 0) {
                        session_ring_push(s, buf, (size_t)r);
                        broadcast_output(D, s, idx[k], buf, (size_t)r);
                    } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                        int st = 0;
                        pid_t w = waitpid(s->pid, &st, WNOHANG);
                        int code = 0;
                        if (w == s->pid) {
                            if (WIFEXITED(st)) code = WEXITSTATUS(st);
                            else if (WIFSIGNALED(st)) code = 128 + WTERMSIG(st);
                            finish_session(D, idx[k], code);
                        } else if (r == 0) {
                            /* master EOF：稍后由 pidfd/超时确认，先关 master 避免忙等 */
                            close(s->master);
                            s->master = -1;
                        }
                    }
                } else if (kind[k] == 3) {
                    /* pidfd 可读：子进程退出 */
                    reap_session(D, idx[k]);
                } else if (kind[k] == 4) {
                    /* socket 激活：接受并起服务 */
                    service_t *sv = &D->svc[idx[k]];
                    int cf = accept(sv->lfd, NULL, NULL);
                    if (cf >= 0) {
                        pid_t p = fork();
                        if (p == 0) {
                            setsid();
                            pid_t p2 = fork();
                            if (p2 != 0) _exit(0);
                            dup2(cf, 0);
                            dup2(cf, 1);
                            dup2(cf, 2);
                            if (cf > 2) close(cf);
                            char *envp[] = { "PATH=/system/bin:/system/xbin:/usr/bin:/bin", NULL };
                            exec_with_path(sv->argv[0], sv->argv, envp);
                            _exit(127);
                        } else if (p > 0) {
                            close(cf);
                            int st2 = 0;
                            waitpid(p, &st2, 0);
                        } else {
                            close(cf);
                        }
                    }
                }
            }
        }
        /* 无 pidfd 的内核：周期性 waitpid 回收；有 pidfd 的也给个兜底 */
        for (int i = 0; i < MAX_SESSIONS; i++) {
            session_t *s = &D->sess[i];
            if (s->used && s->alive) reap_session(D, i);
        }
        /* 清理已退出的旧会话槽（只保留已退出且无客户端挂着的？保留以便 list/attach 看退出码） */
    }

    /* 退出：关闭监听与客户端，杀掉遗留会话 */
    close(lf);
    unlink(sock);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (D->cli[i].fd >= 0) close(D->cli[i].fd);
        free(D->cli[i].in);
    }
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (D->sess[i].used && D->sess[i].alive) {
            kill(D->sess[i].pid, SIGKILL);
            if (D->sess[i].master >= 0) close(D->sess[i].master);
            if (D->sess[i].pidfd >= 0) close(D->sess[i].pidfd);
        }
    }
    for (int i = 0; i < MAX_SERVICES; i++) {
        if (D->svc[i].used) close(D->svc[i].lfd);
    }
    free(D);
    return 0;
}

/* ------------------------------ 本地客户端 ------------------------------ */

static int client_connect(const char *sock)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un a;
    socklen_t al;
    sock_addr_init(&a, &al, sock);
    if (connect(fd, (struct sockaddr *)&a, al) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void default_sock(char *out, size_t n)
{
    const char *e = getenv("TKV_DAEMON_SOCK");
    if (e && *e) { snprintf(out, n, "%s", e); return; }
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/data/data/io.termux/files";
    snprintf(out, n, "%s/run/tkvd.sock", home);
}

/* 用 NUL 列表拼 payload 的辅助 */
typedef struct {
    unsigned char *p;
    size_t len, cap;
} buf_t;

static void buf_put(buf_t *b, const void *d, size_t n)
{
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 256;
        while (nc < b->len + n) nc *= 2;
        unsigned char *np = (unsigned char *)realloc(b->p, nc);
        if (!np) return;
        b->p = np;
        b->cap = nc;
    }
    memcpy(b->p + b->len, d, n);
    b->len += n;
}
static void buf_put32(buf_t *b, uint32_t v)
{
    unsigned char t[4];
    wr32(t, v);
    buf_put(b, t, 4);
}
static void buf_put_str(buf_t *b, const char *s)
{
    buf_put(b, s, strlen(s) + 1);
}

static int expect_ok(int fd, unsigned char **out, uint32_t *outlen)
{
    uint8_t t;
    unsigned char *pl = NULL;
    uint32_t l = 0;
    if (recv_frame(fd, &t, &pl, &l) < 0) return -1;
    if (t == TKVDP_D_ERR) {
        fprintf(stderr, "tkvd: %.*s\n", (int)l, pl ? (char *)pl : "");
        free(pl);
        return -1;
    }
    if (t != TKVDP_D_OK) {
        free(pl);
        return -1;
    }
    if (out) *out = pl;
    else free(pl);
    if (outlen) *outlen = l;
    return 0;
}

static int tkvd_serve_fg(void)
{
    return daemon_serve();
}

static int tkvd_cli(int argc, char **argv)
{
    if (argc < 1) {
        fprintf(stderr, "usage: tkv tkvd <serve|ping|new|list|attach|input|resize|kill|service> ...\n");
        return 2;
    }
    const char *cmd = argv[0];
    if (strcmp(cmd, "serve") == 0) return tkvd_serve_fg();

    char sock[256];
    default_sock(sock, sizeof sock);
    int fd = client_connect(sock);
    if (fd < 0) {
        fprintf(stderr, "tkvd: cannot connect %s: %s\n", sock, strerror(errno));
        return 1;
    }
    int rc = 0;
    if (strcmp(cmd, "ping") == 0) {
        if (send_frame(fd, TKVDP_C_PING, NULL, 0) < 0) { rc = 1; goto done; }
        uint8_t t;
        unsigned char *pl = NULL;
        uint32_t l;
        if (recv_frame(fd, &t, &pl, &l) < 0 || t != TKVDP_D_PONG) { free(pl); rc = 1; goto done; }
        free(pl);
        printf("pong\n");
    } else if (strcmp(cmd, "list") == 0) {
        if (send_frame(fd, TKVDP_C_LIST, NULL, 0) < 0) { rc = 1; goto done; }
        uint8_t t;
        unsigned char *pl = NULL;
        uint32_t l = 0;
        if (recv_frame(fd, &t, &pl, &l) < 0 || t != TKVDP_D_LIST || l < 4) { free(pl); rc = 1; goto done; }
        uint32_t cnt = rd32(pl), off = 4;
        for (uint32_t i = 0; i < cnt && off + 28 <= l; i++) {
            uint32_t sid = rd32(pl + off), pid = rd32(pl + off + 4), alive = rd32(pl + off + 8),
                     rows = rd32(pl + off + 12), cols = rd32(pl + off + 16), rl = rd32(pl + off + 20),
                     nl = rd32(pl + off + 24);
            off += 28;
            if (off + nl > l) break;
            printf("%u pid=%u %s rows=%u cols=%u ring=%u name=%.*s\n", sid, pid, alive ? "alive" : "dead",
                   rows, cols, rl, (int)nl, (char *)pl + off);
            off += nl;
        }
        free(pl);
    } else if (strcmp(cmd, "new") == 0) {
        if (argc < 5) { fprintf(stderr, "usage: tkv tkvd new <rows> <cols> <cwd> -- cmd [args...]\n"); rc = 2; goto done; }
        int rows = atoi(argv[1]), cols = atoi(argv[2]);
        const char *cwd = argv[3];
        int ci = 4;
        if (ci < argc && strcmp(argv[ci], "--") == 0) ci++;
        if (ci >= argc) { rc = 2; goto done; }
        buf_t b;
        memset(&b, 0, sizeof b);
        buf_put32(&b, (uint32_t)rows);
        buf_put32(&b, (uint32_t)cols);
        buf_put_str(&b, cwd);
        for (int i = ci; i < argc; i++) buf_put_str(&b, argv[i]);
        buf_put(&b, "", 1);
        extern char **environ;
        for (int i = 0; environ && environ[i] && i < 120; i++) buf_put_str(&b, environ[i]);
        buf_put(&b, "", 1);
        int sr = send_frame(fd, TKVDP_C_NEW, b.p, (uint32_t)b.len);
        free(b.p);
        unsigned char *pl = NULL;
        uint32_t l = 0;
        if (sr < 0 || expect_ok(fd, &pl, &l) < 0 || l < 4) { free(pl); rc = 1; goto done; }
        printf("%u\n", rd32(pl));
        free(pl);
    } else if (strcmp(cmd, "attach") == 0) {
        if (argc < 2) { rc = 2; goto done; }
        unsigned char pl[4];
        wr32(pl, (uint32_t)strtoul(argv[1], NULL, 10));
        if (send_frame(fd, TKVDP_C_ATTACH, pl, 4) < 0) { rc = 1; goto done; }
        int snapshot_only = (argc >= 3 && strcmp(argv[2], "--snapshot") == 0);
        for (;;) {
            uint8_t t;
            unsigned char *fpl = NULL;
            uint32_t l = 0;
            if (recv_frame(fd, &t, &fpl, &l) < 0) { rc = 1; break; }
            if (t == TKVDP_D_SNAPSHOT || t == TKVDP_D_OUTPUT) {
                if (l >= 8) {
                    uint32_t n = rd32(fpl + 4);
                    if (n > l - 8) n = l - 8;
                    if (n > 0) {
                        fflush(stdout);
                        (void)!write(1, fpl + 8, n);
                    }
                }
                free(fpl);
                if (snapshot_only && t == TKVDP_D_SNAPSHOT) break;
            } else if (t == TKVDP_D_EXIT) {
                int code = l >= 8 ? (int)rd32(fpl + 4) : 0;
                free(fpl);
                rc = code;
                break;
            } else if (t == TKVDP_D_ERR) {
                free(fpl);
                rc = 1;
                break;
            } else {
                free(fpl);
            }
        }
    } else if (strcmp(cmd, "input") == 0) {
        if (argc < 3) { rc = 2; goto done; }
        uint32_t sid = (uint32_t)strtoul(argv[1], NULL, 10);
        size_t tl = strlen(argv[2]);
        unsigned char *pl = (unsigned char *)malloc(8 + tl);
        if (!pl) { rc = 1; goto done; }
        wr32(pl, sid);
        wr32(pl + 4, (uint32_t)tl);
        memcpy(pl + 8, argv[2], tl);
        if (send_frame(fd, TKVDP_C_INPUT, pl, (uint32_t)(8 + tl)) < 0) rc = 1;
        free(pl);
    } else if (strcmp(cmd, "resize") == 0) {
        if (argc < 4) { rc = 2; goto done; }
        unsigned char pl[12];
        wr32(pl, (uint32_t)strtoul(argv[1], NULL, 10));
        wr32(pl + 4, (uint32_t)atoi(argv[2]));
        wr32(pl + 8, (uint32_t)atoi(argv[3]));
        if (send_frame(fd, TKVDP_C_RESIZE, pl, 12) < 0 || expect_ok(fd, NULL, NULL) < 0) rc = 1;
    } else if (strcmp(cmd, "kill") == 0) {
        if (argc < 2) { rc = 2; goto done; }
        unsigned char pl[4];
        wr32(pl, (uint32_t)strtoul(argv[1], NULL, 10));
        if (send_frame(fd, TKVDP_C_KILL, pl, 4) < 0 || expect_ok(fd, NULL, NULL) < 0) rc = 1;
    } else if (strcmp(cmd, "service") == 0) {
        if (argc < 3) { fprintf(stderr, "usage: tkv tkvd service <name> <cmd...>\n"); rc = 2; goto done; }
        buf_t b;
        memset(&b, 0, sizeof b);
        for (int i = 1; i < argc; i++) buf_put_str(&b, argv[i]);
        buf_put(&b, "", 1);
        if (send_frame(fd, TKVDP_C_SERVICE, b.p, (uint32_t)b.len) < 0 || expect_ok(fd, NULL, NULL) < 0) rc = 1;
        free(b.p);
    } else {
        fprintf(stderr, "tkvd: unknown command '%s'\n", cmd);
        rc = 2;
    }
done:
    close(fd);
    return rc;
}

int tkv_tkvd_main(int argc, char **argv)
{
    return tkvd_cli(argc, argv);
}
