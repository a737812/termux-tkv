/*
 * tests/mock_bridge.c — 模拟 Android 侧 SCM_RIGHTS Unix 能力桥（供 run_ctests.sh 验证 tkv ctl）
 * 用法: mock_bridge <sock_path> <token>
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int send_line_fd(int s, const char *line, int fd)
{
    struct iovec iov = { (void *)line, strlen(line) };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cbuf;
    memset(&cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (fd >= 0) {
        msg.msg_control = cbuf.buf;
        msg.msg_controllen = sizeof cbuf.buf;
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &fd, sizeof(int));
    }
    return sendmsg(s, &msg, 0) < 0 ? -1 : 0;
}

static int read_line(int s, char *buf, size_t n)
{
    size_t g = 0;
    while (g + 1 < n) {
        ssize_t r = recv(s, buf + g, 1, 0);
        if (r <= 0) return -1;
        if (buf[g] == '\n') { buf[g] = 0; return 0; }
        g++;
    }
    return -1;
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *path = argv[1];
    const char *token = argv[2];
    unlink(path);
    int lf = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    if (bind(lf, (struct sockaddr *)&a, sizeof a) < 0) { perror("bind"); return 1; }
    if (listen(lf, 4) < 0) return 1;
    /* fork 出后台服务进程，父进程立即退出，测试脚本随即运行 ctl */
    pid_t pid = fork();
    if (pid != 0) return pid < 0 ? 1 : 0;
    setsid();
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
    for (;;) {
        int c = accept(lf, NULL, NULL);
        if (c < 0) continue;
        char line[1024];
        if (read_line(c, line, sizeof line) < 0) { close(c); continue; }
        if (strncmp(line, "auth ", 5) != 0 || strcmp(line + 5, token) != 0) {
            send_line_fd(c, "ERR auth\n", -1);
            close(c);
            continue;
        }
        if (send_line_fd(c, "OK\n", -1) < 0) { close(c); continue; }
        while (read_line(c, line, sizeof line) == 0) {
            if (strcmp(line, "ping") == 0) {
                send_line_fd(c, "OK pong\n", -1);
            } else if (strcmp(line, "clip get") == 0) {
                send_line_fd(c, "OK TU9DS0NMSVA=\n", -1); /* MOCKCLIP */
            } else if (strncmp(line, "clip set ", 9) == 0 || strncmp(line, "notify ", 7) == 0) {
                send_line_fd(c, "OK\n", -1);
            } else if (strcmp(line, "fd clip") == 0) {
                char tmpl[] = "/tmp/mockclipXXXXXX";
                int fd = mkstemp(tmpl);
                unlink(tmpl);
                if (fd < 0) { send_line_fd(c, "ERR tmp\n", -1); break; }
                write(fd, "CLIP-VIA-FD", 11);
                lseek(fd, 0, SEEK_SET);
                send_line_fd(c, "OK 11\n", fd);
                close(fd);
            } else if (strncmp(line, "fd content ", 11) == 0) {
                char tmpl[] = "/tmp/mockcontentXXXXXX";
                int fd = mkstemp(tmpl);
                unlink(tmpl);
                if (fd < 0) { send_line_fd(c, "ERR tmp\n", -1); break; }
                char body[256];
                int n = snprintf(body, sizeof body, "CONTENT:%s", line + 11);
                write(fd, body, (size_t)n);
                lseek(fd, 0, SEEK_SET);
                send_line_fd(c, "OK\n", fd);
                close(fd);
            } else {
                send_line_fd(c, "ERR unknown\n", -1);
            }
        }
        close(c);
    }
    return 0;
}
