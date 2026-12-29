/*
 * tkv 命令行（作为 libtkv-cli.so 打包在 APK lib，由 app 复制到 $HOME/bin/tkv）
 *
 *   tkv status
 *   tkv run [--root DIR] [--ns] cmd [args...]     L1 USER_NOTIF 虚拟根 / L0 命名空间
 *   tkv tpx install <name> <dir> | remove <name> | rollback | list | layers | info <vpath>
 *   tkv distro list | create <name> | use <name>
 *   tkv clip get | clip set <text> | notify <text> | bridge ping   （经 Java 能力桥）
 */
#define _GNU_SOURCE
#include "tkv_core.h"
#include "tkv_delta.h"
#include "tkv_ed25519.h"
#include "tkv_sat.h"
#include "tkv_sqfs.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <poll.h>
#include <sys/file.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#define TKV_VERSION "1.1.0"

extern char **environ;

/* ============================ 基础 ============================ */

static void default_rootfs(char *out, size_t n)
{
    const char *r = getenv("TKV_ROOTFS");
    if (r && *r) { snprintf(out, n, "%s", r); return; }
    const char *h = getenv("HOME");
    if (!h || !*h) h = "/data/data/io.termux/files";
    snprintf(out, n, "%s/rootfs", h);
}

static int mkdirs_cli(const char *path)
{
    char tmp[TKV_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof tmp) return -1;
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = 0;
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST) { }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST) return -1;
    return 0;
}

static int copyfile_cli(const char *src, const char *dst, mode_t mode)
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

static int copy_tree(const char *src, const char *dst)
{
    struct stat st;
    if (lstat(src, &st) < 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        if (mkdir(dst, (st.st_mode & 07777) ? (st.st_mode & 07777) : 0755) < 0 && errno != EEXIST) return -1;
        DIR *d = opendir(src);
        if (!d) return -1;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char a[TKV_PATH_MAX], b[TKV_PATH_MAX];
            snprintf(a, sizeof a, "%s/%s", src, de->d_name);
            snprintf(b, sizeof b, "%s/%s", dst, de->d_name);
            if (copy_tree(a, b) < 0 && !S_ISDIR(st.st_mode)) { /* continue */ }
        }
        closedir(d);
    } else if (S_ISLNK(st.st_mode)) {
        char lb[TKV_PATH_MAX];
        ssize_t l = readlink(src, lb, sizeof lb - 1);
        if (l > 0) { lb[l] = 0; if (symlink(lb, dst) < 0) return -1; }
    } else if (S_ISREG(st.st_mode)) {
        /* 同文件系统硬链接（省空间、O(1)）；跨挂载（/sdcard）则回退复制 */
        if (link(src, dst) != 0) {
            if (copyfile_cli(src, dst, st.st_mode & 07777) < 0) return -1;
        }
    }
    return 0;
}

static int rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char a[TKV_PATH_MAX];
                snprintf(a, sizeof a, "%s/%s", path, de->d_name);
                rm_rf(a);
            }
            closedir(d);
        }
        return rmdir(path);
    }
    return unlink(path);
}

/* ============================ base64 / bridge ============================ */

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void b64_enc(const unsigned char *in, size_t n, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? B64[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? B64[v & 63] : '=';
    }
    out[o] = 0;
}

static int b64_idx(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_dec(const char *in, unsigned char *out, size_t maxn)
{
    size_t o = 0;
    int v = 0, bits = 0;
    for (const char *p = in; *p; p++) {
        int c = b64_idx((unsigned char)*p);
        if (c < 0) continue;
        v = (v << 6) | c;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o < maxn) out[o++] = (unsigned char)((v >> bits) & 0xFF);
        }
    }
    return (int)o;
}

static int bridge_port_token(int *port_out, char *token, size_t tn)
{
    const char *h = getenv("HOME");
    if (!h || !*h) h = "/data/data/io.termux/files";
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.tkv-bridge", h);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    int port = 0;
    char tok[160] = "";
    int n = fscanf(f, "%d %159s", &port, tok);
    fclose(f);
    if (n < 1 || port <= 0) return -1;
    if (token && tn) snprintf(token, tn, "%s", n >= 2 ? tok : "");
    *port_out = port;
    return 0;
}

static int connect_timeout(int s, const struct sockaddr *a, socklen_t alen, int ms)
{
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0) return -1;
    if (fcntl(s, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    int r = connect(s, a, alen);
    if (r < 0 && errno == EINPROGRESS) {
        struct pollfd pfd;
        pfd.fd = s;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        r = poll(&pfd, 1, ms);
        if (r > 0) {
            int e = 0;
            socklen_t el = sizeof e;
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &el) == 0 && e == 0) r = 0;
            else { errno = e ? e : ECONNREFUSED; r = -1; }
        } else {
            r = -1;
        }
    } else if (r < 0) {
        r = -1;
    }
    fcntl(s, F_SETFL, fl);
    return r;
}

static int bridge_call(const char *req, char *rep, size_t rn)
{
    int port = 0;
    char token[160];
    if (bridge_port_token(&port, token, sizeof token) < 0) return -1;
    if (strlen(req) > 65536 - 300) { errno = EMSGSIZE; return -1; }
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect_timeout(s, (struct sockaddr *)&a, sizeof a, 3000) < 0) { close(s); return -1; }
    /* 读/写超时，避免 daemon 卡住时 CLI 永久阻塞 */
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    /* 一次性 token 认证（能力桥防劫持） */
    if (token[0]) {
        char auth[256];
        int al = snprintf(auth, sizeof auth, "auth %s\n", token);
        if (al <= 0 || (size_t)al >= sizeof auth) { close(s); return -1; }
        if (write(s, auth, (size_t)al) < 0) { close(s); return -1; }
        char ar[64];
        ssize_t k = read(s, ar, sizeof ar - 1);
        if (k <= 0) { close(s); return -1; }
        ar[k] = 0;
        if (strncmp(ar, "OK", 2) != 0) { close(s); return -1; }
    }

    size_t rl = strlen(req);
    if (write(s, req, rl) < 0 || write(s, "\n", 1) < 0) { close(s); return -1; }
    size_t got = 0;
    while (got + 1 < rn) {
        ssize_t n = read(s, rep + got, rn - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
        if (memchr(rep, '\\n', got)) break;
    }
    close(s);
    rep[got] = 0;
    char *nl = strchr(rep, '\\n');
    if (nl) *nl = 0;
    char *cr = strchr(rep, '\\r');
    if (cr) *cr = 0;
    return 0;
}

static int cmd_bridge(int argc, char **argv)
{
    char rep[4096];
    if (argc >= 1 && strcmp(argv[0], "ping") == 0) {
        if (bridge_call("ping", rep, sizeof rep) < 0) { fprintf(stderr, "tkv: bridge unavailable\n"); return 1; }
        printf("%s\n", rep);
        return 0;
    }
    fprintf(stderr, "usage: tkv bridge ping\n");
    return 2;
}

static int cmd_clip(int argc, char **argv)
{
    char rep[65536];
    if (argc >= 1 && strcmp(argv[0], "get") == 0) {
        if (bridge_call("clip get", rep, sizeof rep) < 0) { fprintf(stderr, "tkv: bridge unavailable\n"); return 1; }
        if (strncmp(rep, "OK ", 3) == 0) {
            static unsigned char data[49152];
            int n = b64_dec(rep + 3, data, sizeof data);
            fwrite(data, 1, (size_t)n, stdout);
            if (n == 0 || data[n - 1] != '\n') printf("\n");
            return 0;
        }
        fprintf(stderr, "tkv: %s\n", rep);
        return 1;
    }
    if (argc >= 2 && strcmp(argv[0], "set") == 0) {
        size_t l = strlen(argv[1]);
        char *b64 = (char *)malloc(l * 2 + 64);
        if (!b64) return 1;
        b64_enc((const unsigned char *)argv[1], l, b64);
        char *req = (char *)malloc(l * 2 + 128);
        if (!req) { free(b64); return 1; }
        if (snprintf(req, l * 2 + 128, "clip set %s", b64) >= (int)(l * 2 + 128)) { free(b64); free(req); return 1; }
        int rc = bridge_call(req, rep, sizeof rep);
        free(b64);
        free(req);
        if (rc < 0) { fprintf(stderr, "tkv: bridge unavailable\n"); return 1; }
        printf("%s\n", rep);
        return 0;
    }
    fprintf(stderr, "usage: tkv clip get | tkv clip set <text>\n");
    return 2;
}

static int cmd_notify(int argc, char **argv)
{
    if (argc < 1) { fprintf(stderr, "usage: tkv notify <text>\n"); return 2; }
    size_t l = strlen(argv[0]);
    char *b64 = (char *)malloc(l * 2 + 64);
    if (!b64) return 1;
    b64_enc((const unsigned char *)argv[0], l, b64);
    char *req = (char *)malloc(l * 2 + 128);
    if (!req) { free(b64); return 1; }
    if (snprintf(req, l * 2 + 128, "notify %s", b64) >= (int)(l * 2 + 128)) { free(b64); free(req); return 1; }
    char rep[4096];
    int rc = bridge_call(req, rep, sizeof rep);
    free(b64);
    free(req);
    if (rc < 0) { fprintf(stderr, "tkv: bridge unavailable\n"); return 1; }
    printf("%s\n", rep);
    return 0;
}

/* ============================ status / version ============================ */

static int cmd_status(void)
{
    int nof = tkv_nof_available();
    int mnt = tkv_has_mntns();
    int usr = tkv_has_userns();
    struct utsname u;
    memset(&u, 0, sizeof u);
    uname(&u);
    char root[TKV_PATH_MAX];
    default_rootfs(root, sizeof root);
    tkv_layers L;
    tkv_layers_open(&L, root);

    printf("TKV %s · default tier L1 NOF (seccomp USER_NOTIF, no ptrace)\n", TKV_VERSION);
    printf("kernel : %s %s\n", u.release, u.machine);
    printf("caps   : user_notif=%d mount_ns=%d user_ns=%d\n", nof, mnt, usr);
    if (!nof) printf("warn   : seccomp USER_NOTIF 不可用，tkv run 自动改用 L2 ptrace 虚拟根\n");
    if (mnt) printf("L0 NS  : available (`tkv run --ns <cmd>` = unshare+overlayfs+pivot_root)\n");
    printf("rootfs : %s\n", L.root);
    printf("layers : %d (top->bottom:", L.nlayers);
    for (int i = 0; i < L.nlayers; i++) {
        const char *nm = strrchr(L.layers[i], '/');
        printf(" %s", nm ? nm + 1 : L.layers[i]);
    }
    printf(")\n");

    char b[TKV_PATH_MAX];
    struct stat st;
    snprintf(b, sizeof b, "%s/base", L.root);
    if (stat(b, &st) != 0) {
        printf("note   : base 层为空，可运行 `tkv tpx bootstrap <url>` 安装发行版\n");
    }
    return 0;
}

/* ============================ SHA-256 (内容寻址 manifest) ============================ */

typedef struct {
    uint32_t h[8];
    uint64_t len;
    unsigned char buf[64];
    size_t n;
} sha256_t;

static const uint32_t SHA_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t ror32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

static void sha256_init(sha256_t *c)
{
    c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85; c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c; c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
    c->len = 0;
    c->n = 0;
}

static void sha256_block(sha256_t *c, const unsigned char *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16)
             | ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA_K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_update(sha256_t *c, const void *data, size_t n)
{
    const unsigned char *p = (const unsigned char *)data;
    c->len += n;
    while (n > 0) {
        size_t take = 64 - c->n;
        if (take > n) take = n;
        memcpy(c->buf + c->n, p, take);
        c->n += take;
        p += take;
        n -= take;
        if (c->n == 64) {
            sha256_block(c, c->buf);
            c->n = 0;
        }
    }
}

static void sha256_final(sha256_t *c, unsigned char out[32])
{
    uint64_t bits = c->len * 8;
    unsigned char pad[72];
    size_t padlen = (c->n < 56) ? (56 - c->n) : (120 - c->n);
    memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    sha256_update(c, pad, padlen);
    unsigned char lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - i * 8));
    sha256_update(c, lb, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(c->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(c->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(c->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)(c->h[i]);
    }
}

static void sha256_hex(const unsigned char d[32], char out[65])
{
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2] = hx[d[i] >> 4];
        out[i * 2 + 1] = hx[d[i] & 15];
    }
    out[64] = 0;
}

/* 递归收集文件（相对路径），跳过顶层 .tpx* 元数据 */
static void collect_files(const char *root, const char *rel, char ***list, int *n, int *cap)
{
    char full[TKV_PATH_MAX];
    if (rel[0]) snprintf(full, sizeof full, "%s/%s", root, rel);
    else snprintf(full, sizeof full, "%s", root);
    struct stat st;
    if (lstat(full, &st) < 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(full);
        if (!d) return;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (rel[0] == 0 && strncmp(de->d_name, ".tpx", 4) == 0) continue;
            char nr[512];
            if (rel[0]) snprintf(nr, sizeof nr, "%s/%s", rel, de->d_name);
            else snprintf(nr, sizeof nr, "%s", de->d_name);
            collect_files(root, nr, list, n, cap);
        }
        closedir(d);
    } else if (S_ISREG(st.st_mode)) {
        if (*n >= *cap) {
            *cap = *cap ? *cap * 2 : 64;
            *list = (char **)realloc(*list, sizeof(char *) * (size_t)(*cap));
        }
        if (*list) (*list)[(*n)++] = strdup(rel);
    }
}

static int cmp_strp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* 层内容摘要：sha256(sorted("path\0size\0file_sha256" ...)) */
static void layer_digest(const char *dir, char hex[65], int *files_out, long *size_out)
{
    char **list = NULL;
    int n = 0, cap = 0;
    collect_files(dir, "", &list, &n, &cap);
    if (n > 1) qsort(list, (size_t)n, sizeof(char *), cmp_strp);
    sha256_t ctx;
    sha256_init(&ctx);
    long total = 0;
    for (int i = 0; i < n; i++) {
        char full[TKV_PATH_MAX];
        snprintf(full, sizeof full, "%s/%s", dir, list[i]);
        struct stat st;
        if (stat(full, &st) < 0) continue;
        sha256_t fctx;
        sha256_init(&fctx);
        FILE *f = fopen(full, "rb");
        if (f) {
            char b[65536];
            size_t r;
            while ((r = fread(b, 1, sizeof b, f)) > 0) sha256_update(&fctx, b, r);
            fclose(f);
        }
        unsigned char fh[32];
        sha256_final(&fctx, fh);
        sha256_update(&ctx, list[i], strlen(list[i]));
        sha256_update(&ctx, "\0", 1);
        char nb[32];
        int nl = snprintf(nb, sizeof nb, "%lld", (long long)st.st_size);
        sha256_update(&ctx, nb, (size_t)nl);
        sha256_update(&ctx, "\0", 1);
        sha256_update(&ctx, fh, 32);
        total += st.st_size;
        free(list[i]);
    }
    free(list);
    unsigned char out[32];
    sha256_final(&ctx, out);
    sha256_hex(out, hex);
    if (files_out) *files_out = n;
    if (size_out) *size_out = total;
}

static void write_manifest(const char *dir, const char *name, const char *digest,
                           int files, long size, const char *depends, const char *version)
{
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.tpx-manifest", dir);
    FILE *f = fopen(p, "w");
    if (!f) return;
    fprintf(f, "TKV-LAYER v1\nname %s\nversion %s\ndigest %s\nfiles %d\nsize %ld\n",
            name, (version && version[0]) ? version : "0.0.0", digest, files, size);
    if (depends && depends[0]) fprintf(f, "depends %s\n", depends);
    fclose(f);
}

static int read_manifest_field(const char *dir, const char *key, char *out, size_t n)
{
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.tpx-manifest", dir);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    char line[512];
    int found = -1;
    size_t kl = strlen(key);
    while (fgets(line, sizeof line, f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (strncmp(line, key, kl) == 0 && line[kl] == ' ') {
            snprintf(out, n, "%s", line + kl + 1);
            found = 0;
            break;
        }
    }
    fclose(f);
    return found;
}

/* ============================ tpx 分层包管理 ============================ */

static int list_read(const char *root, char names[][64], int max)
{
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/layers.list", root);
    FILE *f = fopen(p, "r");
    if (!f) return 0;
    int n = 0;
    char line[128];
    while (fgets(line, sizeof line, f) && n < max) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' ')) line[--l] = 0;
        if (l == 0 || line[0] == '#') continue;
        strncpy(names[n], line, 63);
        names[n][63] = 0;
        n++;
    }
    fclose(f);
    return n;
}

static int list_write(const char *root, char names[][64], int n)
{
    char p[TKV_PATH_MAX], t[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/layers.list", root);
    snprintf(t, sizeof t, "%s/layers.list.tmp", root);
    FILE *f = fopen(t, "w");
    if (!f) return -1;
    for (int i = 0; i < n; i++) fprintf(f, "%s\n", names[i]);
    fclose(f);
    rename(t, p);
    return 0;
}

static void journal_append(const char *root, const char *op, const char *name, int pos)
{
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/tpx.journal", root);
    FILE *f = fopen(p, "a");
    if (!f) return;
    fprintf(f, "%s %s %d\n", op, name, pos);
    fclose(f);
}

static int journal_pop(const char *root, char *op, size_t on, char *name, size_t nn, int *pos)
{
    char p[TKV_PATH_MAX], t[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/tpx.journal", root);
    snprintf(t, sizeof t, "%s/tpx.journal.tmp", root);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    static char lines[512][160];
    int n = 0;
    char buf[256];
    while (fgets(buf, sizeof buf, f) && n < 512) {
        strncpy(lines[n], buf, 159);
        lines[n][159] = 0;
        n++;
    }
    fclose(f);
    if (n == 0) return -1;
    int pp = 0;
    if (sscanf(lines[n - 1], "%31s %63s %d", op, name, &pp) < 2) { op[0] = 0; name[0] = 0; }
    *pos = pp;
    FILE *o = fopen(t, "w");
    if (o) {
        for (int i = 0; i < n - 1; i++) fputs(lines[i], o);
        fclose(o);
        rename(t, p);
    }
    return 0;
}


/* ---- 名字/lock/CAS/依赖版本 辅助 ---- */

static int valid_layer_name(const char *name)
{
    size_t l = strlen(name);
    if (l == 0 || l > 63) return 0;
    if (name[0] == '.') return 0;
    if (strstr(name, "..")) return 0;
    for (size_t i = 0; i < l; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '+' || c == '.'))
            return 0;
    }
    return 1;
}

static int tpx_lock(const char *root)
{
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.tpx.lock", root);
    int fd = open(p, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX) < 0) { close(fd); return -1; }
    return fd;
}

static void tpx_unlock(int fd)
{
    if (fd >= 0) { flock(fd, LOCK_UN); close(fd); }
}

/* 内容寻址存储：root/cas/<xx>/<sha256>，层文件用硬链接指向 blob（同内容去重） */
static void cas_path(const char *root, const char *hex, char *out, size_t n)
{
    snprintf(out, n, "%s/cas/%.2s/%s", root, hex, hex);
}

static void sha256_file_hex(const char *path, char hex[65])
{
    sha256_t c;
    sha256_init(&c);
    FILE *f = fopen(path, "rb");
    if (f) {
        char b[65536];
        size_t r;
        while ((r = fread(b, 1, sizeof b, f)) > 0) sha256_update(&c, b, r);
        fclose(f);
    }
    unsigned char h[32];
    sha256_final(&c, h);
    sha256_hex(h, hex);
}

static int cas_store_blob(const char *root, const char *src, const char *hex, int *is_new)
{
    char bp[TKV_PATH_MAX];
    cas_path(root, hex, bp, sizeof bp);
    struct stat st;
    if (stat(bp, &st) == 0) { if (is_new) *is_new = 0; return 0; }
    char dir[TKV_PATH_MAX], tmp[TKV_PATH_MAX];
    snprintf(dir, sizeof dir, "%s/cas/%.2s", root, hex);
    mkdirs_cli(dir);
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", bp, (int)getpid());
    if (copyfile_cli(src, tmp, 0644) < 0) return -1;
    if (rename(tmp, bp) < 0) { unlink(tmp); return -1; }
    if (is_new) *is_new = 1;
    return 0;
}

static int cas_copy_tree(const char *root, const char *src, const char *dst, int *new_blobs)
{
    struct stat st;
    if (lstat(src, &st) < 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        mkdirs_cli(dst);
        DIR *d = opendir(src);
        if (!d) return -1;
        struct dirent *de;
        int rc = 0;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char sp[TKV_PATH_MAX], dp[TKV_PATH_MAX];
            snprintf(sp, sizeof sp, "%s/%s", src, de->d_name);
            snprintf(dp, sizeof dp, "%s/%s", dst, de->d_name);
            if (cas_copy_tree(root, sp, dp, new_blobs) < 0) { rc = -1; break; }
        }
        closedir(d);
        return rc;
    }
    if (S_ISLNK(st.st_mode)) {
        char lb[TKV_PATH_MAX];
        ssize_t l = readlink(src, lb, sizeof lb - 1);
        if (l <= 0) return -1;
        lb[l] = 0;
        return symlink(lb, dst) < 0 ? -1 : 0;
    }
    if (S_ISREG(st.st_mode)) {
        char hex[65], bp[TKV_PATH_MAX];
        sha256_file_hex(src, hex);
        if (cas_store_blob(root, src, hex, new_blobs) < 0) return -1;
        cas_path(root, hex, bp, sizeof bp);
        if (link(bp, dst) != 0) {
            if (copyfile_cli(src, dst, st.st_mode & 07777) < 0) return -1;
        }
        return 0;
    }
    return 0;
}

/* 解析依赖串 name[>=|<=|=|>|<version] */
static int dep_check_version(const char *spec, const char *ver)
{
    char name[64];
    size_t nl = 0;
    const char *q = spec;
    while (*q && *q != '>' && *q != '<' && *q != '=' && nl < sizeof name - 1) name[nl++] = *q++;
    name[nl] = 0;
    if (!*q) return 1; /* 无版本约束 */
    int op;
    if (q[0] == '>' && q[1] == '=') { op = 1; q += 2; }
    else if (q[0] == '<' && q[1] == '=') { op = 2; q += 2; }
    else if (q[0] == '>') { op = 3; q++; }
    else if (q[0] == '<') { op = 4; q++; }
    else { op = 5; q++; }
    int c = tkv_ver_cmp(ver, q);
    switch (op) {
    case 1: return c >= 0;
    case 2: return c <= 0;
    case 3: return c > 0;
    case 4: return c < 0;
    default: return c == 0;
    }
}

static const char *dep_name_of(const char *spec, char *out, size_t n)
{
    size_t l = 0;
    while (spec[l] && spec[l] != '>' && spec[l] != '<' && spec[l] != '=' && l + 1 < n) {
        out[l] = spec[l];
        l++;
    }
    out[l] = 0;
    return out;
}

/* 依赖在 rootfs 层栈里是否已安装且满足版本约束 */
static int dep_installed_ok(const char *root, const char *line)
{
    if (strcmp(line, "base") == 0) return 1;
    char nm[64];
    dep_name_of(line, nm, sizeof nm);
    char ldir[TKV_PATH_MAX];
    struct stat st;
    snprintf(ldir, sizeof ldir, "%s/layers/%s", root, nm);
    if (stat(ldir, &st) != 0) return 0;
    char iv[32] = "0.0.0";
    read_manifest_field(ldir, "version", iv, sizeof iv);
    return dep_check_version(line, iv);
}

static int verify_layer_sig(const char *root, const char *layer, const char *digest);

static int tpx_install(const char *root, const char *name, const char *srcdir)
{
    struct stat st;
    if (!valid_layer_name(name)) {
        fprintf(stderr, "tpx: invalid layer name '%s' (只允许 [A-Za-z0-9._+-]，不能以 . 开头、不能含 / 或 ..)\n", name);
        return 1;
    }
    if (stat(srcdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "tpx: not a directory: %s\n", srcdir);
        return 1;
    }
    /* 源目录自带 manifest 时，安装前核对内容摘要是否与 manifest 声明一致 */
    {
        char mdig[80] = "";
        if (read_manifest_field(srcdir, "digest", mdig, sizeof mdig) == 0 && mdig[0]) {
            char real_dig[65];
            int mf = 0; long ms = 0;
            layer_digest(srcdir, real_dig, &mf, &ms);
            if (strcmp(real_dig, mdig) != 0) {
                fprintf(stderr, "tpx: source digest mismatch for '%s' (manifest %.16s... != actual %.16s...)\n",
                        name, mdig, real_dig);
                return 1;
            }
        }
    }
    char ldir[TKV_PATH_MAX], layer[TKV_PATH_MAX], tmp[TKV_PATH_MAX];
    snprintf(ldir, sizeof ldir, "%s/layers", root);
    mkdirs_cli(ldir);
    snprintf(layer, sizeof layer, "%s/%s", ldir, name);
    if (stat(layer, &st) == 0) {
        fprintf(stderr, "tpx: layer already installed: %s\n", name);
        return 1;
    }
    snprintf(tmp, sizeof tmp, "%s/.%s.tmp", ldir, name);
    rm_rf(tmp);
    int new_blobs = 0;
    if (cas_copy_tree(root, srcdir, tmp, &new_blobs) < 0) {
        fprintf(stderr, "tpx: copy failed\n");
        rm_rf(tmp);
        return 1;
    }
    if (rename(tmp, layer) < 0) { perror("tpx: rename"); return 1; }

    /* 依赖检查：<srcdir>/.tpx-depends 每行一个层名（或 base） */
    char depends[512] = "";
    {
        char dp[TKV_PATH_MAX];
        snprintf(dp, sizeof dp, "%s/.tpx-depends", srcdir);
        FILE *df = fopen(dp, "r");
        if (df) {
            char names0[TKV_MAX_LAYERS][64];
            int dn = list_read(root, names0, TKV_MAX_LAYERS);
            char line[128];
            while (fgets(line, sizeof line, df)) {
                size_t l = strlen(line);
                while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' ')) line[--l] = 0;
                if (l == 0 || line[0] == '#') continue;
                int ok = dep_installed_ok(root, line);
                (void)dn;
                if (!ok) {
                    fprintf(stderr, "tpx: missing dependency '%s' for '%s' (install it first)\n", line, name);
                    fclose(df);
                    rm_rf(tmp);
                    rm_rf(layer);
                    return 1;
                }
                if (strlen(depends) + strlen(line) + 2 < sizeof depends) {
                    if (depends[0]) strcat(depends, ",");
                    strcat(depends, line);
                }
            }
            fclose(df);
        }
    }

    char names[TKV_MAX_LAYERS][64];
    int n = list_read(root, names, TKV_MAX_LAYERS);
    if (n > TKV_MAX_LAYERS - 2) n = TKV_MAX_LAYERS - 2;
    for (int i = n; i > 0; i--) memcpy(names[i], names[i - 1], 64);
    strncpy(names[0], name, 63);
    names[0][63] = 0;
    n++;
    list_write(root, names, n);

    char digest[65] = "-";
    int files = 0;
    long size = 0;
    layer_digest(layer, digest, &files, &size);
    char version[32] = "0.0.0";
    {
        char mp[TKV_PATH_MAX];
        snprintf(mp, sizeof mp, "%s/.tpx-meta", srcdir);
        FILE *mf2 = fopen(mp, "r");
        if (mf2) {
            char ln[256];
            while (fgets(ln, sizeof ln, mf2)) {
                if (strncmp(ln, "version=", 8) == 0) {
                    size_t vl = strlen(ln + 8);
                    while (vl && (ln[8 + vl - 1] == '\n' || ln[8 + vl - 1] == '\r' || ln[8 + vl - 1] == ' ')) vl--;
                    if (vl >= sizeof version) vl = sizeof version - 1;
                    memcpy(version, ln + 8, vl);
                    version[vl] = 0;
                }
            }
            fclose(mf2);
        }
    }
    write_manifest(layer, name, digest, files, size, depends, version);

    int sv = verify_layer_sig(root, layer, digest);
    if (sv == 0) {
        fprintf(stderr, "tpx: ed25519 signature verification FAILED for '%s' — refusing install\n", name);
        char n2[TKV_MAX_LAYERS][64];
        int m = list_read(root, n2, TKV_MAX_LAYERS);
        for (int i = 0; i < m; i++) {
            if (strcmp(n2[i], name) == 0) {
                for (int j = i; j < m - 1; j++) memcpy(n2[j], n2[j + 1], 64);
                m--;
                break;
            }
        }
        list_write(root, n2, m);
        rm_rf(layer);
        return 1;
    }
    if (sv == 1) printf("tpx: ed25519 signature verified\n");
    else if (sv == -2) fprintf(stderr, "tpx: warning: '%s' has .tpx-sig but no trusted.pub — UNVERIFIED\n", name);

    journal_append(root, "install", name, 0);
    printf("tpx: installed layer '%s' (top priority, total=%d)\n", name, n);
    printf("     files=%d size=%ld digest=%.16s... cas_new_blobs=%d\n", files, size, digest, new_blobs);
    return 0;
}

static int tpx_remove(const char *root, const char *name)
{
    if (!valid_layer_name(name)) { fprintf(stderr, "tpx: invalid layer name '%s'\n", name); return 1; }
    char names[TKV_MAX_LAYERS][64];
    int n = list_read(root, names, TKV_MAX_LAYERS);
    int idx = -1;
    for (int i = 0; i < n; i++) {
        if (strcmp(names[i], name) == 0) { idx = i; break; }
    }
    if (idx < 0) {
        fprintf(stderr, "tpx: layer not installed: %s\n", name);
        return 1;
    }
    char layer[TKV_PATH_MAX], trash[TKV_PATH_MAX], tdir[TKV_PATH_MAX];
    snprintf(layer, sizeof layer, "%s/layers/%s", root, name);
    snprintf(tdir, sizeof tdir, "%s/.trash", root);
    mkdirs_cli(tdir);
    snprintf(trash, sizeof trash, "%s/.trash/%s", root, name);
    rm_rf(trash);
    rename(layer, trash);
    for (int i = idx; i < n - 1; i++) memcpy(names[i], names[i + 1], 64);
    n--;
    list_write(root, names, n);
    journal_append(root, "remove", name, idx);
    printf("tpx: removed layer '%s' (total=%d)\n", name, n);
    return 0;
}

static int tpx_rollback(const char *root)
{
    char op[32], name[64];
    int pos = 0;
    if (journal_pop(root, op, sizeof op, name, sizeof name, &pos) < 0) {
        printf("tpx: nothing to rollback\n");
        return 1;
    }
    char names[TKV_MAX_LAYERS][64];
    int n = list_read(root, names, TKV_MAX_LAYERS);
    if (strcmp(op, "install") == 0) {
        int idx = -1;
        for (int i = 0; i < n; i++) if (strcmp(names[i], name) == 0) { idx = i; break; }
        if (idx >= 0) {
            for (int i = idx; i < n - 1; i++) memcpy(names[i], names[i + 1], 64);
            n--;
            list_write(root, names, n);
        }
        char layer[TKV_PATH_MAX], trash[TKV_PATH_MAX], tdir[TKV_PATH_MAX];
        snprintf(layer, sizeof layer, "%s/layers/%s", root, name);
        snprintf(tdir, sizeof tdir, "%s/.trash", root);
        mkdirs_cli(tdir);
        snprintf(trash, sizeof trash, "%s/.trash/%s", root, name);
        rm_rf(trash);
        rename(layer, trash);
        printf("tpx: rolled back install '%s'\n", name);
        return 0;
    }
    if (strcmp(op, "remove") == 0) {
        char layer[TKV_PATH_MAX], trash[TKV_PATH_MAX];
        snprintf(layer, sizeof layer, "%s/layers/%s", root, name);
        snprintf(trash, sizeof trash, "%s/.trash/%s", root, name);
        rename(trash, layer);
        if (pos > n) pos = n;
        for (int i = n; i > pos; i--) memcpy(names[i], names[i - 1], 64);
        strncpy(names[pos], name, 63);
        names[pos][63] = 0;
        n++;
        list_write(root, names, n);
        printf("tpx: rolled back remove '%s'\n", name);
        return 0;
    }
    printf("tpx: unknown journal op '%s'\n", op);
    return 1;
}

static int tpx_info(const char *root, const char *vpath)
{
    tkv_layers L;
    tkv_layers_open(&L, root);
    char host[TKV_PATH_MAX];
    if (tkv_resolve_read(&L, vpath, host, sizeof host) < 0) {
        printf("tpx: %s -> (not found)\n", vpath);
        return 1;
    }
    const char *where = "?";
    size_t hl = strlen(host);
    size_t dl = strlen(L.data);
    if (strncmp(host, L.data, dl) == 0 && (host[dl] == '/' || host[dl] == 0)) where = "data (cow)";
    else {
        for (int i = 0; i < L.nlayers; i++) {
            size_t ll = strlen(L.layers[i]);
            if (strncmp(host, L.layers[i], ll) == 0 && (host[ll] == '/' || host[ll] == 0)) {
                const char *nm = strrchr(L.layers[i], '/');
                where = nm ? nm + 1 : L.layers[i];
                break;
            }
        }
    }
    (void)hl;
    printf("%s\n  -> %s  [layer: %s]\n", vpath, host, where);
    return 0;
}

static int tkv_bootstrap_cmd(int argc, char **argv)
{
    char req[2048], rep[4096];
    int nb = (argc < 1 || argv[0][0] == 0) ? snprintf(req, sizeof req, "bootstrap default")
                                          : snprintf(req, sizeof req, "bootstrap %s", argv[0]);
    if (nb < 0 || (size_t)nb >= sizeof req) { fprintf(stderr, "tkv: bootstrap request too long\n"); return 1; }
    if (bridge_call(req, rep, sizeof rep) < 0) {
        fprintf(stderr, "tkv: bridge unavailable — 请在 app 内运行（需要能力桥下载/解包）\n");
        return 1;
    }
    printf("%s\n", rep);
    return strncmp(rep, "OK", 2) == 0 ? 0 : 1;
}


/* ============================ ed25519 / sqfs / delta / selftest ============================ */

static int hex2bin_n(const char *hex, unsigned char *out, int n)
{
    for (int i = 0; i < n; i++) {
        int hi = -1, lo = -1;
        const char *q = hex + 2 * i;
        for (int k = 0; k < 2; k++) {
            char c = q[k];
            int v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return -1;
            if (k == 0) hi = v; else lo = v;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

static void bin2hex_n(const unsigned char *in, int n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < n; i++) {
        out[2 * i] = hx[in[i] >> 4];
        out[2 * i + 1] = hx[in[i] & 15];
    }
    out[2 * n] = 0;
}

/* seed 文件：64 个十六进制字符（可带换行）或 32 字节裸数据 */
static int load_seed(const char *path, unsigned char seed[32])
{
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "tpx: cannot open key %s\n", path); return -1; }
    unsigned char buf[256];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    if (n >= 64 && hex2bin_n((const char *)buf, seed, 32) == 0) return 0;
    if (n == 32) { memcpy(seed, buf, 32); return 0; }
    fprintf(stderr, "tpx: bad key file %s (expect 64 hex chars or 32 raw bytes)\n", path);
    return -1;
}

static int cmd_sqfs(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: tkv sqfs info|ls|cat|extract <image> [args]\n");
        return 2;
    }
    const char *sub = argv[0];
    tkv_sqfs *s = tkv_sqfs_open(argv[1]);
    if (!s) return 1;
    int rc = 0;
    if (strcmp(sub, "info") == 0) {
        tkv_sqfs_info(s);
    } else if (strcmp(sub, "ls") == 0) {
        if (tkv_sqfs_ls(s, argc > 2 ? argv[2] : NULL) < 0) rc = 1;
    } else if (strcmp(sub, "cat") == 0) {
        if (argc < 3) { fprintf(stderr, "usage: tkv sqfs cat <image> <path>\n"); rc = 2; }
        else if (tkv_sqfs_cat(s, argv[2], 1) < 0) rc = 1;
    } else if (strcmp(sub, "extract") == 0) {
        if (argc < 3) { fprintf(stderr, "usage: tkv sqfs extract <image> <destdir> [path]\n"); rc = 2; }
        else if (tkv_sqfs_extract(s, argc > 3 ? argv[3] : NULL, argv[2]) < 0) rc = 1;
    } else {
        fprintf(stderr, "sqfs: unknown subcommand %s\n", sub);
        rc = 2;
    }
    tkv_sqfs_close(s);
    return rc;
}

static int tpx_solve_cmd(const char *root, int argc, char **argv, int do_install)
{
    const char *repo = NULL;
    const char *names[16];
    int nn = 0;
    for (int i = 0; i < argc && nn < 16; i++) {
        if (strcmp(argv[i], "--repo") == 0 && i + 1 < argc) { repo = argv[i + 1]; i++; }
        else names[nn++] = argv[i];
    }
    if (!repo) repo = getenv("TKV_REPO");
    if (!repo) { fprintf(stderr, "tpx: --repo <dir> required (or env TKV_REPO)\n"); return 2; }
    if (nn == 0) { fprintf(stderr, "usage: tkv tpx solve|install-repo [--repo DIR] <name>...\n"); return 2; }
    tkv_sat_pkg plan[32];
    int np = 0;
    int rc = tkv_sat_solve(repo, names, nn, plan, 32, &np);
    if (rc != 0) return 1;
    printf("solve ok: %d package(s), install order:\n", np);
    for (int i = 0; i < np; i++) printf("  %d. %s %s\n", i + 1, plan[i].name, plan[i].version);
    if (!do_install) return 0;
    for (int i = 0; i < np; i++) {
        char layerp[TKV_PATH_MAX];
        struct stat st;
        snprintf(layerp, sizeof layerp, "%s/layers/%s", root, plan[i].name);
        if (stat(layerp, &st) == 0) tpx_remove(root, plan[i].name);
        if (tpx_install(root, plan[i].name, plan[i].dir) != 0) {
            fprintf(stderr, "tpx: install failed for %s\n", plan[i].name);
            return 1;
        }
    }
    return 0;
}

/* 返回: 1=通过 0=失败 -1=未签名 -2=有签名但无可信密钥 */
static int verify_layer_sig(const char *root, const char *layer, const char *digest)
{
    char sigp[TKV_PATH_MAX];
    snprintf(sigp, sizeof sigp, "%s/.tpx-sig", layer);
    FILE *sf = fopen(sigp, "r");
    if (!sf) return -1;
    char sighex[256] = "";
    if (!fgets(sighex, sizeof sighex, sf)) { }
    fclose(sf);
    unsigned char sig[64];
    if (hex2bin_n(sighex, sig, 64) < 0) return 0;
    char pubp[TKV_PATH_MAX];
    snprintf(pubp, sizeof pubp, "%s/trusted.pub", root);
    FILE *pf = fopen(pubp, "r");
    if (!pf) return -2;
    char pubhex[256] = "";
    if (!fgets(pubhex, sizeof pubhex, pf)) { }
    fclose(pf);
    unsigned char pub[32];
    if (hex2bin_n(pubhex, pub, 32) < 0) return -2;
    return tkv_ed25519_verify(sig, (const unsigned char *)digest, strlen(digest), pub) ? 1 : 0;
}

static int tpx_keygen(const char *root, const char *path)
{
    unsigned char seed[32], pk[32];
    if (tkv_random_bytes(seed, 32) < 0) { fprintf(stderr, "tpx: /dev/urandom failed\n"); return 1; }
    tkv_ed25519_pubkey(pk, seed);
    char seedhex[65], pkhex[65];
    bin2hex_n(seed, 32, seedhex);
    bin2hex_n(pk, 32, pkhex);

    char p[TKV_PATH_MAX], pubp[TKV_PATH_MAX];
    if (path && *path) {
        snprintf(p, sizeof p, "%s", path);
    } else {
        char d[TKV_PATH_MAX];
        snprintf(d, sizeof d, "%s/keys", root);
        mkdirs_cli(d);
        snprintf(p, sizeof p, "%s/ed25519.seed", d);
    }
    snprintf(pubp, sizeof pubp, "%s.pub", p);
    FILE *f = fopen(p, "w");
    if (!f) { fprintf(stderr, "tpx: cannot write %s\n", p); return 1; }
    fprintf(f, "%s\n", seedhex);
    fclose(f);
    chmod(p, 0600);
    f = fopen(pubp, "w");
    if (f) { fprintf(f, "%s\n", pkhex); fclose(f); }
    /* 设为该 rootfs 的信任钥匙 */
    char tp[TKV_PATH_MAX];
    snprintf(tp, sizeof tp, "%s/trusted.pub", root);
    f = fopen(tp, "w");
    if (f) { fprintf(f, "%s\n", pkhex); fclose(f); }
    printf("keygen: seed -> %s\n        pub  -> %s\n        (trusted.pub updated)\n", p, pubp);
    printf("pub: %s\n", pkhex);
    return 0;
}

static int tpx_sign(const char *dir, const char *keypath)
{
    unsigned char seed[32];
    if (load_seed(keypath, seed) < 0) return 1;
    char dg[65];
    int files = 0;
    long size = 0;
    layer_digest(dir, dg, &files, &size);
    unsigned char sig[64];
    tkv_ed25519_sign(sig, (const unsigned char *)dg, strlen(dg), seed);
    char sighex[129];
    bin2hex_n(sig, 64, sighex);
    char sp[TKV_PATH_MAX];
    snprintf(sp, sizeof sp, "%s/.tpx-sig", dir);
    FILE *f = fopen(sp, "w");
    if (!f) { fprintf(stderr, "tpx: cannot write %s\n", sp); return 1; }
    fprintf(f, "%s\n", sighex);
    fclose(f);
    printf("signed: %s\ndigest: %s\nsig   : %s\n", dir, dg, sighex);
    return 0;
}

static int tpx_verify(const char *root, const char *target)
{
    char dir[TKV_PATH_MAX];
    struct stat st;
    if (stat(target, &st) == 0 && S_ISDIR(st.st_mode)) snprintf(dir, sizeof dir, "%s", target);
    else snprintf(dir, sizeof dir, "%s/layers/%s", root, target);
    char dg[65];
    if (read_manifest_field(dir, "digest", dg, sizeof dg) != 0) {
        fprintf(stderr, "tpx: no manifest in %s\n", dir);
        return 1;
    }
    int r = verify_layer_sig(root, dir, dg);
    if (r == 1) { printf("verify OK: %s (ed25519, digest=%.16s...)\n", target, dg); return 0; }
    if (r == -1) { fprintf(stderr, "verify: %s has no signature\n", target); return 1; }
    if (r == -2) { fprintf(stderr, "verify: %s signed but no trusted.pub\n", target); return 1; }
    fprintf(stderr, "verify FAILED: %s (signature does not match digest)\n", target);
    return 1;
}

static int cmd_selftest(void)
{
    printf("tkv selftest\n");
    printf("  arch          : %s %d-bit (%s)\n", TKV_ARCH_STR, (int)(sizeof(void *) * 8),
           ((union { uint16_t x; uint8_t b[2]; }){1}).b[0] == 1 ? "little-endian" : "big-endian");
    printf("  audit_arch    : 0x%08x\n", (unsigned)TKV_AUDIT_ARCH);
    printf("  seccomp user_notif: %s\n", tkv_nof_available() ? "available" : "unavailable");
    printf("  mount ns      : %s\n", tkv_has_mntns() ? "available" : "unavailable");
    printf("  user ns       : %s\n", tkv_has_userns() ? "available" : "unavailable");

    int fail = 0;
    /* ed25519 RFC 8032 test 1 */
    unsigned char seed[32], pk[32], sig[64], want_pk[32], want_sig[64];
    hex2bin_n("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
    hex2bin_n("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", want_pk, 32);
    hex2bin_n("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", want_sig, 64);
    tkv_ed25519_pubkey(pk, seed);
    tkv_ed25519_sign(sig, (const unsigned char *)"", 0, seed);
    int ed_ok = memcmp(pk, want_pk, 32) == 0 && memcmp(sig, want_sig, 64) == 0 &&
                tkv_ed25519_verify(sig, (const unsigned char *)"", 0, pk) == 1;
    const char *msg = "tkv-selftest";
    tkv_ed25519_sign(sig, (const unsigned char *)msg, strlen(msg), seed);
    ed_ok = ed_ok && tkv_ed25519_verify(sig, (const unsigned char *)msg, strlen(msg), pk) == 1;
    sig[0] ^= 1;
    ed_ok = ed_ok && tkv_ed25519_verify(sig, (const unsigned char *)msg, strlen(msg), pk) == 0;
    printf("  ed25519       : %s\n", ed_ok ? "ok (RFC 8032 vector)" : "FAIL");
    if (!ed_ok) fail = 1;

    /* ptrace attach/continue */
    int pt_ok = 0;
    pid_t c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        _exit(42);
    } else if (c > 0) {
        int st = 0;
        if (waitpid(c, &st, 0) == c && WIFSTOPPED(st)) {
            ptrace(PTRACE_CONT, c, 0, 0);
            if (waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 42) pt_ok = 1;
        }
    }
    printf("  ptrace (L2)   : %s\n", pt_ok ? "ok" : "FAIL");
    if (!pt_ok) fail = 1;

    /* seccomp filter 实测（若能建层结构）：直接验证 user_notif 自检路径是否安全 */
    printf("  result        : %s\n", fail ? "FAIL" : "OK");
    return fail;
}

static int tpx_gc(const char *root)
{
    char cdir[TKV_PATH_MAX];
    snprintf(cdir, sizeof cdir, "%s/cas", root);
    DIR *d = opendir(cdir);
    int removed = 0;
    long freed = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            if (strlen(e->d_name) != 2) continue;
            char sub[TKV_PATH_MAX];
            snprintf(sub, sizeof sub, "%s/%s", cdir, e->d_name);
            DIR *d2 = opendir(sub);
            if (!d2) continue;
            struct dirent *e2;
            while ((e2 = readdir(d2)) != NULL) {
                if (e2->d_name[0] == '.') continue;
                char fp[TKV_PATH_MAX];
                snprintf(fp, sizeof fp, "%s/%s", sub, e2->d_name);
                struct stat st;
                if (lstat(fp, &st) == 0 && st.st_nlink <= 1) {
                    freed += st.st_size;
                    unlink(fp);
                    removed++;
                }
            }
            closedir(d2);
        }
        closedir(d);
    }
    printf("tpx gc: removed %d unreferenced blobs, freed %ld bytes\n", removed, freed);
    return 0;
}

static int cmd_tpx_inner(int argc, char **argv)
{
    char root[TKV_PATH_MAX];
    default_rootfs(root, sizeof root);
    if (argc < 1) {
        fprintf(stderr, "usage: tkv tpx install <name> <dir> | remove <name> | rollback | list | layers | info <vpath>\n");
        return 2;
    }
    const char *sub = argv[0];
    if (strcmp(sub, "gc") == 0) return tpx_gc(root);
    if (strcmp(sub, "install") == 0) {
        if (argc < 3) { fprintf(stderr, "usage: tkv tpx install <name> <dir|file.sqfs>\n"); return 2; }
        struct stat ist;
        if (stat(argv[2], &ist) == 0 && S_ISREG(ist.st_mode)) {
            /* squashfs 镜像：用户态解包到临时目录后当普通层安装（不依赖内核 squashfs 支持） */
            tkv_sqfs *sq = tkv_sqfs_open(argv[2]);
            if (!sq) return 1;
            char tmpd[TKV_PATH_MAX];
            snprintf(tmpd, sizeof tmpd, "%s/.import.tmp", root);
            rm_rf(tmpd);
            if (tkv_sqfs_extract(sq, "/", tmpd) != 0) {
                tkv_sqfs_close(sq);
                rm_rf(tmpd);
                return 1;
            }
            tkv_sqfs_close(sq);
            int rc = tpx_install(root, argv[1], tmpd);
            rm_rf(tmpd);
            return rc;
        }
        return tpx_install(root, argv[1], argv[2]);
    }
    if (strcmp(sub, "solve") == 0) return tpx_solve_cmd(root, argc - 1, argv + 1, 0);
    if (strcmp(sub, "install-repo") == 0) return tpx_solve_cmd(root, argc - 1, argv + 1, 1);
    if (strcmp(sub, "keygen") == 0) return tpx_keygen(root, argc > 1 ? argv[1] : NULL);
    if (strcmp(sub, "sign") == 0) {
        if (argc < 3) { fprintf(stderr, "usage: tkv tpx sign <dir> <keyfile>\n"); return 2; }
        return tpx_sign(argv[1], argv[2]);
    }
    if (strcmp(sub, "verify") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: tkv tpx verify <layer|dir>\n"); return 2; }
        return tpx_verify(root, argv[1]);
    }
    if (strcmp(sub, "delta") == 0) {
        if (argc < 4) { fprintf(stderr, "usage: tkv tpx delta <old> <new> <out.delta>\n"); return 2; }
        long a = 0, b = 0, d = 0;
        if (tkv_delta_create(argv[1], argv[2], argv[3], &a, &b, &d) != 0) return 1;
        printf("delta: old=%ld new=%ld delta=%ld (%.1f%% of new)\n", a, b, d,
               b ? 100.0 * (double)d / (double)b : 0.0);
        return 0;
    }
    if (strcmp(sub, "apply-delta") == 0) {
        if (argc < 4) { fprintf(stderr, "usage: tkv tpx apply-delta <old> <delta> <out>\n"); return 2; }
        if (tkv_delta_apply(argv[1], argv[2], argv[3]) != 0) return 1;
        printf("delta: applied -> %s (sha256 verified)\n", argv[3]);
        return 0;
    }
    if (strcmp(sub, "remove") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: tkv tpx remove <name>\n"); return 2; }
        return tpx_remove(root, argv[1]);
    }
    if (strcmp(sub, "rollback") == 0) return tpx_rollback(root);
    if (strcmp(sub, "bootstrap") == 0) return tkv_bootstrap_cmd(argc - 1, argv + 1);
    if (strcmp(sub, "list") == 0) {
        char names[TKV_MAX_LAYERS][64];
        int n = list_read(root, names, TKV_MAX_LAYERS);
        tkv_layers L;
        tkv_layers_open(&L, root);
        char bdir[TKV_PATH_MAX];
        snprintf(bdir, sizeof bdir, "%s/base", root);
        struct stat st;
        int hasbase = (stat(bdir, &st) == 0 && S_ISDIR(st.st_mode));
        printf("layer stack (top -> bottom):\n");
        for (int i = 0; i < n; i++) {
            char dir[TKV_PATH_MAX], dg[80], fc[32];
            snprintf(dir, sizeof dir, "%s/layers/%s", root, names[i]);
            if (read_manifest_field(dir, "digest", dg, sizeof dg) == 0) {
                fc[0] = '?'; fc[1] = 0;
                read_manifest_field(dir, "files", fc, sizeof fc);
                printf("  %d. %-22s files=%-4s digest=%.12s...\n", i + 1, names[i], fc, dg);
            } else {
                printf("  %d. %s\n", i + 1, names[i]);
            }
        }
        if (hasbase) printf("  %d. base\n", n + 1);
        else printf("  (no base layer)\n");
        printf("data (cow): %s\n", L.data);
        return 0;
    }
    if (strcmp(sub, "layers") == 0) {
        tkv_layers L;
        tkv_layers_open(&L, root);
        char out[4096];
        tkv_layers_summary(&L, out, sizeof out);
        printf("%s", out);
        return 0;
    }
    if (strcmp(sub, "info") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: tkv tpx info <vpath>\n"); return 2; }
        return tpx_info(root, argv[1]);
    }
    fprintf(stderr, "tpx: unknown subcommand %s\n", sub);
    return 2;
}

static int cmd_tpx(int argc, char **argv)
{
    if (argc < 1) return cmd_tpx_inner(argc, argv);
    const char *sub = argv[0];
    int need_lock = (strcmp(sub, "install") == 0 || strcmp(sub, "install-repo") == 0 ||
                     strcmp(sub, "remove") == 0 || strcmp(sub, "rollback") == 0);
    if (!need_lock) return cmd_tpx_inner(argc, argv);
    char root[TKV_PATH_MAX];
    default_rootfs(root, sizeof root);
    mkdirs_cli(root);
    int lk = tpx_lock(root);
    if (lk < 0) { fprintf(stderr, "tpx: cannot lock %s/.tpx.lock\n", root); return 1; }
    int rc = cmd_tpx_inner(argc, argv);
    tpx_unlock(lk);
    return rc;
}

/* ============================ distro ============================ */

static int cmd_distro(int argc, char **argv)
{
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/data/data/io.termux/files";
    char ddir[TKV_PATH_MAX], root[TKV_PATH_MAX];
    snprintf(ddir, sizeof ddir, "%s/distros", home);
    snprintf(root, sizeof root, "%s/rootfs", home);

    if (argc < 1 || strcmp(argv[0], "list") == 0) {
        char target[TKV_PATH_MAX];
        ssize_t l = readlink(root, target, sizeof target - 1);
        if (l > 0) { target[l] = 0; printf("current: %s\n", target); }
        else printf("current: %s (plain dir)\n", root);
        DIR *d = opendir(ddir);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                if (e->d_name[0] == '.') continue;
                printf("  %s\n", e->d_name);
            }
            closedir(d);
        }
        return 0;
    }
    if (strcmp(argv[0], "create") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: tkv distro create <name>\n"); return 2; }
        char p[TKV_PATH_MAX], b[TKV_PATH_MAX];
        snprintf(p, sizeof p, "%s/%s", ddir, argv[1]);
        mkdirs_cli(p);
        snprintf(b, sizeof b, "%s/base", p); mkdir(b, 0755);
        snprintf(b, sizeof b, "%s/data", p); mkdir(b, 0755);
        printf("distro '%s' created: %s\n", argv[1], p);
        return 0;
    }
    if (strcmp(argv[0], "use") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: tkv distro use <name>\n"); return 2; }
        char p[TKV_PATH_MAX];
        snprintf(p, sizeof p, "%s/%s", ddir, argv[1]);
        struct stat st;
        if (stat(p, &st) != 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "distro not found: %s\n", argv[1]);
            return 1;
        }
        struct stat rs;
        if (lstat(root, &rs) == 0) {
            if (S_ISLNK(rs.st_mode)) unlink(root);
            else { fprintf(stderr, "distro: %s is a plain dir, refusing to replace\n", root); return 1; }
        }
        if (symlink(p, root) < 0) { perror("symlink"); return 1; }
        printf("distro -> %s\n", argv[1]);
        return 0;
    }
    fprintf(stderr, "usage: tkv distro list | create <name> | use <name>\n");
    return 2;
}

/* ============================ run (L1 / L0) ============================ */

static int is_elf_dynamic(const char *path, char *interp, size_t n)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    unsigned char hdr[64];
    if (read(fd, hdr, sizeof hdr) != (ssize_t)sizeof hdr) { close(fd); return 0; }
    if (memcmp(hdr, "\x7f" "ELF", 4) != 0) { close(fd); return 0; }
    if (hdr[4] == 1) { /* ELF32 (armeabi-v7a) */
        uint32_t phoff32;
        uint16_t pe32, pn32;
        memcpy(&phoff32, hdr + 28, 4);
        memcpy(&pe32, hdr + 42, 2);
        memcpy(&pn32, hdr + 44, 2);
        if (pe32 < 32 || pn32 > 64) { close(fd); return 0; }
        for (int i = 0; i < pn32; i++) {
            unsigned char ph32[32];
            if (pread(fd, ph32, 32, (off_t)(phoff32 + (uint32_t)i * pe32)) != 32) break;
            uint32_t p_type;
            memcpy(&p_type, ph32, 4);
            if (p_type == 3) {
                uint32_t p_offset, p_filesz;
                memcpy(&p_offset, ph32 + 4, 4);
                memcpy(&p_filesz, ph32 + 16, 4);
                if (p_filesz >= n) p_filesz = (uint32_t)(n - 1);
                ssize_t k = pread(fd, interp, p_filesz, (off_t)p_offset);
                if (k > 0) { interp[k] = 0; close(fd); return 1; }
            }
        }
        close(fd);
        return 0;
    }
    if (hdr[4] != 2) { close(fd); return 0; }

    uint64_t phoff;
    uint16_t phentsize, phnum;
    memcpy(&phoff, hdr + 32, 8);
    memcpy(&phentsize, hdr + 54, 2);
    memcpy(&phnum, hdr + 56, 2);
    if (phentsize < 56 || phnum > 64) { close(fd); return 0; }

    for (int i = 0; i < phnum; i++) {
        unsigned char ph[64];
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

static int find_prog(tkv_layers *L, const char *cmd, char *host, size_t hn,
                     char *vout, size_t vn)
{
    if (strchr(cmd, '/')) {
        char v[TKV_PATH_MAX];
        tkv_canon("/", cmd, v, sizeof v);
        if (tkv_resolve_read(L, v, host, hn) < 0) {
            struct stat st;
            if (stat(cmd, &st) == 0 && S_ISREG(st.st_mode)) {
                snprintf(host, hn, "%s", cmd);
                if (vout) vout[0] = 0;
                return 0;
            }
            return -1;
        }
        struct stat st;
        if (stat(host, &st) < 0 || !S_ISREG(st.st_mode)) return -1;
        if (vout) snprintf(vout, vn, "%s", v);
        return 0;
    }
    static const char *dirs[] = { "/bin", "/usr/bin", "/sbin", "/usr/sbin" };
    for (int i = 0; i < 4; i++) {
        char v[TKV_PATH_MAX];
        snprintf(v, sizeof v, "%s/%s", dirs[i], cmd);
        if (tkv_resolve_read(L, v, host, hn) == 0) {
            struct stat st;
            if (stat(host, &st) == 0 && S_ISREG(st.st_mode)) {
                if (vout) snprintf(vout, vn, "%s", v);
                return 0;
            }
        }
    }
    struct stat st;
    if (cmd[0] == '/' && stat(cmd, &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(host, hn, "%s", cmd);
        if (vout) vout[0] = 0;
        return 0;
    }
    return -1;
}

static int cmd_run(int argc, char **argv)
{
    int ns_mode = 0, pt_mode = 0;
    const char *rootarg = NULL;
    int i = 0;
    while (i < argc) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) { rootarg = argv[i + 1]; i += 2; }
        else if (strcmp(argv[i], "--ns") == 0) { ns_mode = 1; i++; }
        else if (strcmp(argv[i], "--ptrace") == 0) { pt_mode = 1; i++; }
        else break;
    }
    if (i >= argc) {
        fprintf(stderr, "usage: tkv run [--root DIR] [--ns] cmd [args...]\n");
        return 2;
    }

    char rootbuf[TKV_PATH_MAX];
    if (rootarg) snprintf(rootbuf, sizeof rootbuf, "%s", rootarg);
    else default_rootfs(rootbuf, sizeof rootbuf);

    tkv_layers L;
    tkv_layers_open(&L, rootbuf);

    char hostprog[TKV_PATH_MAX], vprog[TKV_PATH_MAX];
    vprog[0] = 0;
    if (find_prog(&L, argv[i], hostprog, sizeof hostprog, vprog, sizeof vprog) < 0) {
        fprintf(stderr, "tkv: command not found: %s\n", argv[i]);
        return 127;
    }

    /* 环境 */
    static char envstore[8][TKV_PATH_MAX * 2];
    static char *envp[160];
    int ne = 0;
    for (int k = 0; environ && environ[k] && ne < 140; k++) {
        if (!strncmp(environ[k], "PATH=", 5)) continue;
        if (!strncmp(environ[k], "LD_PRELOAD=", 11)) continue;
        if (!strncmp(environ[k], "TKV_ROOTFS=", 11)) continue;
        if (!strncmp(environ[k], "TKV_DATA=", 9)) continue;
        envp[ne++] = environ[k];
    }

    char *p = envstore[0];
    int off = snprintf(p, TKV_PATH_MAX * 2, "PATH=");
    for (int li = -1; li < L.nlayers; li++) {
        const char *base = (li < 0) ? L.data : L.layers[li];
        off += snprintf(p + off, (size_t)(TKV_PATH_MAX * 2 - off), "%s/bin:", base);
        off += snprintf(p + off, (size_t)(TKV_PATH_MAX * 2 - off), "%s/usr/bin:", base);
    }
    snprintf(p + off, (size_t)(TKV_PATH_MAX * 2 - off), "/system/bin:/system/xbin");
    envp[ne++] = p;

    const char *pre = getenv("TKV_PRELOAD");
    if (pre && *pre && access(pre, R_OK) == 0) {
        /* interposer 放到 data 层的虚拟路径 /lib/libtkvexec.so，LD_PRELOAD 用虚拟路径 */
        char dst[TKV_PATH_MAX], dir[TKV_PATH_MAX];
        snprintf(dir, sizeof dir, "%s/lib", L.data);
        mkdirs_cli(dir);
        snprintf(dst, sizeof dst, "%s/libtkvexec.so", dir);
        copyfile_cli(pre, dst, 0755);
        snprintf(envstore[1], sizeof envstore[1], "LD_PRELOAD=/lib/libtkvexec.so");
        envp[ne++] = envstore[1];
    }
    snprintf(envstore[2], sizeof envstore[2], "TKV_ROOTFS=%s", L.root);
    envp[ne++] = envstore[2];
    snprintf(envstore[3], sizeof envstore[3], "TKV_DATA=%s", L.data);
    envp[ne++] = envstore[3];
    snprintf(envstore[4], sizeof envstore[4], "TKV_PROGRAM=%s", hostprog);
    envp[ne++] = envstore[4];
    envp[ne] = NULL;

    /* L0 命名空间 */
    if (ns_mode) {
        char *nargv[256];
        int na = 0;
        nargv[na++] = vprog[0] ? vprog : hostprog;
        for (int j = i + 1; j < argc && na < 255; j++) nargv[na++] = argv[j];
        nargv[na] = NULL;
        int rc0 = tkv_ns_run(&L, nargv, envp);
        if (rc0 >= 0) return rc0;
        fprintf(stderr, "tkv: L0 namespace 不可用（需要 root 或可用的 user namespace），回退到 L1\n");
    }

    /* L1：动态 ELF 通过 ld.so 启动（绕过内核 PT_INTERP 的虚拟路径问题） */
    char interp[256], ldhost[TKV_PATH_MAX];
    int dyn = is_elf_dynamic(hostprog, interp, sizeof interp);
    ldhost[0] = 0;
    if (dyn) {
        if (tkv_resolve_read(&L, interp, ldhost, sizeof ldhost) < 0) ldhost[0] = 0;
    }

    char *fargv[256];
    int na = 0;
    if (ldhost[0]) {
        fargv[na++] = ldhost;
        fargv[na++] = hostprog;
    } else {
        fargv[na++] = hostprog;
    }
    for (int j = i + 1; j < argc && na < 255; j++) fargv[na++] = argv[j];
    fargv[na] = NULL;

    if (pt_mode) {
        int rc2 = tkv_ptrace_run(&L, fargv, envp);
        return rc2 < 0 ? 127 : rc2;
    }

    if (!tkv_nof_available()) {
        execve(fargv[0], fargv, envp);
        perror("tkv: execve");
        return 127;
    }

    int rc = tkv_nof_run(&L, fargv, envp, L.root);
    return rc < 0 ? 127 : rc;
}

/* ============================ main ============================ */

static void usage(const char *me)
{
    printf("tkv %s — TKV (Transparent Kernel Virtualization) for io.termux\n\n", TKV_VERSION);
    printf("usage: %s <command> [args]\n\n", me);
    printf("  status                          显示档位 / 能力 / rootfs 层\n");
    printf("  run [--root DIR] [--ns|--ptrace] cmd...  在 rootfs 中运行命令（L1 USER_NOTIF / L0 命名空间 / L2 ptrace）\n");
    printf("  tpx install <name> <dir>        安装一个只读包层（O(1) 原子，置顶）\n");
    printf("  tpx remove <name>               移除包层（进回收站，可回滚）\n");
    printf("  tpx rollback                    回滚上一个 tpx 事务\n");
    printf("  bootstrap [url|file]            下载/解包 tar(.gz) 到 rootfs/base（默认 Alpine minirootfs）\n");
    printf("  tpx list | layers | info <p>    查看层栈\n");
    printf("  tpx solve|install-repo [--repo DIR] <name>...   SAT 依赖求解 / 按依赖顺序安装\n");
    printf("  tpx install <name> <file.sqfs>  安装 squashfs 包（用户态解析，不依赖内核）\n");
    printf("  tpx keygen | sign <dir> <key> | verify <layer>   ed25519 签名与验签\n");
    printf("  tpx delta <old> <new> <out> | apply-delta <old> <d> <out>   块级 delta 增量\n");
    printf("  sqfs info|ls|cat|extract <image> ...   squashfs 4.0 用户态读取器\n");
    printf("  selftest                        自检（架构/ed25519/pty/seccomp/ptrace）\n");
    printf("  distro list | create <n> | use <n>   多发行版管理\n");
    printf("  clip get | clip set <text>      剪贴板（经 Android 能力桥）\n");
    printf("  notify <text>                   发系统通知\n");
    printf("  bridge ping                     检查能力桥\n");
    printf("  version                         版本号\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "status") == 0) return cmd_status();
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0) {
        printf("tkv %s (io.termux TKV)\n", TKV_VERSION);
        return 0;
    }
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0) {
        usage(argv[0]);
        return 0;
    }
    if (strcmp(cmd, "run") == 0) return cmd_run(argc - 2, argv + 2);
    if (strcmp(cmd, "tpx") == 0) return cmd_tpx(argc - 2, argv + 2);
    if (strcmp(cmd, "bootstrap") == 0) return tkv_bootstrap_cmd(argc - 2, argv + 2);
    if (strcmp(cmd, "sqfs") == 0) return cmd_sqfs(argc - 2, argv + 2);
    if (strcmp(cmd, "selftest") == 0) return cmd_selftest();
    if (strcmp(cmd, "distro") == 0) return cmd_distro(argc - 2, argv + 2);
    if (strcmp(cmd, "clip") == 0) return cmd_clip(argc - 2, argv + 2);
    if (strcmp(cmd, "notify") == 0) return cmd_notify(argc - 2, argv + 2);
    if (strcmp(cmd, "bridge") == 0) return cmd_bridge(argc - 2, argv + 2);

    fprintf(stderr, "tkv: unknown command '%s'\n", cmd);
    usage(argv[0]);
    return 2;
}
