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

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#define TKV_VERSION "1.0.0"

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
        if (copyfile_cli(src, dst, st.st_mode & 07777) < 0) return -1;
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

static int bridge_port(void)
{
    const char *h = getenv("HOME");
    if (!h || !*h) h = "/data/data/io.termux/files";
    char p[TKV_PATH_MAX];
    snprintf(p, sizeof p, "%s/.tkv-bridge", h);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    int port = 0;
    if (fscanf(f, "%d", &port) != 1) port = -1;
    fclose(f);
    return port;
}

static int bridge_call(const char *req, char *rep, size_t rn)
{
    int port = bridge_port();
    if (port <= 0) return -1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) { close(s); return -1; }
    size_t rl = strlen(req);
    if (write(s, req, rl) < 0 || write(s, "\n", 1) < 0) { close(s); return -1; }
    size_t got = 0;
    while (got + 1 < rn) {
        ssize_t n = read(s, rep + got, rn - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
        if (memchr(rep, '\n', got)) break;
    }
    close(s);
    rep[got] = 0;
    char *nl = strchr(rep, '\n');
    if (nl) *nl = 0;
    char *cr = strchr(rep, '\r');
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
        snprintf(req, l * 2 + 128, "clip set %s", b64);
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
    snprintf(req, l * 2 + 128, "notify %s", b64);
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
    const char *tier = mnt ? "L0 NS" : (nof ? "L1 NOF" : "L2 PT");
    const char *tierdesc = mnt ? "namespace + pivot_root (zero overhead)"
                               : (nof ? "seccomp USER_NOTIF (no ptrace)" : "ptrace fallback");

    char root[TKV_PATH_MAX];
    default_rootfs(root, sizeof root);
    tkv_layers L;
    tkv_layers_open(&L, root);

    printf("TKV %s · tier %s  (%s)\n", TKV_VERSION, tier, tierdesc);
    printf("kernel : %s %s\n", u.release, u.machine);
    printf("caps   : user_notif=%d mount_ns=%d user_ns=%d\n", nof, mnt, usr);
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

static int tpx_install(const char *root, const char *name, const char *srcdir)
{
    struct stat st;
    if (stat(srcdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "tpx: not a directory: %s\n", srcdir);
        return 1;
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
    if (copy_tree(srcdir, tmp) < 0) {
        fprintf(stderr, "tpx: copy failed\n");
        rm_rf(tmp);
        return 1;
    }
    if (rename(tmp, layer) < 0) { perror("tpx: rename"); return 1; }

    char names[64][64];
    int n = list_read(root, names, 64);
    if (n > 62) n = 62;
    for (int i = n; i > 0; i--) memcpy(names[i], names[i - 1], 64);
    strncpy(names[0], name, 63);
    names[0][63] = 0;
    n++;
    list_write(root, names, n);
    journal_append(root, "install", name, 0);
    printf("tpx: installed layer '%s' (top priority, total=%d)\n", name, n);
    return 0;
}

static int tpx_remove(const char *root, const char *name)
{
    char names[64][64];
    int n = list_read(root, names, 64);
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
    char names[64][64];
    int n = list_read(root, names, 64);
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

static int cmd_tpx(int argc, char **argv)
{
    char root[TKV_PATH_MAX];
    default_rootfs(root, sizeof root);
    if (argc < 1) {
        fprintf(stderr, "usage: tkv tpx install <name> <dir> | remove <name> | rollback | list | layers | info <vpath>\n");
        return 2;
    }
    const char *sub = argv[0];
    if (strcmp(sub, "install") == 0) {
        if (argc < 3) { fprintf(stderr, "usage: tkv tpx install <name> <dir>\n"); return 2; }
        return tpx_install(root, argv[1], argv[2]);
    }
    if (strcmp(sub, "remove") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: tkv tpx remove <name>\n"); return 2; }
        return tpx_remove(root, argv[1]);
    }
    if (strcmp(sub, "rollback") == 0) return tpx_rollback(root);
    if (strcmp(sub, "list") == 0) {
        char names[64][64];
        int n = list_read(root, names, 64);
        tkv_layers L;
        tkv_layers_open(&L, root);
        char bdir[TKV_PATH_MAX];
        snprintf(bdir, sizeof bdir, "%s/base", root);
        struct stat st;
        int hasbase = (stat(bdir, &st) == 0 && S_ISDIR(st.st_mode));
        printf("layer stack (top -> bottom):\n");
        for (int i = 0; i < n; i++) printf("  %d. %s\n", i + 1, names[i]);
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
    int ns_mode = 0;
    const char *rootarg = NULL;
    int i = 0;
    while (i < argc) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) { rootarg = argv[i + 1]; i += 2; }
        else if (strcmp(argv[i], "--ns") == 0) { ns_mode = 1; i++; }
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
        pid_t pid = fork();
        if (pid == 0) {
            tkv_ns_run(&L, nargv, envp);
            _exit(127);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        if (WIFEXITED(st)) return WEXITSTATUS(st);
        if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
        return 1;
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
    printf("  run [--root DIR] [--ns] cmd...  在 rootfs 中运行命令（L1 USER_NOTIF / L0 命名空间）\n");
    printf("  tpx install <name> <dir>        安装一个只读包层（O(1) 原子，置顶）\n");
    printf("  tpx remove <name>               移除包层（进回收站，可回滚）\n");
    printf("  tpx rollback                    回滚上一个 tpx 事务\n");
    printf("  tpx list | layers | info <p>    查看层栈\n");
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
    if (strcmp(cmd, "distro") == 0) return cmd_distro(argc - 2, argv + 2);
    if (strcmp(cmd, "clip") == 0) return cmd_clip(argc - 2, argv + 2);
    if (strcmp(cmd, "notify") == 0) return cmd_notify(argc - 2, argv + 2);
    if (strcmp(cmd, "bridge") == 0) return cmd_bridge(argc - 2, argv + 2);

    fprintf(stderr, "tkv: unknown command '%s'\n", cmd);
    usage(argv[0]);
    return 2;
}
