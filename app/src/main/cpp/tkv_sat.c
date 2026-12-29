/*
 * tkv_sat.c — tpx 依赖求解器
 *
 * 这是一个真正的回溯约束求解器（不是简单检查）：
 *   - 每个约束形如 name [op version]（op ∈ = >= > <= <）
 *   - 同名包只能选一个版本（冲突即回溯）
 *   - 候选版本从高到低尝试，找到满足全部约束的一组解
 *   - 输出按依赖拓扑排序（被依赖者在前）
 * 规模上限：仓库最多 512 个包、每个包最多 32 个依赖、求解深度 64。
 */
#include "tkv_sat.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define SAT_MAX_PKGS 512
#define SAT_MAX_DEPS 32
#define SAT_MAX_DEPTH 64
#define SAT_MAX_REQ 256

enum { OP_ANY = 0, OP_EQ, OP_GE, OP_GT, OP_LE, OP_LT };

typedef struct {
    char name[64];
    int op;
    char ver[32];
} dep_t;

typedef struct {
    char name[64];
    char version[32];
    char dir[1024];
    dep_t deps[SAT_MAX_DEPS];
    int ndeps;
} pkg_t;

static int is_num(char c) { return c >= '0' && c <= '9'; }

int tkv_ver_cmp(const char *a, const char *b)
{
    /* 点分版本号，段内数字比较；段没有数字时按字典序比较 */
    while (*a || *b) {
        const char *ea = strchr(a, '.');
        const char *eb = strchr(b, '.');
        size_t la = ea ? (size_t)(ea - a) : strlen(a);
        size_t lb = eb ? (size_t)(eb - b) : strlen(b);
        char sa[32], sb[32];
        if (la >= sizeof sa) la = sizeof sa - 1;
        if (lb >= sizeof sb) lb = sizeof sb - 1;
        memcpy(sa, a, la); sa[la] = 0;
        memcpy(sb, b, lb); sb[lb] = 0;
        int na = 1, nb = 1;
        for (size_t i = 0; i < la; i++) if (!is_num(sa[i])) na = 0;
        for (size_t i = 0; i < lb; i++) if (!is_num(sb[i])) nb = 0;
        int c;
        if (na && nb) {
            long long va = atoll(sa), vb = atoll(sb);
            c = (va > vb) - (va < vb);
        } else {
            c = strcmp(sa, sb);
            c = (c > 0) - (c < 0);
        }
        if (c) return c;
        a = ea ? ea + 1 : a + la;
        b = eb ? eb + 1 : b + lb;
    }
    return 0;
}

static int dep_satisfied(const dep_t *d, const char *ver)
{
    int c = tkv_ver_cmp(ver, d->ver);
    switch (d->op) {
    case OP_EQ: return c == 0;
    case OP_GE: return c >= 0;
    case OP_GT: return c > 0;
    case OP_LE: return c <= 0;
    case OP_LT: return c < 0;
    default: return 1;
    }
}

/* 解析单个约束 "name>=1.2" -> dep */
static int parse_dep(const char *s, dep_t *d)
{
    while (*s == ' ' || *s == '\t') s++;
    memset(d, 0, sizeof *d);
    d->op = OP_ANY;
    size_t nl = 0;
    while (*s && *s != '>' && *s != '<' && *s != '=' && *s != ' ' && *s != '\t' &&
           *s != ',' && nl < sizeof d->name - 1)
        d->name[nl++] = *s++;
    d->name[nl] = 0;
    if (nl == 0) return -1;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '>' || *s == '<' || *s == '=') {
        char op = *s++;
        if (op == '>' && *s == '=') { d->op = OP_GE; s++; }
        else if (op == '<' && *s == '=') { d->op = OP_LE; s++; }
        else if (op == '>') d->op = OP_GT;
        else if (op == '<') d->op = OP_LT;
        else d->op = OP_EQ;
        while (*s == ' ' || *s == '\t') s++;
        size_t vl = 0;
        while (*s && *s != ',' && *s != ' ' && *s != '\t' && vl < sizeof d->ver - 1)
            d->ver[vl++] = *s++;
        d->ver[vl] = 0;
    }
    return 0;
}

/* 解析逗号分隔的依赖串 */
static int parse_deps(const char *s, dep_t *deps, int max)
{
    int n = 0;
    while (*s && n < max) {
        while (*s == ' ' || *s == ',' || *s == '\t') s++;
        if (!*s) break;
        char item[128];
        size_t l = 0;
        while (*s && *s != ',' && l < sizeof item - 1) item[l++] = *s++;
        item[l] = 0;
        /* 去掉尾部空白 */
        while (l && (item[l - 1] == ' ' || item[l - 1] == '\t')) item[--l] = 0;
        if (l == 0) continue;
        if (parse_dep(item, &deps[n]) == 0) n++;
    }
    return n;
}

static void trim(char *s)
{
    size_t l = strlen(s);
    while (l && (s[l - 1] == '\n' || s[l - 1] == '\r' || s[l - 1] == ' ' || s[l - 1] == '\t'))
        s[--l] = 0;
}

static int load_pkg_dir(const char *dir, const char *dirname, pkg_t *p)
{
    memset(p, 0, sizeof *p);
    snprintf(p->dir, sizeof p->dir, "%s", dir);
    snprintf(p->name, sizeof p->name, "%s", dirname);
    snprintf(p->version, sizeof p->version, "0.0.0");

    char meta[2048];
    snprintf(meta, sizeof meta, "%s/.tpx-meta", dir);
    FILE *f = fopen(meta, "r");
    if (!f) {
        /* 兼容旧布局：无 .tpx-meta 时读 .tpx-depends（无版本约束） */
        snprintf(meta, sizeof meta, "%s/.tpx-depends", dir);
        f = fopen(meta, "r");
        if (!f) return 0;
        char line[128];
        while (fgets(line, sizeof line, f) && p->ndeps < SAT_MAX_DEPS) {
            trim(line);
            if (!line[0] || line[0] == '#') continue;
            dep_t d;
            memset(&d, 0, sizeof d);
            snprintf(d.name, sizeof d.name, "%s", line);
            d.op = OP_ANY;
            p->deps[p->ndeps++] = d;
        }
        fclose(f);
        return 0;
    }
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        while (*v == ' ') v++;
        if (strcmp(k, "name") == 0) snprintf(p->name, sizeof p->name, "%s", v);
        else if (strcmp(k, "version") == 0) snprintf(p->version, sizeof p->version, "%s", v);
        else if (strcmp(k, "depends") == 0) p->ndeps = parse_deps(v, p->deps, SAT_MAX_DEPS);
    }
    fclose(f);
    return 0;
}

static int cmp_pkg_version_desc(const void *a, const void *b)
{
    const pkg_t *pa = (const pkg_t *)a, *pb = (const pkg_t *)b;
    int n = strcmp(pa->name, pb->name);
    if (n) return n;
    return tkv_ver_cmp(pb->version, pa->version); /* 高版本在前 */
}

static pkg_t g_pkgs[SAT_MAX_PKGS];
static int g_npkgs;

/* ---- 求解状态 ---- */
static dep_t g_req[SAT_MAX_REQ];
static int g_nreq;
static int g_chosen[SAT_MAX_PKGS];
static int g_nchosen;

static int find_chosen(const char *name)
{
    for (int i = 0; i < g_nchosen; i++)
        if (strcmp(g_pkgs[g_chosen[i]].name, name) == 0) return g_chosen[i];
    return -1;
}

/* 输出：拓扑排序（DFS 后序），按 chosen 列表 */
static int g_out[SAT_MAX_DEPTH], g_nout;
static int g_vis[SAT_MAX_DEPTH];
static int g_vis_n;

static void topo_visit(int chosen_idx)
{
    for (int i = 0; i < g_vis_n; i++) if (g_vis[i] == chosen_idx) return;
    if (g_vis_n < SAT_MAX_DEPTH) g_vis[g_vis_n++] = chosen_idx;
    const pkg_t *p = &g_pkgs[g_chosen[chosen_idx]];
    for (int d = 0; d < p->ndeps; d++) {
        for (int c = 0; c < g_nchosen; c++) {
            if (strcmp(g_pkgs[g_chosen[c]].name, p->deps[d].name) == 0) {
                topo_visit(c);
                break;
            }
        }
    }
    if (g_nout < SAT_MAX_DEPTH) g_out[g_nout++] = chosen_idx;
}

static int solve_rec(int depth)
{
    /* 1) 检查所有已有约束是否被选中包满足 */
    for (int i = 0; i < g_nreq; i++) {
        int c = find_chosen(g_req[i].name);
        if (c >= 0 && !dep_satisfied(&g_req[i], g_pkgs[c].version)) return 0;
    }

    /* 2) 找一个尚未满足（未选中）的约束 */
    int unmet = -1;
    for (int i = 0; i < g_nreq; i++) {
        if (find_chosen(g_req[i].name) < 0) { unmet = i; break; }
    }
    if (unmet < 0) {
        /* 所有约束满足：拓扑排序输出 */
        g_nout = 0;
        g_vis_n = 0;
        for (int c = 0; c < g_nchosen; c++) topo_visit(c);
        return 1;
    }
    if (depth >= SAT_MAX_DEPTH || g_nchosen >= SAT_MAX_DEPTH) return 0;

    const char *want = g_req[unmet].name;
    /* 3) 候选：同名包按版本从高到低（g_pkgs 已排序） */
    int tried = 0;
    for (int i = 0; i < g_npkgs; i++) {
        if (strcmp(g_pkgs[i].name, want) != 0) continue;
        /* 必须满足同名全部约束（当前 req 里该名字的所有） */
        int ok = 1;
        for (int r = 0; r < g_nreq; r++) {
            if (strcmp(g_req[r].name, want) != 0) continue;
            if (!dep_satisfied(&g_req[r], g_pkgs[i].version)) { ok = 0; break; }
        }
        if (!ok) continue;
        tried++;
        /* 选它，把它的依赖加入约束 */
        int saved_nreq = g_nreq;
        g_chosen[g_nchosen++] = i;
        int overflow = 0;
        for (int d = 0; d < g_pkgs[i].ndeps; d++) {
            if (g_nreq >= SAT_MAX_REQ) { overflow = 1; break; }
            g_req[g_nreq++] = g_pkgs[i].deps[d];
        }
        /* 自身依赖自洽（比如包依赖自己更高版本会冲突，由递归的检查捕获） */
        if (!overflow && solve_rec(depth + 1)) return 1;
        g_nreq = saved_nreq;
        g_nchosen--;
    }
    if (!tried && depth == 0)
        fprintf(stderr, "sat: no candidate satisfies '%s'\n", want);
    return 0;
}

int tkv_sat_solve(const char *repo_dir, const char *const *names, int nnames,
                  tkv_sat_pkg *out, int maxout, int *nout)
{
    g_npkgs = 0;
    g_nreq = 0;
    g_nchosen = 0;
    g_nout = 0;
    *nout = 0;

    DIR *d = opendir(repo_dir);
    if (!d) {
        fprintf(stderr, "sat: cannot open repo %s: %s\n", repo_dir, strerror(errno));
        return -2;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL && g_npkgs < SAT_MAX_PKGS) {
        if (e->d_name[0] == '.') continue;
        char sub[2048];
        snprintf(sub, sizeof sub, "%s/%s", repo_dir, e->d_name);
        struct stat st;
        if (stat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        pkg_t *p = &g_pkgs[g_npkgs];
        load_pkg_dir(sub, e->d_name, p);
        g_npkgs++;
    }
    closedir(d);
    if (g_npkgs == 0) {
        fprintf(stderr, "sat: repo %s has no packages\n", repo_dir);
        return -2;
    }
    qsort(g_pkgs, (size_t)g_npkgs, sizeof(pkg_t), cmp_pkg_version_desc);

    for (int i = 0; i < nnames && g_nreq < SAT_MAX_REQ; i++) {
        dep_t d0;
        memset(&d0, 0, sizeof d0);
        if (parse_dep(names[i], &d0) < 0) continue;
        g_req[g_nreq++] = d0;
        /* 请求的包必须存在 */
        int found = 0;
        for (int k = 0; k < g_npkgs; k++)
            if (strcmp(g_pkgs[k].name, d0.name) == 0) { found = 1; break; }
        if (!found) {
            fprintf(stderr, "sat: package '%s' not found in repo\n", d0.name);
            return -1;
        }
    }

    if (!solve_rec(0)) {
        fprintf(stderr, "sat: dependency resolution failed (conflicting constraints or missing package)\n");
        return -1;
    }
    int n = 0;
    for (int i = 0; i < g_nout && n < maxout; i++) {
        const pkg_t *p = &g_pkgs[g_chosen[g_out[i]]];
        snprintf(out[n].name, sizeof out[n].name, "%s", p->name);
        snprintf(out[n].version, sizeof out[n].version, "%s", p->version);
        snprintf(out[n].dir, sizeof out[n].dir, "%s", p->dir);
        n++;
    }
    *nout = n;
    return 0;
}
