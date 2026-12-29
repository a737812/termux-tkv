#ifndef TKV_SAT_H
#define TKV_SAT_H

/* tpx 依赖求解器（回溯搜索 + 约束传播，SemVer 风格版本比较）
 * 仓库布局: <repo>/<任意目录>/{.tpx-meta}  —— .tpx-meta 为 key=value 行:
 *   name=foo
 *   version=1.2.3
 *   depends=bar>=1.0, baz
 */

typedef struct {
    char name[64];
    char version[32];
    char dir[1024];
} tkv_sat_pkg;

/* names: 请求安装的包名列表。返回 0 = 成功，out 按安装顺序（依赖在前）。
 * 返回 -1 = 无解（stderr 会打印原因），-2 = 仓库读取失败。 */
int tkv_sat_solve(const char *repo_dir, const char *const *names, int nnames,
                  tkv_sat_pkg *out, int maxout, int *nout);

int tkv_ver_cmp(const char *a, const char *b);

#endif
