# 审计 58 条修复对照（v1.2.0）

> 对照上一版审计报告逐条处理。全部 A/B 级已改代码并纳入 `tests/run_ctests.sh` 回归。

## §1 seccomp / BPF
1. **单 arch 杀 32 位** → 过滤器改为双白名单：arch 命中本机 ABI 走 native 表，命中 compat ABI（aarch64→ARM32 0x40000028，x86_64→i386 0x40000003）走 compat syscall 表；未知 arch 返回 `RET_ALLOW` 不再 `KILL_PROCESS`。`tkv_sysop(arch,nr)` 把 compat nr 归一为同一个 op，handle 统一处理；compat 任务的 `struct stat` 转 96 字节 compat 布局。
2. **f[320] 无越界检查** → `tkv_build_filter(f, cap)` 带容量参数（512），`tkv_emit_block` 每次写入前检查 `n+K+2 > cap` 返回 -1，安装时报 `E2BIG`。
3. **jt 截断** → `tkv_emit_block` 检查 `jt > 255` 直接失败；`K > 250` 也拒绝。
4. **未知 arch KILL** → 见 1，未知 arch 放行；L1 不可用时 `tkv run` 本来就走 L2 ptrace 虚拟根。
5. **RET_USER_NOTIF 漏分支挂起** → `tkv_handle` 以 `op = tkv_sysop()` 分发，未匹配/默认分支兜底 `tkv_rcont`；每个分支只应答一次。新增 execveat、getcwd 处理。

## §2 路径解析
6. **TKV_PATH_MAX 1024** → 提到 4096；layers 数组改为堆分配（`tkv_layers.layers[]` 是 `char*`），结构体不再随层数扩张栈。
7. **canon parts[256] 丢层** → 重写 `tkv_canon`：原地扫描、无 token 数组、深度无上限；输入超 8192 字节返回 -1（清晰报错而非截断）。
8. **跨页 EFAULT** → `tkv_read_guest` 按 4KB 页边界切块读，整块失败退回单字节试探；`tkv_write_guest` 同样分页写。
9. **fd 指向 pipe 拼出 pipe:[123]/foo** → `tkv_locate` 对 `/proc/pid/fd/N` 的 readlink 结果要求以 `/` 开头，否则返回 -1；ptrace 端同样处理。
10. **openat2→ENOSYS 丢语义** → L1 真正实现 openat2：读 `open_how{flags,mode,resolve}`、校验 resolve 位、按 flags 判定读写并走统一 open 逻辑；L2 也实现（读 tracee 内存里 how 结构）；statx 也改为真实返回（不再 ENOSYS）。
11. **/proc 直通看到宿主进程** → L0 `--ns` 现在同时建 `CLONE_NEWPID|CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS`（root 或 userns 路线），在新 PID namespace 里重新 mount proc；guest 只看到自己的进程。

## §3 whiteout
12. **whiteout 不递归** → `tkv_wh_has` 前缀匹配（`strncmp` 且边界为 `/` 或结尾）；rmdir/删除目录后子树全隐藏；L2 端 unlink 成功后同样调用 `tkv_wh_set`。
13. **每次 fopen+逐行扫（热路径 O(N)）** → whiteout 载入内存缓存（`tkv_layers.wh`），以 `.wh` 的 mtime+size 做戳，文件没变不重读；改动用 `tkv_wh_set` 后清缓存。
14. **guest 可 cat /.wh** → `.wh` 移到 `rootfs/.wh`（不在 virtual root/data 层内），guest 读 `/.wh` 得到 ENOENT。

## §4 分层
15. **MAX_LAYERS 与 list 容量不一致** → 统一 `TKV_MAX_LAYERS=128`，cli 所有 `names[128][64]` 改 `names[TKV_MAX_LAYERS][64]`；`tkv_layers_open` 读层时校验实路径在 `rootfs/layers/` 内。
16. **merge_dir 递归爆栈** → 改为只合并一层（子目录仅 mkdir，等它被打开时再合并）。
17. **每次 openat 到目录递归整棵子树** → 同上，惰性一层合并，开销 O(当前目录项)。

## §5 tpx
18. **安装=目录拷贝** → 内容寻址存储 `rootfs/cas/<xx>/<sha256>`，层文件硬链接到 blob（同内容去重，`cas_new_blobs=N` 可观测）；`tkv tpx gc` 清理无引用 blob。
19. **依赖只是逐行比对** → 已有 SAT 求解器（`tpx solve/install-repo`）；同时把 install 的 `.tpx-depends` 检查升级为版本约束检查（读已装层 manifest 的 `version`，支持 `= >= > <= <`）。
20. **层名无 sanitize** → `valid_layer_name`：`[A-Za-z0-9._+-]`、不以 `.` 开头、无 `..`、无 `/`、≤63；install/remove/verify 都校验。
21. **install 不校验 srcdir digest** → 源目录有 `.tpx-manifest` 时安装前比对实际 digest，不符拒绝。
22. **无并发保护** → `rootfs/.tpx.lock` + `flock(LOCK_EX)` 包住 install/install-repo/remove/rollback。

## §6 exec interposer
23. **execveat 未 hook** → `tkv_exec.c` 新增 `execveat` 拦截（含 PT_INTERP 改写），AT_EMPTY_PATH 透传。
24. 静态 ELF 无 PT_INTERP：不需要改写（无外部库），保留。

## §7 L0 namespace
26. **未实测/无清理回滚** → 重写 `tkv_ns.c`：unshare 走 root→userns 路线、fork 出 pidns PID1、overlay 失败回退 bind、pivot_root 失败回退 chroot、失败路径 `umount2(MNT_DETACH)` 清理；`tkv run --ns` 不可用时回退 L1 并提示。沙盒实测通过（overlay 内核不支持→bind 回退路径）。
27. **无 net/pid ns** → 已加 NEWPID+NEWNET+NEWIPC+NEWUTS（见 11）。

## §8 能力桥
28. **无认证** → 启动时生成 128-bit 随机 token，写 `.tkv-bridge` 文件（`port token`，chmod 600）；每个连接第一行必须 `auth <token>`（常数时间比较），否则 `ERR auth` 断开。
29. **bootstrap 任意 URL** → 域名白名单（Alpine CDN/国内镜像/GitHub）+ 强制 sha256（命令行 `sha256:` 或自动抓 `.sha256` sidecar），不符拒装；重定向后再次校验 host。
30. **req 无长度校验** → `bridge_call` 对超过 64KB 请求直接拒绝；clip set/notify/bootstrap 的 snprintf 返回值检查。
31. **accept 串行** → 固定 4 线程池，每连接线程；单行上限 64KB（超限断开）。
32. **read 无超时** → 连接 3s 超时（非阻塞 connect + poll）、读写 `SO_RCVTIMEO/SO_SNDTIMEO` 5s；Java 端 `setSoTimeout(10s)`。

## §9 bootstrap / tar
33. **无总大小上限** → 解包总量 4GB、单文件 2GB，超限抛错中止。
34. **无文件数上限** → 200000。
35. **octal 无溢出检查** → `octal()` 遇非八进制字符/溢出返回 -1，调用方拒绝。
36. **(size+511)/512*512 溢出** → size 上限 2GB 先校验，再算 dataBlocks（long）。
37. **GNU longname** → 支持 `L`/`K` 头；pax `x`/`g` 的 `path=`/`linkpath=`。

## §10 TerminalView
38. **CJK 宽字符错位** → `wcwidth()`，宽字符占 2 格（第二格存 continuation=0），绘制按格宽计算；组合字符忽略。
39. **只有 16 色** → `PALETTE256`（16+216 立方+24 灰阶），`38;5;n`/`48;5;n` 取 256 色，`38;2;r;g;b` 直接用真彩；fg/bg 改为 int ARGB 存储。
40. **全屏重绘** → 脏行跟踪 `dirtyTop/dirtyBottom`，`postInvalidate` 只刷脏行区间。
41. **无备用屏幕** → `?1049/?47/?1047` 保存/恢复主屏数组与光标。
42. **无 DECSTBM** → 滚动区域 `CSI r`，`lineFeed/reverseIndex/scrollUp/scrollDown/IL/DL` 都在区域内。
43. **无 L/M** → IL/DL 实现，另加 `@`/`P`/`X`/`S`/`T`/`E`/`F`。
44. **无鼠标 1006 / 括号粘贴 2004** → 解析模式位；SGR 鼠标上报（按下/拖动/抬起），`onTouchEvent` 转发；bracketed paste 时 `commitText` 包裹 `ESC[200~ ... ESC[201~`。

## §11 输入 / UI
45. exported MainActivity 无 Intent extras：未处理（无风险）。
46. 旋转/重建：manifest `configChanges` 已包含 orientation|screenSize|screenLayout|smallestScreenSize；会话由 `TkvDaemon` 单例 + 环形缓冲重放。
47. 快捷键条滑动位置 → `SharedPreferences` 保存 `hotbar_x`，onPause 写、onCreate 恢复。

## §12 构建 / Manifest
48. **lint 全关** → `abortOnError true`、`checkReleaseBuilds true`（只 disable 过时 API 提示），CI 增加 `gradle lintDebug`。
49. **release 不混淆** → `minifyEnabled true` + `shrinkResources true` + `proguard-rules.pro`（保留 NativeTerm 等 JNI 类）。
50. **release 用 debug 签名** → `signingConfigs.release` 从环境变量读取；CI 从 GitHub Secrets 还原**固定** keystore 签名 release APK，构建后用 `apksigner --print-certs` 与仓库内 `signing/cert.sha256` 比对证书指纹，不一致直接失败。（v1.3.1 修：此前 CI 每次 `keytool -genkeypair` 现场生成，导致每个版本签名都不同、旧版无法覆盖升级；代价是从 v1.0.0–v1.3.0 升到 v1.3.1 需卸载安装一次。）
51. **foregroundServiceType 缺失** → manifest 加 `android:foregroundServiceType="dataSync"` + `FOREGROUND_SERVICE_DATA_SYNC` 权限；`TkvService` 在 API29+ 调 `startForeground(id, n, FOREGROUND_SERVICE_TYPE_DATA_SYNC)`。

## §13 文档一致性
52. DESIGN 提到的 CAS/squashfs/SAT/ed25519 均已落地，README/DESIGN 已更新为 v1.2.0 状态。
53. `tkv_core.h` 里 `/* policy.c */` 注释已改为 `/* tkv_core.c */`。
54. PLAN 里程碑与 32 位修复同步（双白名单 filter + compat 表）。

## §14 JNI / 探测
55. **seccomp 结构体两份** → 新建 `tkv_seccomp.h`，`tkv_core.c` 与 `tkv_jni.c` 共用。
56. **TkvProbe 主线程** → MainActivity 把 `TkvProbe.run()` 放到后台线程，结果回主线程更新 UI。

## §15 CI
57. **无测试** → 新增 `ctest` job 跑 `tests/run_ctests.sh`（selftest / L1 / L2 / whiteout / tpx CAS/签名/SAT / delta / squashfs）。
58. **ABI 无人验** → `build` job 解 APK 校验三个 ABI 的 libtkv-cli.so / libtkvexec.so / libtkv.so 全部存在，缺一个即 fail。

## v1.2.1 补丁（继续清零限制）
- L1 `getcwd`/`/proc/self/cwd`：seccomp filter 纳入 native `SYS_getcwd` 并返回虚拟 cwd；`readlinkat(/proc/self/cwd|/proc/<pid>/cwd|/proc/thread-self/cwd)` 返回虚拟 cwd（glibc 静态程序 getcwd 现在拿到 `/etc` 而不是宿主路径）
- squashfs 新增 **lz4** 压缩支持（raw LZ4 块解码器内置，`-comp lz4` 镜像 ls/cat/extract diff 一致）
- 修正 bridge 回包换行判断里被双重转义成多字符常量的 `'\n'`（CLI 解析响应尾部多余换行）
- 版本号统一到 1.2.1（tkv CLI / TkvProbe / gradle）
- L2 ptrace 新增 chdir（之前没拦截，chdir 直接落宿主 /etc）+ readlink(at) 返回值虚拟化（/proc/self/cwd 等返回虚拟路径）
- L0 `--ns`：overlay 挂不上时不再静默降级成只看 base 的 bind（会丢层），改为返回失败由调用者回退 L1；tmpfs 上实测 overlay+pivot_root+NEWPID：/proc 只看到 PID 1，动态/静态 ELF 与 openat2/statx/execveat 全通
