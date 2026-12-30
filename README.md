# termux (io.termux) · TKV

一个跑在 Android 上的 Linux 用户空间。**换了一条实现路线**：用「透明内核虚拟化（TKV）」替代 Termux 的「NDK 重编译 + ptrace 路径改写」。

- 应用名：`termux` · 包名：`io.termux` · 许可：Apache-2.0
- 构建：GitHub Actions（push → debug APK，tag `v*` → release）

## 新原理（TKV，Transparent Kernel Virtualization）

**不拦截全部 syscall，只在内核原生事件（seccomp USER_NOTIF）上做路径路由；能拿到 root/命名空间就升档为零开销真挂载；虚拟文件系统由内容寻址的分层只读镜像 + COW 可写层组成，包安装 = 改一张层表。**

三档自适应后端（共用同一套 Policy 引擎）：

| 档位 | 机制 | 开销 |
|---|---|---|
| **L0 NS** | `unshare(CLONE_NEWNS)` + overlayfs + `pivot_root`（`tkv run --ns`） | 内核翻译，0 额外开销 |
| **L1 NOF** | seccomp `SECCOMP_RET_USER_NOTIF`（**零 ptrace**） | 仅路径类 syscall 付费；read/write/mmap/clone 直通 |
| **L2 PT** | 回退直通 | 兼容保底 |

完整设计见 [`docs/DESIGN.md`](docs/DESIGN.md)，路线图见 [`docs/PLAN.md`](docs/PLAN.md)。

> **v1.2.0**：审计 58 条全部处理（A/B 级改代码 + 回归测试），逐条对照见 [`docs/AUDIT-FIX.md`](docs/AUDIT-FIX.md)。CI 新增 C 回归测试 job、lint、三 ABI 存在性校验与 release 签名构建。

## 实现状态（诚实清单）

| 项 | 状态 |
|---|---|
| L1 NOF 监督（openat→ADDFD、newfstatat/stat/lstat、access、readlinkat、chdir、unlinkat/whiteout、mkdirat、renameat2、fchmodat、execve、openat2→ENOSYS） | ✅ 已实现，x86_64(Linux 6.6) 沙盒实测 |
| AUDIT_ARCH 按 ABI（aarch64 0xc00000b7 / arm 0x40000028 / x86_64 0xc000003e / i386 0x40000003） | ✅ v1.0.1 修复（之前 32 位走 #else 拿 x86_64 值 → SIGSYS） |
| 目录合并：readdir 看到只读层的条目（data 层 symlink，写时断开 copy-up） | ✅ v1.0.1 |
| AT_EMPTY_PATH 的 fstat(fd)（经 `/proc/<pid>/fd/<fd>`） | ✅ v1.0.1 |
| `/proc /sys /dev /system /apex /vendor /product /odm` 直通 | ✅ |
| ELF64 + ELF32 的 `PT_INTERP` 识别；动态 ELF 用 `ld.so` 启动；`libtkvexec.so`（LD_PRELOAD）改写 exec | ✅ |
| L0 NS（`tkv run --ns`：unshare+overlayfs+pivot_root） | ✅ 已实现（需 root 验证） |
| L2 ptrace 回退（`tkv run --ptrace`，与 L1 共用 Policy 引擎） | ✅ v1.1.0：`tkv_ptrace.c`，PTRACE_SYSCALL 拦截 openat/stat/access/readlink/unlink/mkdir/rename/link/execve 等路径类 syscall，改写 arg 寄存器；whiteout（unlink 落 `.wh`）、目录 merge 复用同一套；x86_64 沙盒实测（含动态 ELF + LD_PRELOAD） |
| tpx：层栈（上限 128）+ journal 事务 rollback + SHA-256 manifest + `.tpx-depends` 依赖检查 + 硬链接安装 | ✅ v1.0.1 |
| tpx：**SAT 依赖求解**（`tkv tpx solve/install-repo --repo DIR`，回溯 + 约束传播，版本约束 `= >= > <= <`，拓扑安装顺序） | ✅ v1.1.0（仓库包用 `.tpx-meta`：name/version/depends） |
| tpx：**ed25519 签名**（纯 C 实现，无外部库；`keygen/sign/verify`；带 `.tpx-sig` 的包安装时强制验签，失败拒装） | ✅ v1.1.0（RFC 8032 向量 + openssl 交叉验证） |
| tpx：**delta 增量**（FastCDC 内容定义分块 + SHA-256 索引；`delta/apply-delta`；apply 校验 sha256） | ✅ v1.1.0（插入/删除/改写 7.6% 体积） |
| rootfs base：解包 tar.gz 目录；**squashfs 4.0 用户态解析器**（`tkv sqfs info/ls/cat/extract`，支持 gzip/zlib、lz4 与未压缩块、fragment、basic+extended inode；`tkv tpx install <name> <file.sqfs>` 可直接装 squashfs 包） | ✅ v1.1.0（mksquashfs 4.6 镜像实测全量解包 diff 一致；lzma/lzo/xz/zstd 会明确报不支持） |
| `tkv bootstrap [url]` / `tkv tpx bootstrap`（Java 下载 + tar 解包；默认 Alpine minirootfs 自动选版本） | ✅ v1.0.1（之前只有 Java 侧接口、CLI 缺命令） |
| tkvd 会话守护（环形缓冲重连）+ 前台服务 + 能力桥 clip/notify | ✅ |
| `tkv selftest`（架构/AUDIT_ARCH/user_notif/mountns/userns/ed25519 RFC 向量/ptrace 全链路自检） | ✅ v1.1.0 |
| 32 位 ARM `struct stat` 布局 | ⚠️ 未在真机验证（`tkv selftest` 可在真机一键核对） |

## v1.0.0（M1–M5 全部落地）

| 模块 | 内容 |
|---|---|
| 终端 | 原生 PTY（自研 `/dev/ptmx`+`TIOCSCTTY`）、自研 ANSI/VT 解析、Canvas 渲染、快捷键条、InputConnection 直接进 PTY（中文输入法不丢字、切键盘不清屏） |
| **L1 NOF** | `tkv_cli` 内 seccomp USER_NOTIF 监督进程：`open/openat`（ADDFD 原子注入 fd）、`newfstatat/stat/lstat`、`access`、`readlinkat`、`chdir/fchdir`（虚拟 cwd）、`unlinkat`（whiteout）、`mkdirat`、`renameat/2`、`fchmodat`、`execve`；`/proc /sys /dev /system...` 直通 |
| **exec** | `libtkvexec.so` LD_PRELOAD interposer：动态 ELF 的 `PT_INTERP` 为虚拟路径时改写为 `ld.so <prog>` 启动；静态 ELF 直接跑 |
| **分层 rootfs** | `data`(COW) > `layers/<pkg>`（高→低）> `base`；写操作 copy-up，删除落 whiteout 表；`tkv tpx` 事务（journal + rollback） |
| **tpx** | `install`（O(1) 置顶层）/ `remove`（进回收站）/ `rollback` / `list` / `layers` / `info` |
| **多发行版** | `tkv distro create/use/list`（`$HOME/distros/<name>` + `$HOME/rootfs` 符号链接切换） |
| **bootstrap** | `tkv tpx bootstrap <url\|file>` → Java 侧下载 tar(.gz) 并解到 `rootfs/base`（纯 Java tar 解析，支持 PAX/GNU longname/符号链接） |
| **L0 NS** | `tkv run --ns` → `unshare(CLONE_NEWNS)` + overlayfs + `pivot_root`（KernelSU root 下生效） |
| **tkvd** | 前台服务 + `TkvDaemon` 会话守护（256KB 环形缓冲，Activity 重建可重连回放） |
| **能力桥** | 本地回环 TCP：`tkv clip get/set`、`tkv notify <text>`（SCM-free，经 `TkvBridge`） |

## 在设备上

```sh
# 打开应用即进入 PTY 终端
tkv status                                  # 档位 / 能力 / rootfs
tkv tpx bootstrap https://.../ubuntu-base-24.04-base-arm64.tar.gz
tkv run /bin/sh -c 'uname -a; cat /etc/os-release'
tkv tpx install mypkg /sdcard/pkgdir        # 新增一层（置顶，原子）
tkv tpx rollback                            # 回滚上一个事务
tkv tpx list                                # 层栈
tkv distro create alpine && tkv distro use alpine
tkv clip set hello && tkv clip get
tkv notify "编译完成"
tkv run --ns /bin/sh                        # L0 命名空间（需要 root）
```

## 仓库结构

```
app/src/main/java/io/termux/
    MainActivity.java     终端 UI（原生 View）
    TerminalView.java     ANSI/VT 解析 + Canvas 渲染
    TermSession.java      PTY 会话
    TkvDaemon.java        tkvd 会话守护（环形缓冲 + 重连）
    TkvService.java       前台服务
    TkvBridge.java        Android 能力桥（clipboard/notify/bootstrap）
    TkvBootstrap.java     tar.gz 下载 + 解包
    TkvProbe.java         三档能力探测
    NativeTerm.java       JNI 声明
app/src/main/cpp/
    tkv_jni.c             PTY/fork/exec + 探测（JNI）
    tkv_core.c            Policy 引擎 + L1 USER_NOTIF 监督
    tkv_ns.c              L0 命名空间
    tkv_cli.c             tkv 命令行
    tkv_exec.c            LD_PRELOAD exec interposer
docs/PLAN.md, DESIGN.md   规划与原理
.github/workflows/android.yml
```

## 自己构建

```sh
# 需要 JDK 17、Android SDK (platform 34, build-tools 34.0.0, NDK 26.1, cmake 3.22.1)
gradle assembleDebug
# 产物：app/build/outputs/apk/debug/app-debug.apk
```
