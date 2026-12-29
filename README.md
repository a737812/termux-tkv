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
