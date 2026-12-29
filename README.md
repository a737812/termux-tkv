# termux (io.termux) · TKV

一个跑在 Android 上的 Linux 用户空间。**换了一条实现路线**：用「透明内核虚拟化（TKV）」替代 Termux 的「NDK 重编译 + ptrace 路径改写」。

- 应用名：`termux`
- 包名：`io.termux`
- 许可：Apache-2.0
- 构建：GitHub Actions（push → debug APK，tag `v*` → release）

## 新原理（TKV，Transparent Kernel Virtualization）

**不拦截全部 syscall，只在内核原生事件（seccomp USER_NOTIF）上做路径路由；能拿到 root/命名空间就升档为零开销真挂载；虚拟文件系统由内容寻址的分层只读镜像 + COW 可写层组成，包安装 = 改一张层表。**

三档自适应后端（共用同一套 Policy 引擎）：

| 档位 | 机制 | 开销 |
|---|---|---|
| **L0 NS** | `unshare(CLONE_NEWNS/USER)` + `pivot_root` + bind/overlay | 内核翻译，0 额外开销 |
| **L1 NOF** | seccomp `SECCOMP_RET_USER_NOTIF`（**零 ptrace**） | 仅路径类 syscall 付费；read/write/mmap/clone 直通 |
| **L2 PT** | ptrace 回退（旧内核 / 语义冲突） | 兼容保底 |

为什么比 proot 强：

- 不需要停止/恢复整个线程组，没有 SIGTRAP 往返，没有 ptrace 抢占；
- `SECCOMP_IOCTL_NOTIF_ADDFD` 由内核原子注入 fd，天然抗 TOCTOU；
- 不依赖 `/proc/pid/mem`，不与调试器冲突；
- 能直接跑**原版 glibc/musl Linux 二进制**（ELF interp 按 Policy 解析到 rootfs 内，不走 Android linker），不必像 Termux 那样逐包 NDK 重编译。

完整设计见 [`docs/DESIGN.md`](docs/DESIGN.md)，路线图见 [`docs/PLAN.md`](docs/PLAN.md)。

## 当前进度

| 版本 | 内容 |
|---|---|
| **v0.1.0 (M1)** | 可安装 APK：原生 PTY 终端（自研 ANSI/VT 解析、Canvas 渲染）、会话、**TKV 三档能力探测**（`user_notif` / `seccomp_filter` / `mount_ns` / `user_ns` / `ptrace`）、内置 `tkv status` |
| M2 | L1 NOF 监督进程 + Policy 引擎 + bootstrap rootfs，`tkv run <glibc 二进制>` |
| M3 | 分层内容寻址 rootfs + tpx 事务包管理 |
| M4 | 多发行版 base 层 + L0 自动升档（KernelSU root） |
| M5 | tkvd 会话守护 + Android 能力桥（SCM_RIGHTS） |

## 在设备上

```sh
# 打开应用即进入 PTY 终端
tkv status     # 显示当前 TKV 档位与能力探测
tkv tier       # L0 NS / L1 NOF / L2 PT
tkv version
```

## 自己构建

```sh
# 需要 JDK 17、Android SDK (platform 34, build-tools 34.0.0, NDK 26.1, cmake 3.22.1)
gradle assembleDebug
# 产物：app/build/outputs/apk/debug/app-debug.apk
```

或直接推到 GitHub，Actions 自动构建（见 `.github/workflows/android.yml`）。

## 仓库结构

```
app/src/main/java/io/termux/    MainActivity · TerminalView · TermSession · TkvProbe · NativeTerm
app/src/main/cpp/tkv_jni.c      PTY/fork/exec + TKV 能力探测（JNI）
docs/                           规划 PLAN.md · 原理 DESIGN.md
.github/workflows/android.yml   GitHub Actions 构建
```
