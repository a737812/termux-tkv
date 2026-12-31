# io.termux（TKV）项目规划

## 1. 定位

**名字**：termux（应用名） · 包名 `io.termux`
**一句话**：一个跑在 Android 上的 Linux 用户空间，但**换了一条实现路线**——用「透明内核虚拟化（TKV）」替代 Termux 的「NDK 重编译 + ptrace 路径改写」。

**差异化三件事**（详见 `docs/DESIGN.md`）：
1. **零 ptrace 路径虚拟化**：seccomp USER_NOTIF 只拦截路径类 syscall，热 syscall 全直通；有 root / 命名空间时自动升档为真挂载（0 开销）；老内核才回退 ptrace。三档共用一套 Policy。
2. **直接跑原版发行版二进制**（glibc/musl ARM64），不用 NDK 逐个重编译。
3. **分层内容寻址 rootfs + 事务包管理**：每包一层，安装/卸载 O(1) 原子、可回滚、签名验证；多发行版共存。

**开源**：Apache-2.0（极客主义：自由、开放分享、不强制回馈）。
**构建**：GitHub 仓库 + GitHub Actions 自动出 APK（debug 每次推送；tag 触发 release）。

---

## 2. 里程碑

| 阶段 | 内容 | 状态 |
|---|---|---|
| **M0** | 规划 + 新原理设计（本文档 + DESIGN.md） | 本次交付 |
| **M1** | 可安装 APK 骨架：原生终端（PTY + ANSI 解析）、会话、**TKV 能力探测**（`unshare` / seccomp `user_notif` / `ptrace` 三档打分）、`tkv status` | 已完成（v0.1.0） |
| **M2** | L1 NOF 监督进程（C）+ Policy 引擎 + bootstrap 最小 rootfs（busybox/静态工具链），可 `tkv run <glibc 二进制>` | 已完成（v1.0.0） |
| **M3** | 分层 rootfs（squashfs 用户态解析 + 包层 + COW）+ tpx 包管理器（事务/回滚/签名） | 已完成（v1.0.0） |
| **M4** | 多发行版（Debian/Ubuntu/Alpine/Arch base 层）+ L0 NS 档自动升档（KernelSU root） | 已完成（v1.0.0） |
| **M5** | tkvd 会话守护（独立进程、pidfd/waitpid 监视、多会话、256KB 环形缓冲、断线重连回放、socket 激活）+ Android 能力桥 `tkv-ctl`（Unix 抽象 socket + SCM_RIGHTS）+ 多会话 UI | 已完成（v1.3.0 才补齐真实现；v1.0.0 时仅为进程内单会话，属虚报，v1.3.0 已修正） |
| **M6** | L1 execve 虚拟化（静态/动态 ELF 与 `#!` 脚本统一走 shim，保留虚拟 argv0）+ squashfs xz/zstd 解码 + 多发行版真实 presets（URL+校验值）+ 终端回滚/选区复制 + Java JVM 单测 | 已完成（v1.3.0，沙盒 + JVM 验证；真机未测） |

---

## 3. 仓库结构

```
termux-tkv/
├─ app/                        Android 应用 (io.termux)
│  ├─ src/main/java/io/termux/
│  │   ├─ MainActivity.java    终端主页（纯原生 View，无 Compose 依赖）
│  │   ├─ TerminalView.java    Canvas 终端渲染 + 按键 + ANSI/VT 解析
│  │   ├─ TermSession.java     会话管理
│  │   ├─ TkvProbe.java        三档能力探测（unshare / seccomp / ptrace）
│  │   └─ NativeTerm.java      JNI 桥（PTY 创建、exec、读写）
│  ├─ src/main/cpp/tkv_jni.c   PTY/fork/exec + 探测的原生实现
│  ├─ src/main/res/            mipmap 图标（来自用户提供的图）
│  └─ build.gradle
├─ docs/PLAN.md, DESIGN.md     规划与原理
├─ .github/workflows/android.yml
└─ LICENSE (Apache-2.0)
```

## 4. Android 侧技术选型（为稳定性与体积）

- **不用 Compose / 不用 AndroidX 重依赖**：纯 `android.app.Activity` + 自研 `View`（Canvas 渲染），APK 体积小、构建快、GitHub runner 上零风险；
- 终端：C 层 `open("/dev/ptmx")` + `fork` + `setsid` + `TIOCSCTTY` + `dup2`（bionic 无 `forkpty`，自研）；Java 层自研 VT100/ANSI 状态机；
- JNI 用 NDK + CMake；
- minSdk 24（USER_NOTIF 需要内核 ≥5.0，运行时探测），targetSdk 34；
- ABI：arm64-v8a（主）+ armeabi-v7a + x86_64（模拟器）。

## 5. 风险与对策

| 风险 | 对策 |
|---|---|
| 无 root 时 Android 禁 `unshare(CLONE_NEWUSER)` | 自动降 L1（seccomp USER_NOTIF），这正是核心档位 |
| 部分厂商内核裁掉 `CONFIG_SECCOMP_FILTER` | 探测失败 → L2 ptrace 回退，功能不丢 |
| USER_NOTIF 需 `no_new_privs`，setuid 失效 | Policy 层 capability 侧表模拟 |
| 跨进程读 guest 字符串的 TOCTOU | 用 `ADDFD` 注入 fd（内核原子），路径只解析一次 |
| Android 10+ W^X 限制 | 不依赖 execmem；只用普通只读映射 |

## 6. 首个交付（v0.1.0，M1；v1.0.0 已补全 M2–M5）

1. 应用 `termux`，包名 `io.termux`，图标为提供的图（多密度 mipmap）；
2. 启动即给一个可用 PTY 终端（默认 `/system/bin/sh`，可切 bash）；
3. 状态栏显示 **TKV 当前档位**（`L0 NS` / `L1 NOF` / `L2 PT`）+ 内核版本 + 能力探测结果；
4. 支持 `tkv` 内置命令（`tkv status`）；
5. GitHub Actions 自动构建 APK 并挂 artifact / release。

## 7. v1.3.0 诚实复盘（此前哪些是虚报、这次补成什么样）

| 之前说法 | 实际情况 | v1.3.0 处理 |
|---|---|---|
| tkvd 会话守护（pidfd + 断线重连） | v1.0.0 只有 Java 进程内单 `TermSession` + 256KB 环，没有独立守护进程、没有 pidfd、没有多会话 | 新增 `tkv_daemon.c`：独立进程 `tkv tkvd serve`（Unix socket）、多会话、`pidfd_open`（退化 waitpid）、SNAPSHOT/OUTPUT/EXIT、socket 激活 service；Java `TkvdClient`/`TkvDaemon` 接入，不可用时仍有本地回退 |
| 能力桥 SCM_RIGHTS（相机/传感器/剪贴板/通知/位置） | 只有回环 TCP 行协议（clip/notify/bootstrap），没有 SCM_RIGHTS | 增加 Unix 抽象 socket `@tkv-bridge-io.termux` + `LocalSocket.setFileDescriptorsForSend`，`tkv ctl fd clip` / `fd content <uri>`；相机/传感器/位置无 fd API 的边界已在 README 写明 |
| 多发行版（Debian/Ubuntu/Alpine/Arch） | 只有 `distro create/use/list`，无预置下载源与校验值 | `tkv distro presets` 内置真实 URL + sha256/sha512（alpine 3.22.2 / ubuntu 24.04.5 / debian 12 cloud / arch bootstrap），`distro install` 经能力桥校验解包 |
| L1 拦截 execve（静态 ELF 也要能跑） | 静态 ELF 的 execve 只在 LD_PRELOAD 层处理动态 ELF，静态 ELF/脚本缺虚拟化 | seccomp 侧 `tkv_handle_exec` + 短名 shim 别名（`<root>/.tkvexec`）+ `tkv-cli` shim 模式：静态/动态 ELF、`#!` 脚本（含参数）都可执行并保留虚拟 argv0 |
| squashfs（zstd 只读镜像） | 只支持 gzip/zlib 与 lz4 | 自研 `tkv_lzma.c`（XZ/LZMA2）与 `tkv_zstd.c`（RFC 8878 全解码），squashfs 支持 gzip/lz4/xz/zstd |
| 终端（滚动/选择复制/多会话） | 无回滚、无选区复制、单会话 | `TkvScrollback` + 手势回滚、长按选词拖拽复制、会话列表对话框（新建/切换/关闭） |
| Java 层测试 | 零测试 | 3 个纯 Java 单测类 17 条，CI 跑 `testDebugUnitTest` |

**仍缺的（不粉饰）**：真机 arm64 实测（所有新特性仅 x86_64 沙盒/JVM 验证）；L2 ptrace 的 execve 虚拟化；`execveat(AT_EMPTY_PATH)` 形式；lzma/lzo squashfs；相机/传感器/位置经 Binder 封装的能力桥；Arch aarch64 官方校验值缺失。
