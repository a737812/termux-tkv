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
>
> **v1.3.0**：补齐此前虚报/缺失的能力——真 tkvd 独立守护进程与多会话接入、SCM_RIGHTS 能力桥（`fd clip` / `fd content`）、L1 静态 ELF 与 `#!` 脚本的 execve 虚拟化（seccomp shim）、squashfs 的 xz/zstd 解码、多发行版真实 presets（URL + sha256/sha512）、终端回滚/选区复制/多会话切换、Java JVM 单元测试（17 条）。C 回归测试扩充到 tkvd/ctl/xz2tar/zstd2tar/execve/squashfs 各压缩档；全部在 x86_64 沙盒验证，**真机（Android arm64）仍未实测**，见下方「未验证与边界」。

> **v1.3.1**：**固定 release 签名**。v1.0.0–v1.3.0 的 release APK 由 CI 每次 `keytool -genkeypair` 现场生成，每个版本签名都不同（互相无法覆盖升级，安装时提示签名冲突）；自 v1.3.1 起改用一把长期固定的签名证书（私钥存于 GitHub Actions Secrets，CI 每次构建后与 `signing/cert.sha256` 比对证书指纹，不一致直接失败）。详见 [`signing/README.md`](signing/README.md)。
>
> **从旧版升级到 v1.3.1 需要先卸载一次**；之后所有版本可直接覆盖升级、保留数据。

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
| rootfs base：解包 tar.gz 目录；**squashfs 4.0 用户态解析器**（`tkv sqfs info/ls/cat/extract`，支持 gzip/zlib、lz4、**xz（自研 XZ/LZMA2 解码）**、**zstd（自研 RFC 8878 解码）** 与未压缩块、fragment、basic+extended inode；`tkv tpx install <name> <file.sqfs>` 可直接装 squashfs 包） | ✅ v1.3.0（mksquashfs gzip/lz4/xz/zstd 镜像文本+40KB 随机二进制逐字节比对一致；lzma/lzo 不支持并明确报错） |
| `tkv bootstrap [url]` / `tkv tpx bootstrap`（Java 下载 + tar 解包；支持 sha256/sha512 校验；xz / zstd 压缩由 `tkv xz2tar` / `tkv zstd2tar` 转 tar，mmap 落盘） | ✅ v1.3.0 |
| **多发行版 presets**：`tkv distro presets [--arch arm64\|amd64]`、`tkv distro install <name>`（alpine 3.22.2 / ubuntu-base 24.04.5 / debian 12 cloud / arch bootstrap，真实 URL + sha256/sha512，经能力桥 `bootstrap` 下载校验解包到 `$HOME/distros/<name>/base`） | ✅ v1.3.0（Alpine aarch64 实际下载 sha256 校验通过；Arch aarch64 官方不给校验值，需 `--sha256` 手动指定） |
| **L1 execve 虚拟化**：静态 ELF / 动态 ELF（解析 PT_INTERP）/ `#!` 脚本（含可选参数）统一走 `tkv-cli` shim 别名（`<root>/.tkvexec`），保留虚拟 argv[0]；execveat 与路径长度超限有明确边界 | ✅ v1.3.0（沙盒实测 argv0/参数/脚本 shebang 参数全对） |
| **tkvd 独立守护进程**（`tkv tkvd serve`，监听 `$HOME/run/tkvd.sock`）：多会话（最多 16 槽）、PTY fork、`pidfd_open` 监视退出（退化 waitpid）、每会话 256KB 环形缓冲、`attach` 回放 SNAPSHOT + OUTPUT/EXIT 推送、`list/resize/kill/detach/input/ping`、**socket 激活**（`<sock>.svc/<name>.sock` 连接即 fork 执行服务命令）；Android `TkvService` 拉起独立进程，`TkvDaemon` 优先连 tkvd，不可用时进程内 `TermSession` 回退 | ✅ v1.3.0（协议端到端：C CLI + Java 线格式字节级一致，沙盒实测；真机未验证） |
| **能力桥**：本地回环 TCP（clip/notify/bootstrap）+ **Unix 抽象 socket `@tkv-bridge-io.termux` + SCM_RIGHTS**（`tkv ctl ping/clip get/clip set/notify/fd clip/fd content <uri>`，`fd` 请求直接返回文件描述符） | ✅ v1.3.0 客户端 + `tests/mock_bridge.c` 模拟服务端实测；Java 服务端已编译但未真机实测 |
| **终端**：回滚缓冲（2000 行，手指上滑查看历史/轻点回底）、长按选词 + 拖拽选区 + 自动复制到剪贴板、多会话对话框（切换/新建/关闭）、`resetAll/clearScrollback` | ✅ v1.3.0（选择提取逻辑有 JVM 单测；手势未真机实测） |
| **Java JVM 单元测试**：`TkvFramesTest`（帧编解码 / NEW 布局 / LIST 解析）、`TkvScrollbackTest`（裁剪 / 多行反向 / 宽字符续格 / 越界）、`TkvUrlPolicyTest`（白名单与协议校验） | ✅ v1.3.0（17 条，CI `gradle testDebugUnitTest`） |
| `tkv selftest`（架构/AUDIT_ARCH/user_notif/mountns/userns/ed25519 RFC 向量/ptrace 全链路自检） | ✅ v1.1.0 |
| 32 位 ARM `struct stat` 布局 | ⚠️ 未在真机验证（`tkv selftest` 可在真机一键核对） |

### 未验证与边界（如实说明）

- **真机未测**：本轮所有新功能（tkvd、SCM_RIGHTS、execve shim、xz/zstd、多会话 UI、终端手势）只在 x86_64 Linux 沙盒与 JVM 编译/单测层面验证；Android arm64 真机仍需实测（CI 只保证三 ABI 编译通过、lint、单测、C 回归）。
- **SCM_RIGHTS 能力边界**：Android 只有剪贴板（`ClipData`）、通知（`Notification`）、`ContentResolver.openFileDescriptor`（`fd content <uri>`）这类能直接给出可靠 fd/数据的接口；**相机、传感器、位置、WakeLock 没有「可传 fd」的公开 API**，无法用 SCM_RIGHTS 零拷贝直传（需要另行用 Binder/AIDL 封装，未实现）。
- **L1 execve 限制**：`execveat(AT_EMPTY_PATH)` 与 `/proc/self/fd/N` 形式不经过 shim（直通）；别名短名受原路径长度限制，超长报 `ENAMETOOLONG`；执行脚本的 argv[0] 由内核送给解释器（显示宿主路径），脚本里 `$0` 为虚拟路径的结论仅适用于静态/动态 ELF。
- **L2 ptrace 不代做 execve 虚拟化**（回退档仅路径类 syscall）。
- **Arch aarch64 preset** 官方不提供校验值，须 `--sha256` 指定。
- **tkvd 守护进程**：第二实例因端口/socket 绑定失败自行退出；会话槽上限 16；输入不单独回执（避免与输出帧交错）。
- **Java 单测只覆盖纯 Java 类**（不依赖 Android 运行时）；Android 侧行为靠 CI 编译 + lint + 真机手工验证。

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

## 发布签名与升级

- 固定签名证书 SHA-256：`A6:AF:E8:C3:F3:5D:60:E3:CA:2C:95:19:E3:B8:B2:EE:F1:34:B0:13:8D:43:64:02:40:EF:D0:B1:F7:B2:AE:AD`（也写在 [`signing/cert.sha256`](signing/cert.sha256)）
- v1.3.1 起每个 release APK 都由这把证书签名；CI 构建后跑 `apksigner verify --print-certs` 与仓库内指纹比对，不一致就让 job 失败，杜绝「换版换签名」。
- 校验下载的 APK：`apksigner verify --print-certs termux-tkv-vX.Y.Z.apk`，SHA-256 与上面一致才是官方包；Release 页面同时附 `.apk.sha256`（文件哈希）。
- 私钥不入库（`.gitignore` 忽略 `*.p12 / *.jks / *.keystore`），只存在 GitHub Secrets（`TKV_KEYSTORE_B64` / `TKV_STORE_PASSWORD` / `TKV_KEY_ALIAS` / `TKV_KEY_PASSWORD`）与维护者本地备份；本地复现同签名构建的方式见 [`signing/README.md`](signing/README.md)。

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
tkv ctl fd clip                             # 经 SCM_RIGHTS 拿剪贴板 fd 并打印内容
tkv ctl fd content content://media/...      # 经 SCM_RIGHTS 拿 URI 内容 fd
tkv distro presets --arch arm64             # 列出预置发行版（URL + 校验值）
tkv distro install alpine                   # 下载校验解包到 $HOME/distros/alpine
tkv tkvd list                               # 列出守护进程中的会话
tkv tkvd new 24 80 /tmp -- /bin/sh -i       # 新建独立会话（Activity 退出后仍存活）
tkv run --ns /bin/sh                        # L0 命名空间（需要 root）
```

## 仓库结构

```
app/src/main/java/io/termux/
    MainActivity.java     终端 UI（原生 View）+ 多会话切换
    TerminalView.java     ANSI/VT 解析 + Canvas 渲染 + 回滚 + 选区复制
    TkvScrollback.java    回滚缓冲与选区文本提取（纯 Java）
    TkvFrames.java        tkvd 线协议编解码（纯 Java）
    TkvUrlPolicy.java     bootstrap 下载源白名单（纯 Java）
    TkvdClient.java       tkvd Unix socket 客户端
    TkvDaemon.java        tkvd 会话管理（优先独立进程，回退进程内）
    TermSession.java      本地回退 PTY 会话
    TkvService.java       前台服务（拉起 tkvd + 能力桥）
    TkvBridge.java        Android 能力桥（TCP + Unix SCM_RIGHTS）
    TkvBootstrap.java     下载 + 校验 + tar 解包（xz/zstd 经 tkv 转换）
    TkvProbe.java         三档能力探测
    NativeTerm.java       JNI 声明
app/src/test/java/io/termux/
    TkvFramesTest.java / TkvScrollbackTest.java / TkvUrlPolicyTest.java   JVM 单测
app/src/main/cpp/
    tkv_jni.c             PTY/fork/exec + 探测（JNI）
    tkv_core.c            Policy 引擎 + L1 USER_NOTIF 监督 + execve shim
    tkv_daemon.c          tkvd 守护进程与协议
    tkv_lzma.c            XZ/LZMA2 解码器
    tkv_zstd.c            Zstandard (RFC 8878) 解码器
    tkv_sqfs.c            squashfs 用户态解析（gzip/lz4/xz/zstd）
    tkv_ns.c              L0 命名空间
    tkv_ptrace.c          L2 ptrace 回退
    tkv_cli.c             tkv 命令行（含 shim 模式、ctl、xz2tar/zstd2tar、distro presets）
    tkv_exec.c            LD_PRELOAD exec interposer
tests/
    run_ctests.sh         C 回归测试（selftest/L1/L2/tpx/SAT/delta/squashfs/execve/tkvd/ctl/xz2tar/presets）
    mock_bridge.c         SCM_RIGHTS 能力桥模拟服务端
docs/PLAN.md, DESIGN.md   规划与原理
.github/workflows/android.yml
```

## 自己构建

```sh
# 需要 JDK 17、Android SDK (platform 34, build-tools 34.0.0, NDK 26.1, cmake 3.22.1)
gradle assembleDebug
# 产物：app/build/outputs/apk/debug/app-debug.apk
```
