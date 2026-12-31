
> **实现状态（v1.2.0 更新）**：审计 58 条修复逐条对照见 [`AUDIT-FIX.md`](AUDIT-FIX.md)。原 v1.1.0 更新：：§2/§3 的设计目标现已全部实现，逐项对照见 README「实现状态（诚实清单）」：
> L2 ptrace 回退（tkv_ptrace.c）、squashfs 4.0 用户态解析器（tkv_sqfs.c）、SAT 依赖求解（tkv_sat.c）、
> ed25519 签名（tkv_ed25519.c）、FastCDC delta 增量（tkv_delta.c）。squashfs 支持 gzip/zlib、lz4、xz（自研 LZMA2）、zstd（自研 RFC 8878），lzma/lzo 明确报不支持；
> delta 是包级二进制 diff（不是 HTTP Range 断点续传）；SAT 是回溯求解（非 CDCL）；L2 读到的 getcwd 仍是宿主路径。
# TKV · 新原理设计（Transparent Kernel Virtualization，透明内核虚拟化）

> io.termux 的底层原理文档。目标：不是"又做一个 Termux"，而是换一条实现路线——**内核透明虚拟化**。

---

## 0. 先看清 Termux 的原理与天花板

| 项 | Termux 实际做法 | 后果 |
|---|---|---|
| 二进制来源 | 用 Android NDK 把每个 Linux 程序重新交叉编译成 **bionic libc** 版（ELF 解释器 `/system/bin/linker64`），内核原生直跑，**不用 proot** | 生态必须逐包 port/打 patch；glibc 原版二进制跑不了；bionic 缺 Linux 语义（`/proc` 受限、缺少完整 openat2/resolve、部分 syscall 缺实现） |
| 发行版 | 官方没有真正的发行版；`proot-distro` 用 **ptrace** 拦截每个 syscall 改路径 | 每次 syscall 两次 stop/resume，编译/IO 密集负载慢 3–10 倍；无法与调试器共存；部分 Go/Rust 程序异常 |
| 文件系统 | 直接铺在 `$PREFIX` 的普通目录，靠环境变量 `PREFIX` 拼路径 | 很多程序硬编码 `/usr` `/etc`，必须 patch 源码；无法多发行版共存、无事务、无回滚 |
| 会话 | 简单 fork+PTY，进程与 App 生命周期绑定 | 断线即失、无守护、无常驻服务、无 socket 激活 |

**结论**：Termux 的天花板是「**重编译 + 路径改写**」。要"原理更强"，必须同时解决两件事：
1. **运行未修改的标准 Linux 发行版二进制**（glibc / musl，ELF interp 为 `/lib/ld-linux-*.so.*`）；
2. **路径虚拟化不能付 ptrace 的税**。

---

## 1. TKV 的一句话原理

> **不拦截全部 syscall，只在内核暴露的少数「路径语义事件」上用内核原生事件机制（seccomp USER_NOTIF）做路由；能拿到 root/命名空间就升档为零开销真挂载；虚拟文件系统由内容寻址的分层只读镜像 + COW 可写层组成，包安装 = 改一张层表。**

三条支柱：

```
┌──────────────────────────────────────────────────────────────────────┐
│  P1 自适应虚拟化执行层（Adaptive Virtualization Backend）             │
│      L0 NS 档  : unshare(mount/user ns)+pivot_root+bind/overlay      │
│                  → 内核完成翻译，每 syscall 0 额外开销                │
│      L1 NOF 档 : seccomp USER_NOTIF（零 ptrace）                     │
│                  → 仅路径类 syscall 付费，read/write/mmap/clone 直通  │
│      L2 PT 档  : ptrace 回退（旧内核 / 语义冲突时）                   │
│      ↕ 三者共用同一套 Policy 引擎，语义完全一致                        │
├──────────────────────────────────────────────────────────────────────┤
│  P2 分层内容寻址 rootfs（Layered CAS + tpx 事务包管理）               │
│      base.sqfs(zstd 只读) → pkg 层(每包一层, SHA-256) → data(COW)     │
│      安装/卸载 = O(1) 改层表 · 事务 journal · 秒级回滚 · ed25519 签名  │
├──────────────────────────────────────────────────────────────────────┤
│  P3 会话守护与 Android 能力桥（tkvd + socket 激活 + fd 直传）          │
│      PTY 会话持久化 · pidfd 托管 · SCM_RIGHTS 传相机/传感器/剪贴板      │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 2. P1 自适应虚拟化执行层（核心创新）

### 2.1 统一 Policy 引擎（三档共用）

把"guest 看到的路径"翻译成"host 合法操作"的全部规则收敛到一个策略对象：

- **前缀表** `PREFIX[]`：`/` → `<rootfs>`；`/proc` `/sys` `/dev` → 虚拟特化子表；`/tmp` → app 私有 tmp；
- **解析算法**（与内核一致）：`dirfd` + 相对路径 → 绝对路径 → 词法规范化（`.` `..` 折叠）→ **最长前缀匹配** → 符号链接迭代重解析（≤40 次，防环）→ **逃逸检测**：任何 `..` 跨越虚拟根即 `EXDEV/EACCES`（等价内核 `RESOLVE_IN_ROOT`）；
- **缓存**：`(dirfd, relpath) → host_path` 的哈希表 + 目标 `(dev, ino)` 缓存 + 负缓存，热路径 O(1)；
- 策略与后端解耦：L0 把前缀表编译成 mount 表，L1/L2 把它当查表函数。**同一套一致性测试对三档全跑**。

### 2.2 L1 NOF 档：seccomp USER_NOTIF（零 ptrace）——本项目的关键发明点

内核 `SECCOMP_RET_USER_NOTIF` 自 5.0 起提供，Android 12+（内核 5.10+）设备普遍可用；目标机 Redmi Note 14 Pro 内核 6.1（`actions_avail` 含 `user_notif`）完全支持。

**过滤器只做两件事**（BPF 静态判断 syscall 号，不做路径判断——BPF 也读不到路径内容）：

```
nr == openat / openat2 / newfstatat / statx / stat / lstat / access / faccessat
   / readlink / readlinkat / chdir / fchdir / chmod / fchmodat / chown / lchown
   / mkdir / mkdirat / rename / renameat / renameat2 / unlink / unlinkat
   / execve / execveat / getdents64 (/proc 虚拟项)      → SECCOMP_RET_USER_NOTIF
其余全部                                                → SECCOMP_RET_ALLOW  ← 零开销直通
```

**为何比 ptrace 强一个数量级**：

| | ptrace（proot） | seccomp USER_NOTIF（TKV L1） |
|---|---|---|
| 停止范围 | 整个线程组 SIGSTOP 往返 | 仅当前线程进入一次内核等待 |
| 每次拦截代价 | 2 次上下文切换 + 2 信号投递 + ptrace 序列化 | 1 次 `ioctl(RECV)` + 1 次 `ioctl(SEND)` |
| 调试器共存 | 冲突（只能有一个 tracer） | 不冲突（没有 tracer） |
| 结果注入 | 改寄存器、依赖 `/proc/pid/mem` | `SECCOMP_IOCTL_NOTIF_ADDFD` 原子注入 fd |
| 热 syscall（read/write/mmap/futex/clone） | 全部付费 | 完全不计费 |
| Go/Java 运行时 | 常见崩 | 无 ptrace 语义干扰 |

**监督进程（tkv-supervisor）处理一次 openat 的流程**：

1. `ioctl(listener, NOTIF_RECV, &req)` 拿到 `{id, pid, nr, args}`
2. `process_vm_readv` 读 guest 路径串（**按 pid 直读，无需 `/proc/pid/mem`，无 stop**）
3. Policy 解析 → host 路径；若路径不在虚拟前缀内 → 直接回 `CONTINUE` 让内核原样执行（**尽量不代理**）
4. 需要代做时：supervisor 自己 `open(host)`，用 `ADDFD`（内核 5.14+ 支持 `ADDFD_FLAG_SEND` 一步注入）把 fd 原子塞进 guest fd 表，并回填返回值 = 新 fd 号
   - **天然抗 TOCTOU**：路径只在 supervisor 侧解析一次，guest 拿到的就是那个 inode；
   - 写类操作（`unlink/rename/mkdir`）由 supervisor 代理执行后 `NOTIF_SEND` 回 errno；
5. 处理线程池 + 每 pid 的 path 缓存（LRU 4096），读多写少场景单次 < 2µs。

**额外的免拦截优化（"死路径直通"）**：如果某路径在 host 上 `stat` 存在且与 guest 语义相同（如 `/system`、`/proc/self`），Policy 标记该前缀为 `identity`，supervisor 侧直接 `CONTINUE`（一次 ioctl、不代理操作）。

### 2.3 L0 NS 档（root / KernelSU / userns 可用时自动升档）

- `unshare(CLONE_NEWNS)`（KernelSU 的 root 下可行）→ `mount --bind rootfs /mnt/root` → `pivot_root` → overlay 挂 COW 层；
- 路径翻译交给内核 VFS，**每个 syscall 0 额外开销**；
- 启动时做能力探测（子进程试 `unshare`），成功则整个会话走 L0，失败降 L1，再失败降 L2。**对用户透明，`tkv status` 可见当前档位和原因**。

### 2.4 为什么"能跑原版 glibc 二进制"

- 原版二进制的 ELF interp 是 `/lib/ld-linux-aarch64.so.1`，它在 guest 视角下位于 rootfs 内；
- L1 拦截 `execve` 时把 interp 路径按 Policy 解析到真实文件，内核直接装载——**不经过 Android linker namespace，也不需要 NDK 重编译**；静态 ELF、动态 ELF 与 `#!` 脚本统一经短名 shim 别名（`<root>/.tkvexec`）+ `tkv-cli` shim 模式启动并保留虚拟 argv[0]（`execveat(AT_EMPTY_PATH)` 与超长路径为已知边界）；
- 因此 Debian/Ubuntu/Alpine 官方 ARM64 包可**原样**安装运行；需要时也可继续跑 bionic（Termux 包）。

---

## 3. P2 分层内容寻址 rootfs + 事务包管理

```
读优先级： data(COW 可写)  >  pkg 层(按安装顺序, 每包一层)  >  base 层(只读镜像)
```

- **base 层**：squashfs 只读镜像（gzip / lz4 / xz / zstd，**用户态解析器**，含自研 XZ/LZMA2 与 Zstandard 解码，无 FUSE 内核依赖）——多发行版各一个 base，可共存；
- **pkg 层**：每个包一个只读层（`/var/lib/tpx/layers/<sha256>/`，内容寻址），安装/卸载 = 往层表追加/删除一行 + 刷新预编译目录索引（**O(1) 原子**，不需要逐文件覆盖，也不怕半途断电）；
- **data 层**：COW 写入 + **whiteout 侧表**（Android 文件系统不可靠支持 xattr 时也能删除）；
- **tpx 包管理器**：
  - 事务四阶段 `plan → stage → commit → gc`，`journal` 落盘，失败自动回滚；
  - 包签名 ed25519，下载走 ranges 断点续传 + delta 增量；
  - 依赖求解用 SAT（不搞 topo 排序那么脆弱），冲突在安装前静态检测；
- 与 P1 联动：Policy 的目录索引直接就是「层表合并后的 inode 表」，查路径不用穿透多层目录。

---

## 4. P3 会话守护 tkvd 与 Android 桥

- `tkvd` 由 Android 前台服务拉起（`$HOME/bin/tkv tkvd serve`），托管所有 PTY 会话：独立进程存活于 Activity 之外、`pidfd_open` 监视退出（不可用时 waitpid 退化）、每会话 256KB 环形缓冲、`attach` 回放 SNAPSHOT 并继续推送 OUTPUT/EXIT，协议为 `[u8 type][u32 LE len][payload]` + 多会话（`new/attach/input/resize/list/kill/detach/ping`）；
- **socket 激活**：守护进程在 `<sock>.svc/<name>.sock` 上为每个注册的服务建立监听，连接到来时双 fork + `setsid` 把连接 dup 到 0/1/2 后执行命令（按需拉起服务），Termux 无此能力；
- **Android 能力桥 `tkv-ctl`**：Unix 抽象 socket `@tkv-bridge-io.termux` + `SCM_RIGHTS` 把 fd 直接传给 guest（`fd clip`、`fd content <uri>`），零拷贝、无需 root、无需 Termux:API 那种独立 APK。
  **边界**：Android 上能直接给出 fd/数据的只有剪贴板（写临时文件后传 fd）、通知、`ContentResolver.openFileDescriptor`；相机/传感器/位置/WakeLock 没有可传 fd 的公开 API，需要另行 Binder 封装（未实现），不再声称“相机/传感器直传”。

---

## 5. 与 Termux 的能力对比（"综合更强"落点）

| 能力 | Termux | TKV (io.termux) |
|---|---|---|
| 跑标准发行版二进制 | 需 proot-distro（ptrace，慢） | **L0/L1 原生跑，无 ptrace** |
| 编译/IO 密集负载开销 | ptrace 下 3–10× | 热 syscall 0 开销；仅路径 syscall 付费 |
| 调试器 / Go / Rust | 常冲突 | 无冲突 |
| 包安装 | 逐文件解包覆盖 | 每包一层，O(1) 原子，可回滚 |
| 多发行版共存 | proot-distro 各自一份 | 多 base 层共享同一 Policy |
| 会话持久化 | 弱 | tkvd 托管 + pidfd + 断线重连 |
| Android 能力 | Termux:API 需额外 APK | 内置 socket + fd 直传 |
| root 利用 | 无 | **有 root 自动升档 L0 零开销** |

---

## 6. 安全模型

- 所有虚拟根文件都落在 app 私有目录（`/data/data/io.termux/files/`），不越 Android 沙箱；
- L1 使用 `no_new_privs`，setuid 语义在 Policy 层用「文件 capability 侧表」模拟，不真的提权；
- 逃逸检测：`..` 不得跨虚拟根（对 L1 由 Policy 拦截，对 L0 由 `pivot_root` 保证）；
- 包签名强制校验，层镜像 hash 校验。
