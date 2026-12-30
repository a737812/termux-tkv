#ifndef TKV_DAEMON_H
#define TKV_DAEMON_H

#include <stddef.h>
#include <stdint.h>

/*
 * tkvd 会话守护进程（独立于 App 进程/Activity 生命周期）：
 *   - 监听 $HOME/run/tkvd.sock（可用 TKV_DAEMON_SOCK 覆盖），帧协议见下
 *   - 通过 PTY 托管多个 shell 会话，pidfd_open 监视退出（不可用时退回 waitpid）
 *   - 每个会话 256KB 环形输出缓冲；客户端 ATTACH 时先收 SNAPSHOT 再收实时 OUTPUT
 *   - 服务端 socket 激活：注册的服务在 $HOME/run/svc/<name>.sock 监听，
 *     有连接进来就 fork 执行并把连接 dup2 到 0/1/2（inetd 风格）
 *
 * 线协议（所有整数字段小端 u32）：
 *   帧 = [u8 type][u32 len][len 字节 payload]
 *   客户端 -> 守护：
 *     TKVDP_C_HELLO   = 1   payload "TKV1"
 *     TKVDP_C_NEW     = 2   u32 rows, u32 cols, 依次 NUL 结尾字符串：
 *                           cwd, argv..., 空串, env..., 空串
 *     TKVDP_C_ATTACH  = 3   u32 sid
 *     TKVDP_C_INPUT   = 4   u32 sid, u32 len, bytes
 *     TKVDP_C_RESIZE  = 5   u32 sid, u32 rows, u32 cols
 *     TKVDP_C_LIST    = 6   空
 *     TKVDP_C_KILL    = 7   u32 sid
 *     TKVDP_C_SERVICE = 8   NUL 结尾字符串：name, argv..., 空串
 *     TKVDP_C_PING    = 9   空
 *     TKVDP_C_DETACH  = 10  u32 sid
 *   守护 -> 客户端：
 *     TKVDP_D_OK      = 0x81 payload 空 或 u32 值
 *     TKVDP_D_ERR     = 0x82 payload 文本
 *     TKVDP_D_SNAPSHOT= 0x83 u32 sid, u32 len, bytes（环形缓冲当前内容）
 *     TKVDP_D_OUTPUT  = 0x84 u32 sid, u32 len, bytes
 *     TKVDP_D_EXIT    = 0x85 u32 sid, i32 code
 *     TKVDP_D_LIST    = 0x86 u32 count, 每个会话: u32 sid,u32 pid,u32 alive,u32 rows,u32 cols,u32 ringlen, u32 namelen, name bytes
 *     TKVDP_D_PONG    = 0x87 空
 */
#define TKVDP_FRAME_HDR 5
#define TKVDP_RING 262144

#define TKVDP_C_HELLO   1
#define TKVDP_C_NEW     2
#define TKVDP_C_ATTACH  3
#define TKVDP_C_INPUT   4
#define TKVDP_C_RESIZE  5
#define TKVDP_C_LIST    6
#define TKVDP_C_KILL    7
#define TKVDP_C_SERVICE 8
#define TKVDP_C_PING    9
#define TKVDP_C_DETACH  10

#define TKVDP_D_OK       0x81
#define TKVDP_D_ERR      0x82
#define TKVDP_D_SNAPSHOT 0x83
#define TKVDP_D_OUTPUT   0x84
#define TKVDP_D_EXIT     0x85
#define TKVDP_D_LIST     0x86
#define TKVDP_D_PONG     0x87

/* tkv tkvd <subcommand>；serve 为守护进程本体，其余为本地客户端命令 */
int tkv_tkvd_main(int argc, char **argv);

#endif
