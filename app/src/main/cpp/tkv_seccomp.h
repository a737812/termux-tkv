#ifndef TKV_SECCOMP_H
#define TKV_SECCOMP_H

/*
 * 自建 seccomp/BPF ABI 结构（不依赖 NDK 的 linux 头文件版本差异）
 * 由 tkv_core.c 与 tkv_jni.c 共用，避免两份定义漂移。
 */
#include <stdint.h>
#include <sys/ioctl.h>

struct tkv_sock_filter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};

struct tkv_sock_fprog {
    unsigned short len;
    struct tkv_sock_filter *filter;
};

struct tkv_sd {
    int nr;
    uint32_t arch;
    uint64_t ip;
    uint64_t args[6];
};

struct tkv_notif {
    uint64_t id;
    uint32_t pid;
    uint32_t flags;
    struct tkv_sd data;
};

struct tkv_notif_resp {
    uint64_t id;
    int64_t val;
    int32_t error;
    uint32_t flags;
};

struct tkv_notif_addfd {
    uint64_t id;
    uint32_t flags;
    uint32_t srcfd;
    uint32_t newfd;
    uint32_t newfd_flags;
};

#ifndef TKV_NOTIF_RECV
#define TKV_NOTIF_RECV _IOWR('!', 0, struct tkv_notif)
#define TKV_NOTIF_SEND _IOWR('!', 1, struct tkv_notif_resp)
#define TKV_NOTIF_ID_VALID _IOW('!', 2, uint64_t)
#define TKV_NOTIF_ADDFD _IOWR('!', 3, struct tkv_notif_addfd)
#endif

#define TKV_RET_KILL_PROCESS 0x80000000U
#define TKV_RET_ALLOW 0x7fff0000U
#define TKV_RET_USER_NOTIF 0x7fc00000U
#define TKV_FLAG_CONTINUE 1U
#define TKV_FILTER_FLAG_NEW_LISTENER (1UL << 3)

#define TKV_BPF_LD_ABS 0x20
#define TKV_BPF_JEQ_K 0x15
#define TKV_BPF_RET_K 0x06

#define TKV_SECCOMP_SET_MODE_FILTER 1
#define TKV_SECCOMP_GET_ACTION_AVAIL 2

#define TKV_SECCOMP_RET_ALLOW 0x7fff0000U
#define TKV_SECCOMP_RET_USER_NOTIF 0x7fc00000U

#endif
