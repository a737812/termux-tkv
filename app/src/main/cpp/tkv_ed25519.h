#ifndef TKV_ED25519_H
#define TKV_ED25519_H

#include <stddef.h>

/* 纯 C ed25519（TweetNaCl 风格的 16x16 位 limb 域算术 + SHA-512）
 * 接口与 RFC 8032 一致；seed 为 32 字节私钥种子，pk 为 32 字节公钥。 */

void tkv_ed25519_pubkey(unsigned char *pk, const unsigned char *seed);
/* sig = 64 字节 (R || S) */
int tkv_ed25519_sign(unsigned char *sig, const unsigned char *msg, size_t n,
                     const unsigned char *seed);
/* 返回 1 = 验签通过，0 = 失败 */
int tkv_ed25519_verify(const unsigned char *sig, const unsigned char *msg, size_t n,
                       const unsigned char *pk);
/* 从 /dev/urandom 读 32 字节随机数，失败返回 -1 */
int tkv_random_bytes(unsigned char *out, size_t n);
void tkv_sha512(const unsigned char *data, size_t n, unsigned char out[64]);

#endif
