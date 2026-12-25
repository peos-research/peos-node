/* The handshake's and the records' cryptography (PROTOCOL.md 2). */
#ifndef PEOS_NODE_CRYPTO_H
#define PEOS_NODE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define PK_SIZE        2592     /* ML-DSA-87 */
#define SK_SIZE        4896
#define SIG_SIZE       4627
#define SLH_PK_SIZE    32       /* SLH-DSA-SHA2-128s */
#define SLH_SIG_SIZE   7856
#define KEM_PK_SIZE    1568     /* ML-KEM-1024 */
#define KEM_CT_SIZE    1568
#define HASH_SIZE      32
#define M1_MAGIC       "PNODE001"
#define M1_SIZE        (8 + 32 + KEM_PK_SIZE)
#define M2_SIZE        (32 + KEM_CT_SIZE)
#define RECORD_MAX     65536
#define TAG_SIZE       16
#define CODE_SIZE      20       /* "K7QF-2MXA-ABCD-EFGH" and its NUL */

struct keys {                   /* one connection's */
    uint8_t  in[32], out[32];
    uint64_t in_count, out_count;
    uint8_t  transcript[64];
};

void random_or_die(void *buf, size_t n);
void hash256(uint8_t out[HASH_SIZE], const void *data, size_t n);
int  key_make(uint8_t pk[PK_SIZE], uint8_t sk[SK_SIZE]);
void key_code(char out[CODE_SIZE], const uint8_t fingerprint[HASH_SIZE]);

/* The server's half: reads m1, writes m2, fills k. 0, or -1 for a bad m1. */
int  handshake(struct keys *k, const uint8_t m1[M1_SIZE], uint8_t m2[M2_SIZE]);
/* R1's signature, and the check of R2's. 0 or -1. */
int  sign_server(const struct keys *k, uint8_t sig[SIG_SIZE], const uint8_t pk[PK_SIZE], const uint8_t sk[SK_SIZE]);
int  verify_laptop(const struct keys *k, const uint8_t sig[SIG_SIZE], const uint8_t laptop[PK_SIZE],
                   const uint8_t server[PK_SIZE]);

/* A record: 4 length bytes, the tag, the ciphertext. seal writes n + 20 bytes;
 * open works in place on the n bytes after the length: the plaintext is at body + 16. */
void record_seal(struct keys *k, uint8_t *out, const void *text, uint32_t n);
int  record_open(struct keys *k, uint8_t *body, uint32_t n);

/* A stored file's two signatures, by one pair of keys. 0 or -1. */
int  verify_file(const void *data, size_t n, const uint8_t *context, size_t context_len,
                 const uint8_t mldsa_sig[SIG_SIZE], const uint8_t slh_sig[SLH_SIG_SIZE],
                 const uint8_t mldsa_pk[PK_SIZE], const uint8_t slh_pk[SLH_PK_SIZE]);

void wipe(void *p, size_t n);

#endif
