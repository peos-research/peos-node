#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "monocypher.h"
#include "mlkem_native.h"
#include "mldsa_native.h"
#include "slh_dsa.h"

/* what mlkem-native and mldsa-native call */
int randombytes(uint8_t *out, size_t n);

void random_or_die(void *buf, size_t n)
{
    uint8_t *p = buf;
    while (n) {
        ssize_t r = getrandom(p, n, 0);
        if (r <= 0) {
            fprintf(stderr, "peos-node: no random numbers\n");
            abort();
        }
        p += r;
        n -= (size_t)r;
    }
}

int randombytes(uint8_t *out, size_t n)
{
    random_or_die(out, n);
    return 0;
}

void wipe(void *p, size_t n)
{
    crypto_wipe(p, n);
}

void hash256(uint8_t out[HASH_SIZE], const void *data, size_t n)
{
    crypto_blake2b(out, HASH_SIZE, data, n);
}

int key_make(uint8_t pk[PK_SIZE], uint8_t sk[SK_SIZE])
{
    return peos_node_mldsa_keypair(pk, sk) ? -1 : 0;
}

void key_code(char out[CODE_SIZE], const uint8_t fingerprint[HASH_SIZE])
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    unsigned at = 0;
    for (unsigned i = 0; i < 16; i++) {
        unsigned bit = i * 5, two = (unsigned)fingerprint[bit / 8] << 8 | fingerprint[bit / 8 + 1];
        if (i && i % 4 == 0)
            out[at++] = '-';
        out[at++] = digits[two >> (11 - bit % 8) & 31];
    }
    out[at] = 0;
}

int handshake(struct keys *k, const uint8_t m1[M1_SIZE], uint8_t m2[M2_SIZE])
{
    static const uint8_t zero[32];
    static const char label[] = "peos-node 1 keys";
    uint8_t secret[32], shared[64], prk[64], text[sizeof(label) - 1 + 64];
    crypto_blake2b_ctx h;

    if (memcmp(m1, M1_MAGIC, 8))
        return -1;
    random_or_die(secret, 32);
    crypto_x25519_public_key(m2, secret);
    crypto_x25519(shared, secret, m1 + 8);
    int bad = crypto_verify32(shared, zero) == 0 || peos_node_mlkem_enc(m2 + 32, shared + 32, m1 + 40);
    if (!bad) {
        crypto_blake2b_init(&h, 64);
        crypto_blake2b_update(&h, m1, M1_SIZE);
        crypto_blake2b_update(&h, m2, M2_SIZE);
        crypto_blake2b_final(&h, k->transcript);
        memcpy(text, label, sizeof(label) - 1);
        memcpy(text + sizeof(label) - 1, k->transcript, 64);
        crypto_blake2b_keyed(prk, 64, shared, 64, text, sizeof(text));
        crypto_blake2b_keyed(k->in, 32, prk, 64, (const uint8_t *)"laptop to server", 16);
        crypto_blake2b_keyed(k->out, 32, prk, 64, (const uint8_t *)"server to laptop", 16);
        k->in_count = k->out_count = 0;
        crypto_wipe(prk, sizeof(prk));
    }
    crypto_wipe(secret, sizeof(secret));
    crypto_wipe(shared, sizeof(shared));
    return bad ? -1 : 0;
}

int sign_server(const struct keys *k, uint8_t sig[SIG_SIZE], const uint8_t pk[PK_SIZE], const uint8_t sk[SK_SIZE])
{
    static const char context[] = "peos-node 1 server";
    uint8_t text[128];

    memcpy(text, k->transcript, 64);
    crypto_blake2b(text + 64, 64, pk, PK_SIZE);
    return peos_node_mldsa_signature(sig, text, sizeof(text), (const uint8_t *)context, sizeof(context) - 1, sk) ? -1 : 0;
}

int verify_laptop(const struct keys *k, const uint8_t sig[SIG_SIZE], const uint8_t laptop[PK_SIZE],
                  const uint8_t server[PK_SIZE])
{
    static const char context[] = "peos-node 1 laptop";
    uint8_t text[192];

    memcpy(text, k->transcript, 64);
    crypto_blake2b(text + 64, 64, laptop, PK_SIZE);
    crypto_blake2b(text + 128, 64, server, PK_SIZE);
    return peos_node_mldsa_verify(sig, text, sizeof(text), (const uint8_t *)context, sizeof(context) - 1, laptop) ? -1 : 0;
}

static void nonce_of(uint8_t nonce[24], uint64_t count)
{
    memset(nonce, 0, 24);
    for (int i = 0; i < 8; i++)
        nonce[i] = (uint8_t)(count >> (8 * i));
}

void record_seal(struct keys *k, uint8_t *out, const void *text, uint32_t n)
{
    uint8_t nonce[24];
    uint32_t len = n + TAG_SIZE;

    nonce_of(nonce, k->out_count++);
    for (int i = 0; i < 4; i++)
        out[i] = (uint8_t)(len >> (8 * i));
    crypto_aead_lock(out + 20, out + 4, k->out, nonce, out, 4, text, n);
}

int record_open(struct keys *k, uint8_t *body, uint32_t n)
{
    uint8_t nonce[24], ad[4];

    if (n <= TAG_SIZE || n > RECORD_MAX + TAG_SIZE)
        return -1;
    nonce_of(nonce, k->in_count++);
    for (int i = 0; i < 4; i++)
        ad[i] = (uint8_t)(n >> (8 * i));
    return crypto_aead_unlock(body + TAG_SIZE, body, k->in, nonce, ad, 4, body + TAG_SIZE, n - TAG_SIZE);
}

int verify_file(const void *data, size_t n, const uint8_t *context, size_t context_len,
                const uint8_t mldsa_sig[SIG_SIZE], const uint8_t slh_sig[SLH_SIG_SIZE],
                const uint8_t mldsa_pk[PK_SIZE], const uint8_t slh_pk[SLH_PK_SIZE])
{
    if (peos_node_mldsa_verify(mldsa_sig, data, n, context, context_len, mldsa_pk))
        return -1;
    return slh_verify(data, n, slh_sig, SLH_SIG_SIZE, context, context_len, slh_pk, &slh_dsa_sha2_128s) == 1 ? 0 : -1;
}
