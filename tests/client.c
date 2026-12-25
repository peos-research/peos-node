/*
 * The tests: a laptop of its own (the protocol's other half, written with
 * crypto.h's functions) against a running service.
 *
 *     client make DIR             the laptop's key; prints its fingerprint
 *     client test DIR PROGRAM JOB the checks, through `PROGRAM --dir DIR serve`
 */
#include "../node.h"
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "mldsa_native.h"
#include "mlkem_native.h"
#include "monocypher.h"
#include "slh_dsa.h"

struct link { int fd; pid_t pid; struct keys k; uint8_t buf[RECORD_MAX + 20], server[PK_SIZE]; };

static const char *dir, *program;
static uint8_t pk[PK_SIZE], sk[SK_SIZE];
static struct { uint8_t mldsa[PK_SIZE], slh[SLH_PK_SIZE]; } signer, other;
static uint8_t signer_sk[SK_SIZE], signer_slh[64], other_sk[SK_SIZE], other_slh[64];
static int failed, checks;

#define CHECK(x) do { checks++; if (!(x)) { failed++; printf("FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); } } while (0)

static void open_stream(struct link *l)
{
    int p[2];
    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, p);
    l->pid = fork();
    if (!l->pid) {
        dup2(p[1], 0);
        dup2(p[1], 1);
        execl(program, program, "--dir", dir, "serve", NULL);
        _exit(127);
    }
    close(p[1]);
    l->fd = p[0];
}

static void hang_up(struct link *l)
{
    close(l->fd);
    waitpid(l->pid, NULL, 0);
}

static int get(struct link *l, uint8_t **p, uint32_t *n)
{
    uint32_t size;
    if (read_full(l->fd, &size, 4) || size <= TAG_SIZE || size > RECORD_MAX + TAG_SIZE || read_full(l->fd, l->buf, size) ||
        record_open(&l->k, l->buf, size))
        return -1;
    *p = l->buf + TAG_SIZE;
    *n = size - TAG_SIZE;
    return 0;
}

static int put(struct link *l, const void *data, uint32_t n)
{
    static uint8_t out[RECORD_MAX + 20];
    record_seal(&l->k, out, data, n);
    return write_full(l->fd, out, n + 20);
}

/* The handshake as a laptop. bend: a byte of R2 to change; -1: none. Returns R3's status, or -1. */
static int greet(struct link *l, const uint8_t *my_pk, const uint8_t *my_sk, int bend)
{
    static uint8_t m1[M1_SIZE], m2[M2_SIZE], kem_sk[3168], r2[PK_SIZE + SIG_SIZE];
    uint8_t x[32], shared[64], t[192], prk[64], text[80], *p;
    uint32_t n;
    crypto_blake2b_ctx h;

    open_stream(l);
    memcpy(m1, M1_MAGIC, 8);
    random_or_die(x, 32);
    crypto_x25519_public_key(m1 + 8, x);
    if (peos_node_mlkem_keypair(m1 + 40, kem_sk) || write_full(l->fd, m1, sizeof(m1)) || read_full(l->fd, m2, sizeof(m2)))
        return -1;
    crypto_x25519(shared, x, m2);
    if (peos_node_mlkem_dec(shared + 32, m2 + 32, kem_sk))
        return -1;
    crypto_blake2b_init(&h, 64);
    crypto_blake2b_update(&h, m1, sizeof(m1));
    crypto_blake2b_update(&h, m2, sizeof(m2));
    crypto_blake2b_final(&h, t);
    memcpy(text, "peos-node 1 keys", 16);
    memcpy(text + 16, t, 64);
    crypto_blake2b_keyed(prk, 64, shared, 64, text, 80);
    crypto_blake2b_keyed(l->k.out, 32, prk, 64, (const uint8_t *)"laptop to server", 16);
    crypto_blake2b_keyed(l->k.in, 32, prk, 64, (const uint8_t *)"server to laptop", 16);
    l->k.in_count = l->k.out_count = 0;
    if (get(l, &p, &n) || n != PK_SIZE + SIG_SIZE)
        return -1;
    memcpy(l->server, p, PK_SIZE);
    crypto_blake2b(t + 64, 64, p, PK_SIZE);
    CHECK(!peos_node_mldsa_verify(p + PK_SIZE, t, 128, (const uint8_t *)"peos-node 1 server", 18, p));
    crypto_blake2b(t + 64, 64, my_pk, PK_SIZE);
    crypto_blake2b(t + 128, 64, l->server, PK_SIZE);
    memcpy(r2, my_pk, PK_SIZE);
    if (peos_node_mldsa_signature(r2 + PK_SIZE, t, 192, (const uint8_t *)"peos-node 1 laptop", 18, my_sk))
        return -1;
    if (bend >= 0)
        r2[bend] ^= 1;
    if (put(l, r2, sizeof(r2)) || get(l, &p, &n) || n < 5 || p[0] != 128)
        return -1;
    memcpy(&n, p + 1, 4);
    return (int)n;
}

/* A message and its REPLY's status; the extra in *extra. Events of a job are skipped. */
static int ask(struct link *l, uint8_t type, const void *data, uint32_t n, uint8_t **extra)
{
    static uint8_t m[RECORD_MAX];
    uint8_t *p;
    m[0] = type;
    memcpy(m + 1, data, n);
    if (put(l, m, n + 1))
        return -1;
    do
        if (get(l, &p, &n))
            return -1;
    while (p[0] != 128);
    if (extra)
        *extra = p + 5;
    memcpy(&n, p + 1, 4);
    return (int)n;
}

static uint8_t context[] = "TESTFILE";
struct file { uint8_t *data; uint64_t size; uint8_t hash[32], sig[SIG_SIZE], slh[SLH_SIG_SIZE]; };

static void sign_file(struct file *f, const uint8_t *msk, const uint8_t *ssk)
{
    uint8_t random[16];
    random_or_die(random, 16);
    hash256(f->hash, f->data, f->size);
    CHECK(!peos_node_mldsa_signature(f->sig, f->data, f->size, context, 8, msk));
    CHECK(slh_sign(f->slh, f->data, f->size, context, 8, ssk, random, &slh_dsa_sha2_128s) == SLH_SIG_SIZE);
}

static int send_file(struct link *l, const struct file *f)
{
    static uint8_t m[41 + 8 + SIG_SIZE + SLH_SIG_SIZE];
    memcpy(m, f->hash, 32);
    memcpy(m + 32, &f->size, 8);
    m[40] = 8;
    memcpy(m + 41, context, 8);
    memcpy(m + 49, f->sig, SIG_SIZE);
    memcpy(m + 49 + SIG_SIZE, f->slh, SLH_SIG_SIZE);
    int s = ask(l, 5, m, sizeof(m), NULL);
    for (uint64_t at = 0; !s && at < f->size;) {
        static uint8_t piece[32769];
        uint32_t n = f->size - at < 32768 ? (uint32_t)(f->size - at) : 32768;
        if (at + n == f->size)
            return ask(l, 6, f->data + at, n, NULL);
        piece[0] = 6;
        memcpy(piece + 1, f->data + at, n);
        put(l, piece, n + 1);
        at += n;
    }
    return s;
}

static int start(struct link *l, const struct file *f, const char *args, uint64_t memory)
{
    uint8_t m[200] = { 0 };
    uint32_t n = (uint32_t)strlen(args);
    memcpy(m, &memory, 8);
    memcpy(m + 8, &n, 4);
    m[12] = 1;
    memcpy(m + 13, f->hash, 32);
    memcpy(m + 53, args, n);
    return ask(l, 7, m, 53 + n, NULL);
}

/* The job's bytes until EXIT (how, code), or until `want` bytes came (0: all). */
static long hear(struct link *l, uint8_t *data, long cap, long want, uint32_t *how, int32_t *code)
{
    long got = 0;
    uint8_t *p;
    uint32_t n;

    *how = 99;
    while (!want || got < want) {
        if (get(l, &p, &n))
            return -1;
        if (p[0] == 129) {
            if (got + n - 1 <= cap)
                memcpy(data + got, p + 1, n - 1);
            got += n - 1;
        } else if (p[0] == 130) {
            memcpy(how, p + 1, 4);
            memcpy(code, p + 5, 4);
            break;
        }
    }
    return got;
}

static uint64_t milliseconds(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static double work_rate(struct link *l)         /* the 'c' job's work in the next second */
{
    uint64_t v[5], sum = 0;
    uint32_t how;
    int32_t code;
    if (hear(l, (uint8_t *)v, sizeof(v), 40, &how, &code) < 40)
        return 0;
    for (int i = 0; i < 5; i++)
        sum += v[i];
    return (double)sum;
}

static void test(const char *job_path)
{
    static struct link a, b;
    static uint8_t data[1 << 20], keys[1 + 2 * sizeof(signer)], stranger[PK_SIZE], stranger_sk[SK_SIZE];
    static struct file job, forged, bent;
    uint8_t *extra, limit[12] = { 0 };
    struct info i;
    uint32_t how;
    int32_t code;
    uint64_t memory;

    /* who may in */
    key_make(stranger, stranger_sk);
    CHECK(greet(&a, stranger, stranger_sk, -1) == S_NOT_ALLOWED);
    hang_up(&a);
    CHECK(greet(&a, pk, sk, 5) == -1);                  /* another key than the one that signed */
    hang_up(&a);
    CHECK(greet(&a, pk, sk, PK_SIZE + 100) == -1);      /* a changed signature */
    hang_up(&a);
    open_stream(&a);
    memset(data, 'x', M1_SIZE);
    write_full(a.fd, data, M1_SIZE);
    CHECK(read(a.fd, data, 1) == 0);                    /* not our protocol */
    hang_up(&a);
    if (greet(&a, pk, sk, -1) != S_OK) {
        printf("no connection\n");
        exit(1);
    }

    /* signing keys: named once */
    job.data = malloc(1 << 20);
    job.size = (uint64_t)file_read(job_path, job.data, 1 << 20);
    sign_file(&job, signer_sk, signer_slh);
    CHECK(send_file(&a, &job) == S_BAD_SIGNATURE);
    keys[0] = 1;
    memcpy(keys + 1, &signer, sizeof(signer));
    CHECK(ask(&a, 2, keys, 1 + sizeof(signer) - 1, NULL) == S_BAD_REQUEST);
    CHECK(ask(&a, 2, keys, 1 + sizeof(signer), NULL) == S_OK);
    CHECK(ask(&a, 2, keys, 1 + sizeof(signer), NULL) == S_OK);
    memcpy(keys + 1, &other, sizeof(other));
    CHECK(ask(&a, 2, keys, 1 + sizeof(other), NULL) == S_TRUST_DIFFERS);
    CHECK(ask(&a, 1, "", 0, &extra) == S_OK);
    memcpy(&i, extra, sizeof(i));
    CHECK(i.version == 1 && i.trusted == 1 && !i.jobs && i.cpu_limit == 1000 && i.memory_limit == 64ull << 20);

    /* files: only whole ones, by the named keys, both signatures */
    forged = job;
    sign_file(&forged, other_sk, other_slh);
    CHECK(send_file(&a, &forged) == S_BAD_SIGNATURE);
    sign_file(&forged, signer_sk, other_slh);
    CHECK(send_file(&a, &forged) == S_BAD_SIGNATURE);
    sign_file(&forged, other_sk, signer_slh);
    CHECK(send_file(&a, &forged) == S_BAD_SIGNATURE);
    bent = job;
    bent.data = malloc(bent.size);
    memcpy(bent.data, job.data, bent.size);
    bent.data[bent.size / 2] ^= 1;
    CHECK(send_file(&a, &bent) == S_BAD_REQUEST);
    hash256(bent.hash, bent.data, bent.size);
    CHECK(send_file(&a, &bent) == S_BAD_SIGNATURE);
    CHECK(ask(&a, 4, job.hash, 32, &extra) == S_OK && extra[0] == 0);
    CHECK(start(&a, &job, "e", 0) == S_NO_FILE);
    CHECK(send_file(&a, &job) == S_OK);
    CHECK(ask(&a, 4, job.hash, 32, &extra) == S_OK && extra[0] == 1);
    CHECK(ask(&a, 77, "", 0, NULL) == S_BAD_REQUEST);

    /* a job: its bytes, its status, one at a time */
    CHECK(start(&a, &job, "e", 0) == S_OK);
    CHECK(start(&a, &job, "e", 0) == S_BUSY);
    data[0] = 8;
    memcpy(data + 1, "hello q", 7);
    put(&a, data, 8);
    CHECK(hear(&a, data, sizeof(data), 0, &how, &code) == 7 && !memcmp(data, "hello q", 7) && how == 0 && code == 7);
    CHECK(start(&a, &job, "e", 0) == S_OK);
    CHECK(ask(&a, 9, "", 0, NULL) == S_OK);
    hear(&a, data, sizeof(data), 0, &how, &code);
    CHECK(how == 3);
    CHECK(start(&a, &job, "w", 0) == S_OK);
    hear(&a, data, sizeof(data), 0, &how, &code);
    CHECK(how == 0 && code == 3);                       /* it cannot change a kept file */
    CHECK(start(&a, &job, "r", 0) == S_OK);
    hear(&a, data, sizeof(data), 0, &how, &code);
    CHECK(how == 0 && code == JOB_RETRY);

    /* what the sandbox must stop: SIGSYS */
    for (const char *c = "osfpktx3i"; *c; c++) {
        char what[2] = { *c, 0 };
        CHECK(start(&a, &job, what, 0) == S_OK);
        hear(&a, data, sizeof(data), 0, &how, &code);
        if (how != 1 || (code != SIGSYS && !(*c == 'i' && code == SIGSEGV)))
            printf("job '%c': ended %u, %d\n", *c, how, code);
        CHECK(how == 1 && (code == SIGSYS || (*c == 'i' && code == SIGSEGV)));
    }

    /* memory: the job's own maximum, then the limit for all */
    CHECK(start(&a, &job, "m", 20ull << 20) == S_OK);
    long got = hear(&a, data, sizeof(data), 0, &how, &code);
    CHECK(how == 2 && got > 10 && got < 20);
    CHECK(start(&a, &job, "m", 0) == S_OK);
    got = hear(&a, data, sizeof(data), 0, &how, &code);
    CHECK(how == 2 && got > 50 && got < 64);

    /* CPU: a second job runs beside; changed while it runs */
    CHECK(start(&a, &job, "c", 0) == S_OK);
    uint32_t cpu = 1000;
    double full = work_rate(&a);
    cpu = 250;
    CHECK(greet(&b, pk, sk, -1) == S_OK);
    memcpy(limit, &cpu, 4);
    CHECK(ask(&b, 3, limit, 12, &extra) == S_OK);
    work_rate(&a);
    double less = work_rate(&a);
    printf("a quarter of a CPU did %.0f %% of a whole one's work\n", 100 * less / full);
    CHECK(less > 0.12 * full && less < 0.40 * full);
    cpu = 1000;
    memcpy(limit, &cpu, 4);
    CHECK(ask(&b, 3, limit, 12, &extra) == S_OK);

    /* a lower memory limit stops the newest job, not the older one */
    CHECK(start(&b, &job, "m9", 0) == S_OK);            /* 9 MiB, then waits */
    CHECK(hear(&b, data, sizeof(data), 9, &how, &code) == 9);
    static struct link d;
    CHECK(greet(&d, pk, sk, -1) == S_OK);
    char many[3] = { 'm', '0' + 40, 0 };
    CHECK(start(&d, &job, many, 0) == S_OK);
    CHECK(hear(&d, data, sizeof(data), 40, &how, &code) == 40);
    memset(limit, 0, sizeof(limit));
    memory = 24ull << 20;
    memcpy(limit + 4, &memory, 8);
    CHECK(ask(&b, 3, limit, 12, &extra) == S_OK);
    memcpy(&i, extra, sizeof(i));
    CHECK(i.memory_limit == memory && i.memory_used <= memory);
    hear(&d, data, sizeof(data), 0, &how, &code);
    CHECK(how == 2);
    CHECK(ask(&b, 1, "", 0, &extra) == S_OK);
    memcpy(&i, extra, sizeof(i));
    CHECK(i.jobs == 2);
    memory = 200ull << 20;                              /* the ceiling the script set is 128 MiB */
    memcpy(limit + 4, &memory, 8);
    CHECK(ask(&b, 3, limit, 12, &extra) == S_OVER_LIMIT);
    memory = 1;
    memcpy(limit + 4, &memory, 8);
    CHECK(ask(&b, 3, limit, 12, &extra) == S_BAD_REQUEST);

    /* a connection that ends takes its job along */
    hang_up(&a);
    hang_up(&b);
    uint64_t until = milliseconds() + 5000;
    do {
        usleep(50000);
        if (ask(&d, 1, "", 0, &extra) != S_OK)
            break;
        memcpy(&i, extra, sizeof(i));
    } while (i.jobs && milliseconds() < until);
    CHECK(i.jobs == 0);

    /* a changed record ends the connection */
    uint8_t bad[24] = { 20 };
    write_full(d.fd, bad, 24);
    uint8_t *p;
    uint32_t n;
    CHECK(get(&d, &p, &n) == -1);
    hang_up(&d);

    /* the one the script removes next: it must be put out by itself */
    CHECK(greet(&a, pk, sk, -1) == S_OK);
    CHECK(start(&a, &job, "e", 0) == S_OK);
    char command[600];
    snprintf(command, sizeof(command), "%s --dir %s remove tester >/dev/null", program, dir);
    CHECK(system(command) == 0);
    CHECK(get(&a, &p, &n) == -1);
    hang_up(&a);
    CHECK(greet(&a, pk, sk, -1) == S_NOT_ALLOWED);
    hang_up(&a);
}

int main(int argc, char **argv)
{
    static uint8_t both[PK_SIZE + SK_SIZE], hash[32];
    char path[400], hex[65];

    signal(SIGPIPE, SIG_IGN);
    if (argc < 3)
        return 2;
    dir = argv[2];
    snprintf(path, sizeof(path), "%s/laptop.key", dir);
    if (!strcmp(argv[1], "make")) {
        if (key_make(both, both + PK_SIZE) || file_write(path, both, sizeof(both), 0600))
            return 1;
        hash256(hash, both, PK_SIZE);
        hex_of(hex, hash, 32);
        puts(hex);
        return 0;
    }
    if (argc != 5 || file_read(path, both, sizeof(both)) != sizeof(both))
        return 2;
    memcpy(pk, both, PK_SIZE);
    memcpy(sk, both + PK_SIZE, SK_SIZE);
    program = argv[3];
    uint8_t seed[96];
    random_or_die(seed, sizeof(seed));
    if (key_make(signer.mldsa, signer_sk) || key_make(other.mldsa, other_sk) ||
        slh_keygen_internal(signer_slh, signer.slh, seed, seed + 16, seed + 32, &slh_dsa_sha2_128s) ||
        slh_keygen_internal(other_slh, other.slh, seed + 48, seed + 64, seed + 80, &slh_dsa_sha2_128s))
        return 1;
    test(argv[4]);
    printf("%d checks, %d failed\n", checks, failed);
    return failed != 0;
}
