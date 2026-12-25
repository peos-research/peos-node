/* peos-node: what its files share. */
#ifndef PEOS_NODE_H
#define PEOS_NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "crypto.h"
#include "job.h"

#define NODE_VERSION     1u
#define NAME_MAX_LEN     32
#define TRUST_MAX        8
#define FILE_MAX         (256ull << 20)         /* one file */
#define FILES_TOTAL_MAX  (1ull << 30)           /* one laptop's files */
#define ARGS_MAX         49152
#define CONTEXT_MAX      32
#define CONNECTIONS_MAX  64
#define JOB_THREADS_MAX  256
#define MEMORY_MIN       (16ull << 20)
#define CPU_MIN          10u                    /* thousandths of a CPU */

enum status {                                   /* PROTOCOL.md 3 */
    S_OK, S_NOT_ALLOWED, S_BAD_REQUEST, S_NO_FILE, S_BAD_SIGNATURE,
    S_OVER_LIMIT, S_BUSY, S_TRUST_DIFFERS, S_NO_SPACE, S_FAILED,
};

/* Where things are; `daemon --dir D` moves all of them under D (for tests). */
struct paths {
    char etc[256];              /* root's: laptops/NAME */
    char state[256];            /* ours: key, limits, trust/, files/ */
    char socket[108];
};
extern struct paths paths;
void paths_under(const char *dir);              /* NULL: the system's places */

struct limits { uint32_t cpu, cpu_ceiling; uint64_t memory, memory_ceiling; };

struct info {                                   /* on the wire, PROTOCOL.md 3 */
    uint32_t version, cpus;
    uint64_t memory;
    uint32_t cpu_limit, cpu_ceiling;
    uint64_t memory_limit, memory_ceiling, memory_used;
    uint32_t jobs, trusted;
    uint8_t  reserved[16];
};
_Static_assert(sizeof(struct info) == 72, "struct info");

struct trust { uint32_t count; struct { uint8_t mldsa[PK_SIZE], slhdsa[SLH_PK_SIZE]; } key[TRUST_MAX]; };

/* util.c */
__attribute__((noreturn, format(printf, 1, 2))) void die(const char *format, ...);
__attribute__((format(printf, 1, 2))) void note(const char *format, ...);       /* a line for the service's log */
int  read_full(int fd, void *buf, size_t n);                    /* 0, or -1 at an end or error */
int  write_full(int fd, const void *buf, size_t n);
int  file_read(const char *path, void *buf, size_t cap);        /* bytes, or -1 */
int  file_write(const char *path, const void *data, size_t n, int mode);        /* whole or not at all */
int  value_write(const char *path, const char *text);           /* a cgroup or proc file */
bool name_ok(const char *name);
void hex_of(char *out, const uint8_t *data, size_t n);
int  hex_read(uint8_t *out, size_t n, const char *hex);
int  size_read(const char *text, uint64_t *out);                /* "512M" */
int  cpu_read(const char *text, uint32_t *out);                 /* "1.5" as 1500 */
uint32_t machine_cpus(void);
uint64_t machine_memory(void);

/* store.c: the laptops, the keys they trust, their files */
int  server_key(uint8_t pk[PK_SIZE], uint8_t sk[SK_SIZE], bool make);   /* sk may be NULL */
int  laptop_find(const uint8_t fingerprint[HASH_SIZE], char name[NAME_MAX_LEN]);
bool laptop_is(const char *name, const uint8_t fingerprint[HASH_SIZE]);
uint32_t trust_count(const uint8_t laptop[HASH_SIZE]);
enum status trust_set(const uint8_t laptop[HASH_SIZE], const struct trust *t);
int  trust_get(const uint8_t laptop[HASH_SIZE], struct trust *t);
void laptop_forget(const uint8_t laptop[HASH_SIZE], bool files_too);
int  stored_open(const uint8_t laptop[HASH_SIZE], const uint8_t hash[HASH_SIZE], uint64_t *size);
int  stored_begin(const uint8_t laptop[HASH_SIZE], uint64_t size, char path[512]);
int  stored_keep(const uint8_t laptop[HASH_SIZE], const uint8_t hash[HASH_SIZE], const char *path);

/* limits.c: the cgroups */
int  limits_start(const struct limits *first);  /* the daemon's: makes the groups; 0 or -1 */
void limits_get(struct limits *l);
enum status limits_set(uint32_t cpu, uint64_t memory);
void limits_info(struct info *i);
int  group_make(char group[300], uint64_t memory);              /* for one job */
void group_end(const char *group);
void groups_clean(pid_t owner);

/* job.c */
struct job { pid_t pid; int pidfd, channel; char group[300]; };
int  job_start(struct job *j, const int *files, const uint64_t *sizes, unsigned n, uint64_t entry_offset,
               uint64_t memory, const void *args, size_t args_len);
void job_kill(struct job *j);
int  job_end(struct job *j, uint32_t *how, int32_t *code);      /* after pidfd is readable */
__attribute__((noreturn)) void job_main(void);                  /* the new process, before its program */
int  sandbox_enter(void);

/* serve.c, connection.c, admin.c */
int  serve(void);
int  daemon_main(const struct limits *first);
void connection(int fd);

#endif
