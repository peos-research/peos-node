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
    uint32_t level;                             /* of x86-64: 3 is x86-64-v3 */
    uint32_t children;                          /* 1: root lets jobs have children */
    uint8_t  reserved[8];
};
_Static_assert(sizeof(struct info) == 72, "struct info");

/* A job that outlives its connection: keeper.c. */
#define JOBS_MAX         64                     /* of one laptop, the ended ones it has not taken yet too */
#define OUT_MAX          (16ull << 20)          /* what a job said and nobody took: then it waits */
#define ALONE_DAYS       7                      /* a job nobody asked for in so long is stopped */
#define KEPT_DAYS        30                     /* what an ended one left goes after */
#define TITLE_MAX        96
enum { JOB_RUNS, JOB_ENDED, JOB_WAITS };        /* on the wire; WAITS: runs, but its output is full */
enum { HOW_EXITED, HOW_SIGNAL, HOW_MEMORY, HOW_STOPPED, HOW_ELSEWHERE, HOW_ALONE, HOW_LOST };

struct job_entry {                              /* on the wire, PROTOCOL.md 3 */
    uint32_t id;
    uint8_t  state, how, reserved[2];
    int32_t  code;
    uint32_t reserved2;
    uint64_t started, ended, cpu, memory, from, to;
    char     title[TITLE_MAX];
};
_Static_assert(sizeof(struct job_entry) == 160, "struct job_entry");

struct job_record {
    uint32_t version, id, keep, state, how;
    int32_t  code;
    uint64_t started, ended;                    /* seconds since 1970 */
    uint64_t cpu;                               /* microseconds, when it ended */
    uint64_t base;                              /* taken by the laptop up to here */
    uint8_t  laptop[HASH_SIZE];
    char     title[TITLE_MAX], group[300];
};

/* What START says, and KEEP before it. */
struct start {
    int      files[JOB_FILES_MAX];
    uint64_t sizes[JOB_FILES_MAX], entry_offset, memory;
    unsigned file_count;
    uint32_t args_len;
    bool     keep, children;
    char     title[TITLE_MAX];
    uint8_t  args[ARGS_MAX];
};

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
uint32_t machine_level(void);                                   /* the best x86-64 level it runs: 1 to 4 */

/* store.c: the laptops, the keys they trust, their files */
void children_path(char path[300]);             /* root's file: when it is there, jobs may have children */
bool children_allowed(void);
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
void group_use(const char *group, uint64_t *cpu, uint64_t *memory);     /* microseconds, bytes */

/* job.c */
struct job { pid_t pid, spawner; int pidfd, channel; char group[300]; };
int  job_start(struct job *j, const int *files, const uint64_t *sizes, unsigned n, uint64_t entry_offset,
               uint64_t memory, const void *args, size_t args_len, bool children);
void job_kill(struct job *j);
int  job_end(struct job *j, uint32_t *how, int32_t *code);      /* after pidfd is readable */
__attribute__((noreturn)) void job_main(void);                  /* the new process, before its program */
int  map_program(int fd, uint64_t size, uint64_t at, uint64_t *entry, uint64_t most);
int  sandbox_enter(void);
int  sandbox_enter_child(void);

/* children.c */
__attribute__((noreturn)) void children_main(void);             /* the process beside a job that may have them */

/* keeper.c. laptop NULL: any laptop's (root asks) */
__attribute__((noreturn)) void keeper(const struct start *s, const uint8_t laptop[HASH_SIZE], const char *name, int client);
int  record_read(uint32_t id, struct job_record *r);
int  out_open(uint32_t id);
bool keeper_lives(uint32_t id);
enum status kept_find(const uint8_t *laptop, uint32_t id, struct job_record *r);
int  kept_attach(uint32_t id);                  /* the keeper's socket; -1: the job is over */
enum status kept_stop(const uint8_t *laptop, uint32_t id);
enum status kept_forget(const uint8_t *laptop, uint32_t id);
unsigned kept_list(const uint8_t *laptop, struct job_entry *out, unsigned max);
void kept_remove(uint32_t id);
void kept_remove_all(const uint8_t laptop[HASH_SIZE]);          /* the ended ones */
void kept_clean(bool start);                    /* old ones; start: the service starts, so none runs */

/* daemon.c, connection.c */
int  serve(void);
int  daemon_main(const struct limits *first);
void connection(int fd);

#endif
