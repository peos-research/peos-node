/* What a job's first file is given when it starts (PROTOCOL.md 4). */
#ifndef PEOS_NODE_JOB_H
#define PEOS_NODE_JOB_H

#include <stdint.h>

#define JOB_VERSION    1u
#define JOB_FILES_MAX  8
#define JOB_RETRY      125      /* exit status: an address is taken, start me again */

struct job_start {
    uint32_t version;           /* JOB_VERSION */
    uint32_t cpus;              /* CPUs the limit allows, rounded up; at least 1 */
    uint64_t memory;            /* bytes the job may use */
    int32_t  channel;           /* stream socket to the laptop */
    int32_t  args;              /* the START message's args, a sealed memfd */
    uint64_t args_size;
    uint32_t file_count;
    uint32_t flags;             /* JOB_SEAL; 0 from a server before 0.4.0, which has nothing after file_size */
    int32_t  file[JOB_FILES_MAX];       /* sealed memfds; file[0] holds the job itself */
    uint64_t file_size[JOB_FILES_MAX];
    /* with JOB_CHILDREN only */
    int32_t  children;          /* stream socket: a struct child_run there, a struct child_end back */
    int32_t  area;              /* a memfd both sides have: the children's files and what they said */
    uint64_t area_size;
};

#define JOB_SEAL       1u       /* prctl(PR_SET_SECCOMP) is allowed: a job may put a filter of its own on itself */
#define JOB_CHILDREN   2u       /* this job may run children (PROTOCOL.md 6) */

#define AREA_SIZE      (64ull << 20)
#define CHILD_OUT_MAX  (16ull << 20)
#define CHILD_CPU_MAX  3600u

/* One child: a static x86-64 executable, entered with rdi = its output (zeros at first), rsi = the
 * size of that; exit_group is the only system call it has. */
struct child_run {
    uint64_t file_at, file_size;        /* in the area */
    uint64_t out_at, out_size;          /* where in the area its output goes when it is gone */
    uint64_t memory;                    /* the most its segments may take together */
    uint32_t cpu_seconds;               /* of processor time, not of the clock: 1 to CHILD_CPU_MAX */
    uint32_t reserved;                  /* 0 */
};
enum { CHILD_EXITED, CHILD_SIGNAL, CHILD_TOO_LONG, CHILD_BAD_FILE, CHILD_BAD_REQUEST, CHILD_FAILED };
struct child_end {
    uint32_t how;                       /* CHILD_* */
    int32_t  code;                      /* its exit status, or the signal */
    uint64_t cpu;                       /* microseconds it took */
};

#endif
