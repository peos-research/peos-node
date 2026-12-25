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
    uint32_t reserved;
    int32_t  file[JOB_FILES_MAX];       /* sealed memfds; file[0] holds the job itself */
    uint64_t file_size[JOB_FILES_MAX];
};

#endif
