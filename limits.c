/*
 * What all jobs together may use, by the kernel's control groups (version
 * 2). The service has a part of the tree for its own (Delegate= in its
 * unit); under it, `node` holds peos-node's processes and `jobs` a group
 * for each job, named by its start time and its keeper:
 *
 *     .../peos-node.service/node
 *     .../peos-node.service/jobs/<time>-<pid>
 */
#include "node.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char groups[256];                        /* .../jobs */

static uint64_t value_read(const char *group, const char *name)
{
    char path[600], text[64];
    snprintf(path, sizeof(path), "%s/%s", group, name);
    int n = file_read(path, text, sizeof(text) - 1);
    if (n <= 0)
        return 0;
    text[n] = 0;
    return strtoull(text, NULL, 10);            /* "max": 0 */
}

static int value_set(const char *group, const char *name, const char *text)
{
    char path[600];
    snprintf(path, sizeof(path), "%s/%s", group, name);
    return value_write(path, text);
}

static void saved_path(char path[300])
{
    snprintf(path, 300, "%s/limits", paths.state);
}

void limits_get(struct limits *l)
{
    char path[300], text[200];
    unsigned long long memory = 0, ceiling = 0;

    memset(l, 0, sizeof(*l));
    saved_path(path);
    int n = file_read(path, text, sizeof(text) - 1);
    if (n > 0) {
        text[n] = 0;
        if (sscanf(text, "cpu %u of %u\nmemory %llu of %llu", &l->cpu, &l->cpu_ceiling, &memory, &ceiling) == 4) {
            l->memory = memory;
            l->memory_ceiling = ceiling;
        }
    }
}

static int limits_save(const struct limits *l)
{
    char path[300], text[200];
    saved_path(path);
    int n = snprintf(text, sizeof(text), "cpu %u of %u\nmemory %llu of %llu\n", l->cpu, l->cpu_ceiling,
                     (unsigned long long)l->memory, (unsigned long long)l->memory_ceiling);
    return file_write(path, text, (size_t)n, 0644);
}

/* The newest job's group: 0, or -1 when there is none. */
static int newest(char out[300])
{
    char best[64] = "";
    DIR *d = opendir(groups);
    if (!d)
        return -1;
    for (struct dirent *e; (e = readdir(d));)
        if (e->d_type == DT_DIR && e->d_name[0] != '.' && strlen(e->d_name) < sizeof(best) && strcmp(e->d_name, best) > 0) {
            char path[600];
            snprintf(path, sizeof(path), "%s/%s", groups, e->d_name);
            if (value_read(path, "pids.current"))
                strcpy(best, e->d_name);
        }
    closedir(d);
    if (!best[0])
        return -1;
    snprintf(out, 300, "%s/%s", groups, best);
    return 0;
}

static int apply(const struct limits *l)
{
    char text[64], group[300];
    int left = 6000;                            /* 30 s: then the kernel chooses */

    /* newest first, until the rest fits: the kernel would choose otherwise. One is gone, and its
     * memory with it, before the next is thought of */
    while (left && value_read(groups, "memory.current") > l->memory && !newest(group)) {
        value_set(group, "cgroup.kill", "1");
        do
            nanosleep(&(struct timespec){ 0, 5000000 }, NULL);
        while (--left && value_read(group, "pids.current"));
    }
    snprintf(text, sizeof(text), "%llu", (unsigned long long)l->memory);
    int bad = value_set(groups, "memory.max", text);
    snprintf(text, sizeof(text), "%llu 100000", (unsigned long long)l->cpu * 100);
    return value_set(groups, "cpu.max", text) || bad ? -1 : 0;
}

int limits_start(const struct limits *first)
{
    char line[256], own[256], path[300];
    struct limits l;

    if (file_read("/proc/self/cgroup", line, sizeof(line) - 1) < 4 || strncmp(line, "0::/", 4)) {
        note("this system has no unified control groups (cgroup v2)");
        return -1;
    }
    line[strcspn(line, "\n")] = 0;
    snprintf(own, sizeof(own), "/sys/fs/cgroup%.200s", line + 3);
    snprintf(path, sizeof(path), "%s/node", own);
    snprintf(groups, sizeof(groups), "%.240s/jobs", own);
    if ((mkdir(path, 0755) && errno != EEXIST) || value_set(path, "cgroup.procs", "0") ||
        value_set(own, "cgroup.subtree_control", "+cpu +memory +pids") ||
        (mkdir(groups, 0755) && errno != EEXIST) || value_set(groups, "cgroup.subtree_control", "+cpu +memory +pids")) {
        note("%s: cannot make control groups here: %s", own, strerror(errno));
        return -1;
    }
    value_set(groups, "memory.swap.max", "0");
    limits_get(&l);
    if (!l.cpu)
        l.cpu = first->cpu ? first->cpu : 1000;
    if (!l.memory)
        l.memory = first->memory ? first->memory : 512ull << 20;
    if (limits_save(&l) || apply(&l)) {
        note("cannot set the limits: %s", strerror(errno));
        return -1;
    }
    return 0;
}

/* One at a time: two connections, or a connection and root's command. */
static int lock(void)
{
    char path[300];
    snprintf(path, sizeof(path), "%s/lock", paths.state);
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0)
        flock(fd, LOCK_EX);
    return fd;
}

enum status limits_set(uint32_t cpu, uint64_t memory)
{
    struct limits l;
    enum status s = S_OK;
    int held = lock();

    limits_get(&l);
    if (cpu)
        l.cpu = cpu;
    if (memory)
        l.memory = memory;
    if ((l.cpu_ceiling && l.cpu > l.cpu_ceiling) || (l.memory_ceiling && l.memory > l.memory_ceiling))
        s = S_OVER_LIMIT;
    else if (l.cpu < CPU_MIN || l.memory < MEMORY_MIN)
        s = S_BAD_REQUEST;
    else if (limits_save(&l) || apply(&l))
        s = S_FAILED;
    if (held >= 0)
        close(held);
    return s;
}

void limits_info(struct info *i)
{
    struct limits l;

    limits_get(&l);
    memset(i, 0, sizeof(*i));
    i->version = NODE_VERSION;
    i->cpus = machine_cpus();
    i->memory = machine_memory();
    i->level = machine_level();
    i->children = children_allowed();
    i->cpu_limit = l.cpu;
    i->cpu_ceiling = l.cpu_ceiling;
    i->memory_limit = l.memory;
    i->memory_ceiling = l.memory_ceiling;
    i->memory_used = value_read(groups, "memory.current");
    DIR *d = opendir(groups);
    for (struct dirent *e; d && (e = readdir(d));)
        i->jobs += e->d_type == DT_DIR && e->d_name[0] != '.';
    if (d)
        closedir(d);
}

void group_use(const char *group, uint64_t *cpu, uint64_t *memory)
{
    char path[600], text[1024];
    unsigned long long v = 0;

    snprintf(path, sizeof(path), "%s/cpu.stat", group);
    int n = file_read(path, text, sizeof(text) - 1);
    text[n > 0 ? n : 0] = 0;
    if (sscanf(text, "usage_usec %llu", &v) == 1)
        *cpu = v;
    *memory = value_read(group, "memory.current");
}

int group_make(char group[300], uint64_t memory)
{
    struct timespec t;
    char text[32];

    clock_gettime(CLOCK_BOOTTIME, &t);
    snprintf(group, 300, "%s/%010lld%09ld-%d", groups, (long long)t.tv_sec, t.tv_nsec, (int)getpid());
    if (mkdir(group, 0755))
        return -1;
    snprintf(text, sizeof(text), "%llu", (unsigned long long)memory);
    int bad = value_set(group, "memory.max", text);
    bad |= value_set(group, "memory.oom.group", "1");
    snprintf(text, sizeof(text), "%d", JOB_THREADS_MAX);
    bad |= value_set(group, "pids.max", text);
    if (bad)
        rmdir(group);
    return bad ? -1 : 0;
}

void group_end(const char *group)
{
    value_set(group, "cgroup.kill", "1");
    for (int i = 0; i < 6000 && rmdir(group) && errno == EBUSY; i++)
        nanosleep(&(struct timespec){ 0, 5000000 }, NULL);
}

/* After a keeper's process ended, however it did: its job goes. owner 0: everybody's (a new start). */
void groups_clean(pid_t owner)
{
    char tail[24], path[600];
    DIR *d = opendir(groups);

    snprintf(tail, sizeof(tail), "-%d", (int)owner);
    for (struct dirent *e; d && (e = readdir(d));) {
        const char *dash = strrchr(e->d_name, '-');
        if (e->d_type != DT_DIR || !dash || (owner && strcmp(dash, tail)))
            continue;
        snprintf(path, sizeof(path), "%s/%s", groups, e->d_name);
        group_end(path);
    }
    if (d)
        closedir(d);
}
