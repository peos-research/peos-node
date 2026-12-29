/*
 * A job: one process, started anew from this program's file so that it has
 * none of the connection's memory (keys), in a control group of its own.
 * Its first file is mapped and entered once the sandbox is on.
 */
#include "node.h"
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define FD_CHANNEL  3           /* in the new process */
#define FD_START    4
#define FD_ARGS     5
#define FD_FILES    6           /* then, for a job with children, their socket and the area */
#define FDS_MAX     (5 + JOB_FILES_MAX)

struct start_block { struct job_start job; uint64_t entry_offset; };

static int sealed(const char *name, const void *data, size_t n)
{
    int fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0)
        return -1;
    if (write_full(fd, data, n) || lseek(fd, 0, SEEK_SET) ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) {
        close(fd);
        return -1;
    }
    return fd;
}

/* In the child: its group, its descriptors at their numbers, everything else closed. */
__attribute__((noreturn)) static void become(const char *what, const char *group, const int *fds, unsigned n)
{
    char path[400];
    int high[FDS_MAX];

    snprintf(path, sizeof(path), "%s/cgroup.procs", group);
    /* when the whole machine is out of memory, a job goes first */
    if (value_write(path, "0") || value_write("/proc/self/oom_score_adj", "1000") || prctl(PR_SET_PDEATHSIG, SIGKILL))
        _exit(126);
    for (unsigned i = 0; i < n; i++)
        if ((high[i] = fcntl(fds[i], F_DUPFD, 100)) < 0)
            _exit(126);
    int null = open("/dev/null", O_RDWR);
    for (int i = 0; i < 3; i++)
        if (dup2(null, i) < 0)
            _exit(126);
    for (unsigned i = 0; i < n; i++)
        if (dup2(high[i], FD_CHANNEL + (int)i) < 0)
            _exit(126);
    if (syscall(SYS_close_range, FD_CHANNEL + n, ~0u, 0))
        _exit(126);
    setsid();
    char *argv[] = { "peos-node", (char *)what, NULL }, *env[] = { NULL };
    execve("/proc/self/exe", argv, env);
    _exit(126);
}

/* The memory a job and its spawner share. Its size is fixed: neither can take it from under the other. */
static int area_make(void)
{
    int fd = memfd_create("area", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd >= 0 && (ftruncate(fd, AREA_SIZE) || fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL))) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The process that runs the job's children, in the job's group: they go when it goes. */
static int spawner_start(struct job *j, int area)
{
    int pair[2];
    if (area < 0 || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair))
        return -1;
    j->spawner = fork();
    if (!j->spawner)
        become("spawner", j->group, (const int[]){ pair[1], area }, 2);
    close(pair[1]);
    if (j->spawner > 0)
        return pair[0];
    close(pair[0]);
    return -1;
}

static void spawner_end(struct job *j)
{
    if (j->spawner > 0) {
        kill(j->spawner, SIGKILL);
        waitpid(j->spawner, NULL, 0);
    }
    j->spawner = 0;
}

int job_start(struct job *j, const int *files, const uint64_t *sizes, unsigned n, uint64_t entry_offset,
              uint64_t memory, const void *args, size_t args_len, bool children)
{
    struct start_block b = { .job = { .version = JOB_VERSION, .memory = memory, .channel = FD_CHANNEL,
                                      .args = FD_ARGS, .args_size = args_len, .file_count = n, .flags = JOB_SEAL,
                                      .children = -1, .area = -1 },
                             .entry_offset = entry_offset };
    struct limits l;
    int pair[2] = { -1, -1 }, fds[FDS_MAX], start = -1, arg = -1, failed = -1, asks = -1, area = -1;
    unsigned count = 3 + n;

    limits_get(&l);
    b.job.cpus = (l.cpu + 999) / 1000;
    if (b.job.cpus > machine_cpus())
        b.job.cpus = machine_cpus();
    for (unsigned i = 0; i < n; i++) {
        b.job.file[i] = FD_FILES + (int)i;
        b.job.file_size[i] = sizes[i];
    }
    j->spawner = 0;
    if (group_make(j->group, memory))
        return -1;
    if (children) {
        asks = spawner_start(j, area = area_make());
        b.job.flags |= JOB_CHILDREN;
        b.job.children = FD_FILES + (int)n;
        b.job.area = FD_FILES + (int)n + 1;
        b.job.area_size = AREA_SIZE;
        fds[count++] = asks;
        fds[count++] = area;
    }
    if ((!children || asks >= 0) && !socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) && (start = sealed("start", &b, sizeof(b))) >= 0 &&
        (arg = sealed("args", args, args_len)) >= 0) {
        fds[0] = pair[1];
        fds[1] = start;
        fds[2] = arg;
        memcpy(fds + 3, files, n * sizeof(int));
        j->pid = fork();
        if (!j->pid)
            become("job", j->group, fds, count);
        if (j->pid > 0) {
            j->pidfd = (int)syscall(SYS_pidfd_open, j->pid, 0);
            j->channel = pair[0];
            pair[0] = -1;
            failed = 0;
            if (j->pidfd < 0) {
                job_kill(j);
                waitpid(j->pid, NULL, 0);
                close(j->channel);
                failed = -1;
            }
        }
    }
    int all[] = { pair[0], pair[1], start, arg, asks, area };
    for (int i = 0; i < 6; i++)
        if (all[i] >= 0)
            close(all[i]);
    if (failed) {
        spawner_end(j);
        group_end(j->group);
    }
    return failed;
}

void job_kill(struct job *j)
{
    kill(j->pid, SIGKILL);
}

int job_end(struct job *j, uint32_t *how, int32_t *code)
{
    int status;

    if (waitpid(j->pid, &status, 0) != j->pid)
        return -1;
    close(j->pidfd);
    close(j->channel);
    spawner_end(j);
    group_end(j->group);
    if (WIFEXITED(status)) {
        *how = 0;
        *code = WEXITSTATUS(status);
    } else {                    /* killed: the group's memory was full, or the limit was lowered */
        *how = WTERMSIG(status) == SIGKILL ? 2 : 1;
        *code = WTERMSIG(status);
    }
    return 0;
}

/* The segments of the program at `at` at their addresses: 0, 125 for an address that is taken, 126 for
 * a bad file. most: 0, or for a file nobody signed the bytes all segments may take; none of them is then
 * writable and executable. Each byte of fd is read once: who shares it may be changing it. */
int map_program(int fd, uint64_t size, uint64_t at, uint64_t *entry, uint64_t most)
{
    uint64_t left = most;
    Elf64_Ehdr eh;
    Elf64_Phdr ph[16];
    const uint64_t page = 4096;

    if (at % page || at >= size || size - at < sizeof(eh) || pread(fd, &eh, sizeof(eh), (off_t)at) != sizeof(eh) ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_X86_64 ||
        eh.e_type != ET_EXEC || !eh.e_phnum || eh.e_phnum > 16 || eh.e_phentsize != sizeof(ph[0]) ||
        eh.e_phoff > size - at ||
        pread(fd, ph, eh.e_phnum * sizeof(ph[0]), (off_t)(at + eh.e_phoff)) != (ssize_t)(eh.e_phnum * sizeof(ph[0])))
        return 126;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
        const Elf64_Phdr *p = &ph[i];
        if (p->p_type == PT_INTERP || p->p_type == PT_DYNAMIC)
            return 126;
        if (p->p_type != PT_LOAD || !p->p_memsz)
            continue;
        if (p->p_filesz > p->p_memsz || p->p_offset > size - at || p->p_filesz > size - at - p->p_offset ||
            p->p_vaddr < 65536 || p->p_vaddr > 1ull << 46 || p->p_memsz > 1ull << 32)
            return 126;
        uint64_t from = p->p_vaddr & ~(page - 1), to = (p->p_vaddr + p->p_memsz + page - 1) & ~(page - 1);
        if (most && (to - from > left || (p->p_flags & PF_W && p->p_flags & PF_X)))
            return 126;
        left -= most ? to - from : 0;
        void *m = mmap((void *)from, to - from, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (m != (void *)from)
            return m == MAP_FAILED && errno != EEXIST ? 126 : JOB_RETRY;
        if (pread(fd, (void *)p->p_vaddr, p->p_filesz, (off_t)(at + p->p_offset)) != (ssize_t)p->p_filesz ||
            mprotect(m, to - from, (p->p_flags & PF_R ? PROT_READ : 0) | (p->p_flags & PF_W ? PROT_WRITE : 0) |
                                   (p->p_flags & PF_X ? PROT_EXEC : 0)))
            return 126;
    }
    *entry = eh.e_entry;
    return 0;
}

void job_main(void)
{
    static struct start_block b;
    struct rlimit none = { 0, 0 }, files = { 4096, 4096 };
    uint64_t entry;

    if (pread(FD_START, &b, sizeof(b), 0) != sizeof(b) || b.job.version != JOB_VERSION)
        _exit(126);
    close(FD_START);
    int r = map_program(FD_FILES, b.job.file_size[0], b.entry_offset, &entry, 0);
    if (r)
        _exit(r);
    if (setrlimit(RLIMIT_CORE, &none) || setrlimit(RLIMIT_NOFILE, &files) || prctl(PR_SET_DUMPABLE, 0) || sandbox_enter())
        _exit(126);
    ((void (*)(const struct job_start *))entry)(&b.job);
    _exit(126);
}
