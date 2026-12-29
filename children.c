/*
 * The spawner: runs the programs a job made, one at a time (PROTOCOL.md 6).
 * It is a process beside the job, started anew from this program's file, so
 * it has no keys; it never maps a child's file or looks into it. That is
 * done in the child, a new process each time, which then has no descriptor
 * and no system call but its own end.
 */
#include "node.h"
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define FD_ASKS   3             /* job.c */
#define FD_AREA   4
#define PAGE      4096ull
#define STACK     (1ull << 20)

static uint64_t whole(uint64_t n)
{
    return (n + PAGE - 1) & ~(PAGE - 1);
}

/* n bytes with nothing mapped around them, so that a step over an edge ends the child. */
static uint8_t *between_guards(uint64_t n, int kind)
{
    uint8_t *all = mmap(NULL, n + 2 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (all == MAP_FAILED || mmap(all + PAGE, n, PROT_READ | PROT_WRITE, kind | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
        return NULL;
    return all + PAGE;
}

/* In the new process. *entered is told once the file was found good, and is out of its reach after. */
__attribute__((noreturn)) static void child(const struct child_run *r, uint8_t *out, uint8_t *entered)
{
    struct rlimit cpu = { r->cpu_seconds, r->cpu_seconds }, none = { 0, 0 };
    uint64_t entry;
    uint8_t *stack = between_guards(STACK, MAP_PRIVATE);

    if (!stack || prctl(PR_SET_PDEATHSIG, SIGKILL) || prctl(PR_SET_DUMPABLE, 0) || setrlimit(RLIMIT_CORE, &none))
        _exit(1);
    /* at is where the file begins, so it ends at at + size */
    if (map_program(FD_AREA, r->file_at + r->file_size, r->file_at, &entry, r->memory))
        _exit(2);
    if (syscall(SYS_close_range, 0, ~0u, 0) || setrlimit(RLIMIT_CPU, &cpu))
        _exit(1);
    *entered = 1;
    if (munmap(entered, PAGE) || sandbox_enter_child())
        syscall(SYS_exit_group, 1);
    register uint64_t to __asm__("r11") = entry;        /* not one of those made zero */
    __asm__ volatile("mov %0, %%rsp\n\t"
                     "xor %%eax, %%eax\n\txor %%ebx, %%ebx\n\txor %%ecx, %%ecx\n\txor %%edx, %%edx\n\t"
                     "xor %%ebp, %%ebp\n\txor %%r8d, %%r8d\n\txor %%r9d, %%r9d\n\txor %%r10d, %%r10d\n\t"
                     "push $0\n\tjmp *%1"
                     :: "r"(stack + STACK), "r"(to), "D"(out), "S"(r->out_size));
    __builtin_unreachable();
}

static struct child_end run(const struct child_run *r)
{
    struct child_end e = { .how = CHILD_FAILED };
    struct rusage use;
    int status;

    if (r->reserved || !r->file_size || r->file_at % PAGE || r->file_at > AREA_SIZE || r->file_size > AREA_SIZE - r->file_at ||
        !r->out_size || r->out_size > CHILD_OUT_MAX || r->out_at > AREA_SIZE || r->out_size > AREA_SIZE - r->out_at ||
        !r->memory || !r->cpu_seconds || r->cpu_seconds > CHILD_CPU_MAX) {
        e.how = CHILD_BAD_REQUEST;
        return e;
    }
    /* what it says goes to pages that only it has, and from there into the area */
    uint64_t room = whole(r->out_size);
    uint8_t *out = between_guards(room, MAP_SHARED);
    uint8_t *entered = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t pid = out && entered != MAP_FAILED ? fork() : -1;
    if (!pid)
        child(r, out, entered);
    if (pid > 0 && wait4(pid, &status, 0, &use) == pid) {
        e.cpu = (uint64_t)(use.ru_utime.tv_sec + use.ru_stime.tv_sec) * 1000000 +
                (uint64_t)(use.ru_utime.tv_usec + use.ru_stime.tv_usec);
        if (WIFSIGNALED(status)) {
            e.code = WTERMSIG(status);
            e.how = e.code == SIGKILL ? CHILD_TOO_LONG : CHILD_SIGNAL;  /* out of memory ends the job with it */
        } else if (*entered) {
            e.code = WEXITSTATUS(status);
            e.how = CHILD_EXITED;
        } else {
            e.how = WEXITSTATUS(status) == 2 ? CHILD_BAD_FILE : CHILD_FAILED;
        }
        for (uint64_t at = 0; *entered && at < r->out_size;) {
            ssize_t n = pwrite(FD_AREA, out + at, r->out_size - at, (off_t)(r->out_at + at));
            if (n <= 0) {
                e.how = CHILD_FAILED;
                break;
            }
            at += (uint64_t)n;
        }
    }
    if (out)
        munmap(out - PAGE, room + 2 * PAGE);
    if (entered != MAP_FAILED)
        munmap(entered, PAGE);
    return e;
}

void children_main(void)
{
    struct child_run r;

    signal(SIGPIPE, SIG_IGN);
    prctl(PR_SET_DUMPABLE, 0);
    while (!read_full(FD_ASKS, &r, sizeof(r))) {
        struct child_end e = run(&r);
        if (write_full(FD_ASKS, &e, sizeof(e)))
            break;
    }
    _exit(0);
}
