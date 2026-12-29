/* A job for the tests: does what its args say. Static, no C library's start: entered with rdi = job_start. */
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sched.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include "../job.h"

static long call(long n, long a, long b, long c, long d, long e, long f)
{
    register long r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}
static void leave(int code) { for (;;) call(SYS_exit_group, code, 0, 0, 0, 0, 0); }
static uint64_t clock_ms(int clock) { long t[2]; call(SYS_clock_gettime, clock, (long)t, 0, 0, 0, 0); return (uint64_t)t[0] * 1000 + (uint64_t)t[1] / 1000000; }
static uint64_t now(void) { return clock_ms(CLOCK_MONOTONIC); }

/* 'C' and letters: a child for each, its file's WHAT=? that letter; says each one's struct child_end and
 * first, second and last byte. Three letters are this side's: 'B' a damaged file, 'X' a segment to
 * write and to run, 'R' a request out of the area. */
static void children(const struct job_start *j, const char *letters)
{
    if (!(j->flags & JOB_CHILDREN))
        leave(6);
    char *area = (char *)call(SYS_mmap, 0, (long)j->area_size, PROT_READ | PROT_WRITE, MAP_SHARED, j->area, 0);
    uint64_t size = j->file_size[1], what = 0;
    if ((long)area < 0 && (long)area > -4096)
        leave(2);
    for (; *letters; letters++) {
        struct child_run r = { .file_size = size, .out_at = 32 << 20, .out_size = 5000, .memory = 1 << 20, .cpu_seconds = 1 };
        struct { struct child_end e; char said[8]; } a = { 0 };
        if (call(SYS_pread64, j->file[1], (long)area, (long)size, 0, 0, 0) != (long)size)
            leave(3);
        for (what = 0; what + 6 < size; what++)
            if (area[what] == 'W' && area[what + 1] == 'H' && area[what + 2] == 'A' && area[what + 3] == 'T' && area[what + 4] == '=')
                area[what + 5] = *letters;
        if (*letters == 'B')
            area[1] = 'X';
        if (*letters == 'X')                            /* each program header's flags */
            for (int i = 0; i < area[56]; i++)
                area[64 + 56 * i + 4] = 7;
        if (*letters == 'R')
            r.out_at = j->area_size - 100;
        if (*letters == 'M')
            r.memory = 4096;
        for (int i = 0; i < 5000; i++)
            area[r.out_at + (uint64_t)i % (j->area_size - r.out_at)] = '.';
        if (call(SYS_write, j->children, (long)&r, sizeof(r), 0, 0, 0) != sizeof(r) ||
            call(SYS_read, j->children, (long)&a.e, sizeof(a.e), 0, 0, 0) != sizeof(a.e))
            leave(4);
        a.said[0] = area[32 << 20];
        a.said[1] = area[(32 << 20) + 1];
        a.said[2] = area[(32 << 20) + 4999];
        call(SYS_write, j->channel, (long)&a, sizeof(a), 0, 0, 0);
    }
    leave(0);
}

/* As a job's program loader does when it is done: from now on no memory can be made executable. */
static void seal(void)
{
    static const struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mmap, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = { sizeof(f) / sizeof(f[0]), (struct sock_filter *)f };
    if (call(SYS_prctl, 22, SECCOMP_MODE_FILTER, (long)&p, 0, 0, 0))
        leave(10);
}

__attribute__((force_align_arg_pointer)) void _start(const struct job_start *j)
{
    static char args[64], data[4096];
    long n;

    call(SYS_pread64, j->args, (long)args, sizeof(args) - 1, 0, 0, 0);
    switch (args[0]) {
    case 'e':                           /* echo until 'q' */
        while ((n = call(SYS_read, j->channel, (long)data, sizeof(data), 0, 0, 0)) > 0) {
            call(SYS_write, j->channel, (long)data, n, 0, 0, 0);
            if (data[n - 1] == 'q')
                leave(7);
        }
        leave(1);
    case 'm':                           /* takes memory, 1 MiB at a time, says each */
        for (;;) {
            char *p = (char *)call(SYS_mmap, 0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if ((long)p < 0)
                leave(2);
            for (int i = 0; i < 1 << 20; i += 4096)
                p[i] = 1;
            call(SYS_write, j->channel, (long)"m", 1, 0, 0, 0);
            if (args[1] && --args[1] == '0')
                for (;;)
                    call(SYS_poll, 0, 0, 1000, 0, 0, 0);
        }
    case 'c':                           /* counts how much it gets done, every 200 ms */
        for (uint64_t next = now() + 200, work = 0;;) {
            for (volatile int i = 0; i < 100000; i++)
                ;
            work++;
            if (now() >= next) {
                call(SYS_write, j->channel, (long)&work, 8, 0, 0, 0);
                work = 0;
                next += 200;
            }
        }
    case 'g':                           /* as 'n', once it was sent a byte */
        if (call(SYS_read, j->channel, (long)data, 1, 0, 0, 0) != 1)
            leave(1);
        /* fall through */
    case 'n':                           /* works for some tenths of a second of its own CPU time, then says a result */
        while (clock_ms(CLOCK_PROCESS_CPUTIME_ID) < (uint64_t)(args[1] - '0') * 100)
            ;
        call(SYS_write, j->channel, (long)"RESULT 42", 9, 0, 0, 0);
        leave(7);
    case 'b': {                         /* talks: N MiB of a pattern (0: without end), then ends */
        uint64_t at = 0, end = (uint64_t)(args[1] - '0') << 20;
        while (!end || at < end) {
            for (int i = 0; i < 4096; i++)
                data[i] = (char)((at + (uint64_t)i) * 7 + ((at + (uint64_t)i) >> 12));
            for (long done = 0; done < 4096; done += n)
                if ((n = call(SYS_write, j->channel, (long)data + done, 4096 - done, 0, 0, 0)) <= 0)
                    leave(8);
            at += 4096;
        }
        leave(5);
    }
    case 'h':                           /* hangs: reads nothing, ends never */
        call(SYS_write, j->channel, (long)"h", 1, 0, 0, 0);
        for (;;)
            ;
    case 'w':                           /* writes to a file it was given */
        leave((long)call(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, j->file[0], 0) < 0 ? 3 : 4);
    case 'C':
        children(j, args + 1);
    case 'S':                           /* sealed: ordinary memory still, no executable one */
        if (!(j->flags & JOB_SEAL))
            leave(11);
        seal();
        n = call(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (n < 0)
            leave(12);
        if (args[1] == 'p')
            call(SYS_mprotect, n, 4096, PROT_READ | PROT_EXEC, 0, 0, 0);
        if (args[1] == 'm')
            call(SYS_mmap, 0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        leave(13);
    /* each of these must end the job at once */
    case 'o': call(SYS_openat, AT_FDCWD, (long)"/etc/passwd", O_RDONLY, 0, 0, 0); leave(9);
    case 's': call(SYS_socket, AF_INET, SOCK_STREAM, 0, 0, 0, 0); leave(9);
    case 'f': call(SYS_fork, 0, 0, 0, 0, 0, 0); leave(9);
    case 'p': call(SYS_clone, CLONE_VM | CLONE_VFORK | 17, 0, 0, 0, 0, 0); leave(9);
    case 'k': call(SYS_kill, -1, 0, 0, 0, 0, 0); leave(9);
    case 't': call(SYS_ptrace, 0, 1, 0, 0, 0, 0); leave(9);
    case 'x': call(SYS_execve, (long)"/bin/sh", 0, 0, 0, 0, 0); leave(9);
    case '3': call(SYS_prctl, 4, 1, 0, 0, 0, 0); leave(9);
    case 'i': __asm__ volatile("int $0x80" :: "a"(5), "b"(args), "c"(0)); leave(9);     /* the 32-bit door */
    case 'r': call(SYS_read, 0, (long)data, 1, 0, 0, 0); leave(JOB_RETRY);
    }
    leave((int)j->file_count);
}
