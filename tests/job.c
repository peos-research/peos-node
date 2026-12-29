/* A job for the tests: does what its args say. Static, no C library's start: entered with rdi = job_start. */
#include <fcntl.h>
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
