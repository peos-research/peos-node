/* A program a job runs without a signature: does what the byte after WHAT= says, which the job writes there. */
#include <stdint.h>

static volatile char what[] = "WHAT=?";
static int starts;

static long call(long n, long a, long b, long c)
{
    long r;
    register long r10 __asm__("r10") = 0x22, r8 __asm__("r8") = -1, r9 __asm__("r9") = 0;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

__attribute__((noinline)) static uint64_t deep(volatile uint64_t n)
{
    volatile char room[1000];
    room[n % 1000] = 1;
    return deep(n + 1) + (uint64_t)room[0];
}

__attribute__((force_align_arg_pointer)) void _start(volatile char *out, uint64_t size)
{
    char c = what[5];

    out[0] = c;
    out[1] = (char)('0' + ++starts);            /* always 1: nothing is left from the child before */
    out[size - 1] = '!';                        /* the last byte is its own */
    switch (c) {
    case 'l': for (;;) ;                        /* works without end */
    case 'z': *(volatile int *)8 = 1; break;    /* a wild pointer */
    case 'd': deep(1); break;                   /* no end of calls */
    case 'j': out[(size + 4095) / 4096 * 4096] = 1; break;      /* behind its output */
    case 'v': __asm__ volatile("ud2"); break;
    /* calls: each ends it */
    case 'w': call(1, 1, (long)out, 1); break;                  /* write */
    case 'm': call(9, 0, 4096, 3); break;                       /* mmap */
    case 'x': call(10, 0x10000000, 4096, 7); break;             /* mprotect, its text writable */
    case 'o': call(2, (long)"/etc/passwd", 0, 0); break;        /* open */
    case 'f': call(57, 0, 0, 0); break;                         /* fork */
    case 's': call(41, 2, 1, 0); break;                         /* socket */
    case 'p': call(157, 22, 2, 0); break;                       /* prctl */
    case 'n': call(35, 0, 0, 0); break;                         /* nanosleep */
    }
    call(231, 42, 0, 0);
    __builtin_unreachable();
}
