/*
 * What a job may ask of the kernel: this list and nothing else. There is
 * no call here that takes a path, makes a socket, starts a program or
 * reaches another process; a call outside the list ends the job.
 */
#include "node.h"
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#endif

#define THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)

#define LOAD(field)       BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define ALLOW             BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define KILL              BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
#define REFUSE(e)         BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (e))
#define CALL(n)           BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), ALLOW

int sandbox_enter(void)
{
    static const struct sock_filter filter[] = {
        LOAD(arch),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        KILL,
        LOAD(nr),
        /* its own memory */
        CALL(mmap), CALL(munmap), CALL(mprotect), CALL(madvise),
        CALL(memfd_create), CALL(ftruncate), CALL(fallocate),
        /* what it was given */
        CALL(read), CALL(write), CALL(pread64), CALL(close), CALL(poll), CALL(ppoll),
        /* time, random numbers, waiting, its threads */
        CALL(clock_gettime), CALL(clock_nanosleep), CALL(nanosleep), CALL(getrandom),
        CALL(futex), CALL(sched_yield), CALL(gettid), CALL(set_robust_list), CALL(rseq),
        CALL(arch_prctl), CALL(rt_sigaction), CALL(rt_sigprocmask), CALL(rt_sigreturn), CALL(sigaltstack),
        CALL(exit), CALL(exit_group),
        /* clone: a thread of this process only (the flags' low word) */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 5),
        LOAD(args[0]),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, THREAD_FLAGS | CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, THREAD_FLAGS, 0, 1),
        ALLOW,
        KILL,
        /* prctl: only where its own calls go */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prctl, 0, 4),
        LOAD(args[0]),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SYSCALL_USER_DISPATCH, 0, 1),
        ALLOW,
        KILL,
        /* clone3's flags are in memory, where a filter cannot look: callers fall back to clone */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        REFUSE(ENOSYS),
        KILL,
    };
    struct sock_fprog program = { sizeof(filter) / sizeof(filter[0]), (struct sock_filter *)filter };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        return -1;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0);
}
