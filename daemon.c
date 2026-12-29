/*
 * The service: one process for each connection, and one for each job (keeper.c). A new stream says what it
 * is with its first byte: 'S' the laptop's (from `peos-node serve`), 'A'
 * root's command (from `peos-node limit` and `status`).
 */
#include "node.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static bool tests;              /* --dir: this user's own commands are taken too */

static int listen_here(void)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

    /* it has its name once it listens: whoever sees it can connect */
    if (snprintf(a.sun_path, sizeof(a.sun_path), "%s.new", paths.socket) >= (int)sizeof(a.sun_path))
        die("%s: too long a path", paths.socket);
    unlink(a.sun_path);
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) || chmod(a.sun_path, 0600) || listen(fd, 16) ||
        rename(a.sun_path, paths.socket))
        die("%s: %s", paths.socket, strerror(errno));
    return fd;
}

/* The jobs of all laptops, a line each, for root. */
static void admin_jobs(int fd)
{
    static struct job_entry list[JOBS_MAX * 16];
    static const char *const how[] = { "exited", "killed by signal", "out of memory", "stopped", "", "stopped, nobody asked for it", "lost" };
    char line[400];
    unsigned n = kept_list(NULL, list, sizeof(list) / sizeof(list[0]));

    for (unsigned i = 0; i < n; i++) {
        const struct job_entry *e = &list[i];
        char state[60];
        if (e->state != JOB_ENDED)
            snprintf(state, sizeof(state), "%s", e->state == JOB_RUNS ? "runs" : "waits, its output is full");
        else if (e->how <= HOW_SIGNAL)
            snprintf(state, sizeof(state), "%s %d", how[e->how], e->code);
        else
            snprintf(state, sizeof(state), "%s", e->how <= HOW_LOST ? how[e->how] : "ended");
        int k = snprintf(line, sizeof(line), "%u\t%s\t%llu.%llu s of CPU\t%llu MiB\t%s\n", e->id, state,
                         (unsigned long long)e->cpu / 1000000, (unsigned long long)e->cpu / 100000 % 10,
                         (unsigned long long)e->memory >> 20, e->title);
        write_full(fd, line, (size_t)k);
    }
}

/* "limit CPU MEMORY" or "status": a line back; "jobs": a line each; "stop ID": "ok" or why not. */
static void admin(int fd)
{
    char line[200], out[400];
    struct ucred who;
    socklen_t len = sizeof(who);
    struct limits l;
    struct info i;
    unsigned long long memory = 0;
    unsigned cpu = 0;

    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &len) || (who.uid && !(tests && who.uid == getuid()))) {
        write_full(fd, "only root may do this\n", 22);
        return;
    }
    ssize_t n = read(fd, line, sizeof(line) - 1);
    if (n <= 0)
        return;
    line[n] = 0;
    if (!strcmp(line, "jobs")) {
        admin_jobs(fd);
        return;
    }
    if (sscanf(line, "stop %u", &cpu) == 1) {
        enum status s = kept_stop(NULL, cpu);
        const char *said = !s ? "ok stopped\n" : s == S_NO_FILE ? "there is no such job\n" : "it does not end\n";
        write_full(fd, said, strlen(said));
        return;
    }
    if (sscanf(line, "limit %u %llu", &cpu, &memory) == 2) {
        enum status s = limits_set(cpu, memory);
        if (s) {
            snprintf(out, sizeof(out), "%s\n", s == S_OVER_LIMIT ? "above the ceiling" : s == S_BAD_REQUEST ?
                     "too small: at least 0.01 CPU and 16M" : "cannot set the limits");
            write_full(fd, out, strlen(out));
            return;
        }
    }
    limits_get(&l);
    limits_info(&i);
    snprintf(out, sizeof(out), "ok cpu %u of %u memory %llu of %llu used %llu jobs %u\n", l.cpu, l.cpu_ceiling,
             (unsigned long long)l.memory, (unsigned long long)l.memory_ceiling, (unsigned long long)i.memory_used, i.jobs);
    write_full(fd, out, strlen(out));
}

int daemon_main(const struct limits *first)
{
    static uint8_t pk[PK_SIZE], sk[SK_SIZE];
    static struct { pid_t pid; } running[CONNECTIONS_MAX];
    const char *dirs[] = { "trust", "files", "jobs" };
    char path[300];
    unsigned count = 0;

    tests = strcmp(paths.state, "/var/lib/peos-node") != 0;
    umask(077);
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s", paths.state, dirs[i]);
        if (mkdir(path, 0700) && errno != EEXIST)
            die("%s: %s", path, strerror(errno));
    }
    if (server_key(pk, sk, true))
        die("%s/key: cannot read or make this server's key", paths.state);
    wipe(sk, sizeof(sk));
    if (limits_start(first))
        return 1;
    groups_clean(0);
    kept_clean(true);
    prctl(PR_SET_CHILD_SUBREAPER, 1);   /* a keeper outlives its connection, and then ends here */

    int fd = listen_here();
    note("ready");
    for (;;) {
        struct pollfd p = { fd, count < CONNECTIONS_MAX ? POLLIN : 0, 0 };
        int status;
        pid_t pid;

        poll(&p, 1, 500);
        while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
            unsigned i = 0;
            while (i < count && running[i].pid != pid)
                i++;
            if (i < count)
                running[i] = running[--count];
            else
                groups_clean(pid);              /* a keeper, or a job whose keeper is gone */
        }
        if (!(p.revents & POLLIN))
            continue;
        int c = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0)
            continue;
        pid = fork();
        if (!pid) {
            char kind = 0;
            close(fd);
            alarm(60);
            if (read(c, &kind, 1) == 1 && kind == 'S')
                connection(c);
            if (kind == 'A')
                admin(c);
            _exit(0);
        }
        if (pid > 0)
            running[count++].pid = pid;
        close(c);
    }
}

/* What the SSH login runs: bytes from there to the service and back. */
int serve(void)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    static uint8_t data[65536];
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    bool in = true;

    signal(SIGPIPE, SIG_IGN);
    strcpy(a.sun_path, paths.socket);
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof(a)))
        die("the peos-node service does not answer (systemctl status peos-node)");
    if (write_full(s, "S", 1))
        return 1;
    for (;;) {
        struct pollfd p[2] = { { in ? 0 : -1, POLLIN, 0 }, { s, POLLIN, 0 } };
        if (poll(p, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            return 1;
        }
        if (p[0].revents) {
            ssize_t r = read(0, data, sizeof(data));
            if (r > 0 && write_full(s, data, (size_t)r))
                return 1;
            if (r <= 0) {
                in = false;     /* the laptop has left: so does its connection */
                shutdown(s, SHUT_WR);
            }
        }
        if (p[1].revents) {
            ssize_t r = read(s, data, sizeof(data));
            if (r <= 0)
                return r < 0;
            if (write_full(1, data, (size_t)r))
                return 1;
        }
    }
}
