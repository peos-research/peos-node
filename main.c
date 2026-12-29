/* peos-node: runs a laptop's signed programs on this machine, inside limits (README.md). */
#include "node.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define USER      "peos-node"
#define PROGRAM   "/usr/local/bin/peos-node"
#define UNIT      "/etc/systemd/system/peos-node.service"

static const char usage[] =
    "usage: peos-node install [--cpu N] [--memory SIZE] [--max-cpu N] [--max-memory SIZE]\n"
    "       peos-node allow NAME FINGERPRINT [--ssh \"KEY LINE\"]\n"
    "       peos-node remove NAME\n"
    "       peos-node limit [--cpu N] [--memory SIZE]\n"
    "       peos-node status\n"
    "       peos-node jobs                 what runs, and what ended and is not taken yet\n"
    "       peos-node stop NUMBER          stops a job\n"
    "       peos-node children on|off      whether a job may run programs it made itself\n"
    "       peos-node code\n"
    "       peos-node uninstall\n"
    "\n"
    "Runs signed programs for the PEOS laptops named with `allow`, in a sandbox\n"
    "and inside limits. N is a number of CPUs (1, 0.5), SIZE is bytes or 512M, 2G.\n"
    "--max-cpu and --max-memory: the most a laptop may set.\n"
    "children: off at first. The programs are not signed, and get no files, no network\n"
    "and no system call but the one that ends them (README.md).\n";

static const char unit[] =
    "[Unit]\n"
    "Description=peos-node: runs a laptop's signed programs inside limits\n"
    "\n"
    "[Service]\n"
    "ExecStart=" PROGRAM " daemon\n"
    "User=" USER "\n"
    "Group=" USER "\n"
    "StateDirectory=peos-node\n"
    "StateDirectoryMode=0711\n"
    "RuntimeDirectory=peos-node\n"
    "RuntimeDirectoryMode=0700\n"
    "Delegate=cpu memory pids\n"
    /* the machine's own work first: time that nobody else wants (systemd before 252 takes the first line) */
    "CPUWeight=1\n"
    "CPUWeight=idle\n"
    "OOMScoreAdjust=900\n"
    "Restart=on-failure\n"
    "RestartSec=2\n"
    "NoNewPrivileges=yes\n"
    "CapabilityBoundingSet=\n"
    "PrivateNetwork=yes\n"
    "PrivateDevices=yes\n"
    "PrivateTmp=yes\n"
    "ProtectSystem=strict\n"
    "ProtectHome=yes\n"
    "ProtectKernelModules=yes\n"
    "ProtectKernelLogs=yes\n"
    "ProtectClock=yes\n"
    "ProtectHostname=yes\n"
    "RestrictAddressFamilies=AF_UNIX\n"
    "RestrictNamespaces=yes\n"
    "RestrictRealtime=yes\n"
    "RestrictSUIDSGID=yes\n"
    "LockPersonality=yes\n"
    "SystemCallArchitectures=native\n"
    "\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n";

static void need_root(void)
{
    if (geteuid())
        die("run this as root (sudo)");
}

static int run(const char *const argv[])
{
    int status;
    pid_t pid = fork();
    if (!pid) {
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    return pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ? -1 : WEXITSTATUS(status);
}
#define RUN(...) run((const char *const[]){ __VA_ARGS__, NULL })

/* The service's user from /etc/passwd, where useradd puts it (a static program has no name service). */
static int user_find(uid_t *uid, gid_t *gid)
{
    char line[1024];
    FILE *f = fopen("/etc/passwd", "re");
    int found = -1;

    while (f && found && fgets(line, sizeof(line), f)) {
        unsigned u, g;
        if (sscanf(line, USER ":%*[^:]:%u:%u:", &u, &g) == 2) {
            *uid = u;
            *gid = g;
            found = 0;
        }
    }
    if (f)
        fclose(f);
    return found;
}

/*
 * Root does nothing itself in the service's own directory: whoever took the
 * service over could have put a link there. f runs as the service's user.
 */
static int as_service(int (*f)(const void *), const void *arg)
{
    uid_t uid;
    gid_t gid;
    int status;

    if (geteuid())
        return f(arg);
    if (user_find(&uid, &gid) || !uid)
        die("this server has no user " USER ": run peos-node install");
    fflush(NULL);
    pid_t pid = fork();
    if (!pid) {
        if (setgroups(0, NULL) || setresgid(gid, gid, gid) || setresuid(uid, uid, uid))
            _exit(1);
        _exit(f(arg) ? 1 : 0);
    }
    return pid < 0 || waitpid(pid, &status, 0) != pid || status ? -1 : 0;
}

struct forget { uint8_t fingerprint[HASH_SIZE]; bool files; };
static int forget_there(const void *arg)
{
    const struct forget *f = arg;
    laptop_forget(f->fingerprint, f->files);
    return 0;
}
static void forget(const uint8_t fingerprint[HASH_SIZE], bool files)
{
    struct forget f = { .files = files };
    memcpy(f.fingerprint, fingerprint, HASH_SIZE);
    if (as_service(forget_there, &f))
        die("cannot remove the laptop's files in %s", paths.state);
}

static int limits_write(const void *text)
{
    char path[300];
    snprintf(path, sizeof(path), "%s/limits", paths.state);
    return file_write(path, text, strlen(text), 0644);
}

static void make_dir(const char *path, mode_t mode, uid_t uid, gid_t gid)
{
    if ((mkdir(path, mode) && errno != EEXIST) || chmod(path, mode) || chown(path, uid, gid))
        die("%s: %s", path, strerror(errno));
}

/* Takes --cpu and the others from argv: the options' values, 0 for the ones not given. */
static void limit_options(int argc, char **argv, struct limits *l, bool ceilings)
{
    memset(l, 0, sizeof(*l));
    for (int i = 0; i < argc; i += 2) {
        const char *v = i + 1 < argc ? argv[i + 1] : "";
        int bad = -1;
        if (!strcmp(argv[i], "--cpu"))
            bad = cpu_read(v, &l->cpu) || l->cpu < CPU_MIN;
        else if (!strcmp(argv[i], "--memory"))
            bad = size_read(v, &l->memory) || l->memory < MEMORY_MIN;
        else if (ceilings && !strcmp(argv[i], "--max-cpu"))
            bad = cpu_read(v, &l->cpu_ceiling) || l->cpu_ceiling < CPU_MIN;
        else if (ceilings && !strcmp(argv[i], "--max-memory"))
            bad = size_read(v, &l->memory_ceiling) || l->memory_ceiling < MEMORY_MIN;
        if (bad < 0)
            die("%s: unknown option", argv[i]);
        if (bad)
            die("%s %s: not a value for it (at least 0.01 CPU, 16M)", argv[i], v);
    }
}

/* What this machine lacks, if anything. */
static void check_machine(void)
{
    char text[200] = "";

    if (!__builtin_cpu_supports("x86-64-v3"))
        die("this processor is too old: programs need x86-64-v3 (AVX2)");
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, 0, 0, 0, 0))
        die("this kernel is too old: it needs Linux 5.14 with syscall user dispatch");
    int n = file_read("/sys/fs/cgroup/cgroup.controllers", text, sizeof(text) - 1);
    if (n < 0 || !strstr(text, "cpu") || !strstr(text, "memory") || !strstr(text, "pids"))
        die("this system has no unified control groups (cgroup v2) with cpu, memory and pids");
    if (access("/run/systemd/system", F_OK))
        die("this system does not run systemd");
}

static int install(int argc, char **argv)
{
    struct limits l;
    char path[300], text[200];
    uid_t uid;
    gid_t gid;

    need_root();
    limit_options(argc, argv, &l, true);
    check_machine();
    if ((l.cpu_ceiling && l.cpu > l.cpu_ceiling) || (l.memory_ceiling && l.memory > l.memory_ceiling))
        die("the limit is above the ceiling");
    if (user_find(&uid, &gid) && RUN("useradd", "--system", "--user-group", "--home-dir", paths.etc, "--no-create-home",
                                      "--shell", "/bin/sh", "--password", "*", USER))
        die("cannot make the user " USER);
    if (user_find(&uid, &gid))
        die("cannot find the user " USER);
    make_dir(paths.etc, 0755, 0, 0);
    snprintf(path, sizeof(path), "%s/laptops", paths.etc);
    make_dir(path, 0755, 0, 0);
    snprintf(path, sizeof(path), "%s/.ssh", paths.etc);       /* the user's home: it may not change its own keys */
    make_dir(path, 0755, 0, 0);
    make_dir(paths.state, 0711, uid, gid);

    /* limits: the ones given; what was set before stays */
    struct limits old;
    limits_get(&old);
    if (!l.cpu)
        l.cpu = old.cpu ? old.cpu : 1000;
    if (!l.memory)
        l.memory = old.memory ? old.memory : 512ull << 20;
    if (!l.cpu_ceiling)
        l.cpu_ceiling = old.cpu_ceiling;
    if (!l.memory_ceiling)
        l.memory_ceiling = old.memory_ceiling;
    if ((l.cpu_ceiling && l.cpu > l.cpu_ceiling) || (l.memory_ceiling && l.memory > l.memory_ceiling))
        die("the limit is above the ceiling set before");
    snprintf(text, sizeof(text), "cpu %u of %u\nmemory %llu of %llu\n", l.cpu, l.cpu_ceiling,
                     (unsigned long long)l.memory, (unsigned long long)l.memory_ceiling);
    if (as_service(limits_write, text))
        die("cannot write the limits in %s", paths.state);

    char self[300];
    ssize_t len = readlink("/proc/self/exe", self, sizeof(self) - 1);
    self[len > 0 ? len : 0] = 0;
    if (strcmp(self, PROGRAM) && RUN("install", "-m", "0755", self, PROGRAM))
        die("cannot copy this program to " PROGRAM);
    if (file_write(UNIT, unit, sizeof(unit) - 1, 0644))
        die(UNIT ": %s", strerror(errno));
    if (RUN("systemctl", "daemon-reload") || RUN("systemctl", "enable", "--quiet", "peos-node") ||
        RUN("systemctl", "restart", "peos-node"))
        die("the service did not start: journalctl -u peos-node");
    printf("peos-node is installed. Limits: %u.%03u CPU, %llu MiB of memory.\n", l.cpu / 1000, l.cpu % 1000,
           (unsigned long long)(l.memory >> 20));
    printf("Next: allow a laptop with the line its `machine add` showed.\n");
    return 0;
}

/* authorized_keys without NAME's line, and with a new one when `line` is there. */
static void ssh_line(const char *name, const char *line)
{
    static char old[1 << 20], out[(1 << 20) + 16384];
    char path[300], type[40] = "", key[8000] = "", tail[NAME_MAX_LEN + 2];
    size_t at = 0;

    snprintf(path, sizeof(path), "%s/.ssh/authorized_keys", paths.etc);
    int n = file_read(path, old, sizeof(old) - 1);
    old[n > 0 ? n : 0] = 0;
    snprintf(tail, sizeof(tail), " %s", name);
    for (char *l = strtok(old, "\n"); l; l = strtok(NULL, "\n")) {
        size_t len = strlen(l), t = strlen(tail);
        if (len < t || strcmp(l + len - t, tail))
            at += (size_t)sprintf(out + at, "%s\n", l);
    }
    if (line) {
        if (sscanf(line, "%39s %7999s", type, key) != 2 || strncmp(type, "ssh-", 4) ||
            type[strspn(type, "abcdefghijklmnopqrstuvwxyz0123456789-")] ||
            key[strspn(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")] || at > sizeof(out) - 9000)
            die("--ssh: not an SSH public key line");
        at += (size_t)sprintf(out + at, "restrict,command=\"" PROGRAM " serve\" %s %s %s\n", type, key, name);
    }
    if (file_write(path, out, at, 0644))
        die("%s: %s", path, strerror(errno));
}

static void print_code(void)
{
    static uint8_t pk[PK_SIZE + 1];
    uint8_t fingerprint[HASH_SIZE];
    char code[CODE_SIZE];

    /* the service makes its key at its first start: right after `install` that may take a moment */
    for (int i = 0; server_key(pk, NULL, false); i++) {
        if (i < 300) {
            nanosleep(&(struct timespec){ 0, 100000000 }, NULL);
            continue;
        }
        die("this server has no key yet: is the service running?");
    }
    hash256(fingerprint, pk, PK_SIZE);
    key_code(code, fingerprint);
    printf("This server's code: %s\n", code);
}

static int allow(int argc, char **argv)
{
    uint8_t fingerprint[HASH_SIZE], old[HASH_SIZE];
    char path[600], text[80];
    const char *line = argc == 4 && !strcmp(argv[2], "--ssh") ? argv[3] : NULL;

    if (paths.etc[1] == 'e')
        need_root();
    if (argc != 2 && !line)
        die("allow takes a name, a fingerprint and --ssh with a key line");
    if (!name_ok(argv[0]))
        die("%s: a name is letters, digits, - _ and ., at most %d", argv[0], NAME_MAX_LEN - 1);
    if (strlen(argv[1]) != 2 * HASH_SIZE || hex_read(fingerprint, HASH_SIZE, argv[1]))
        die("a fingerprint is %d hex digits", 2 * HASH_SIZE);
    snprintf(path, sizeof(path), "%s/laptops/%s", paths.etc, argv[0]);
    int n = file_read(path, text, sizeof(text) - 1);
    if (n >= 2 * HASH_SIZE) {
        text[n] = 0;
        if (!hex_read(old, HASH_SIZE, text))
            forget(old, memcmp(old, fingerprint, HASH_SIZE) != 0);
    }
    forget(fingerprint, false);          /* it names its signing keys anew */
    hex_of(text, fingerprint, HASH_SIZE);
    strcat(text, "\n");
    if (file_write(path, text, strlen(text), 0644))
        die("%s: %s", path, strerror(errno));
    if (line)
        ssh_line(argv[0], line);
    printf("%s may use this server now.\n", argv[0]);
    print_code();
    printf("Compare it with the one `machine connect` shows on the laptop.\n");
    return 0;
}

static int remove_laptop(int argc, char **argv)
{
    uint8_t fingerprint[HASH_SIZE];
    char path[600], text[80];

    if (paths.etc[1] == 'e')
        need_root();
    if (argc != 1 || !name_ok(argv[0]))
        die("remove takes a laptop's name");
    snprintf(path, sizeof(path), "%s/laptops/%s", paths.etc, argv[0]);
    int n = file_read(path, text, sizeof(text) - 1);
    if (n < 0)
        die("%s: no such laptop", argv[0]);
    text[n] = 0;
    if (unlink(path))
        die("%s: %s", path, strerror(errno));
    ssh_line(argv[0], NULL);
    if (!hex_read(fingerprint, HASH_SIZE, text))
        forget(fingerprint, true);
    printf("%s may not use this server any more; its jobs stop and its files are gone.\n", argv[0]);
    return 0;
}

/* The service, with a command of root's sent. */
static int ask(const char *command)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

    strcpy(a.sun_path, paths.socket);
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof(a))) {
        if (errno == EACCES)
            die("run this as root (sudo)");
        die("the peos-node service does not answer (systemctl status peos-node)");
    }
    write_full(s, "A", 1);
    write_full(s, command, strlen(command));
    return s;
}

static int admin(const char *command, char *answer, size_t cap)
{
    int s = ask(command);
    ssize_t n = read(s, answer, cap - 1);
    answer[n > 0 ? n : 0] = 0;
    close(s);
    return strncmp(answer, "ok ", 3) ? -1 : 0;
}

static void of(char *out, size_t cap, unsigned long long v, int memory)
{
    if (!v)
        snprintf(out, cap, "none");
    else if (memory)
        snprintf(out, cap, "%llu MiB", v >> 20);
    else
        snprintf(out, cap, "%llu.%03llu", v / 1000, v % 1000);
}

static int limit_or_status(int argc, char **argv, bool set)
{
    char command[100] = "status", answer[400], a[32], b[32];
    unsigned long long memory, ceiling, used;
    unsigned cpu, cpu_ceiling, jobs;
    struct limits l;

    if (set) {
        limit_options(argc, argv, &l, false);
        snprintf(command, sizeof(command), "limit %u %llu", l.cpu, (unsigned long long)l.memory);
    }
    if (admin(command, answer, sizeof(answer)) ||
        sscanf(answer, "ok cpu %u of %u memory %llu of %llu used %llu jobs %u", &cpu, &cpu_ceiling, &memory, &ceiling,
               &used, &jobs) != 6) {
        answer[strcspn(answer, "\n")] = 0;
        die("%s", answer[0] ? answer : "no answer");
    }
    of(a, sizeof(a), cpu, 0);
    of(b, sizeof(b), cpu_ceiling, 0);
    printf("CPU     %s (the most a laptop may set: %s)\n", a, b);
    of(a, sizeof(a), memory, 1);
    of(b, sizeof(b), ceiling, 1);
    printf("Memory  %s (the most a laptop may set: %s)\n", a, b);
    printf("In use  %llu MiB by %u job%s\n", used >> 20, jobs, jobs == 1 ? "" : "s");
    printf("Runs    programs for x86-64-v%u and lower\n", machine_level());
    printf("        programs that signed ones made: %s\n", children_allowed() ? "yes (peos-node children off)" : "no");
    return 0;
}

static int jobs(void)
{
    char text[4096];
    ssize_t n;
    bool any = false;
    int s = ask("jobs");
    while ((n = read(s, text, sizeof(text))) > 0)
        any = !write_full(1, text, (size_t)n);
    if (!any)
        printf("No jobs.\n");
    return 0;
}

static int stop(int argc, char **argv)
{
    char command[40], answer[200];
    if (argc != 1 || !argv[0][0] || argv[0][strspn(argv[0], "0123456789")] || strlen(argv[0]) > 10)
        die("stop takes a job's number (peos-node jobs)");
    snprintf(command, sizeof(command), "stop %s", argv[0]);
    if (admin(command, answer, sizeof(answer))) {
        answer[strcspn(answer, "\n")] = 0;
        die("job %s: %s", argv[0], answer[0] ? answer : "no answer");
    }
    printf("Job %s is stopped.\n", argv[0]);
    return 0;
}

/* Root's word, in root's directory: the service reads it and cannot write it. */
static int children(int argc, char **argv)
{
    char path[300];
    bool on = argc == 1 && !strcmp(argv[0], "on");

    if (!on && (argc != 1 || strcmp(argv[0], "off")))
        die("children takes on or off");
    if (paths.etc[1] == 'e')
        need_root();
    children_path(path);
    if (on ? file_write(path, "on\n", 3, 0644) : unlink(path) && errno != ENOENT)
        die("%s: %s", path, strerror(errno));
    printf(on ? "A signed program may now run programs it made itself, if its laptop asks for that.\n" :
                "Only signed programs run here now; jobs that run others are stopped.\n");
    return 0;
}

static int uninstall(void)
{
    need_root();
    RUN("systemctl", "disable", "--now", "--quiet", "peos-node");
    unlink(UNIT);
    RUN("systemctl", "daemon-reload");
    unlink(PROGRAM);
    printf("peos-node is stopped and removed. Left: /etc/peos-node, /var/lib/peos-node and the user " USER ".\n");
    return 0;
}

int main(int argc, char **argv)
{
    struct limits l;
    const char *what = argc > 1 ? argv[1] : "";

    paths_under(NULL);
    if (!strcmp(what, "job"))
        job_main();
    if (!strcmp(what, "spawner"))
        children_main();
    if (!strcmp(what, "--dir") && argc > 3) {   /* tests: everything under one directory, no root */
        paths_under(argv[2]);
        argv += 2;
        argc -= 2;
        what = argv[1];
    }
    argc -= 2;
    argv += 2;
    if (!strcmp(what, "serve"))
        return serve();
    if (!strcmp(what, "daemon")) {
        limit_options(argc, argv, &l, false);
        return daemon_main(&l);
    }
    if (!strcmp(what, "install"))
        return install(argc, argv);
    if (!strcmp(what, "allow"))
        return allow(argc, argv);
    if (!strcmp(what, "remove"))
        return remove_laptop(argc, argv);
    if (!strcmp(what, "limit"))
        return limit_or_status(argc, argv, true);
    if (!strcmp(what, "status"))
        return limit_or_status(0, NULL, false);
    if (!strcmp(what, "jobs"))
        return jobs();
    if (!strcmp(what, "stop"))
        return stop(argc, argv);
    if (!strcmp(what, "children"))
        return children(argc, argv);
    if (!strcmp(what, "code")) {
        print_code();
        return 0;
    }
    if (!strcmp(what, "uninstall"))
        return uninstall();
    fputs(usage, *what ? stderr : stdout);
    return *what ? 2 : 0;
}
