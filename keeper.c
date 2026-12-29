/*
 * A job outlives the connection that started it (PROTOCOL.md 5). Each has
 * a keeper: a process of its own that is the job's parent, writes what the
 * job says to a file and gives it what the laptop sends. A connection only
 * reads that file, so a laptop that sleeps or is gone never holds a job
 * up, and another connection can take over where the first one ended.
 *
 *     STATE/jobs/ID/record   struct job_record: what it is, how it ended
 *     STATE/jobs/ID/out      what the job said; an offset in it is the
 *                            job's own count of bytes, what the laptop has
 *                            taken is a hole. The keeper holds a lock on it as
 *                            long as it lives: a job is over when its record
 *                            says so, and lost only when nobody holds the lock
 *     job.ID                 beside the service's socket: the keeper's, while
 *                            the job runs
 *
 * On the keeper's socket (one packet, one message; both ends are this
 * program): to it, 'A' attach, 'S' stop the job, 'I' and bytes for the job,
 * 'T' and a u64, taken up to there; from it, 'G' and the id, it runs, 'F' it
 * could not start, 'M' there is more in `out`, 'E' how and code, it ended (the
 * record may be forgotten before the other end looks). It closes when the job
 * is over, which the record says then, or when another connection takes over.
 */
#include "node.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/sockios.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define RECORD_VERSION 1u

static uint64_t seconds(clockid_t clock)
{
    struct timespec t;
    clock_gettime(clock, &t);
    return (uint64_t)t.tv_sec;
}

/* ---- the files ---- */

static void job_path(char out[400], uint32_t id, const char *file)
{
    snprintf(out, 400, "%s/jobs/%u%s%s", paths.state, id, file ? "/" : "", file ? file : "");
}

static int socket_path(struct sockaddr_un *a, uint32_t id)
{
    const char *slash = strrchr(paths.socket, '/');
    *a = (struct sockaddr_un){ .sun_family = AF_UNIX };
    return snprintf(a->sun_path, sizeof(a->sun_path), "%.*s/job.%u", (int)(slash - paths.socket), paths.socket, id) <
           (int)sizeof(a->sun_path) ? 0 : -1;
}

int record_read(uint32_t id, struct job_record *r)
{
    char path[400];
    job_path(path, id, "record");
    if (file_read(path, r, sizeof(*r)) != (int)sizeof(*r) || r->version != RECORD_VERSION || r->id != id)
        return -1;
    r->title[sizeof(r->title) - 1] = r->group[sizeof(r->group) - 1] = 0;
    return 0;
}

/* Whole or not at all. sync: also when the machine loses power now. */
static int record_write(const struct job_record *r, bool sync)
{
    char path[400], tmp[420];
    job_path(path, r->id, "record");
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    int bad = write_full(fd, r, sizeof(*r)) || (sync && fsync(fd));
    close(fd);
    if (bad || rename(tmp, path)) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int out_open(uint32_t id)
{
    char path[400];
    job_path(path, id, "out");
    return open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
}

/* Its keeper lives. When it does not, a record read after this is its last word. */
bool keeper_lives(uint32_t id)
{
    int fd = out_open(id);
    if (fd < 0)
        return false;
    bool lives = flock(fd, LOCK_SH | LOCK_NB) && errno == EWOULDBLOCK;
    close(fd);
    return lives;
}

void kept_remove(uint32_t id)
{
    static const char *const files[] = { "record", "record.new", "out" };
    struct sockaddr_un a;
    char path[400];

    for (int i = 0; i < 3; i++) {
        job_path(path, id, files[i]);
        unlink(path);
    }
    job_path(path, id, NULL);
    rmdir(path);
    if (!socket_path(&a, id))
        unlink(a.sun_path);
}

/* The next id, never used before: a laptop that comes back late must not meet another job. */
static uint32_t id_new(void)
{
    char path[400], text[16];
    unsigned id = 0;

    snprintf(path, sizeof(path), "%s/jobs.lock", paths.state);
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || flock(fd, LOCK_EX))
        return 0;
    ssize_t n = pread(fd, text, sizeof(text) - 1, 0);
    text[n > 0 ? n : 0] = 0;
    sscanf(text, "%u", &id);
    for (int tries = 0; tries < 1000; tries++) {
        if (!++id)
            id = 1;
        job_path(path, id, NULL);
        if (!mkdir(path, 0700)) {
            int k = snprintf(text, sizeof(text), "%u\n", id);
            if (pwrite(fd, text, (size_t)k, 0) != k || ftruncate(fd, k)) {
                rmdir(path);
                break;
            }
            close(fd);
            return id;
        }
        if (errno != EEXIST)
            break;
    }
    close(fd);
    return 0;
}

/* Each job there is, in no order: the next one's record; NULL's end closes d. */
static bool each(DIR **d, struct job_record *r)
{
    char path[400];
    if (!*d) {
        snprintf(path, sizeof(path), "%s/jobs", paths.state);
        if (!(*d = opendir(path)))
            return false;
    }
    for (struct dirent *e; (e = readdir(*d));) {
        char *end;
        unsigned long id = strtoul(e->d_name, &end, 10);
        if (id && !*end && id <= UINT32_MAX && !record_read((uint32_t)id, r))
            return true;
    }
    closedir(*d);
    *d = NULL;
    return false;
}

static bool owned(const struct job_record *r, const uint8_t *laptop)
{
    return !laptop || !memcmp(r->laptop, laptop, HASH_SIZE);
}

void kept_clean(bool start)
{
    static struct job_record r;
    uint64_t now = seconds(CLOCK_REALTIME);
    DIR *d = NULL;

    while (each(&d, &r)) {
        if (start && r.state == JOB_RUNS) {     /* its keeper ended with the service, or with the machine */
            r.state = JOB_ENDED;
            r.how = HOW_LOST;
            r.ended = now;
            record_write(&r, false);
        }
        if (r.state == JOB_ENDED && ((start && !r.keep) || now > r.ended + KEPT_DAYS * 86400ull))
            kept_remove(r.id);
    }
}

void kept_remove_all(const uint8_t laptop[HASH_SIZE])
{
    static struct job_record r;
    DIR *d = NULL;
    while (each(&d, &r))                        /* a keeper sees by itself that its laptop is gone */
        if (r.state == JOB_ENDED && owned(&r, laptop))
            kept_remove(r.id);
}

static int by_id(const void *a, const void *b)
{
    const struct job_entry *x = a, *y = b;
    return x->id < y->id ? -1 : x->id > y->id;
}

unsigned kept_list(const uint8_t *laptop, struct job_entry *out, unsigned max)
{
    static struct job_record r;
    unsigned n = 0;
    DIR *d = NULL;

    while (each(&d, &r)) {
        struct stat st = { 0 };
        char path[400];

        if (!owned(&r, laptop) || n == max)
            continue;
        if (r.state == JOB_RUNS && !keeper_lives(r.id)) {       /* it ended just now, or its keeper was killed */
            if (record_read(r.id, &r))
                continue;
            if (r.state == JOB_RUNS) {
                r.state = JOB_ENDED;
                r.how = HOW_LOST;
            }
        }
        struct job_entry *e = &out[n++];
        memset(e, 0, sizeof(*e));
        job_path(path, r.id, "out");
        stat(path, &st);
        e->id = r.id;
        e->state = (uint8_t)r.state;
        e->how = (uint8_t)r.how;
        e->code = r.code;
        e->started = r.started;
        e->ended = r.ended;
        e->from = r.base;
        e->to = (uint64_t)st.st_size;
        e->cpu = r.cpu;
        if (r.state == JOB_RUNS) {
            group_use(r.group, &e->cpu, &e->memory);
            if (e->to - e->from >= OUT_MAX)
                e->state = JOB_WAITS;
        }
        memcpy(e->title, r.title, sizeof(e->title));
    }
    qsort(out, n, sizeof(*out), by_id);
    return n;
}

/* ---- to a keeper ---- */

static int keeper_connect(uint32_t id, char what)
{
    struct sockaddr_un a;
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0 || socket_path(&a, id) || connect(s, (struct sockaddr *)&a, sizeof(a)) || send(s, &what, 1, MSG_NOSIGNAL) != 1) {
        if (s >= 0)
            close(s);
        return -1;
    }
    return s;
}

enum status kept_find(const uint8_t *laptop, uint32_t id, struct job_record *r)
{
    return record_read(id, r) || !owned(r, laptop) ? S_NO_FILE : S_OK;
}

enum status kept_stop(const uint8_t *laptop, uint32_t id)
{
    static struct job_record r;
    struct timeval limit = { 30, 0 };           /* a busy machine may take a while */
    uint64_t until = seconds(CLOCK_MONOTONIC) + 30;
    char c;

    if (kept_find(laptop, id, &r))
        return S_NO_FILE;
    while (r.state != JOB_ENDED) {
        int s = keeper_connect(id, 'S');
        if (s >= 0) {                           /* it closes when the job is gone and the record says so */
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
            (void)!recv(s, &c, 1, 0);
            close(s);
        }
        bool lives = keeper_lives(id);
        if (record_read(id, &r) || !lives)
            break;
        if (r.state != JOB_ENDED) {             /* it did not hear: again */
            if (seconds(CLOCK_MONOTONIC) >= until)
                return S_FAILED;
            usleep(10000);
        }
    }
    return S_OK;
}

enum status kept_forget(const uint8_t *laptop, uint32_t id)
{
    static struct job_record r;
    if (kept_find(laptop, id, &r))
        return S_NO_FILE;
    if (r.state == JOB_RUNS && keeper_lives(id))
        return S_BUSY;
    kept_remove(id);
    return S_OK;
}

int kept_attach(uint32_t id)
{
    static struct job_record r;
    char m[8];

    for (int i = 0; i < 3000; i++) {
        int s = keeper_connect(id, 'A');
        if (s >= 0 && recv(s, m, sizeof(m), 0) > 0 && m[0] == 'G')
            return s;
        if (s >= 0)
            close(s);
        if (!keeper_lives(id) || record_read(id, &r) || r.state == JOB_ENDED)
            break;
        usleep(10000);                          /* it did not hear: again */
    }
    return -1;                                  /* it is over; `out` and the record have the rest */
}

/* ---- the keeper ---- */

static struct {
    struct job_record r;
    struct job job;
    const char *name;                           /* the laptop's */
    int listener, client, out;
    bool hung_up;                               /* the client is gone; what it sent is still being read */
    uint64_t alone;                             /* since when nobody is attached (boot seconds) */
    uint64_t end;                               /* of out */
    uint32_t how;                               /* why it is being stopped, 0: it is not */
    uint8_t  waiting[RECORD_MAX];               /* for the job, which has not taken it yet */
    size_t   waiting_at, waiting_len;
    bool     talked;
} k;

static void stop_job(uint32_t how)
{
    if (!k.how) {
        k.how = how;
        job_kill(&k.job);
    }
}

static void client_gone(void)
{
    close(k.client);
    k.client = -1;
    k.hung_up = false;
    k.alone = seconds(CLOCK_BOOTTIME);
    if (!k.r.keep)
        stop_job(HOW_STOPPED);
}

static void from_client(void)
{
    static uint8_t m[RECORD_MAX + 1];
    ssize_t n = recv(k.client, m, sizeof(m), MSG_DONTWAIT);
    uint64_t to;

    if (n < 0 && errno == EAGAIN)
        return;
    if (n <= 0) {
        client_gone();
    } else if (m[0] == 'I') {
        k.waiting_at = 0;
        k.waiting_len = (size_t)n - 1;
        memcpy(k.waiting, m + 1, k.waiting_len);
    } else if (m[0] == 'T' && n == 9) {
        memcpy(&to, m + 1, 8);
        if (to > k.r.base && to <= k.end) {     /* the laptop has it: its place on the disk is free */
            char path[400];
            int fd;
            fallocate(k.out, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, (off_t)to);
            k.r.base = to;
            job_path(path, k.r.id, "record");
            if ((fd = open(path, O_WRONLY | O_CLOEXEC)) >= 0) {
                (void)!pwrite(fd, &to, 8, offsetof(struct job_record, base));
                close(fd);
            }
        }
    }
}

static void visitor(void)
{
    struct timeval limit = { 1, 0 };
    char what = 0, yes[5] = { 'G' };
    int s = accept4(k.listener, NULL, NULL, SOCK_CLOEXEC);

    if (s < 0)
        return;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    if (recv(s, &what, 1, 0) == 1 && what == 'A') {
        if (k.client >= 0)
            close(k.client);                    /* while the record says it runs: taken over */
        k.client = s;
        k.hung_up = false;
        memcpy(yes + 1, &k.r.id, 4);
        send(s, yes, 5, MSG_DONTWAIT | MSG_NOSIGNAL);
    } else if (what == 'S') {
        stop_job(HOW_STOPPED);                  /* s closes when this process ends: that is the answer */
    } else {
        close(s);
    }
}

/* What the job wrote, into the file: false when there was nothing, or it cannot be kept now. */
static bool from_job(void)
{
    static uint8_t data[32768];
    ssize_t n = recv(k.job.channel, data, sizeof(data), MSG_DONTWAIT | MSG_PEEK);
    if (n <= 0)
        return false;
    k.talked = true;
    ssize_t w = pwrite(k.out, data, (size_t)n, (off_t)k.end);
    if (w <= 0)
        return false;                           /* the disk is full: it stays in the channel */
    (void)!recv(k.job.channel, data, (size_t)w, MSG_DONTWAIT);
    k.end += (uint64_t)w;
    int unread = 0;                             /* one 'M' is enough: there is always room for the 'E' */
    if (k.client >= 0 && (ioctl(k.client, SIOCOUTQ, &unread) || !unread))
        send(k.client, "M", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    return true;
}

static void to_job(void)
{
    ssize_t w = send(k.job.channel, k.waiting + k.waiting_at, k.waiting_len - k.waiting_at, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (w > 0) {
        k.waiting_at += (size_t)w;
        k.talked = true;
    } else if (errno != EAGAIN) {
        k.waiting_at = k.waiting_len;
    }
}

/* Nobody is attached, also when that was not seen yet. */
static bool alone(void)
{
    struct pollfd p = { k.client, 0, 0 };
    return k.client < 0 || k.hung_up || (poll(&p, 1, 0) > 0 && p.revents & (POLLHUP | POLLERR));
}

__attribute__((noreturn)) static void keeper_over(uint32_t how, int32_t code)
{
    struct sockaddr_un a;
    bool sync = alone();                        /* nobody has it yet: it must be there after a power cut */

    k.r.state = JOB_ENDED;
    k.r.how = how;
    k.r.code = code;
    k.r.ended = seconds(CLOCK_REALTIME);
    note("%s: job %u ended (%u, %d)", k.name, k.r.id, how, code);
    if (sync)
        fsync(k.out);
    if (record_write(&k.r, sync))
        note("job %u: its record cannot be written", k.r.id);
    if (k.client >= 0) {
        char end[9] = { 'E' };
        memcpy(end + 1, &how, 4);
        memcpy(end + 5, &code, 4);
        send(k.client, end, sizeof(end), MSG_DONTWAIT | MSG_NOSIGNAL);
    }
    if (!socket_path(&a, k.r.id))
        unlink(a.sun_path);
    /* asked once the record says it ended: who leaves, or removes the laptop, after this sees that */
    if (!laptop_is(k.name, k.r.laptop) || (!k.r.keep && alone()))
        kept_remove(k.r.id);
    _exit(0);
}

void keeper(const struct start *s, const uint8_t laptop[HASH_SIZE], const char *name, int client)
{
    struct sockaddr_un a;
    char path[400];
    unsigned tries = 0;

    setsid();
    signal(SIGPIPE, SIG_IGN);
    k.client = client;
    k.listener = k.out = -1;
    k.name = name;
    k.r = (struct job_record){ .version = RECORD_VERSION, .keep = s->keep, .state = JOB_RUNS,
                               .started = seconds(CLOCK_REALTIME) };
    memcpy(k.r.laptop, laptop, HASH_SIZE);
    memcpy(k.r.title, s->title, sizeof(k.r.title));
    k.r.id = id_new();
    if (!k.r.id) {
        send(client, "F", 1, MSG_NOSIGNAL);
        _exit(0);
    }
    job_path(path, k.r.id, "out");
    k.out = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    k.listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (k.out < 0 || flock(k.out, LOCK_EX | LOCK_NB) || k.listener < 0 || socket_path(&a, k.r.id) ||
        (unlink(a.sun_path) && errno != ENOENT) ||
        bind(k.listener, (struct sockaddr *)&a, sizeof(a)) || chmod(a.sun_path, 0600) || listen(k.listener, 8) ||
        job_start(&k.job, s->files, s->sizes, s->file_count, s->entry_offset, s->memory, s->args, s->args_len, s->children)) {
        kept_remove(k.r.id);
        send(client, "F", 1, MSG_NOSIGNAL);
        _exit(0);
    }
    strcpy(k.r.group, k.job.group);
    if (record_write(&k.r, false)) {
        job_kill(&k.job);
        job_end(&k.job, &(uint32_t){ 0 }, &(int32_t){ 0 });
        kept_remove(k.r.id);
        send(client, "F", 1, MSG_NOSIGNAL);
        _exit(0);
    }
    note("%s: job %u started (process %d)", name, k.r.id, (int)k.job.pid);
    char yes[5] = { 'G' };
    memcpy(yes + 1, &k.r.id, 4);
    send(client, yes, 5, MSG_NOSIGNAL);

    for (uint64_t looked = 0;;) {
        bool full = k.waiting_at < k.waiting_len, room = k.end - k.r.base < OUT_MAX;
        struct pollfd p[] = {
            { k.job.pidfd, POLLIN, 0 },
            { k.job.channel, (short)((room ? POLLIN : 0) | (full ? POLLOUT : 0)), 0 },
            { k.listener, POLLIN, 0 },
            { full && k.hung_up ? -1 : k.client, full ? 0 : POLLIN, 0 },
        };
        poll(p, 4, 1000);
        uint64_t now = seconds(CLOCK_BOOTTIME);
        if (now != looked) {
            looked = now;
            if (!laptop_is(k.name, k.r.laptop) || (s->children && !children_allowed()))
                stop_job(HOW_STOPPED);
            if ((k.client < 0 || k.hung_up) && now - k.alone > ALONE_DAYS * 86400ull)
                stop_job(HOW_ALONE);
        }
        if (p[0].revents) {                     /* it ended: first the rest of what it wrote */
            uint32_t how = 1;
            int32_t code = 0;
            uint64_t memory;
            while (from_job())
                ;
            group_use(k.job.group, &k.r.cpu, &memory);
            job_end(&k.job, &how, &code);
            if (!k.how && !how && code == JOB_RETRY && !k.talked && ++tries < 8 &&
                !job_start(&k.job, s->files, s->sizes, s->file_count, s->entry_offset, s->memory, s->args, s->args_len,
                           s->children)) {
                strcpy(k.r.group, k.job.group);
                record_write(&k.r, false);
                continue;
            }
            keeper_over(k.how ? k.how : how, code);
        }
        if (p[1].revents & (POLLIN | POLLHUP) && !(room && from_job()) && p[1].revents & (POLLHUP | POLLIN))
            usleep(room && p[1].revents & POLLIN ? 200000 : 1000);      /* the disk is full; or its end is closed, the process still there */
        if (p[1].revents & POLLOUT)
            to_job();
        if (p[2].revents)
            visitor();
        else if (p[3].revents && !full)
            from_client();
        else if (p[3].revents & (POLLHUP | POLLERR)) {
            if (k.r.keep) {
                k.hung_up = true;
                k.alone = now;
            } else {
                client_gone();
            }
        }
    }
}
