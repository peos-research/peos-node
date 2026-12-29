/* One connection: the handshake, then the laptop's messages and its job (PROTOCOL.md). */
#include "node.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { M_INFO = 1, M_TRUST, M_LIMIT, M_HAVE, M_PUT, M_PUT_DATA, M_START, M_TO_JOB, M_STOP,
       M_KEEP, M_ATTACH, M_JOBS, M_KILL, M_FORGET, M_TAKEN, M_ALIVE, M_CHILDREN, M_REPLY = 128, M_FROM_JOB, M_EXIT, M_HERE };

#define PUT_HEAD (HASH_SIZE + 8 + 1)

static struct {
    int      fd;
    struct keys keys;
    char     name[NAME_MAX_LEN];
    uint8_t  laptop[HASH_SIZE];
    uint8_t  in[RECORD_MAX + TAG_SIZE], out[RECORD_MAX + TAG_SIZE + 4];
    /* the file being sent */
    bool     putting;
    int      put_fd;
    char     put_path[512];
    uint64_t put_size, put_at;
    uint8_t  put_hash[HASH_SIZE], put_context[CONTEXT_MAX], put_sig[SIG_SIZE], put_slh[SLH_SIG_SIZE];
    uint32_t put_context_len;
    /* the job this connection shows: its keeper, and what the job says, from its file */
    bool     showing, kept, elsewhere, ended;
    uint32_t how;               /* ended: how, and its code */
    int32_t  code;
    uint32_t id;
    int      keeper, said;      /* keeper -1: the job is over */
    uint64_t at;
    /* for the keeper, whose queue was full: 'I' and the job's bytes */
    uint8_t  waiting[RECORD_MAX + 1];
    size_t   waiting_len;
    struct start start;         /* the next job: KEEP's, then START's */
} c;

__attribute__((noreturn)) static void leave(void)
{
    if (c.showing) {             /* a job that is not kept: its keeper stops it, seeing this end close */
        static struct job_record r;
        if (c.keeper >= 0)
            close(c.keeper);     /* first: then one of the two sees that the other is done */
        if (!c.kept && !record_read(c.id, &r) && r.state == JOB_ENDED)
            kept_remove(c.id);
    }
    if (c.putting)
        unlink(c.put_path);
    wipe(&c.keys, sizeof(c.keys));
    _exit(0);
}

static void send_message(uint8_t type, const void *head, size_t head_len, const void *data, size_t n)
{
    static uint8_t text[RECORD_MAX];

    text[0] = type;
    memcpy(text + 1, head, head_len);
    memcpy(text + 1 + head_len, data, n);
    n += 1 + head_len;
    record_seal(&c.keys, c.out, text, (uint32_t)n);
    if (write_full(c.fd, c.out, n + TAG_SIZE + 4))
        leave();
}

static void reply(enum status s, const void *extra, size_t n)
{
    uint32_t status = s;
    send_message(M_REPLY, &status, 4, extra, n);
}

static void refuse(enum status s, const char *why)
{
    reply(s, why, strlen(why));
}

/* The next record's plaintext, or the end of this process. */
static const uint8_t *receive(uint32_t *n)
{
    uint8_t len[4];

    if (read_full(c.fd, len, 4))
        leave();
    uint32_t size = len[0] | (uint32_t)len[1] << 8 | (uint32_t)len[2] << 16 | (uint32_t)len[3] << 24;
    if (size <= TAG_SIZE || size > sizeof(c.in) || read_full(c.fd, c.in, size) || record_open(&c.keys, c.in, size))
        leave();
    *n = size - TAG_SIZE;
    return c.in + TAG_SIZE;
}

static uint64_t get(const uint8_t *p, int bytes)
{
    uint64_t v = 0;
    for (int i = 0; i < bytes; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void send_info(void)
{
    struct info i;
    limits_info(&i);
    i.trusted = trust_count(c.laptop);
    reply(S_OK, &i, sizeof(i));
}

static void take_trust(const uint8_t *p, uint32_t n)
{
    static struct trust t;

    if (n < 1 || !p[0] || p[0] > TRUST_MAX || n != 1 + p[0] * (uint32_t)(PK_SIZE + SLH_PK_SIZE)) {
        refuse(S_BAD_REQUEST, "bad key list");
        return;
    }
    memset(&t, 0, sizeof(t));
    t.count = p[0];
    memcpy(t.key, p + 1, n - 1);
    enum status s = trust_set(c.laptop, &t);
    if (s == S_TRUST_DIFFERS)
        refuse(s, "this laptop named other signing keys before; run `peos-node allow` again on the server to change them");
    else if (s)
        refuse(s, "cannot keep the keys");
    else
        reply(S_OK, "", 0);
}

static void take_limit(const uint8_t *p, uint32_t n)
{
    if (n != 12) {
        refuse(S_BAD_REQUEST, "bad limit");
        return;
    }
    enum status s = limits_set((uint32_t)get(p, 4), get(p + 4, 8));
    if (s)
        refuse(s, s == S_OVER_LIMIT ? "above the ceiling set on the server" :
                  s == S_BAD_REQUEST ? "too small a limit" : "cannot set the limit");
    else
        send_info();
}

static void take_have(const uint8_t *p, uint32_t n)
{
    uint64_t size;

    if (n != HASH_SIZE) {
        refuse(S_BAD_REQUEST, "bad hash");
        return;
    }
    int fd = stored_open(c.laptop, p, &size);
    uint8_t have = fd >= 0;
    if (fd >= 0)
        close(fd);
    reply(S_OK, &have, 1);
}

static void put_over(void)
{
    if (c.putting) {
        close(c.put_fd);
        unlink(c.put_path);
        c.putting = false;
    }
}

static void take_put(const uint8_t *p, uint32_t n)
{
    put_over();
    if (n < PUT_HEAD || p[PUT_HEAD - 1] > CONTEXT_MAX || n != PUT_HEAD + p[PUT_HEAD - 1] + (uint32_t)(SIG_SIZE + SLH_SIG_SIZE)) {
        refuse(S_BAD_REQUEST, "bad file");
        return;
    }
    memcpy(c.put_hash, p, HASH_SIZE);
    c.put_size = get(p + HASH_SIZE, 8);
    c.put_context_len = p[PUT_HEAD - 1];
    p += PUT_HEAD;
    memcpy(c.put_context, p, c.put_context_len);
    memcpy(c.put_sig, p + c.put_context_len, SIG_SIZE);
    memcpy(c.put_slh, p + c.put_context_len + SIG_SIZE, SLH_SIG_SIZE);
    if (!c.put_size || c.put_size > FILE_MAX)
        refuse(S_BAD_REQUEST, "bad file size");
    else if (!trust_count(c.laptop))
        refuse(S_BAD_SIGNATURE, "no signing keys named yet");
    else if ((c.put_fd = stored_begin(c.laptop, c.put_size, c.put_path)) < 0)
        refuse(S_NO_SPACE, "no space for the file");
    else {
        c.putting = true;
        c.put_at = 0;
        reply(S_OK, "", 0);
    }
}

/* The whole file is here: its hash and signatures, checked in the bytes that are kept. */
static enum status put_check(void)
{
    static struct trust t;
    enum status s = S_BAD_SIGNATURE;
    uint8_t hash[HASH_SIZE];
    void *data = mmap(NULL, c.put_size, PROT_READ, MAP_PRIVATE, c.put_fd, 0);

    if (data == MAP_FAILED)
        return S_FAILED;
    hash256(hash, data, c.put_size);
    if (memcmp(hash, c.put_hash, HASH_SIZE))
        s = S_BAD_REQUEST;
    else if (!trust_get(c.laptop, &t))
        for (uint32_t i = 0; s && i < t.count; i++)
            if (!verify_file(data, c.put_size, c.put_context, c.put_context_len, c.put_sig, c.put_slh,
                             t.key[i].mldsa, t.key[i].slhdsa))
                s = S_OK;
    munmap(data, c.put_size);
    if (!s && (fsync(c.put_fd) || stored_keep(c.laptop, c.put_hash, c.put_path)))
        s = S_FAILED;
    return s;
}

static void take_put_data(const uint8_t *p, uint32_t n)
{
    if (!c.putting || n > c.put_size - c.put_at)
        leave();                /* there is no reply to a piece: the stream is out of step */
    if (n && write_full(c.put_fd, p, n)) {
        put_over();
        leave();
    }
    c.put_at += n;
    if (c.put_at < c.put_size)
        return;
    enum status s = put_check();
    if (s) {
        note("%s: a file was refused (%d)", c.name, s);
        refuse(s, s == S_BAD_SIGNATURE ? "no signature by a key this laptop named" :
                  s == S_BAD_REQUEST ? "the bytes do not have that hash" : "cannot keep the file");
        put_over();
    } else {
        close(c.put_fd);
        c.putting = false;
        reply(S_OK, "", 0);
    }
}

static void files_close(void)
{
    for (unsigned i = 0; i < c.start.file_count; i++)
        close(c.start.files[i]);
    c.start.file_count = 0;
}

/* KEEP: the next job goes on when this connection ends. */
static void take_keep(const uint8_t *p, uint32_t n)
{
    if (!n || n > TITLE_MAX) {
        refuse(S_BAD_REQUEST, "a job's title is 1 to 95 bytes");
        return;
    }
    memset(c.start.title, 0, sizeof(c.start.title));
    for (uint32_t i = 0; i < n && i < TITLE_MAX - 1; i++)
        c.start.title[i] = p[i] >= 0x20 && p[i] < 0x7f ? (char)p[i] : '?';
    c.start.keep = true;
    reply(S_OK, "", 0);
}

static void show(uint32_t id, int keeper, int out, uint64_t at, bool kept)
{
    c.showing = true;
    c.elsewhere = c.ended = false;
    c.kept = kept;
    c.id = id;
    c.keeper = keeper;
    c.said = out;
    c.at = at;
    c.waiting_len = 0;
}

static void run_start(void)
{
    static struct job_entry list[JOBS_MAX];
    uint8_t m[8];
    uint32_t id;
    int pair[2], out = -1;

    kept_clean(false);
    if (kept_list(c.laptop, list, JOBS_MAX) == JOBS_MAX) {
        refuse(S_NO_SPACE, "too many jobs of this laptop are here; take or drop the ended ones");
        return;
    }
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
        refuse(S_FAILED, "cannot start a job");
        return;
    }
    pid_t pid = fork();
    if (!pid) {                 /* no key, and not the laptop's stream: its end must reach the other side */
        wipe(&c.keys, sizeof(c.keys));
        close(c.fd);
        close(pair[0]);
        keeper(&c.start, c.laptop, c.name, pair[1]);
    }
    close(pair[1]);
    if (pid < 0 || recv(pair[0], m, sizeof(m), 0) != 5 || m[0] != 'G' || (memcpy(&id, m + 1, 4), out = out_open(id)) < 0) {
        close(pair[0]);
        refuse(S_FAILED, "cannot start a job");
        return;
    }
    show(id, pair[0], out, 0, c.start.keep);
    reply(S_OK, &id, c.kept ? 4 : 0);
}

static void take_start(const uint8_t *p, uint32_t n)
{
    struct limits l;

    if (c.showing) {
        refuse(S_BUSY, "a job runs on this connection");
        return;
    }
    if (n < 13 || !p[12] || p[12] > JOB_FILES_MAX || get(p + 8, 4) > ARGS_MAX ||
        n != 13 + p[12] * (uint32_t)HASH_SIZE + 8 + (uint32_t)get(p + 8, 4)) {
        refuse(S_BAD_REQUEST, "bad start");
        return;
    }
    limits_get(&l);
    c.start.memory = get(p, 8);
    c.start.args_len = (uint32_t)get(p + 8, 4);
    if (!c.start.memory || c.start.memory > l.memory)
        c.start.memory = l.memory;
    for (unsigned i = 0; i < p[12]; i++) {
        c.start.files[i] = stored_open(c.laptop, p + 13 + i * HASH_SIZE, &c.start.sizes[i]);
        if (c.start.files[i] < 0) {
            files_close();
            refuse(S_NO_FILE, "a file is not here");
            return;
        }
        c.start.file_count = i + 1;
    }
    p += 13 + p[12] * HASH_SIZE;
    c.start.entry_offset = get(p, 8);
    memcpy(c.start.args, p + 8, c.start.args_len);
    run_start();
    files_close();
    c.start.keep = c.start.children = false;
    memset(c.start.title, 0, sizeof(c.start.title));
}

static void take_attach(const uint8_t *p, uint32_t n)
{
    static struct job_record r;
    struct stat st;
    uint32_t id = n == 12 ? (uint32_t)get(p, 4) : 0;

    if (n != 12 || c.showing) {
        refuse(c.showing ? S_BUSY : S_BAD_REQUEST, c.showing ? "a job runs on this connection" : "bad attach");
        return;
    }
    if (kept_find(c.laptop, id, &r)) {
        refuse(S_NO_FILE, "there is no such job");
        return;
    }
    int keeper = r.state == JOB_RUNS ? kept_attach(id) : -1, out = out_open(id);
    if (out < 0 || record_read(id, &r) || fstat(out, &st)) {      /* again: what was taken is behind r.base */
        if (out >= 0)
            close(out);
        if (keeper >= 0)
            close(keeper);
        refuse(S_NO_FILE, "there is no such job");
        return;
    }
    uint64_t at = get(p + 4, 8);
    if (at > (uint64_t)st.st_size)
        at = (uint64_t)st.st_size;
    if (at < r.base)
        at = r.base;
    show(id, keeper, out, at, r.keep);
    if (r.state == JOB_ENDED) {
        c.ended = true;
        c.how = r.how;
        c.code = r.code;
    }
    note("%s: attached to job %u", c.name, id);
    reply(S_OK, &at, 8);
}

static void take_id(uint8_t type, const uint8_t *p, uint32_t n)
{
    uint32_t id = n == 4 ? (uint32_t)get(p, 4) : 0;
    enum status s = n != 4 ? S_BAD_REQUEST : type == M_KILL ? kept_stop(c.laptop, id) : kept_forget(c.laptop, id);

    if (s)
        refuse(s, s == S_NO_FILE ? "there is no such job" : s == S_BUSY ? "the job runs: stop it first" :
                  s == S_BAD_REQUEST ? "bad job number" : "the job does not end");
    else
        reply(S_OK, "", 0);
}

static void to_keeper(void)
{
    if (c.waiting_len && c.keeper >= 0 &&
        (send(c.keeper, c.waiting, c.waiting_len, MSG_DONTWAIT | MSG_NOSIGNAL) > 0 || errno != EAGAIN))
        c.waiting_len = 0;
}

static void take(void)
{
    uint32_t n;
    const uint8_t *p = receive(&n);
    uint8_t type = p[0];

    p++;
    n--;
    if (c.putting && type != M_PUT_DATA)
        put_over();
    switch (type) {
    case M_INFO:     send_info(); break;
    case M_TRUST:    take_trust(p, n); break;
    case M_LIMIT:    take_limit(p, n); break;
    case M_HAVE:     take_have(p, n); break;
    case M_PUT:      take_put(p, n); break;
    case M_PUT_DATA: take_put_data(p, n); break;
    case M_START:    take_start(p, n); break;
    case M_TO_JOB:
        if (c.showing && c.keeper >= 0 && n) {     /* main loop: nothing is waiting when a message is taken */
            c.waiting[0] = 'I';
            memcpy(c.waiting + 1, p, n);
            c.waiting_len = n + 1;
            to_keeper();
        }
        break;
    case M_STOP:
        if (c.showing && c.keeper >= 0)
            kept_stop(c.laptop, c.id);
        reply(S_OK, "", 0);
        break;
    case M_KEEP:     take_keep(p, n); break;
    case M_CHILDREN:                                /* the next job may run programs it made */
        if (n) {
            refuse(S_BAD_REQUEST, "bad request");
        } else if (!children_allowed()) {
            refuse(S_NOT_ALLOWED, "this server lets no job run programs of its own; `peos-node children on` there does");
        } else {
            c.start.children = true;
            reply(S_OK, "", 0);
        }
        break;
    case M_ATTACH:   take_attach(p, n); break;
    case M_JOBS: {
        static struct job_entry list[JOBS_MAX];
        reply(S_OK, list, kept_list(c.laptop, list, JOBS_MAX) * sizeof(list[0]));
        break;
    }
    case M_KILL:
    case M_FORGET:   take_id(type, p, n); break;
    case M_TAKEN:
        if (n == 8 && c.showing && c.keeper >= 0 && get(p, 8) <= c.at) {
            c.waiting[0] = 'T';
            memcpy(c.waiting + 1, p, 8);
            c.waiting_len = 9;
            to_keeper();
        }
        break;
    case M_ALIVE:    send_message(M_HERE, "", 0, "", 0); break;
    default:
        refuse(S_BAD_REQUEST, "unknown message");
    }
}

/* Its last word: the record's, or that another connection has it. */
static void job_over(void)
{
    static struct job_record r;
    uint32_t how = HOW_LOST;
    int32_t code = 0;

    if (!laptop_is(c.name, c.laptop)) {         /* that is why it ended: nothing more is said */
        note("%s: no longer allowed", c.name);
        leave();
    }
    if (c.elsewhere) {
        how = HOW_ELSEWHERE;
    } else if (c.ended) {                       /* its record may be forgotten already */
        how = c.how;
        code = c.code;
    } else if (!record_read(c.id, &r) && r.state == JOB_ENDED) {
        how = r.how;
        code = r.code;
    }
    close(c.said);
    c.showing = false;
    if (!c.kept)
        kept_remove(c.id);
    send_message(M_EXIT, &how, 4, &code, 4);
}

/* Its nudges, and its end: the job is over, or, when it still runs, another connection has it. */
static void from_keeper(void)
{
    static struct job_record r;
    char m[16];
    ssize_t n;

    while ((n = recv(c.keeper, m, sizeof(m), MSG_DONTWAIT)) > 0)
        if (n == 9 && m[0] == 'E') {
            c.ended = true;
            memcpy(&c.how, m + 1, 4);
            memcpy(&c.code, m + 5, 4);
        }
    if (n && errno == EAGAIN)
        return;
    close(c.keeper);
    c.keeper = -1;
    c.waiting_len = 0;
    c.elsewhere = !c.ended && !record_read(c.id, &r) &&     /* also when it ended there since, its output taken */
                  ((r.state == JOB_RUNS && keeper_lives(c.id)) || r.base > c.at);
}

/* The next of what the job said: false when the laptop has it all. */
static bool from_job(void)
{
    static uint8_t data[32768];
    ssize_t n = pread(c.said, data, sizeof(data), (off_t)c.at);
    if (n <= 0)
        return false;
    if (c.keeper >= 0)          /* once another connection has it, what was read may be freed already */
        from_keeper();
    if (c.elsewhere)
        return false;
    c.at += (uint64_t)n;
    send_message(M_FROM_JOB, "", 0, data, (size_t)n);
    return true;
}

static void loop(void)
{
    time_t looked = 0;

    for (;;) {
        bool more = c.showing && !c.elsewhere && from_job(), full = c.waiting_len;
        if (c.showing && !more && c.keeper < 0) {
            if (c.elsewhere || !(more = from_job()))      /* again: it may have written its last word since */
                job_over();
            continue;
        }
        struct pollfd p[2] = {
            { c.fd, full ? POLLRDHUP : POLLIN | POLLRDHUP, 0 },
            { c.showing ? c.keeper : -1, (short)(POLLIN | (full ? POLLOUT : 0)), 0 },
        };
        if (poll(p, 2, more ? 0 : 1000) < 0 && errno != EINTR)
            leave();
        if (time(NULL) != looked) {
            looked = time(NULL);
            for (pid_t pid; (pid = waitpid(-1, NULL, WNOHANG)) > 0;)
                groups_clean(pid);      /* a keeper started here */
            if (!laptop_is(c.name, c.laptop)) {
                note("%s: no longer allowed", c.name);
                leave();
            }
        }
        if (p[1].revents & POLLOUT)
            to_keeper();
        if (p[1].revents & (POLLIN | POLLHUP | POLLERR))
            from_keeper();
        if (p[0].revents & (POLLHUP | POLLERR) || (p[0].revents & POLLRDHUP && !(p[0].revents & POLLIN)))
            leave();
        if (p[0].revents & POLLIN)
            take();
    }
}

void connection(int fd)
{
    static uint8_t m1[M1_SIZE], m2[M2_SIZE], pk[PK_SIZE], sk[SK_SIZE], r1[PK_SIZE + SIG_SIZE];
    struct timeval limit = { 30, 0 }, no_limit = { 0, 0 };
    uint32_t n;

    signal(SIGPIPE, SIG_IGN);
    c.fd = fd;
    alarm(60);                  /* the whole handshake, however slowly it comes */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    if (read_full(fd, m1, sizeof(m1)) || handshake(&c.keys, m1, m2) || write_full(fd, m2, sizeof(m2)) ||
        server_key(pk, sk, false))
        leave();
    memcpy(r1, pk, PK_SIZE);
    int bad = sign_server(&c.keys, r1 + PK_SIZE, pk, sk);
    wipe(sk, sizeof(sk));
    if (bad)
        leave();
    record_seal(&c.keys, c.out, r1, sizeof(r1));
    if (write_full(fd, c.out, sizeof(r1) + TAG_SIZE + 4))
        leave();

    const uint8_t *r2 = receive(&n);
    if (n != PK_SIZE + SIG_SIZE || verify_laptop(&c.keys, r2 + PK_SIZE, r2, pk))
        leave();
    hash256(c.laptop, r2, PK_SIZE);
    if (laptop_find(c.laptop, c.name)) {
        note("a laptop that is not allowed was refused");
        refuse(S_NOT_ALLOWED, "this laptop is not allowed here; run `peos-node allow` on the server");
        leave();
    }
    alarm(0);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &no_limit, sizeof(no_limit));
    reply(S_OK, "", 0);
    note("%s: connected", c.name);
    loop();
}
