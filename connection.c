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
#include <sys/time.h>
#include <unistd.h>

enum { M_INFO = 1, M_TRUST, M_LIMIT, M_HAVE, M_PUT, M_PUT_DATA, M_START, M_TO_JOB, M_STOP, M_REPLY = 128, M_FROM_JOB, M_EXIT };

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
    /* the job, and bytes for it that it has not taken yet */
    bool     running, stopped;
    struct job job;
    uint8_t  waiting[RECORD_MAX];
    size_t   waiting_at, waiting_len;
    /* START's, for another try when an address was taken */
    int      files[JOB_FILES_MAX];
    uint64_t sizes[JOB_FILES_MAX], entry_offset, memory;
    unsigned file_count, tries;
    uint8_t  args[ARGS_MAX];
    uint32_t args_len;
    bool     talked;            /* the job has said or been told something */
} c;

__attribute__((noreturn)) static void leave(void)
{
    if (c.running) {
        job_kill(&c.job);
        note("%s: job %d stopped: the connection ended", c.name, (int)c.job.pid);
    }
    if (c.putting)
        unlink(c.put_path);
    wipe(&c.keys, sizeof(c.keys));
    _exit(0);                   /* the daemon removes the job's group */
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
    for (unsigned i = 0; i < c.file_count; i++)
        close(c.files[i]);
    c.file_count = 0;
}

static void take_start(const uint8_t *p, uint32_t n)
{
    struct limits l;

    if (c.running) {
        refuse(S_BUSY, "a job runs on this connection");
        return;
    }
    if (n < 13 || !p[12] || p[12] > JOB_FILES_MAX || get(p + 8, 4) > ARGS_MAX ||
        n != 13 + p[12] * (uint32_t)HASH_SIZE + 8 + (uint32_t)get(p + 8, 4)) {
        refuse(S_BAD_REQUEST, "bad start");
        return;
    }
    limits_get(&l);
    c.memory = get(p, 8);
    c.args_len = (uint32_t)get(p + 8, 4);
    if (!c.memory || c.memory > l.memory)
        c.memory = l.memory;
    for (unsigned i = 0; i < p[12]; i++) {
        c.files[i] = stored_open(c.laptop, p + 13 + i * HASH_SIZE, &c.sizes[i]);
        if (c.files[i] < 0) {
            files_close();
            refuse(S_NO_FILE, "a file is not here");
            return;
        }
        c.file_count = i + 1;
    }
    p += 13 + p[12] * HASH_SIZE;
    c.entry_offset = get(p, 8);
    memcpy(c.args, p + 8, c.args_len);
    c.tries = 0;
    c.talked = c.stopped = false;
    c.waiting_at = c.waiting_len = 0;
    if (job_start(&c.job, c.files, c.sizes, c.file_count, c.entry_offset, c.memory, c.args, c.args_len)) {
        files_close();
        refuse(S_FAILED, "cannot start a job");
        return;
    }
    c.running = true;
    note("%s: job %d started", c.name, (int)c.job.pid);
    reply(S_OK, "", 0);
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
        if (c.running) {        /* main loop: nothing is waiting when a message is taken */
            memcpy(c.waiting, p, n);
            c.waiting_at = 0;
            c.waiting_len = n;
        }
        break;
    case M_STOP:
        if (c.running) {
            c.stopped = true;
            job_kill(&c.job);
        }
        reply(S_OK, "", 0);
        break;
    default:
        refuse(S_BAD_REQUEST, "unknown message");
    }
}

static void job_over(void)
{
    uint32_t how = 1;
    int32_t code = 0;

    c.running = false;
    job_end(&c.job, &how, &code);
    if (!how && code == JOB_RETRY && !c.talked && ++c.tries < 8 &&
        !job_start(&c.job, c.files, c.sizes, c.file_count, c.entry_offset, c.memory, c.args, c.args_len)) {
        c.running = true;
        return;
    }
    files_close();
    if (c.stopped)
        how = 3;
    note("%s: job %d ended (%u, %d)", c.name, (int)c.job.pid, how, code);
    c.waiting_len = c.waiting_at = 0;
    send_message(M_EXIT, &how, 4, &code, 4);
}

/* What the job wrote: true when there was something. */
static bool from_job(void)
{
    static uint8_t data[32768];
    ssize_t r = recv(c.job.channel, data, sizeof(data), MSG_DONTWAIT);
    if (r <= 0)
        return false;
    c.talked = true;
    send_message(M_FROM_JOB, "", 0, data, (size_t)r);
    return true;
}

static void loop(void)
{
    for (;;) {
        bool full = c.waiting_at < c.waiting_len;
        struct pollfd p[3] = {
            { c.fd, full ? POLLRDHUP : POLLIN | POLLRDHUP, 0 },
            { c.running ? c.job.channel : -1, (short)(POLLIN | (full ? POLLOUT : 0)), 0 },
            { c.running ? c.job.pidfd : -1, POLLIN, 0 },
        };
        if (poll(p, 3, 1000) < 0 && errno != EINTR)
            leave();
        if (!laptop_is(c.name, c.laptop)) {
            note("%s: no longer allowed", c.name);
            leave();
        }
        if (p[2].revents) {     /* it ended: first the rest of what it wrote */
            while (from_job())
                ;
            job_over();
            continue;
        }
        if (p[1].revents & (POLLIN | POLLHUP) && !from_job() && p[1].revents & POLLHUP)
            usleep(1000);       /* its end is closed, the process still there */
        if (p[1].revents & POLLOUT) {
            ssize_t w = send(c.job.channel, c.waiting + c.waiting_at, c.waiting_len - c.waiting_at, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (w > 0) {
                c.waiting_at += (size_t)w;
                c.talked = true;
            } else if (errno != EAGAIN) {
                c.waiting_at = c.waiting_len;
            }
        }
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
