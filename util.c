#include "node.h"
#include <sys/stat.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <unistd.h>

struct paths paths;

void paths_under(const char *dir)
{
    if (!dir) {
        strcpy(paths.etc, "/etc/peos-node");
        strcpy(paths.state, "/var/lib/peos-node");
        strcpy(paths.socket, "/run/peos-node/socket");
    } else if (snprintf(paths.etc, sizeof(paths.etc), "%s/etc", dir) >= (int)sizeof(paths.etc) ||
               snprintf(paths.state, sizeof(paths.state), "%s/state", dir) >= (int)sizeof(paths.state) ||
               snprintf(paths.socket, sizeof(paths.socket), "%s/socket", dir) >= (int)sizeof(paths.socket)) {
        die("%s: too long a path", dir);
    }
}

static void say(const char *format, va_list ap)
{
    char line[600];
    vsnprintf(line, sizeof(line), format, ap);
    fprintf(stderr, "peos-node: %s\n", line);
}

void die(const char *format, ...)
{
    va_list ap;
    va_start(ap, format);
    say(format, ap);
    exit(1);
}

void note(const char *format, ...)
{
    va_list ap;
    va_start(ap, format);
    say(format, ap);
    va_end(ap);
}

int read_full(int fd, void *buf, size_t n)
{
    uint8_t *p = buf;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

int write_full(int fd, const void *buf, size_t n)
{
    const uint8_t *p = buf;
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

int file_read(const char *path, void *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    size_t n = 0;

    if (fd < 0)
        return -1;
    while (n < cap) {
        ssize_t r = read(fd, (char *)buf + n, cap - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            close(fd);
            return -1;
        }
        if (!r)
            break;
        n += (size_t)r;
    }
    close(fd);
    return (int)n;
}

int file_write(const char *path, const void *data, size_t n, int mode)
{
    char tmp[600];

    snprintf(tmp, sizeof(tmp), "%s.%d.new", path, (int)getpid());
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    if (fchmod(fd, (mode_t)mode) || write_full(fd, data, n) || fsync(fd) || close(fd) || rename(tmp, path)) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int value_write(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int r = write(fd, text, strlen(text)) == (ssize_t)strlen(text) ? 0 : -1;
    close(fd);
    return r;
}

bool name_ok(const char *name)
{
    size_t n = strlen(name);
    if (!n || n >= NAME_MAX_LEN || !isalnum((unsigned char)name[0]))
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)name[i]) && !strchr("-_.", name[i]))
            return false;
    return true;
}

void hex_of(char *out, const uint8_t *data, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = "0123456789abcdef"[data[i] >> 4];
        out[2 * i + 1] = "0123456789abcdef"[data[i] & 15];
    }
    out[2 * n] = 0;
}

int hex_read(uint8_t *out, size_t n, const char *hex)
{
    if (strspn(hex, "0123456789abcdefABCDEF") < 2 * n)
        return -1;
    for (size_t i = 0; i < n; i++) {
        char two[3] = { hex[2 * i], hex[2 * i + 1], 0 };
        out[i] = (uint8_t)strtoul(two, NULL, 16);
    }
    return 0;
}

int size_read(const char *text, uint64_t *out)
{
    char *end;
    if (!isdigit((unsigned char)text[0]))
        return -1;
    errno = 0;
    unsigned long long v = strtoull(text, &end, 10);
    int shift = *end == 'K' || *end == 'k' ? 10 : *end == 'M' || *end == 'm' ? 20 : *end == 'G' || *end == 'g' ? 30 : 0;
    if (shift)
        end++;
    if (errno || *end || v > UINT64_MAX >> (shift + 1))
        return -1;
    *out = v << shift;
    return 0;
}

int cpu_read(const char *text, uint32_t *out)
{
    unsigned long whole = 0, part = 0, scale = 1000;
    const char *p = text;

    if (!isdigit((unsigned char)*p))
        return -1;
    for (; isdigit((unsigned char)*p) && whole < 100000; p++)
        whole = whole * 10 + (unsigned long)(*p - '0');
    if (*p == '.')
        for (p++; isdigit((unsigned char)*p); p++)
            if (scale > 1) {
                scale /= 10;
                part += (unsigned long)(*p - '0') * scale;
            }
    if (*p || whole >= 100000)
        return -1;
    *out = (uint32_t)(whole * 1000 + part);
    return 0;
}

uint32_t machine_cpus(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (uint32_t)n : 1;
}

uint32_t machine_level(void)
{
    return __builtin_cpu_supports("x86-64-v4") ? 4 : __builtin_cpu_supports("x86-64-v3") ? 3 :
           __builtin_cpu_supports("x86-64-v2") ? 2 : 1;
}

uint64_t machine_memory(void)
{
    struct sysinfo s;
    return sysinfo(&s) ? 0 : (uint64_t)s.totalram * s.mem_unit;
}
