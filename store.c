/* The server's key, the laptops root allowed, the keys each laptop trusts and its files. */
#include "node.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int server_key(uint8_t pk[PK_SIZE], uint8_t sk[SK_SIZE], bool make)
{
    static uint8_t both[PK_SIZE + SK_SIZE + 1];
    char path[300];

    snprintf(path, sizeof(path), "%s/key.pub", paths.state);
    if (!sk)
        return file_read(path, pk, PK_SIZE + 1) == PK_SIZE ? 0 : -1;
    snprintf(path, sizeof(path), "%s/key", paths.state);
    int n = file_read(path, both, sizeof(both));
    if (n < 0 && errno == ENOENT && make) {
        if (key_make(both, both + PK_SIZE) || file_write(path, both, PK_SIZE + SK_SIZE, 0600))
            return -1;
        n = PK_SIZE + SK_SIZE;
    }
    if (n != PK_SIZE + SK_SIZE)
        return -1;
    memcpy(pk, both, PK_SIZE);
    memcpy(sk, both + PK_SIZE, SK_SIZE);
    wipe(both, sizeof(both));
    snprintf(path, sizeof(path), "%s/key.pub", paths.state);
    return access(path, F_OK) && file_write(path, pk, PK_SIZE, 0644) ? -1 : 0;
}

void children_path(char path[300])
{
    snprintf(path, 300, "%s/children", paths.etc);
}

bool children_allowed(void)
{
    char path[300];
    children_path(path);
    return !access(path, F_OK);
}

bool laptop_is(const char *name, const uint8_t fingerprint[HASH_SIZE])
{
    char path[600], text[80];
    uint8_t its[HASH_SIZE];

    snprintf(path, sizeof(path), "%s/laptops/%s", paths.etc, name);
    int n = file_read(path, text, sizeof(text) - 1);
    if (n < 2 * HASH_SIZE)
        return false;
    text[n] = 0;
    return !hex_read(its, HASH_SIZE, text) && !memcmp(its, fingerprint, HASH_SIZE);
}

int laptop_find(const uint8_t fingerprint[HASH_SIZE], char name[NAME_MAX_LEN])
{
    char path[300];
    int found = -1;

    snprintf(path, sizeof(path), "%s/laptops", paths.etc);
    DIR *d = opendir(path);
    if (!d)
        return -1;
    for (struct dirent *e; found && (e = readdir(d));)
        if (name_ok(e->d_name) && laptop_is(e->d_name, fingerprint)) {
            strcpy(name, e->d_name);
            found = 0;
        }
    closedir(d);
    return found;
}

static void own_path(char *out, size_t cap, const char *what, const uint8_t laptop[HASH_SIZE])
{
    char hex[2 * HASH_SIZE + 1];
    hex_of(hex, laptop, HASH_SIZE);
    snprintf(out, cap, "%s/%s/%s", paths.state, what, hex);
}

int trust_get(const uint8_t laptop[HASH_SIZE], struct trust *t)
{
    char path[400];
    own_path(path, sizeof(path), "trust", laptop);
    if (file_read(path, t, sizeof(*t)) != (int)sizeof(*t) || t->count > TRUST_MAX)
        t->count = 0;
    return t->count ? 0 : -1;
}

uint32_t trust_count(const uint8_t laptop[HASH_SIZE])
{
    static struct trust t;
    return trust_get(laptop, &t) ? 0 : t.count;
}

enum status trust_set(const uint8_t laptop[HASH_SIZE], const struct trust *t)
{
    static struct trust old;
    char path[400];

    if (!trust_get(laptop, &old))
        return memcmp(&old, t, sizeof(old)) ? S_TRUST_DIFFERS : S_OK;
    own_path(path, sizeof(path), "trust", laptop);
    return file_write(path, t, sizeof(*t), 0600) ? S_FAILED : S_OK;
}

void laptop_forget(const uint8_t laptop[HASH_SIZE], bool files_too)
{
    char dir[400], path[700];

    if (files_too)
        kept_remove_all(laptop);

    own_path(path, sizeof(path), "trust", laptop);
    unlink(path);
    own_path(dir, sizeof(dir), "files", laptop);
    DIR *d = files_too ? opendir(dir) : NULL;
    if (!d)
        return;
    for (struct dirent *e; (e = readdir(d));) {
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (e->d_name[0] != '.')
            unlink(path);
    }
    closedir(d);
    rmdir(dir);
}

int stored_open(const uint8_t laptop[HASH_SIZE], const uint8_t hash[HASH_SIZE], uint64_t *size)
{
    char dir[400], path[500], hex[2 * HASH_SIZE + 1];
    struct stat st;

    own_path(dir, sizeof(dir), "files", laptop);
    hex_of(hex, hash, HASH_SIZE);
    snprintf(path, sizeof(path), "%s/%s", dir, hex);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    utimensat(AT_FDCWD, path, NULL, 0);         /* used now: the last to be thrown out */
    *size = (uint64_t)st.st_size;
    return fd;
}

/* Throws out the files used longest ago until `size` more bytes fit. */
static int make_room(const char *dir, uint64_t size)
{
    for (;;) {
        char path[700], oldest[700] = "";
        struct timespec when = { 0, 0 };
        uint64_t total = 0;
        struct stat st;
        DIR *d = opendir(dir);

        if (!d)
            return -1;
        for (struct dirent *e; (e = readdir(d));) {
            snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
            if (e->d_name[0] == '.' || stat(path, &st))
                continue;
            total += (uint64_t)st.st_size;
            if (!oldest[0] || st.st_mtim.tv_sec < when.tv_sec ||
                (st.st_mtim.tv_sec == when.tv_sec && st.st_mtim.tv_nsec < when.tv_nsec)) {
                strcpy(oldest, path);
                when = st.st_mtim;
            }
        }
        closedir(d);
        if (total + size <= FILES_TOTAL_MAX)
            return 0;
        if (!oldest[0] || unlink(oldest))
            return -1;
    }
}

int stored_begin(const uint8_t laptop[HASH_SIZE], uint64_t size, char path[512])
{
    char dir[400];

    own_path(dir, sizeof(dir), "files", laptop);
    if ((mkdir(dir, 0700) && errno != EEXIST) || make_room(dir, size))
        return -1;
    snprintf(path, 512, "%s/new.%d", dir, (int)getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0 && posix_fallocate(fd, 0, (off_t)size)) {
        close(fd);
        unlink(path);
        return -1;
    }
    return fd;
}

int stored_keep(const uint8_t laptop[HASH_SIZE], const uint8_t hash[HASH_SIZE], const char *path)
{
    char dir[400], to[500], hex[2 * HASH_SIZE + 1];

    own_path(dir, sizeof(dir), "files", laptop);
    hex_of(hex, hash, HASH_SIZE);
    snprintf(to, sizeof(to), "%s/%s", dir, hex);
    return chmod(path, 0400) || rename(path, to) ? -1 : 0;
}
