#define _POSIX_C_SOURCE 200809L
#include "wallet_file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int random_bytes(uint8_t *out, size_t length)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return 0;
    size_t done = 0;
    while (done < length) {
        ssize_t n = read(fd, out + done, length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return 0; }
        done += (size_t)n;
    }
    return close(fd) == 0;
}

static int make_parent_directories(const char *path)
{
    char *copy = strdup(path);
    if (!copy) return 0;
    char *last = strrchr(copy, '/');
    if (!last) { free(copy); return 1; }
    if (last == copy) { free(copy); return 1; }
    *last = '\0';
    for (char *p = copy + (copy[0] == '/'); ; ++p) {
        if (*p != '/' && *p != '\0') continue;
        char saved = *p;
        *p = '\0';
        if (*copy && mkdir(copy, 0777) != 0 && errno != EEXIST) {
            free(copy); return 0;
        }
        if (*copy) {
            struct stat st;
            if (stat(copy, &st) != 0 || !S_ISDIR(st.st_mode)) {
                free(copy); return 0;
            }
        }
        *p = saved;
        if (!saved) break;
    }
    free(copy);
    return 1;
}

static int write_all(int fd, const uint8_t *data, size_t length)
{
    while (length) {
        ssize_t n = write(fd, data, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        data += (size_t)n;
        length -= (size_t)n;
    }
    return 1;
}

XslWalletFileStatus xsl_wallet_file_write_atomic_0600(const char *path,
                                                       const void *data,
                                                       size_t length)
{
    if (!path || !*path || (!data && length)) return XSL_WALLET_FILE_INVALID;
    if (!make_parent_directories(path)) return XSL_WALLET_FILE_IO;

    size_t path_len = strlen(path);
    if (path_len > SIZE_MAX - 64) return XSL_WALLET_FILE_INVALID;
    char *temporary = malloc(path_len + 64);
    if (!temporary) return XSL_WALLET_FILE_IO;
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;
    const size_t prefix = slash ? (size_t)(slash - path + 1) : 0;
    int fd = -1;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        uint8_t random[8];
        if (!random_bytes(random, sizeof random)) { free(temporary); return XSL_WALLET_FILE_IO; }
        char suffix[17];
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof random; ++i) {
            suffix[2*i] = hex[random[i] >> 4];
            suffix[2*i+1] = hex[random[i] & 15];
        }
        suffix[16] = '\0';
        int n = snprintf(temporary, path_len + 64, "%.*s.%s.tmp.%ld.%s",
                         (int)prefix, path, name, (long)getpid(), suffix);
        if (n < 0 || (size_t)n >= path_len + 64) { free(temporary); return XSL_WALLET_FILE_IO; }
        fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
        if (fd >= 0) break;
        if (errno != EEXIST) { free(temporary); return XSL_WALLET_FILE_IO; }
    }
    if (fd < 0) { free(temporary); return XSL_WALLET_FILE_IO; }
    int ok = write_all(fd, data, length) && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    if (!ok || rename(temporary, path) != 0) {
        (void)unlink(temporary);
        free(temporary);
        return XSL_WALLET_FILE_IO;
    }
    free(temporary);

    if (prefix) {
        char *parent = malloc(prefix + 1);
        if (!parent) return XSL_WALLET_FILE_IO;
        memcpy(parent, path, prefix);
        parent[prefix] = '\0';
        int dirfd = open(parent, O_RDONLY);
        free(parent);
        if (dirfd < 0) return XSL_WALLET_FILE_IO;
        ok = fsync(dirfd) == 0;
        if (close(dirfd) != 0) ok = 0;
        if (!ok) return XSL_WALLET_FILE_IO;
    }
    return XSL_WALLET_FILE_OK;
}
