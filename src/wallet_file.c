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

enum WriteMode { REPLACE, CREATE_PRIVATE, REPLACE_PRIVATE, REPLACE_DURABLE };

int xsl_wallet_file_identity_equal(const struct stat *st, const struct stat *expected)
{
    return st && expected && st->st_dev == expected->st_dev && st->st_ino == expected->st_ino &&
           st->st_size == expected->st_size && st->st_mtime == expected->st_mtime &&
           st->st_ctime == expected->st_ctime &&
#if defined(__APPLE__)
           st->st_mtimespec.tv_nsec == expected->st_mtimespec.tv_nsec &&
           st->st_ctimespec.tv_nsec == expected->st_ctimespec.tv_nsec;
#else
           st->st_mtim.tv_nsec == expected->st_mtim.tv_nsec &&
           st->st_ctim.tv_nsec == expected->st_ctim.tv_nsec;
#endif
}

static int is_same_private_file(int dir, const char *name, const struct stat *expected)
{
    struct stat st;
    return !fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 0777) == 0600 &&
           xsl_wallet_file_identity_equal(&st, expected);
}

static XslWalletFileStatus write_atomic(const char *path, const void *data,
                                       size_t length, enum WriteMode mode, const struct stat *expected)
{
    if (!path || !*path || (!data && length)) return XSL_WALLET_FILE_INVALID;
    if (mode != REPLACE_DURABLE && !make_parent_directories(path)) return XSL_WALLET_FILE_IO;

    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;
    size_t name_len = strlen(name);
    if (!name_len || name_len > SIZE_MAX - 64 || !strcmp(name, ".") || !strcmp(name, ".."))
        return XSL_WALLET_FILE_INVALID;
    char *parent = slash ? strndup(path, slash == path ? 1 : (size_t)(slash - path))
                         : strdup(".");
    char *temporary = malloc(name_len + 64);
    if (!parent || !temporary) { free(parent); free(temporary); return XSL_WALLET_FILE_IO; }
    int directory = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    free(parent);
    if (directory < 0) { free(temporary); return XSL_WALLET_FILE_IO; }
    XslWalletFileStatus result = XSL_WALLET_FILE_IO;
    struct stat st;
    if (mode != REPLACE &&
        (fstat(directory, &st) || st.st_uid != geteuid() || (st.st_mode & (S_IWGRP | S_IWOTH))))
        goto done;
    int fd = -1;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        uint8_t random[8];
        if (!random_bytes(random, sizeof random)) goto done;
        char suffix[17];
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof random; ++i) {
            suffix[2*i] = hex[random[i] >> 4];
            suffix[2*i+1] = hex[random[i] & 15];
        }
        suffix[16] = '\0';
        int n = snprintf(temporary, name_len + 64, ".%s.tmp.%ld.%s",
                         name, (long)getpid(), suffix);
        if (n < 0 || (size_t)n >= name_len + 64) goto done;
        fd = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                    S_IRUSR | S_IWUSR);
        if (fd >= 0) break;
        if (errno != EEXIST) goto done;
    }
    if (fd < 0) goto done;
    int ok = fchmod(fd, S_IRUSR | S_IWUSR) == 0 && write_all(fd, data, length) && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    int private_replace = mode == REPLACE_PRIVATE || mode == REPLACE_DURABLE;
    if (ok && (!private_replace || is_same_private_file(directory, name, expected))) {
        int published = mode == CREATE_PRIVATE ? linkat(directory, temporary, directory, name, 0) :
                                      renameat(directory, temporary, directory, name);
        if (published == 0)
            result = mode == REPLACE_DURABLE && fsync(directory) != 0
                   ? XSL_WALLET_FILE_UNCERTAIN : XSL_WALLET_FILE_OK;
    }
    if (mode == CREATE_PRIVATE || (result != XSL_WALLET_FILE_OK && result != XSL_WALLET_FILE_UNCERTAIN))
        (void)unlinkat(directory, temporary, 0);
done:
    (void)close(directory);
    free(temporary);
    return result;
}

XslWalletFileStatus xsl_wallet_file_write_atomic_0600(const char *path,
                                                       const void *data, size_t length)
{
    return write_atomic(path, data, length, REPLACE, NULL);
}

XslWalletFileStatus xsl_wallet_file_create_atomic_0600(const char *path,
                                                        const void *data, size_t length)
{
    return write_atomic(path, data, length, CREATE_PRIVATE, NULL);
}

XslWalletFileStatus xsl_wallet_file_replace_private_0600(const char *path,
                                                         const void *data, size_t length,
                                                         const struct stat *expected)
{
    return write_atomic(path, data, length, REPLACE_PRIVATE, expected);
}


XslWalletFileStatus xsl_wallet_file_replace_durable_0600(const char *path,
                                                         const void *data, size_t length,
                                                         const struct stat *expected)
{
    return write_atomic(path, data, length, REPLACE_DURABLE, expected);
}
