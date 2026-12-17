#define _POSIX_C_SOURCE 200809L
#include "wallet_lock.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static int ensure_parent_directories(const char *path)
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
        if (saved == '\0') break;
    }
    free(copy);
    return 1;
}

XslWalletLockStatus xsl_wallet_lock_acquire(const char *wallet_path,
                                            XslWalletLock *lock)
{
    if (!wallet_path || !*wallet_path || !lock) return XSL_WALLET_LOCK_INVALID;
    lock->fd = -1;
    lock->path = NULL;
    const size_t n = strlen(wallet_path);
    if (n > SIZE_MAX - 6) return XSL_WALLET_LOCK_INVALID;
    lock->path = malloc(n + 6);
    if (!lock->path) return XSL_WALLET_LOCK_IO;
    memcpy(lock->path, wallet_path, n);
    memcpy(lock->path + n, ".lock", 6);
    if (!ensure_parent_directories(lock->path)) {
        free(lock->path);
        lock->path = NULL;
        return XSL_WALLET_LOCK_IO;
    }
    lock->fd = open(lock->path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (lock->fd < 0) {
        free(lock->path);
        lock->path = NULL;
        return XSL_WALLET_LOCK_IO;
    }
    struct stat st;
    if (fstat(lock->fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_mode & (S_IRWXG | S_IRWXO)) {
        xsl_wallet_lock_release(lock);
        return XSL_WALLET_LOCK_IO;
    }
    if (flock(lock->fd, LOCK_EX | LOCK_NB) == 0) return XSL_WALLET_LOCK_OK;
    const int saved_errno = errno;
    close(lock->fd);
    lock->fd = -1;
    free(lock->path);
    lock->path = NULL;
    return (saved_errno == EWOULDBLOCK || saved_errno == EAGAIN)
        ? XSL_WALLET_LOCK_BUSY : XSL_WALLET_LOCK_IO;
}

int xsl_wallet_lock_matches(const XslWalletLock *lock, const char *wallet_path)
{
    if (!lock || lock->fd < 0 || !lock->path || !wallet_path || !*wallet_path) return 0;
    const size_t n = strlen(wallet_path), sidecar = strlen(lock->path);
    if (sidecar < 5 || sidecar - 5 != n || memcmp(lock->path, wallet_path, n) ||
        strcmp(lock->path + n, ".lock")) return 0;
    struct stat fd, current;
    return fstat(lock->fd, &fd) == 0 && lstat(lock->path, &current) == 0 &&
        S_ISREG(fd.st_mode) && S_ISREG(current.st_mode) && fd.st_uid == geteuid() &&
        !(fd.st_mode & (S_IRWXG | S_IRWXO)) &&
        fd.st_dev == current.st_dev && fd.st_ino == current.st_ino;
}

void xsl_wallet_lock_release(XslWalletLock *lock)
{
    if (!lock) return;
    if (lock->fd >= 0) {
        (void)flock(lock->fd, LOCK_UN);
        (void)close(lock->fd);
    }
    free(lock->path);
    lock->fd = -1;
    lock->path = NULL;
}
