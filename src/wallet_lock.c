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
    lock->fd = open(lock->path, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    if (lock->fd < 0) {
        free(lock->path);
        lock->path = NULL;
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
