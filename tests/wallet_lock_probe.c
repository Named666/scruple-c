#define _POSIX_C_SOURCE 200809L
#include "wallet_lock.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    char path[] = "/tmp/scruple-wallet-lock-XXXXXX";
    int temporary = mkstemp(path);
    if (temporary < 0) return 1;
    close(temporary);
    unlink(path);

    XslWalletLock first = { .fd = -1, .path = NULL };
    XslWalletLock second = { .fd = -1, .path = NULL };
    XslWalletLock third = { .fd = -1, .path = NULL };
    if (xsl_wallet_lock_acquire(path, &first) != XSL_WALLET_LOCK_OK) return 2;
    if (xsl_wallet_lock_acquire(path, &second) != XSL_WALLET_LOCK_BUSY) return 3;
    if (!xsl_wallet_lock_matches(&first, path) || !(fcntl(first.fd, F_GETFD) & FD_CLOEXEC) ||
        xsl_wallet_lock_matches(&first, "/tmp/other.json") || xsl_wallet_lock_matches(&second, path)) return 10;
    xsl_wallet_lock_release(&first);
    if (xsl_wallet_lock_matches(&first, path)) return 11;
    if (xsl_wallet_lock_acquire(path, &third) != XSL_WALLET_LOCK_OK) return 4;

    struct stat st;
    if (stat(third.path, &st) != 0 || (st.st_mode & 0777) != 0600) return 5;
    char lockpath[sizeof path + 6];
    if (snprintf(lockpath, sizeof lockpath, "%s.lock", path) < 0) return 6;
    if (unlink(lockpath) != 0) return 12;
    int replacement = open(lockpath, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (replacement < 0) return 13;
    close(replacement);
    if (xsl_wallet_lock_matches(&third, path)) return 14;
    xsl_wallet_lock_release(&third);
    unlink(lockpath);
    char nested[] = "/tmp/scruple-lock-dir-XXXXXX";
    if (!mkdtemp(nested)) return 7;
    char nested_path[sizeof nested + 32];
    if (snprintf(nested_path, sizeof nested_path, "%s/a/b/wallet.json", nested) < 0) return 8;
    XslWalletLock nested_lock = { .fd = -1, .path = NULL };
    if (xsl_wallet_lock_acquire(nested_path, &nested_lock) != XSL_WALLET_LOCK_OK) return 9;
    xsl_wallet_lock_release(&nested_lock);
    char cleanup[sizeof nested_path + 16];
    (void)snprintf(cleanup, sizeof cleanup, "%s.lock", nested_path);
    unlink(cleanup);
    (void)snprintf(cleanup, sizeof cleanup, "%s/a/b", nested); rmdir(cleanup);
    (void)snprintf(cleanup, sizeof cleanup, "%s/a", nested); rmdir(cleanup);
    rmdir(nested);
    puts("wallet lock: exclusion, release, 0600 sidecar, and parent creation passed");
    return 0;
}
