#ifndef XSL_WALLET_LOCK_H
#define XSL_WALLET_LOCK_H

typedef enum {
    XSL_WALLET_LOCK_OK = 0,
    XSL_WALLET_LOCK_BUSY = 1,
    XSL_WALLET_LOCK_IO = 2,
    XSL_WALLET_LOCK_INVALID = 3
} XslWalletLockStatus;

typedef struct {
    int fd;
    char *path;
} XslWalletLock;

/* Acquire nonblocking exclusive lock on "<wallet_path>.lock"; release closes it. */
XslWalletLockStatus xsl_wallet_lock_acquire(const char *wallet_path,
                                            XslWalletLock *lock);
void xsl_wallet_lock_release(XslWalletLock *lock);

#endif
