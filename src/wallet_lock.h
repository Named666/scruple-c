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
/* Confirm that a caller-owned, still-held lock belongs to this exact
 * wallet path and that the same private sidecar inode is still installed.
 * This validates a borrowed handle; it does not acquire or retain a lock. */
int xsl_wallet_lock_matches(const XslWalletLock *, const char *wallet_path);
void xsl_wallet_lock_release(XslWalletLock *lock);

#endif
