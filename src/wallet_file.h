#ifndef XSL_WALLET_FILE_H
#define XSL_WALLET_FILE_H

#include <stddef.h>
#include <sys/stat.h>

typedef enum {
    XSL_WALLET_FILE_OK = 0,
    XSL_WALLET_FILE_INVALID,
    XSL_WALLET_FILE_IO,
    XSL_WALLET_FILE_UNCERTAIN
} XslWalletFileStatus;

/* Same inode, size and nanosecond change/modification times. Not a permission check. */
int xsl_wallet_file_identity_equal(const struct stat *, const struct stat *);

/* Atomically replace a wallet file using a unique sibling temp file, mode 0600,
 * file fsync, and rename. Missing parent directories are created. */
XslWalletFileStatus xsl_wallet_file_write_atomic_0600(const char *path,
                                                       const void *data,
                                                       size_t length);

/* Publish only to a missing destination; never replace, even on a race. */
XslWalletFileStatus xsl_wallet_file_create_atomic_0600(const char *path,
                                                        const void *data,
                                                        size_t length);

/* Replace an owned 0600 regular file in a private parent, without following
 * a destination symlink. Caller must hold the interoperable wallet lock. */
XslWalletFileStatus xsl_wallet_file_replace_private_0600(const char *path,
                                                         const void *data, size_t length,
                                                         const struct stat *expected);
/* Like private replacement, but success also requires syncing the rename.
 * UNCERTAIN means publication happened but durability was not confirmed.
 * A wallet sender must not broadcast unless this returns OK. */
XslWalletFileStatus xsl_wallet_file_replace_durable_0600(const char *path,
                                                         const void *data, size_t length,
                                                         const struct stat *expected);
#endif
