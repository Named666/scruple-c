#ifndef XSL_WALLET_FILE_H
#define XSL_WALLET_FILE_H

#include <stddef.h>

typedef enum {
    XSL_WALLET_FILE_OK = 0,
    XSL_WALLET_FILE_INVALID,
    XSL_WALLET_FILE_IO
} XslWalletFileStatus;

/* Atomically replace a wallet file using a unique sibling temp file, mode 0600,
 * file fsync, and rename. Missing parent directories are created. */
XslWalletFileStatus xsl_wallet_file_write_atomic_0600(const char *path,
                                                       const void *data,
                                                       size_t length);

/* Publish only to a missing destination; never replace, even on a race. */
XslWalletFileStatus xsl_wallet_file_create_atomic_0600(const char *path,
                                                        const void *data,
                                                        size_t length);

#endif
