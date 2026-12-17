#ifndef XSL_WALLET_ENCRYPT_H
#define XSL_WALLET_ENCRYPT_H

#include "wallet_lock.h"
#include <sys/stat.h>

typedef enum {
    XSL_WALLET_ENCRYPT_OK, XSL_WALLET_ENCRYPT_INVALID, XSL_WALLET_ENCRYPT_STALE,
    XSL_WALLET_ENCRYPT_ALREADY, XSL_WALLET_ENCRYPT_LOCK, XSL_WALLET_ENCRYPT_IO,
    XSL_WALLET_ENCRYPT_CRYPTO, XSL_WALLET_ENCRYPT_UNCERTAIN
} XslWalletEncryptResult;

/* Encrypt an existing reviewed plaintext wallet. The caller retains its exact
 * lease and must supply private-file identity from before confirmation. No
 * overwrite of an existing encrypted wallet and no changes to payload bytes.
 * On UNCERTAIN, reload rather than retry. Password storage stays caller-owned. */
XslWalletEncryptResult xsl_wallet_encrypt_leased(const char *, const char *, const char *,
                                                const struct stat *, const XslWalletLock *);

#endif
