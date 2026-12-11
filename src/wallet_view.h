#ifndef XSL_WALLET_VIEW_H
#define XSL_WALLET_VIEW_H
#include "commitment.h"
#include <stdio.h>

typedef const char *(*XslWalletPassphrase)(void *context);
typedef enum {
    XSL_WALLET_VIEW_OK, XSL_WALLET_VIEW_MISSING, XSL_WALLET_VIEW_IO,
    XSL_WALLET_VIEW_INVALID, XSL_WALLET_VIEW_AUTH, XSL_WALLET_VIEW_NO_KEY
} XslWalletViewResult;
/* Read only. Set list to zero to request a single public key. No private
 * wallet field may be emitted. The passphrase callback is called only if
 * the file is encrypted. network=-1 prints legacy addresses. */
XslWalletViewResult xsl_wallet_view(const char *path, int list, uint32_t index,
                                   int network, XslWalletPassphrase, void *,
                                   FILE *output, size_t *key_count);
#endif
