#ifndef XSL_WALLET_APPEND_H
#define XSL_WALLET_APPEND_H
#include "wallet_create.h"
#include "wallet_view.h"

typedef struct {
    uint32_t index;
    char address[XSL_ADDRESS_TEXT_MAX];
} XslWalletReceive;

typedef enum {
    XSL_WALLET_APPEND_OK, XSL_WALLET_APPEND_BUSY, XSL_WALLET_APPEND_IO,
    XSL_WALLET_APPEND_INVALID, XSL_WALLET_APPEND_AUTH
} XslWalletAppendResult;

/* Mutate only the receive counters and key array. Keep wallet encryption and
 * untouched JSON data. The path must name an existing private wallet file. */
XslWalletAppendResult xsl_wallet_append_receive(const char *, XslWalletPassphrase,
                                                void *, XslWalletReceive *);
#endif
