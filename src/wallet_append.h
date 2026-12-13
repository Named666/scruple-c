#ifndef XSL_WALLET_APPEND_H
#define XSL_WALLET_APPEND_H
#include "wallet_create.h"
#include "wallet_view.h"
#include "wallet_lock.h"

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
/* Use a live exclusive lease for this exact path. The caller must serialize
 * operations under that lease and keep it held until this returns. This
 * operation will not close or unlock the borrowed handle. */
XslWalletAppendResult xsl_wallet_append_receive_leased(const char *, XslWalletPassphrase,
    void *, XslWalletReceive *, const XslWalletLock *);
#endif
