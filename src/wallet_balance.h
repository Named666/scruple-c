#ifndef XSL_WALLET_BALANCE_H
#define XSL_WALLET_BALANCE_H
#include "rpc_client.h"
#include "wallet_view.h"

typedef enum {
    XSL_WALLET_BALANCE_OK, XSL_WALLET_BALANCE_EMPTY, XSL_WALLET_BALANCE_LOAD,
    XSL_WALLET_BALANCE_INVALID, XSL_WALLET_BALANCE_RPC, XSL_WALLET_BALANCE_RESPONSE,
    XSL_WALLET_BALANCE_RESOURCES, XSL_WALLET_BALANCE_STALE
} XslWalletBalanceResult;

typedef struct {
    uint64_t spendable, immature, frozen, pending;
    size_t spendable_count, output_count;
    uint64_t height; /* Local tip observed by the desktop snapshot. */
    XslWalletViewResult wallet_error;
    XslRpcCallResult rpc_error;
} XslWalletBalance;

/* Reconcile classification against live UTXOs, never write the wallet. */
XslWalletBalanceResult xsl_wallet_balance(const char *, XslWalletPassphrase, void *,
                                           const XslRpcClient *, XslWalletBalance *);
/* Desktop view: private file, pinned loopback cookie, fixed active tip, and
 * Rust GUI's mature-only frozen bucket. Pending is local wallet reservations. */
XslWalletBalanceResult xsl_wallet_balance_desktop(const char *, XslWalletPassphrase, void *,
                                                  const XslRpcClient *, XslWalletBalance *);
#endif
