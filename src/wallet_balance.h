#ifndef XSL_WALLET_BALANCE_H
#define XSL_WALLET_BALANCE_H
#include "rpc_client.h"
#include "wallet_view.h"
#include "wire.h"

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

enum { XSL_WALLET_COIN_ROWS = 64, XSL_WALLET_COIN_LABEL_BYTES = 128 };
typedef struct {
    XslOutPoint point;
    XslHash creating_txid, address_hash;
    uint64_t amount, confirmations;
    uint8_t address_version;
    int coinbase, mature, frozen, pending, selectable, label_too_long;
    char label[XSL_WALLET_COIN_LABEL_BYTES];
} XslWalletCoinRow;

typedef struct {
    uint64_t height;
    char tip[65];
    size_t count, total;
    XslWalletViewResult wallet_error;
    XslRpcCallResult rpc_error;
    XslWalletCoinRow rows[XSL_WALLET_COIN_ROWS];
} XslWalletCoinPage;

/* Newest confirmed outputs, anchored to a stable authenticated loopback tip.
 * Pending is the raw local reservation used by the Rust Coins view.
 * This is an inspection only; it never writes or opts into coin control. */
XslWalletBalanceResult xsl_wallet_coins_desktop(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, XslWalletCoinPage *);
#endif
