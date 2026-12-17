#ifndef XSL_WALLET_RESCAN_H
#define XSL_WALLET_RESCAN_H
#include "rpc_client.h"
#include "wallet_view.h"
#include "wallet_lock.h"

typedef enum {
    XSL_RESCAN_OK, XSL_RESCAN_INVALID, XSL_RESCAN_BUSY,
    XSL_RESCAN_IO, XSL_RESCAN_AUTH, XSL_RESCAN_RPC, XSL_RESCAN_LIMIT
} XslRescanResult;

typedef struct {
    size_t addresses, derived, utxos;
    uint64_t balance;
    int highest_used; /* -1 if none or legacy */
    XslRpcCallResult rpc_error;
} XslRescanSummary;

/* Atomically stores discovered HD keys and counters only. */
XslRescanResult xsl_wallet_rescan(const char *, XslWalletPassphrase, void *,
                                const XslRpcClient *, uint32_t, XslRescanSummary *);
/* Caller retains the exact exclusive lease and serializes its use. */
XslRescanResult xsl_wallet_rescan_leased(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, uint32_t, XslRescanSummary *, const XslWalletLock *);
#endif
