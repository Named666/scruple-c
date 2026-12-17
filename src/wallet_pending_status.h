#ifndef XSL_WALLET_PENDING_STATUS_H
#define XSL_WALLET_PENDING_STATUS_H
#include "rpc_client.h"
#include "wallet_view.h"

typedef enum {
    XSL_PENDING_STATUS_MEMPOOL, XSL_PENDING_STATUS_CONFIRMED, XSL_PENDING_STATUS_UNKNOWN,
    XSL_PENDING_STATUS_MISMATCH, XSL_PENDING_STATUS_LOCAL_MISSING, XSL_PENDING_STATUS_BAD_WALLET,
    XSL_PENDING_STATUS_BAD_REQUEST, XSL_PENDING_STATUS_WRONG_NETWORK, XSL_PENDING_STATUS_RPC,
    XSL_PENDING_STATUS_STALE
} XslPendingStatus;

typedef struct {
    uint64_t height;
    char block_hash[65];
    XslRpcCallResult rpc;
    XslWalletViewResult wallet;
} XslPendingObservation;

/* Observe one saved signed transaction without releasing any wallet locks,
 * copying private fields into replies, or changing the wallet. */
XslPendingStatus xsl_wallet_pending_status(const char *, const char *, XslNetwork,
                                          XslWalletPassphrase, void *, const XslRpcClient *,
                                          XslPendingObservation *);
/* Read-only exact wire observation at a stable tip. Borrows raw; never
 * modifies it, reads a wallet, reserves inputs or sends a transaction. */
XslPendingStatus xsl_wallet_observe_exact(const XslRpcPin *, XslNetwork, const char *,
                                        uint8_t *raw, size_t, XslPendingObservation *);

/* Native wallet observer: require a private file and use one pinned active
 * tip across the read. Never release a reservation or retry a submission. */
XslPendingStatus xsl_wallet_pending_status_private(const char *, const char *, XslNetwork,
                                          XslWalletPassphrase, void *, const XslRpcClient *,
                                          XslPendingObservation *);
#endif
