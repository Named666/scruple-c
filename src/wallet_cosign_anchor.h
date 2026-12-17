#ifndef XSL_WALLET_COSIGN_ANCHOR_H
#define XSL_WALLET_COSIGN_ANCHOR_H
#include "multisig_cosign.h"
#include "rpc_client.h"

typedef struct { uint64_t height; XslHash hash; } XslCosignAnchor;
typedef enum {
    XSL_COSIGN_ANCHOR_OK, XSL_COSIGN_ANCHOR_INVALID, XSL_COSIGN_ANCHOR_RPC,
    XSL_COSIGN_ANCHOR_NETWORK, XSL_COSIGN_ANCHOR_RESPONSE, XSL_COSIGN_ANCHOR_STALE,
    XSL_COSIGN_ANCHOR_MISSING, XSL_COSIGN_ANCHOR_MISMATCH, XSL_COSIGN_ANCHOR_IMMATURE,
    XSL_COSIGN_ANCHOR_LIMIT, XSL_COSIGN_ANCHOR_CANCELLED
} XslCosignAnchorStatus;

/* Read-only active-chain UTXO check against a cookie-pinned private devnet.
 * Results attest to a stable observed tip and its UTXOs, not the mempool,
 * spending permission or future validity. A caller must own the immutable
 * request throughout and recheck before using the review. Never signs,
 * writes to disk, reserves inputs or submits. Output changes only on OK. */
XslCosignAnchorStatus xsl_wallet_cosign_anchor(const XslRpcPin *, const XslCosignRequest *,
    int (*cancelled)(void *), void *context, XslCosignAnchor *);
typedef enum {
    XSL_COSIGN_SIGN_GUARD_OK, XSL_COSIGN_SIGN_GUARD_INVALID,
    XSL_COSIGN_SIGN_GUARD_ACTIVE, XSL_COSIGN_SIGN_GUARD_STALE,
    XSL_COSIGN_SIGN_GUARD_PENDING, XSL_COSIGN_SIGN_GUARD_RPC,
    XSL_COSIGN_SIGN_GUARD_RESPONSE, XSL_COSIGN_SIGN_GUARD_LIMIT,
    XSL_COSIGN_SIGN_GUARD_CANCELLED
} XslCosignSignGuardStatus;

/* Re-observe the exact reviewed active tip and check request inputs against a
 * bounded mempool snapshot via Rust-compatible mempool/get_tx reads. Fails
 * closed on an incomplete or moving snapshot. This is NOT a reservation;
 * callers must recheck before making signed bytes available. No mutation. */
XslCosignSignGuardStatus xsl_wallet_cosign_sign_guard(const XslRpcPin *,
    const XslCosignRequest *, const XslCosignAnchor *reviewed,
    int (*cancelled)(void *), void *context);
#endif
