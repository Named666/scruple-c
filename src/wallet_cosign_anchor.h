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
#endif
