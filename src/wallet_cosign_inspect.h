#ifndef XSL_WALLET_COSIGN_INSPECT_H
#define XSL_WALLET_COSIGN_INSPECT_H

#include "multisig_cosign_verify.h"
#include "wallet_cosign_anchor.h"

typedef struct {
    XslCosignReview transaction;
    XslCosignAnchor checked_tip;
    size_t output_count;
    XslOutput outputs[XSL_COSIGN_OUTPUTS];
} XslCosignInspection;

typedef struct {
    XslCosignReviewStatus review;
    XslCosignAnchorStatus anchor;
} XslCosignInspectionStatus;

/* Decode one complete request and return an owned-by-value, read-only snapshot
 * for private devnet. Both statuses must be OK: if review fails, anchor has
 * not run. The caller's output is unchanged unless both pass. The listed
 * outputs have no inferred change/recipient labels. This checks an active
 * tip, not the mempool, and grants no authorization to sign or broadcast. */
XslCosignInspectionStatus xsl_wallet_cosign_inspect(const XslRpcPin *, const char *, size_t,
    XslVerifySignature, void *verify_context, int (*cancelled)(void *), void *cancel_context,
    XslCosignInspection *);

#endif
