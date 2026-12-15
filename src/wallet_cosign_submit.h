#ifndef XSL_WALLET_COSIGN_SUBMIT_H
#define XSL_WALLET_COSIGN_SUBMIT_H

#include "multisig_cosign_verify.h"
#include "wallet_cosign_anchor.h"
#include "wallet_pending_status.h"

typedef enum {
    XSL_COSIGN_SUBMIT_BLOCKED, XSL_COSIGN_SUBMIT_REJECTED,
    XSL_COSIGN_SUBMIT_UNCERTAIN, XSL_COSIGN_SUBMIT_MEMPOOL,
    XSL_COSIGN_SUBMIT_CONFIRMED
} XslCosignSubmitStatus;

typedef struct {
    XslPendingObservation observation;
    XslRpcCallResult submission;
    char txid[65];
} XslCosignSubmitReceipt;

/* Call once after explicit confirmation of the exact displayed bytes on a
 * managed, isolated devnet. The caller owns the request/pin and must prevent
 * automatic retry, including when a send could not be observed. No wallet
 * access, signing or reservation. Node validation is authoritative if state
 * changes between the final check and submit. Cancellation is pre-send only. */
XslCosignSubmitStatus xsl_wallet_cosign_submit_devnet(const XslRpcPin *,
    const XslCosignRequest *, const XslCosignAnchor *, const XslHash reviewed_digest,
    const char *confirmed_hex, XslVerifySignature, void *verify_context,
    int (*cancelled)(void *), void *cancel_context, XslCosignSubmitReceipt *);

#endif
