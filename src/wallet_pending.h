#ifndef XSL_WALLET_PENDING_H
#define XSL_WALLET_PENDING_H
#include "wallet_document.h"
#include "wallet_tx.h"

typedef enum {
    XSL_WALLET_PENDING_OK, XSL_WALLET_PENDING_INVALID, XSL_WALLET_PENDING_RESERVED,
    XSL_WALLET_PENDING_FROZEN, XSL_WALLET_PENDING_IO, XSL_WALLET_PENDING_UNCERTAIN
} XslWalletPendingResult;

typedef struct {
    uint8_t version;
    XslHash hash;
    uint64_t amount, fee, timestamp;
} XslWalletPendingPayment;

/* Internal persistence boundary for an explicit single-recipient spend that
 * the caller has already selected, verified and signed. Caller holds the
 * lock for path and lends the just-loaded private document. No RPC or retries.
 * Do not broadcast on any result other than OK. */
XslWalletPendingResult xsl_wallet_reserve_spend(const char *path, const XslWalletDocument *,
                                                const XslWalletSignedTx *,
                                                const XslWalletPendingPayment *);
/* As above, but reserve in a staged copy containing the new change record(s).
 * The original document remains the envelope and file identity authority. */
XslWalletPendingResult xsl_wallet_reserve_staged_spend(const char *, const XslWalletDocument *,
                                                       XslJsonView, const XslWalletSignedTx *,
                                                       const XslWalletPendingPayment *);
#endif
