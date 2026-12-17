#ifndef XSL_WALLET_PENDING_INTERNAL_H
#define XSL_WALLET_PENDING_INTERNAL_H
#include "wallet_document.h"
#include "wallet_pending_status.h"
#include "block.h"

/* Decode and check the ID and wire shape of saved pending bytes. The caller
 * must wipe the buffer even on failure. This is not a validation or broadcast. */
int xsl_wallet_decode_pending(XslJsonView, const char *txid, XslWalletBytes *);
typedef struct {
    XslWalletBytes raw; /* Caller-owned exact wallet bytes; wipe after use. */
    XslHash tip;
    uint64_t height, fee;
} XslPendingBumpWitness;

/* Read-only input to future wallet fee bumps. A private devnet mempool entry
 * must match the locally saved signed transaction on one pinned active tip.
 * Does not prove that the input has not been spent or authorize replacement.
 * On success returns MEMPOOL and an owned witness; otherwise out is zeroed.
 * A caller must pass a fresh output and later recheck the live plan. */
XslPendingStatus xsl_wallet_pending_bump_witness(const char *path, const char *txid,
    XslWalletPassphrase, void *, const XslRpcClient *, XslPendingBumpWitness *);


/* Verify original v1 signatures against the exact current input snapshot and
 * recompute the fee. Both outputs are caller-owned only on MEMPOOL; release
 * the delta and wipe the witness. No claims about wallet keys, reservations,
 * replacement authorization or later chain/mempool changes. */
XslPendingStatus xsl_wallet_pending_bump_inputs(const char *path, const char *txid,
    XslWalletPassphrase, void *, const XslRpcClient *, XslVerifySignature, void *,
    XslPendingBumpWitness *, XslBlockDelta **);

#endif
