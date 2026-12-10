#ifndef SCRUPLE_BLOCK_H
#define SCRUPLE_BLOCK_H

#include "commitment.h"

enum { XSL_MAX_BLOCK_BYTES = 1000000, XSL_MAX_TRANSACTION_BYTES = 100000 };
#define XSL_BLOCK_SUBSIDY UINT64_C(100000000)

typedef struct {
    XslOutPoint point;
    XslSpentOutput output;
    int coinbase;
} XslUtxo;

typedef struct XslBlockDelta XslBlockDelta;
typedef struct XslMempoolCheck XslMempoolCheck;
typedef enum {
    XSL_BLOCK_OK, XSL_BLOCK_WIRE, XSL_BLOCK_SIZE, XSL_BLOCK_HEADER, XSL_BLOCK_MERKLE,
    XSL_BLOCK_COINBASE, XSL_BLOCK_TX_RULE, XSL_BLOCK_DUPLICATE_TX,
    XSL_BLOCK_SPENT, XSL_BLOCK_SIGNATURE, XSL_BLOCK_BACKEND, XSL_BLOCK_POLICY, XSL_BLOCK_FEE
} XslBlockStatus;

/* Lookup sees the candidate parent's UTXO snapshot only: 1 = found, 0 =
 * absent, -1 = read error. The verifier returns 1 = valid, 0 = invalid,
 * -1 = backend error; it must verify the exact Scruple compressed format. */
typedef int (*XslUtxoLookup)(void *, const XslOutPoint *, XslUtxo *);
typedef int (*XslVerifySignature)(void *, const uint8_t key[XSL_SQISIGN_KEY_BYTES],
                                   const XslHash digest,
                                   const uint8_t sig[XSL_SQISIGN_SIG_BYTES]);

/* Check wire shape, the expected header/dual-root binding, a nonempty body
 * and unique txids without parent state. Used for out-of-order buffering.
 * This does not authorize spends, accept a block, or invalidate a header. */
XslBlockStatus xsl_check_block_body_commitment(const uint8_t *, size_t, const XslHash);

/* Validate one non-coinbase transaction for mempool admission at its exact next-block
 * height. Performs consensus UTXO/maturity/value/auth checks, Rust standard output/dust
 * policy, minimum relay fee (1 grain/byte), and signature verification. Does not check
 * mempool conflicts, duplicate txids, aggregate capacity, expiry, or replacement policy.
 * On success returns an owned delta with spent/created coins and the exact fee. */
XslBlockStatus xsl_validate_mempool_tx(XslNetwork, const uint8_t *, size_t,
                                      uint64_t next_height, XslUtxoLookup, void *,
                                      XslVerifySignature, void *, XslBlockDelta **);
XslBlockStatus xsl_mempool_check_preflight(XslNetwork, const uint8_t *, size_t,
                                           uint64_t next_height, XslUtxoLookup, void *,
                                           XslMempoolCheck **);
XslBlockStatus xsl_mempool_check_verify(XslMempoolCheck *, XslVerifySignature, void *);
const XslBlockDelta *xsl_mempool_check_delta(const XslMempoolCheck *);
const XslUtxo *xsl_mempool_check_spent(const XslMempoolCheck *, size_t *);
void xsl_mempool_check_free(XslMempoolCheck *);

/* Validate body against an already accepted header ID and its parent-state UTXOs.
 * Does not validate header ancestry or proof, write state, or decide whether
 * to invalidate a header. Returns an owned, reversible delta only on success.
 * Callback contexts/inputs are borrowed only during this call. NULL verifier
 * fails closed for a block containing spends. Height zero is installed separately. */
XslBlockStatus xsl_validate_block_body(XslNetwork network, const uint8_t *data,
                                      size_t len, const XslHash accepted_id, uint64_t height,
                                      XslUtxoLookup lookup, void *utxo_ctx,
                                      XslVerifySignature verify, void *sig_ctx,
                                      XslBlockDelta **out);

/* Also reports a definitive, unambiguous consensus rejection. Malformed or
 * uncommitted bytes, ambiguous Merkle evidence and backend errors do not
 * prove a header invalid. The caller must supply its exact parent state. `out`
 * is required and is cleared before validation, so failures never leave a stale
 * delta in the caller's handle. */
XslBlockStatus xsl_validate_block_body_checked(XslNetwork, const uint8_t *, size_t,
                                               const XslHash, uint64_t, XslUtxoLookup, void *,
                                               XslVerifySignature, void *, XslBlockDelta **,
                                               int *conclusive_failure);

const XslUtxo *xsl_block_spent(const XslBlockDelta *, size_t *count);
const XslUtxo *xsl_block_created(const XslBlockDelta *, size_t *count);
uint64_t xsl_block_fees(const XslBlockDelta *);
void xsl_block_delta_free(XslBlockDelta *);

#endif
