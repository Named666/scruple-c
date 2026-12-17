#ifndef SCRUPLE_MEMPOOL_H
#define SCRUPLE_MEMPOOL_H

#include "block.h"

enum { XSL_DEFAULT_MEMPOOL_BYTES = 50000000 };
#define XSL_DEFAULT_MEMPOOL_TTL_SECONDS UINT64_C(259200)

typedef struct XslMempool XslMempool;
typedef struct XslMempoolPreflight XslMempoolPreflight;

typedef enum {
    XSL_MEMPOOL_ACCEPTED,
    XSL_MEMPOOL_ALREADY_KNOWN,
    XSL_MEMPOOL_CONFLICT,
    XSL_MEMPOOL_FULL,
    XSL_MEMPOOL_INVALID,
    XSL_MEMPOOL_BACKEND
} XslMempoolStatus;

typedef struct {
    XslHash txid;
    XslHash wtxid;
    const uint8_t *bytes;          /* Borrowed until the pool mutates. */
    size_t size;
    uint64_t fee;
    uint64_t received_at;          /* Monotonic seconds supplied by the caller. */
    const XslBlockDelta *delta;    /* Borrowed until the pool mutates. */
} XslMempoolTx;

/* C99 in-memory admission pool. Capacity and expiry semantics follow the pinned
 * Rust mempool defaults. Callers supply monotonic time and the active-chain UTXO
 * lookup so this module remains independent of the storage backend. */
XslMempool *xsl_mempool_new(XslNetwork, size_t max_bytes, uint64_t ttl_seconds);
void xsl_mempool_free(XslMempool *);
XslMempoolStatus xsl_mempool_add(XslMempool *, const uint8_t *, size_t,
                                 uint64_t next_height, uint64_t now_seconds,
                                 XslUtxoLookup, void *, XslVerifySignature, void *,
                                 XslBlockStatus *validation_status, XslHash txid,
                                 uint64_t *fee);
/* Build an owned, exact-wire candidate against a caller-provided chain
 * snapshot; neither preflight nor verify accesses the pool. Before commit,
 * the caller must pin and match that same active state and hold the pool
 * lock. Commit rechecks duplicate/alternate witnesses and pool conflicts. */
XslMempoolStatus xsl_mempool_preflight(XslNetwork, const uint8_t *, size_t,
                                       uint64_t next_height, XslUtxoLookup, void *,
                                       XslBlockStatus *, XslMempoolPreflight **);
XslMempoolStatus xsl_mempool_verify(XslMempoolPreflight *, XslVerifySignature,
                                    void *, XslBlockStatus *);
XslMempoolStatus xsl_mempool_commit(XslMempool *, XslMempoolPreflight *,
                                    uint64_t now_seconds, XslBlockStatus *,
                                    XslHash txid, uint64_t *fee);
void xsl_mempool_preflight_free(XslMempoolPreflight *);
enum { XSL_MAX_TX_BUMP_BYTES = XSL_MAX_TRANSACTION_BYTES + 4096 * XSL_MAX_RBF_SHRINK_PROOFS };

typedef struct {
    XslOutPoint point;
    XslHash original_id, conflicting_id;
} XslDsProofSummary;

typedef struct XslMempoolBump XslMempoolBump;
typedef enum {
    XSL_RBF_NONE, XSL_RBF_RATE, XSL_RBF_ABSOLUTE, XSL_RBF_OWNER, XSL_RBF_PROOF_SIGNATURE
} XslRbfRejection;

typedef struct {
    XslHash txid, replaced[XSL_MAX_TX_IO];
    size_t bytes, replaced_count, alert_count;
    uint64_t fee, minimum_fee;
    XslBlockStatus validation;
    XslRbfRejection rejection;
} XslRbfOutcome;

/* Prepare a canonical bump against a stable active-chain UTXO view. */
XslMempoolStatus xsl_mempool_bump_prepare(XslNetwork, const uint8_t *, size_t,
                                          uint64_t next_height, XslUtxoLookup, void *,
                                          XslBlockStatus *, XslMempoolBump **);
/* Verify replacement spend and candidate shrink proofs off-lock. An unused
 * invalid proof is ignored; only matched recipient proofs authorize shrink. */
XslMempoolStatus xsl_mempool_bump_verify(XslMempoolBump *, XslVerifySignature, void *, XslBlockStatus *);
/* Re-evaluate current conflicts under the pool lock and atomically publish
 * a verified replacement, or records scoped warnings up to alert_cap.
 * Caller pins the exact active view used at prepare. */
XslMempoolStatus xsl_mempool_bump_commit(XslMempool *, XslMempoolBump *,
                                         uint64_t now, XslRbfOutcome *, XslDsProofSummary *, size_t alert_cap);
void xsl_mempool_bump_free(XslMempoolBump *);
enum { XSL_MAX_DSPROOF_BYTES = XSL_MAX_TRANSACTION_BYTES + 128,
       XSL_MAX_DSPROOFS = 4096 };

typedef struct XslPendingDsProof XslPendingDsProof;
/* Decode and resolve exact inputs in a stable active snapshot, then verify
 * signatures off-lock. The supplied verifier must enforce relay hints. */
XslMempoolStatus xsl_mempool_dsproof_prepare(XslNetwork, const uint8_t *, size_t, uint64_t,
                                            XslUtxoLookup, void *, XslPendingDsProof **);
XslMempoolStatus xsl_mempool_dsproof_verify(XslPendingDsProof *, XslVerifySignature, void *);
void xsl_mempool_dsproof_free(XslPendingDsProof *);
/* Locally submitted transaction, without a declared outpoint/original. */
XslMempoolStatus xsl_mempool_dsproof_prepare_tx(XslNetwork, const uint8_t *, size_t, uint64_t,
                                               XslUtxoLookup, void *, XslPendingDsProof **);
/* Under the pool lock: count candidate alerts and report whether any live
 * conflicts exist, even when all were already reported or superseded. */
size_t xsl_mempool_dsproof_candidates(const XslMempool *, const XslPendingDsProof *, int *conflict);
/* Requires verified consensus spend, same guarded tip and pool lock.
 * Re-derive each original from the current pool, recording up to cap. */
size_t xsl_mempool_dsproof_commit_local(XslMempool *, const XslPendingDsProof *,
                                        XslDsProofSummary *, size_t cap);

/* Cheap pool-binding check under the lock; commit repeats it. */
int xsl_mempool_dsproof_wants(const XslMempool *, const XslPendingDsProof *);
/* Pin the same active tip as prepare, and hold the pool lock. Commit only
 * when the original txid is still the known spender. ALREADY_KNOWN means
 * the proof is duplicate, stale, or cannot bind to the live pool. */
XslMempoolStatus xsl_mempool_dsproof_commit(XslMempool *, const XslPendingDsProof *);
size_t xsl_mempool_dsproofs(const XslMempool *, XslDsProofSummary *, size_t);
int xsl_mempool_has_dsproof(const XslMempool *, const XslHash);

/* Evict expired entries and, if lookup is supplied, entries whose coins
 * no longer match the guarded active chain. Any validation/storage failure
 * leaves pool entries and byte/input indexes unchanged. */
int xsl_mempool_prune(XslMempool *, uint64_t now, uint64_t next_height,
                      XslUtxoLookup, void *, size_t *removed);
size_t xsl_mempool_prune_expired(XslMempool *, uint64_t now_seconds);
int xsl_mempool_remove(XslMempool *, const XslHash txid);
int xsl_mempool_remove_spender(XslMempool *, const XslOutPoint *);
size_t xsl_mempool_count(const XslMempool *);
size_t xsl_mempool_bytes(const XslMempool *);
int xsl_mempool_get(const XslMempool *, size_t index, XslMempoolTx *);

/* Copy one admitted entry under the caller's pool lock; raw and spent are
 * owned by the snapshot and valid until cleared. Returns 1, 0 missing, -1 OOM. */
typedef struct {
    uint8_t *raw;
    size_t size;
    XslUtxo *spent;
    size_t spent_count;
    uint64_t fee;
    int double_spend_detected;
} XslMempoolSnapshot;
int xsl_mempool_snapshot(const XslMempool *, const XslHash, uint64_t now,
                         XslMempoolSnapshot *);
void xsl_mempool_snapshot_clear(XslMempoolSnapshot *);

typedef struct {
    XslHash txid;
    uint64_t fee;
    size_t bytes, inputs, outputs;
} XslMempoolSummary;

typedef void (*XslMempoolOutputVisitor)(void *, const XslHash);
/* Visit outputs of current, unexpired entries under the same lock/view as
 * summarize. The visitor must not mutate the pool or hold borrowed data. */
int xsl_mempool_visit_outputs(const XslMempool *, uint64_t now, uint64_t next_height,
                              XslUtxoLookup, void *view, XslMempoolOutputVisitor, void *);
/* Visit transactions by ascending txid. All data is borrowed during the
 * callback. Callback returns 1 to continue, 0 to stop, -1 to fail. */
typedef int (*XslMempoolHistoryVisitor)(void *, const uint8_t *, size_t, const XslUtxo *, size_t);
int xsl_mempool_visit_history(const XslMempool *, uint64_t now, uint64_t next_height,
                              XslUtxoLookup, void *view, XslMempoolHistoryVisitor, void *);
/* Recheck exact admitted inputs and expiry; optionally copy one owned array
 * containing only response metadata. No pool-owned pointers leave this call.
 * Caller supplies a stable active view and protects the pool during lookup. */
int xsl_mempool_summarize(const XslMempool *, uint64_t now, uint64_t next_height,
                          XslUtxoLookup, void *, XslMempoolSummary **rows,
                          size_t *count, size_t *bytes);
#endif
