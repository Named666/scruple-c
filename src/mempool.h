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
/* Split validation around the costly signature operation. Preflight parses
 * and validates policy/UTXO state, owning a copy of bytes and spent UTXOs.
 * Call verify without the pool lock, then commit under it; commit rechecks
 * duplicate and input conflicts because state may have changed meanwhile. */
XslMempoolStatus xsl_mempool_preflight(XslMempool *, const uint8_t *, size_t,
                                       uint64_t next_height, XslUtxoLookup, void *,
                                       XslBlockStatus *, XslMempoolPreflight **);
XslMempoolStatus xsl_mempool_verify(XslMempoolPreflight *, XslVerifySignature,
                                    void *, XslBlockStatus *);
XslMempoolStatus xsl_mempool_commit(XslMempool *, XslMempoolPreflight *,
                                    uint64_t now_seconds, XslBlockStatus *,
                                    XslHash txid, uint64_t *fee);
void xsl_mempool_preflight_free(XslMempoolPreflight *);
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
} XslMempoolSnapshot;
int xsl_mempool_snapshot(const XslMempool *, const XslHash, XslMempoolSnapshot *);
void xsl_mempool_snapshot_clear(XslMempoolSnapshot *);

#endif
