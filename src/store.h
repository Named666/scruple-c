#ifndef SCRUPLE_STORE_H
#define SCRUPLE_STORE_H

#include "block.h"
#include "header_index.h"
#include "utxo_analytics.h"
#include "miner_dominance.h"

typedef struct XslStore XslStore;
/* Notification after a durable active-tip change, with the calling thread's
 * store handle and no SQLite transaction held. */
typedef void (*XslActiveChanged)(XslStore *);
typedef enum {
    XSL_STORE_OK, XSL_STORE_IO, XSL_STORE_FORMAT, XSL_STORE_NETWORK,
    XSL_STORE_STALE, XSL_STORE_BODY, XSL_STORE_DUPLICATE, XSL_STORE_INVALID_HEADER, XSL_STORE_PRUNED
} XslStoreStatus;

/* One handle per thread. Different handles serialize writers. This is a C
 * chain database, not a reader for Rust redb files. */
XslStoreStatus xsl_store_open(const char *path, XslNetwork, XslStore **out);
/* Open an existing, initialized C chain without creating or migrating it.
 * Short lock timeout for analytical jobs that must not delay shutdown. */
XslStoreStatus xsl_store_open_readonly(const char *path, XslNetwork, XslStore **out);
void xsl_store_close(XslStore *);
/* Startup-only structural check of one committed snapshot. Verify every
 * active header's identity, height, parent and cumulative work from genesis,
 * and require bodies in the retained range. Pruned headers are still checked.
 * Does not rerun proof of work, validate body content, or repair the database. */
XslStoreStatus xsl_store_check_retained_active(XslStore *);
/* Between begin and end, read the active tip, header index and UTXOs from
 * one committed state. Do not nest transactions or write on this handle. */
int xsl_store_read_begin(XslStore *);
int xsl_store_read_end(XslStore *);
/* Stabilize the active tip against writers for a brief non-SQL commit.
 * Finish with read_end; do not run costly validation while holding it. */
int xsl_store_tip_guard_begin(XslStore *);
/* Resolve a spent coin from an active block's undo. Side blocks have no
 * active undo: 1 found, 0 absent, -1 store/format error. */
int xsl_store_spent_prevout(XslStore *, const XslHash, const XslOutPoint *, XslOutput *);
int xsl_store_header(void *, const XslHash id, XslIndexedHeader *);
/* Definitively invalid or a known descendant: 1 = yes, 0 = no, -1 = I/O. */
int xsl_store_invalid_header(XslStore *, const XslHash id);
int xsl_store_tip(XslStore *, XslIndexedHeader *);
int xsl_store_utxo_count(XslStore *, uint64_t *);
typedef struct {
    XslHash tip;
    uint64_t height;
    XslUtxoAnalytics summary;
} XslStoreUtxoAnalytics;
/* Aggregate one read snapshot of the active tip via the existing address
 * index, with no in-memory UTXO copy and no blockchain writes. Call only
 * outside a transaction. Output is unchanged on failure. */
int xsl_store_utxo_analytics(XslStore *, XslStoreUtxoAnalytics *);
/* If expected_tip is supplied, refuse other tips and defer during IBD.
 * A nonzero cancellation callback aborts even inside the SQLite count/scan.
 * The callback must not reenter SQLite. No result is published on failure. */
int xsl_store_utxo_analytics_bounded(XslStore *, const uint8_t *expected_tip,
                                    int (*cancel)(void *), void *, XslStoreUtxoAnalytics *);
int xsl_store_has_txindex(const XslStore *);
typedef struct {
    XslHash tip;
    uint64_t height;
    XslMinerDominance summary;
} XslStoreMinerDominance;
/* Recent available active bodies only; excludes genesis, side and pending
 * blocks. Reads one snapshot and leaves output unchanged on failure. */
int xsl_store_miner_dominance(XslStore *, XslStoreMinerDominance *);
/* Exact requested tip; accepts available active bodies even during IBD.
 * The optional cancellation callback must not reenter SQLite. */
int xsl_store_miner_dominance_bounded(XslStore *, const uint8_t *expected_tip,
                                     int (*cancel)(void *), void *, XslStoreMinerDominance *);
/* The best header path is independent of the active, body-validated tip.
 * For lookup by height, 1 = found, 0 = absent, -1 = error. */
int xsl_store_best_header(XslStore *, XslIndexedHeader *, int *has_body);
/* Hash of a body-validated active block only; not the best pending header. */
int xsl_store_active_hash_at(XslStore *, uint64_t height, XslHash);
typedef struct {
    XslIndexedHeader indexed;
    uint64_t block_bytes; /* Zero if no body metadata. */
    size_t tx_count;
    int have_tx_count;
} XslActiveHeader;
/* Ascending active range, up to count rows. The caller may hold a snapshot
 * for subsequent reads; this operation does not start another transaction. */
int xsl_store_active_headers(XslStore *, uint64_t from, size_t count,
                              XslActiveHeader *, size_t *written);
int xsl_store_best_hash_at(XslStore *, uint64_t height, XslHash);
/* The best-header locator, newest first, reserving the last slot for
 * genesis when capacity is exhausted. Reads one snapshot. */
int xsl_store_header_locator(XslStore *, XslHash *out, size_t capacity, size_t *written);
/* Encode up to capacity headers after the first best-path locator (or after
 * genesis), using one read snapshot. Count and capacity are entries. */
int xsl_store_headers_after(XslStore *, const uint8_t *, size_t count,
                            uint8_t *, size_t capacity, size_t *written);
/* Copy a retained full block by ID. Returns 1 found, 0 absent, -1 database
 * failure, and -2 if the caller's buffer is too small. */
int xsl_store_block(XslStore *, const XslHash id, uint8_t *out, size_t capacity,
                    size_t *written);
/* 1 if the full validated body is retained, 0 if absent, -1 on I/O. */
int xsl_store_has_block(XslStore *, const XslHash id);
/* Successful body validation survives pruning; it is not availability. */
int xsl_store_block_validated(XslStore *, const XslHash id);
/* Recent body retention for all writers of this database. Zero disables
 * future pruning without recovering already pruned data; genesis is kept.
 * Disallowed together with an enabled transaction index. */
XslStoreStatus xsl_store_prune_configure(XslStore *, uint64_t keep);
int xsl_store_pruned_below(XslStore *, uint64_t *height);
/* Remember a numeric peer endpoint, most recently supplied first. The
 * database retains at most 256 addresses. Returns 1 on success, -1 on I/O. */
int xsl_store_peer_remember(XslStore *, const char *address);
/* Copy remembered peers, newest first. `out` has `capacity` rows of 129 bytes. */
int xsl_store_peers(XslStore *, char (*out)[129], size_t capacity, size_t *count);
/* Returns 1 if this hash has ever appeared in a confirmed output on an
 * active chain, including since-spent or detached outputs; 0 if unseen,
 * and -1 on storage failure. */
int xsl_store_seen_address(XslStore *, const XslHash address_hash);
/* Scan indexed outputs in outpoint-key order. The visitor returns 0
 * to abort, cannot mutate this handle, and receives a borrowed row. */
typedef int (*XslUtxoVisitor)(void *, const XslUtxo *);
int xsl_store_visit_address_utxos(XslStore *, const XslHash, XslUtxoVisitor, void *);

/* Copy unspent outputs for an address hash. `count` is the number copied;
 * returns 1 on success and 0 on storage/format failure. */
int xsl_store_address_utxos(XslStore *, const XslHash address_hash,
                            XslUtxo *out, size_t capacity, size_t *count);
/* Enable/backfill or disable the persistent transaction index. */
int xsl_store_txindex_enable(XslStore *, int enabled);
/* 1 = indexed location returned, 0 = absent, -1 = storage error, -2 = disabled. */
int xsl_store_tx_location(XslStore *, const XslHash txid,
                          uint64_t *height, uint32_t *tx_index);
/* Missing bodies along the best header path, earliest first. Writes at most
 * capacity IDs, with count zero if the query fails. */
/* Oldest missing body on the best path through tip, or 0 if none. */
int xsl_store_next_body_through(XslStore *, uint64_t height, const XslHash tip, XslHash id);
int xsl_store_missing_bodies(XslStore *, XslHash *ids, size_t capacity, size_t *count);
/* Persist a contextually verified header without a body. Equal work retains
 * the incumbent; the full-block path handles promotion after validation. */
XslStoreStatus xsl_store_add_header(XslStore *, const XslIndexedHeader *, int *became_best);
int xsl_store_utxo(void *, const XslOutPoint *, XslUtxo *);

/* Proof/ancestry must have already been verified by the header layer.
 * Validate the body inside the durable writer snapshot, and commit it along
 * with its active index, UTXOs and undo. Body status is set on XSL_STORE_BODY.
 * Signature callback must not reenter this handle. */
XslStoreStatus xsl_store_connect(XslStore *, const XslIndexedHeader *,
                                 const uint8_t *, size_t, XslVerifySignature,
                                 void *, XslBlockStatus *);
/* As connect, but require the active parent to also be the best verified
 * header within the writer snapshot. Do not persist stale mined work. */
XslStoreStatus xsl_store_connect_mined(XslStore *, const XslIndexedHeader *,
                                      const uint8_t *, size_t, XslVerifySignature,
                                      void *, XslBlockStatus *);
/* Validate body on its own branch, storing it even if the current active tip
 * has more or equal work. A winning fork changes active state in one commit.
 * Like connect, accepts an already contextually verified header. */
XslStoreStatus xsl_store_submit(XslStore *, const XslIndexedHeader *,
                                const uint8_t *, size_t, XslVerifySignature,
                                void *, XslBlockStatus *, int *became_tip);
typedef struct {
    XslIndexedHeader previous_tip;
    uint64_t fork_height;
} XslDisconnectedBranch;
typedef struct { uint64_t fork_height, pruned_below; } XslPrunedReorg;
/* On XSL_STORE_PRUNED, reports the fork and boundary from the writer snapshot.
 * As submit; fills disconnected only for a durable winning reorg.
 * A zeroed result means nothing was detached, including on failure. */
XslStoreStatus xsl_store_submit_tracked(XslStore *, const XslIndexedHeader *,
                                        const uint8_t *, size_t, XslVerifySignature,
                                        void *, XslBlockStatus *, int *became_tip,
                                        XslDisconnectedBranch *disconnected, XslPrunedReorg *pruned);
/* Disconnect one expected tip atomically. Genesis cannot be disconnected.
 * Does not perform fork choice or a whole-fork switch. */
XslStoreStatus xsl_store_disconnect(XslStore *, const XslHash expected);
#endif
