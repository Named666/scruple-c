#ifndef SCRUPLE_STORE_H
#define SCRUPLE_STORE_H

#include "block.h"
#include "header_index.h"

typedef struct XslStore XslStore;
typedef enum {
    XSL_STORE_OK, XSL_STORE_IO, XSL_STORE_FORMAT, XSL_STORE_NETWORK,
    XSL_STORE_STALE, XSL_STORE_BODY, XSL_STORE_DUPLICATE, XSL_STORE_INVALID_HEADER
} XslStoreStatus;

/* One handle per thread. Different handles serialize writers. This is a C
 * chain database, not a reader for Rust redb files. */
XslStoreStatus xsl_store_open(const char *path, XslNetwork, XslStore **out);
void xsl_store_close(XslStore *);
int xsl_store_header(void *, const XslHash id, XslIndexedHeader *);
/* Definitively invalid or a known descendant: 1 = yes, 0 = no, -1 = I/O. */
int xsl_store_invalid_header(XslStore *, const XslHash id);
int xsl_store_tip(XslStore *, XslIndexedHeader *);
/* The best header path is independent of the active, body-validated tip.
 * For lookup by height, 1 = found, 0 = absent, -1 = error. */
int xsl_store_best_header(XslStore *, XslIndexedHeader *, int *has_body);
int xsl_store_best_hash_at(XslStore *, uint64_t height, XslHash);
/* Serve the encoded headers after the first locator on the best header
 * path, or after genesis if none match. Capacity and written count headers,
 * not bytes. All lookups share one read snapshot. Returns 1 on success. */
int xsl_store_headers_after(XslStore *, const uint8_t *locator, size_t count,
                            uint8_t *out, size_t capacity, size_t *written);
/* Read a validated active or side block. 1 = found, 0 = absent, -1 = error.
 * No body is returned for a headers-only entry. */
int xsl_store_read_block(XslStore *, const XslHash id, uint8_t *out,
                         size_t capacity, size_t *written);
/* Missing bodies along the best header path, earliest first. Writes at most
 * capacity IDs, with count zero if the query fails. */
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
/* Validate body on its own branch, storing it even if the current active tip
 * has more or equal work. A winning fork changes active state in one commit.
 * Like connect, accepts an already contextually verified header. */
XslStoreStatus xsl_store_submit(XslStore *, const XslIndexedHeader *,
                                const uint8_t *, size_t, XslVerifySignature,
                                void *, XslBlockStatus *, int *became_tip);
/* Disconnect one expected tip atomically. Genesis cannot be disconnected.
 * Does not perform fork choice or a whole-fork switch. */
XslStoreStatus xsl_store_disconnect(XslStore *, const XslHash expected);
#endif
