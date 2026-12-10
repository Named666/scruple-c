#ifndef SCRUPLE_STORE_H
#define SCRUPLE_STORE_H

#include "block.h"
#include "header_index.h"

typedef struct XslStore XslStore;
typedef enum {
    XSL_STORE_OK, XSL_STORE_IO, XSL_STORE_FORMAT, XSL_STORE_NETWORK,
    XSL_STORE_STALE, XSL_STORE_BODY, XSL_STORE_DUPLICATE
} XslStoreStatus;

/* One handle per thread. Different handles serialize writers. This is a C
 * chain database, not a reader for Rust redb files. */
XslStoreStatus xsl_store_open(const char *path, XslNetwork, XslStore **out);
void xsl_store_close(XslStore *);
int xsl_store_header(void *, const XslHash id, XslIndexedHeader *);
int xsl_store_tip(XslStore *, XslIndexedHeader *);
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
