#ifndef SCRUPLE_PEER_INBOX_H
#define SCRUPLE_PEER_INBOX_H

#include "store.h"

typedef struct XslPeerInbox XslPeerInbox;
typedef void (*XslCommittedTip)(uint64_t origin, const XslIndexedHeader *);

/* A non-NULL header identifies the end of a verified, solicited batch.
 * NULL signals that a block was durably persisted, including historical blocks. */
typedef void (*XslInboxProgress)(uint64_t origin, const XslIndexedHeader *batch_tip);

/* One validation worker, at most eight queued full blocks. Only call offer
 * after protocol-level HELLO gating. Bodies deferred for missing parents
 * must bind to a known verified header and satisfy context-free checks. */
XslPeerInbox *xsl_peer_inbox_start(XslNetwork, const char *database, XslCommittedTip, XslInboxProgress);
int xsl_peer_inbox_offer(XslPeerInbox *, uint64_t origin, const uint8_t *block, size_t length);
/* Header batches are queued only after matching an in-flight request. */
void xsl_peer_inbox_headers(XslPeerInbox *, uint64_t origin, const uint8_t *headers, size_t length);
void xsl_peer_inbox_stop(XslPeerInbox *);

#endif
