#ifndef SCRUPLE_PEER_INBOX_H
#define SCRUPLE_PEER_INBOX_H

#include "store.h"

typedef struct XslPeerInbox XslPeerInbox;
typedef void (*XslCommittedTip)(uint64_t origin, const XslIndexedHeader *);
typedef void (*XslCommittedReorg)(XslNetwork, XslStore *, const XslDisconnectedBranch *);

/* count==0 signals a durable body commit. Otherwise this reports completion
 * of one solicited batch; tip is NULL if the batch did not fully validate. */
typedef void (*XslInboxProgress)(uint64_t origin, const XslIndexedHeader *tip,
                                 size_t count, unsigned added);

/* One validation worker, at most eight queued full blocks. Only call offer
 * after protocol-level HELLO gating. Bodies deferred for missing parents
 * must bind to a known verified header and satisfy context-free checks. */
XslPeerInbox *xsl_peer_inbox_start(XslNetwork, const char *database, XslCommittedTip, XslInboxProgress,
                                    XslActiveChanged, XslCommittedReorg);
int xsl_peer_inbox_offer(XslPeerInbox *, uint64_t origin, const uint8_t *block, size_t length);
/* Header batches are queued only after matching an in-flight request. */
int xsl_peer_inbox_headers(XslPeerInbox *, uint64_t origin, const uint8_t *headers, size_t length);
void xsl_peer_inbox_stop(XslPeerInbox *);

#endif
