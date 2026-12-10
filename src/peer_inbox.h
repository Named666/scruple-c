#ifndef SCRUPLE_PEER_INBOX_H
#define SCRUPLE_PEER_INBOX_H

#include "store.h"

typedef struct XslPeerInbox XslPeerInbox;

/* One validation worker, at most eight queued full blocks. Only call offer
 * after protocol-level HELLO gating. Unknown-parent blocks are not retained. */
XslPeerInbox *xsl_peer_inbox_start(XslNetwork, const char *database);
void xsl_peer_inbox_offer(XslPeerInbox *, const uint8_t *block, size_t length);
void xsl_peer_inbox_stop(XslPeerInbox *);

#endif
