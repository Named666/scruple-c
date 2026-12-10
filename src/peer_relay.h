#ifndef SCRUPLE_PEER_RELAY_H
#define SCRUPLE_PEER_RELAY_H

#include "header_index.h"

typedef struct XslRelayPeer XslRelayPeer;

/* Each peer owns its pipe and one bounded FIFO of committed block IDs.
 * The socket thread alone reads and writes the peer's TCP stream. */
XslRelayPeer *xsl_relay_open(void);
void xsl_relay_close(XslRelayPeer *);
uint64_t xsl_relay_id(const XslRelayPeer *);
int xsl_relay_wake_fd(const XslRelayPeer *);
void xsl_relay_hello(XslRelayPeer *, uint64_t height);
void xsl_relay_seen(XslRelayPeer *, uint64_t height);
/* Drains the wake indicator and takes up to the requested number of IDs. */
size_t xsl_relay_take(XslRelayPeer *, XslHash *, size_t capacity);
/* Callback after durable commit. A peer is eligible only after HELLO and
 * when the tip is at most 16 blocks ahead, as in the Rust reference. */
void xsl_relay_tip(uint64_t origin, const XslIndexedHeader *);

enum { XSL_RELAY_QUEUE = 8 };

#endif
