#ifndef SCRUPLE_PEER_SYNC_H
#define SCRUPLE_PEER_SYNC_H

#include "proof.h"
#include "store.h"

typedef enum {
    XSL_SYNC_AT_PEER_END, XSL_SYNC_MORE, XSL_SYNC_IO, XSL_SYNC_PROTOCOL,
    XSL_SYNC_HEADER, XSL_SYNC_BLOCK, XSL_SYNC_STORE
} XslSyncStatus;

enum { XSL_SYNC_MAX_BODIES = 512 };
typedef struct {
    unsigned headers, bodies;
    uint64_t peer_height; /* HELLO claim, not trusted chain evidence. */
    XslHash peer_tip;
} XslSyncProgress;

/* Dial a numeric address with a bounded timeout. Returns an owned
 * nonblocking TCP descriptor, or -1. Does not resolve hostnames. */
int xsl_peer_connect(const char *address, const char *port);

/* One outbound transport round on a connected nonblocking TCP stream. The
 * caller owns fd and must arrange SIGPIPE suppression when the OS needs it.
 * A peer's short headers response is not evidence of global chain sync.
 * No unrequested candidate is written. The store must have one writer. */
XslSyncStatus xsl_peer_sync(int fd, XslNetwork, XslStore *, XslProof *,
                            XslVerifySignature, void *, unsigned body_limit,
                            XslSyncProgress *);

/* Send a locally validated, committed full block on the negotiated session.
 * A successful TCP write is not a peer acceptance acknowledgement. */
int xsl_peer_announce_block(int fd, XslNetwork, const uint8_t *, size_t);

/* One bounded inbound session on a nonblocking TCP stream. Serves only
 * validated local data, never consumes announcements or peer addresses.
 * The caller owns fd and must suppress SIGPIPE, as for xsl_peer_sync. */
XslSyncStatus xsl_peer_serve(int fd, XslNetwork, XslStore *);

#endif
