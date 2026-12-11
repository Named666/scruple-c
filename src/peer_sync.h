#ifndef SCRUPLE_PEER_SYNC_H
#define SCRUPLE_PEER_SYNC_H

#include "proof.h"
#include "store.h"

typedef enum {
    XSL_SYNC_AT_PEER_END, XSL_SYNC_MORE, XSL_SYNC_IO, XSL_SYNC_PROTOCOL,
    XSL_SYNC_HEADER, XSL_SYNC_BLOCK, XSL_SYNC_STORE
} XslSyncStatus;

enum {
    XSL_SYNC_MAX_BODIES = 512, XSL_LOCATOR_MAX = 64, XSL_HEADERS_MAX = 512,
    XSL_LOCATOR_BYTES = 2 + XSL_LOCATOR_MAX * XSL_HASH_SIZE,
    XSL_HEADERS_BYTES = 2 + XSL_HEADERS_MAX * XSL_HEADER_SIZE
};
typedef struct {
    unsigned headers, bodies;
    uint64_t peer_height; /* HELLO claim, not trusted chain evidence. */
    XslHash peer_tip;
} XslSyncProgress;

/* Build the headers-first locator from one committed read snapshot. */
int xsl_peer_locator(XslStore *, uint8_t out[XSL_LOCATOR_BYTES], size_t *length);
/* Check framing and that the first returned header follows a sent locator. */
int xsl_peer_header_reply(const uint8_t *, size_t, const uint8_t *locator, size_t locator_len);
/* Apply a received header batch using the same consensus path as outbound
 * sync. The transport must already have associated it with a request. */
XslSyncStatus xsl_peer_accept_headers(XslNetwork, XslStore *, XslProof *,
                                    const uint8_t *, size_t, unsigned *accepted);

/* Resolve a hostname or use a numeric address, then dial with a per-address
 * timeout. Returns an owned nonblocking TCP descriptor or -1. */
int xsl_peer_connect(const char *address, const char *port);

/* One outbound transport round on a connected nonblocking TCP stream. The
 * caller owns fd and must arrange SIGPIPE suppression when the OS needs it.
 * A peer's short headers response is not evidence of global chain sync.
 * No unrequested candidate is written. The caller owns its store handle. */
XslSyncStatus xsl_peer_sync(int fd, XslNetwork, XslStore *, XslProof *,
                            XslVerifySignature, void *, unsigned body_limit,
                            XslSyncProgress *);

/* Exchange only HELLO on a fresh connection; reports a peer's active-tip
 * claim, not proof of acceptance or validated chain data. */
XslSyncStatus xsl_peer_read_tip(int fd, XslNetwork, XslStore *, XslSyncProgress *);

typedef struct { char host[46], port[6]; } XslNumericPeer;
/* Canonical numeric unicast endpoint, including IPv4-mapped aliases. No DNS. */
int xsl_peer_numeric(const char *host, const char *port, XslNumericPeer *);
int xsl_peer_same(const XslNumericPeer *, const XslNumericPeer *);
int xsl_peer_remote(int fd, XslNumericPeer *);
/* Rust gossip scope: unprivileged numeric addresses; only a loopback
 * session may announce private or loopback addresses. */
int xsl_peer_gossip_scope(const XslNumericPeer *target, const XslNumericPeer *source);
int xsl_peer_reachable(const XslNumericPeer *, XslNetwork);
/* Numeric, direct HELLO; one 3-second budget covers dial and frame exchange.
 * This is an observed tip, not proof of independent active-chain adoption. */
XslSyncStatus xsl_peer_probe_tip(const XslNumericPeer *, XslNetwork, XslStore *, XslSyncProgress *);
int xsl_peer_matches_tip(const XslIndexedHeader *, const XslSyncProgress *);

typedef enum { XSL_OBSERVED_UNKNOWN, XSL_OBSERVED_TIP, XSL_OBSERVED_ANCESTOR } XslObservedBlock;
/* Match an advertised active tip, or link a bounded batch of headers from
 * the local block to that exact advertised hash/height. No store writes and
 * no independent active-chain proof; the same 3-second I/O budget applies. */
XslObservedBlock xsl_peer_probe_block(const XslNumericPeer *, XslNetwork, XslStore *,
                                     const XslIndexedHeader *);

/* Send a locally validated, committed full block on the negotiated session.
 * A successful TCP write is not a peer acceptance acknowledgement. */
int xsl_peer_announce_block(int fd, XslNetwork, const uint8_t *, size_t);

/* One bounded inbound session on a nonblocking TCP stream. Serves only
 * validated local data, never consumes announcements or peer addresses.
 * The caller owns fd and must suppress SIGPIPE, as for xsl_peer_sync. */
XslSyncStatus xsl_peer_serve(int fd, XslNetwork, XslStore *);

#endif
