#ifndef SCRUPLE_PEER_RELAY_H
#define SCRUPLE_PEER_RELAY_H

#include "peer_follow.h"
#include "p2p_wire.h"
#include <stddef.h>
#include <stdint.h>

typedef struct XslRelayPeer XslRelayPeer;

/* Each peer owns its pipe and one bounded FIFO of committed block IDs.
 * The socket thread alone reads and writes the peer's TCP stream. */
XslRelayPeer *xsl_relay_open(void);
void xsl_relay_close(XslRelayPeer *);
uint64_t xsl_relay_id(const XslRelayPeer *);
int xsl_relay_wake_fd(const XslRelayPeer *);
void xsl_relay_set_socket(XslRelayPeer *, int fd);
typedef struct {
    uint64_t id, height;
    uint32_t misbehavior_score;
    int outbound;
    int64_t connected_ms, last_seen_ms, rtt_ms;
    char address[262]; /* Hostname plus port, or bracketed IPv6. */
    char advertised[XSL_P2P_MAX_ADVERTISED_ADDR + 1];
} XslPeerReport;

enum { XSL_PEER_BAN_MAX = 16384, XSL_PEER_BAN_REASON_MAX = 256 };
typedef struct {
    char ip[46];
    uint32_t score;
    char reason[XSL_PEER_BAN_REASON_MAX];
    uint64_t banned_at, expires_at, remaining_secs;
} XslPeerBan;

/* Rust v0.0.6 policy: score by canonical IP, ban at 100 for one hour.
 * The bounded score and ban tables are process-local, as in Rust. */
uint32_t xsl_relay_ip_score(const char *ip);
int xsl_relay_ip_banned(const char *ip);
int xsl_relay_penalize_ip(const char *ip, uint32_t delta, const char *reason);
size_t xsl_relay_ban_list(XslPeerBan *rows, size_t capacity);
void xsl_relay_set_ip(XslRelayPeer *, const char *ip);

/* Timestamp and copy session metadata while the relay registry owns it. */
void xsl_relay_identify(XslRelayPeer *, const char *address, int outbound, int64_t now);
void xsl_relay_traffic(XslRelayPeer *, int64_t now, int64_t rtt_or_negative);
void xsl_relay_hello(XslRelayPeer *, uint64_t height, const char *advertised);
/* Promote only the original session, if it still needs a verified address. */
int xsl_relay_feeler(uint64_t id, const char *endpoint);
size_t xsl_relay_report(XslPeerReport *, size_t cap);
/* Only actual outbound connections are named. A targeted queue insertion
 * does not write the socket or prove the peer adopted the block. */
void xsl_relay_set_endpoint(XslRelayPeer *, const XslNumericPeer *);
void xsl_relay_mark_community(XslRelayPeer *);
size_t xsl_relay_community(XslNumericPeer rows[XSL_FOLLOW_MAX]);
int xsl_relay_endpoint_ready(const XslNumericPeer *);
int xsl_relay_tip_to(const XslNumericPeer *, const XslIndexedHeader *);
int xsl_relay_has_hello(void);
size_t xsl_relay_connected(void);
void xsl_relay_seen(XslRelayPeer *, uint64_t height);
uint64_t xsl_relay_height(XslRelayPeer *);
/* Wake the batch's source or all eligible downloaders after a body commit. */
void xsl_relay_progress(uint64_t origin, const XslIndexedHeader *batch_tip,
                        size_t count, unsigned added);
/* Consume one validated batch result, separate from body/relay wake events.
 * Returns its size only if fully validated and containing new headers. */
int xsl_relay_take_headers(XslRelayPeer *, size_t *new_batch_size);
int xsl_relay_download_tip(XslRelayPeer *, XslHash, uint64_t *height);
/* Qualify this peer to supply bodies through an already validated header. */
void xsl_relay_download_from(XslRelayPeer *, const XslIndexedHeader *);
/* One live claim per hash across all active sessions. */
int xsl_relay_claim(XslRelayPeer *, const XslHash, int64_t now, int64_t expires);
void xsl_relay_release(XslRelayPeer *);
int xsl_relay_inflight(const XslRelayPeer *, int64_t now);
/* Prevent new body claims if the current session has no live claim. */
int xsl_relay_retire_idle(XslRelayPeer *, int64_t now);
/* Drains the wake indicator and takes up to the requested number of IDs. */
size_t xsl_relay_take(XslRelayPeer *, XslHash *, size_t capacity);
/* Callback after durable commit. A peer is eligible only after HELLO and
 * when the tip is at most 16 blocks ahead, as in the Rust reference. */
void xsl_relay_tip(uint64_t origin, const XslIndexedHeader *);

enum { XSL_INBOUND_DEFAULT = 128, XSL_RELAY_INBOUND_MAX = 1024,
       XSL_RELAY_DRAIN_MAX = 8,
       XSL_RELAY_SESSION_MAX = XSL_RELAY_INBOUND_MAX + XSL_RELAY_DRAIN_MAX + XSL_FOLLOW_MAX,
       XSL_RELAY_QUEUE = 8, XSL_RELAY_TX_QUEUE = 8 };
typedef struct { uint8_t kind; uint8_t *bytes; size_t len; } XslRelayTx;
size_t xsl_relay_take_txs(XslRelayPeer *, XslRelayTx *, size_t capacity);
void xsl_relay_tx_free(XslRelayTx *);
/* Forwarded stems use the Rust 0.85 continuation probability; locally originated
 * stems always enter the stem phase when a peer is available. */
void xsl_relay_tx(uint64_t origin, uint8_t kind, const uint8_t *, size_t, int forwarded);
void xsl_relay_dsproof(uint64_t origin, const uint8_t *, size_t);
/* Forward only an accepted canonical TxBump, cancelling replaced stems. */
void xsl_relay_bump(uint64_t origin, const XslHash id, XslHash *replaced, size_t replaced_count,
                    const uint8_t *, size_t);
/* Advance bounded Dandelion embargo and fluff timers from a session loop. */
/* Re-announce only a transaction newly re-admitted after an actual reorg. */
void xsl_relay_requeued(const XslHash, const uint8_t *, size_t);
void xsl_relay_tick(void);

#endif
