#ifndef XSL_POOL_SESSION_H
#define XSL_POOL_SESSION_H
#include "pool_json.h"

/* Single-owner deterministic pool control plane. The adapter supplies time,
 * entropy for reconnect jitter, frames and events; it owns sockets, threads
 * and queues. Tickets can be carried to workers, then checked on the owner
 * thread against the current session before attempting a submit. */
typedef struct XslPoolSession XslPoolSession;
typedef enum {
    XSL_POOL_EVENT_IGNORE, XSL_POOL_EVENT_WELCOME, XSL_POOL_EVENT_WORK,
    XSL_POOL_EVENT_DIFFICULTY, XSL_POOL_EVENT_ACK, XSL_POOL_EVENT_PONG,
    XSL_POOL_EVENT_SERVER_ERROR, XSL_POOL_EVENT_BAD_FRAME, XSL_POOL_EVENT_BAD_JOB,
    XSL_POOL_EVENT_FATAL_WELCOME, XSL_POOL_EVENT_RESOURCE,
    XSL_POOL_EVENT_PING, XSL_POOL_EVENT_WELCOME_TIMEOUT, XSL_POOL_EVENT_IDLE,
    XSL_POOL_EVENT_CONNECT
} XslPoolEvent;

typedef struct {
    uint64_t accepted, rejected, blocks, pending_grains, paid_grains, pool_hps, pool_workers;
} XslPoolAccounting;

/* expected_network is a required explicit network, not inferred from a URL. */
XslPoolSession *xsl_pool_session_create(XslNetwork expected_network, uint64_t base_backoff_ms);
void xsl_pool_session_destroy(XslPoolSession *);
int xsl_pool_session_connected(XslPoolSession *, uint64_t now_ms);
void xsl_pool_session_received(XslPoolSession *, uint64_t now_ms);
XslPoolEvent xsl_pool_session_text(XslPoolSession *, const unsigned char *, size_t, uint64_t now_ms);
XslPoolEvent xsl_pool_session_tick(XslPoolSession *, uint64_t now_ms);
/* Disconnect invalidates all tickets before scheduling any retry; jitter_pct
 * must be 80..120. A fatal Welcome is terminal until a new session is made. */
void xsl_pool_session_disconnected(XslPoolSession *, uint64_t now_ms, unsigned jitter_pct);
uint64_t xsl_pool_session_current(const XslPoolSession *, XslPoolJob *work);
const XslPoolAccounting *xsl_pool_session_accounting(const XslPoolSession *);
int xsl_pool_session_active(const XslPoolSession *, uint64_t ticket);
size_t xsl_pool_session_submit(XslPoolSession *, char *, size_t, uint64_t ticket,
                                uint64_t nonce, const XslHash digest, int block_candidate,
                                uint64_t reported_hps);
#endif
