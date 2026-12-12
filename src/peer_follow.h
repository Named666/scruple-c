#ifndef SCRUPLE_PEER_FOLLOW_H
#define SCRUPLE_PEER_FOLLOW_H

#include "peer_sync.h"
#include <netinet/in.h>

enum { XSL_FOLLOW_MAX = 8, XSL_FOLLOW_SEEDS_MAX = 11, XSL_FOLLOW_HOST_MAX = 254 };
typedef struct { char host[XSL_FOLLOW_HOST_MAX]; char port[6]; } XslFollowPeer;
typedef struct XslFollow XslFollow;
typedef struct XslFollowLink XslFollowLink;

/* The manager owns each socket. A session callback returns nonzero if
 * HELLO completed, and must not close the socket. Context lives until stop. */
typedef int (*XslFollowSession)(int fd, const char *host, const char *port,
                                XslFollowLink *, void *context);
/* A callback marks a validated HELLO once, before entering the session loop. */
void xsl_follow_hello(XslFollowLink *);
int xsl_follow_community(const XslFollowLink *);
/* Session owner reports current sync-idle status on every maintenance pass.
 * Only an eligible oldest idle seed may ask to retire itself. */
int xsl_follow_seed_due(XslFollowLink *, int64_t now, int idle);
int xsl_follow_seed_retire(XslFollowLink *, int64_t now);
/* Operator seeds are the first operator_seed_count entries; other answers must be public. */
XslFollow *xsl_follow_start(const XslFollowPeer *explicit_peers, size_t explicit_count,
                           const XslFollowPeer *saved_peers, size_t saved_count,
                           const XslFollowPeer *seeds, size_t seed_count, size_t operator_seed_count,
                           XslFollowSession, void *context);
/* Add a discovered endpoint only if a diverse outbound slot is available.
 * Returns nonzero for an existing or newly scheduled endpoint. */
int xsl_follow_add(XslFollow *, const XslFollowPeer *);
/* A current same-network reachability proof, not a gossiped address. Keep
 * one short-lived replacement when all slots are actively negotiated.
 * allowed must not call back into the follow manager. */
typedef int (*XslFollowAllowed)(const char *numeric_host);
void xsl_follow_offer_verified(XslFollow *, const XslFollowPeer *, int64_t now,
                               XslFollowAllowed allowed);
typedef enum {
    XSL_FOLLOW_ADDED, XSL_FOLLOW_FULL, XSL_FOLLOW_SAVE, XSL_FOLLOW_UNAVAILABLE
} XslFollowAdd;
typedef int (*XslFollowSave)(void *);
/* Explicit operator additions bypass subnet diversity. Serialize capacity,
 * duplicate checks and optional durable recording before scheduling.
 * The save callback must not enter the follow manager. */
XslFollowAdd xsl_follow_add_saved(XslFollow *, const XslFollowPeer *, XslFollowSave, void *);
void xsl_follow_stop(XslFollow *);

#endif
