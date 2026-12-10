#ifndef SCRUPLE_PEER_FOLLOW_H
#define SCRUPLE_PEER_FOLLOW_H

#include "peer_sync.h"
#include <netinet/in.h>

enum { XSL_FOLLOW_MAX = 8 };
typedef struct { char host[INET6_ADDRSTRLEN]; char port[6]; } XslFollowPeer;
typedef struct XslFollow XslFollow;

/* Start one sync writer for explicit loopback peers; caller keeps the
 * database path valid until stop, which interrupts active socket I/O. */
XslFollow *xsl_follow_start(XslNetwork, const char *db, const XslFollowPeer *, size_t);
void xsl_follow_stop(XslFollow *);

#endif
