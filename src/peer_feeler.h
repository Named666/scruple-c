#ifndef SCRUPLE_PEER_FEELER_H
#define SCRUPLE_PEER_FEELER_H
#include "peer_sync.h"

typedef struct XslPeerFeelers XslPeerFeelers;
typedef void (*XslFeelerVerified)(void *, uint64_t, const XslNumericPeer *);

/* Infer only observed source IP + unprivileged advertised port; never DNS. */
int xsl_feeler_candidate(const char *host, const char *port,
                         const XslNumericPeer *source, XslNumericPeer *out);
XslPeerFeelers *xsl_feeler_start(XslNetwork, XslFeelerVerified, void *);
void xsl_feeler_enqueue(XslPeerFeelers *, uint64_t, const XslNumericPeer *);
void xsl_feeler_stop(XslPeerFeelers *);
#endif
