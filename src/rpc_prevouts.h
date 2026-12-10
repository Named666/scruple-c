#ifndef SCRUPLE_RPC_PREVOUTS_H
#define SCRUPLE_RPC_PREVOUTS_H

#include "store.h"

typedef struct XslRpcPrevouts XslRpcPrevouts;

/* One block's historical inputs in a stable store snapshot. Read active
 * undo first; resolve from the correct ancestor branch when undo is absent. */
XslRpcPrevouts *xsl_rpc_prevouts_open(XslStore *, const XslIndexedHeader *);
void xsl_rpc_prevouts_close(XslRpcPrevouts *);
int xsl_rpc_prevout(XslRpcPrevouts *, const XslOutPoint *, XslOutput *);

#endif
