#ifndef SCRUPLE_NODE_RPC_H
#define SCRUPLE_NODE_RPC_H
#include "mempool.h"

typedef struct XslRpc XslRpc;
typedef struct { size_t mempool_len, mempool_bytes, connected_peers; } XslRpcLive;
typedef void (*XslRpcReadLive)(XslRpcLive *);
typedef int (*XslRpcReadTx)(const XslHash, XslMempoolSnapshot *);

/* Bind only literal loopback. Port zero is supported. A fresh private cookie
 * is atomically published before accepting requests. The worker owns its
 * SQLite handle and invokes read_live without a transaction. */
XslRpc *xsl_rpc_start(XslNetwork, const char *database, const char *host, const char *port,
                      XslRpcReadLive, XslRpcReadTx, char bound_port[6]);
void xsl_rpc_stop(XslRpc *);

#endif
