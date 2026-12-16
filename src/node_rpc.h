#ifndef SCRUPLE_NODE_RPC_H
#define SCRUPLE_NODE_RPC_H
#include "mempool.h"
#include "store.h"
#include "proof.h"

typedef struct XslRpc XslRpc;
typedef size_t (*XslRpcPeerCount)(void);
typedef const char *(*XslRpcAddPeer)(void *, XslStore *, const char *, char error[256]);
typedef size_t (*XslRpcReadProofs)(XslDsProofSummary *, size_t);
typedef int (*XslRpcReadPool)(XslStore *, uint64_t, XslMempoolSummary **, size_t *, size_t *);
typedef int (*XslRpcReadTx)(const XslHash, XslMempoolSnapshot *);

typedef const char *(*XslRpcSubmitTx)(XslNetwork, XslStore *, const uint8_t *,
                                       size_t, int fast_fluff, XslHash, uint64_t *);

typedef const char *(*XslRpcSubmitBump)(XslNetwork, XslStore *, const uint8_t *, size_t,
                                          XslRbfOutcome *, char error[192]);

typedef const char *(*XslRpcSubmitBlock)(XslNetwork, XslStore *, XslProof **,
                                          const uint8_t *, size_t, const XslBlockWire *,
                                          XslIndexedHeader *, int *, int active_only, char error[192]);

typedef struct { XslHash hash; int seen; } XslRpcAddress;
typedef int (*XslRpcPoolHistory)(XslStore *, uint64_t, XslMempoolHistoryVisitor, void *);
typedef int (*XslRpcSeenPool)(XslStore *, uint64_t, XslRpcAddress *, size_t);

/* Read the pool and construct a canonical candidate under the worker's active snapshot. */
typedef size_t (*XslRpcTemplate)(XslNetwork, XslStore *, const XslIndexedHeader *,
                                 uint64_t, uint8_t, const XslHash, uint8_t *,
                                 XslHeaderContext *, uint64_t *future_min);

enum { XSL_RPC_TOKEN_MAX = 512 };
/* Resolve CLI first, then env. Empty env means no static token. A file
 * must be a private regular file owned by this process's effective user. */
int xsl_rpc_resolve_token(const char *cli, const char *env,
                          char token[XSL_RPC_TOKEN_MAX + 1], int *inline_cli);
void xsl_rpc_clear_token(char token[XSL_RPC_TOKEN_MAX + 1]);

/* Bind only literal loopback. Port zero is supported. A private cookie
 * is atomically published before accepting requests. The worker owns its
 * SQLite handle and invokes read_pool within a committed read snapshot. */
XslRpc *xsl_rpc_start(XslNetwork, const char *database, const char *host, const char *port,
                      XslRpcPeerCount, XslRpcReadPool, XslRpcReadTx, XslRpcReadProofs, XslRpcSubmitTx,
                      XslRpcSubmitBlock, XslRpcSubmitBump, XslRpcTemplate, XslRpcSeenPool, XslRpcPoolHistory,
                      XslRpcAddPeer, void *peer_context, const char *static_token,
                      const char *mirror_cookie, int enable_mainnet_mining, char bound_port[6]);
void xsl_rpc_stop(XslRpc *);

#endif
