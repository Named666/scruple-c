#ifndef SCRUPLE_NODE_MINER_H
#define SCRUPLE_NODE_MINER_H

#include "mining.h"
#include "peer_sync.h"

typedef struct XslNodeMiner XslNodeMiner;
typedef int (*XslMinerReady)(void);
typedef size_t (*XslMinerTemplate)(XslNetwork, XslStore *, const XslIndexedHeader *, uint64_t now,
                                   const XslHash payout, uint8_t *buffer, XslHeaderContext *);
typedef void (*XslMinerCommitted)(const XslIndexedHeader *);

typedef struct { XslNumericPeer relay, observer; } XslTestnetMiningPeers;

/* One bounded worker. An explicit peer pair is required for testnet. The callbacks run on the worker thread.
 * Ready authorizes starting work. Prepare reads within a store snapshot and
 * owns any mempool locking. Committed sees only durable blocks. */
XslNodeMiner *xsl_node_miner_start(XslNetwork, const char *database, const XslHash payout,
                                   unsigned blocks, const XslTestnetMiningPeers *,
                                   XslMinerReady, XslMinerTemplate, XslMinerCommitted,
                                   XslActiveChanged);
void xsl_node_miner_stop(XslNodeMiner *);

#endif
