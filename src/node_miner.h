#ifndef SCRUPLE_NODE_MINER_H
#define SCRUPLE_NODE_MINER_H

#include "mining.h"
#include "peer_sync.h"
#include "rpc_pow.h"

typedef struct XslNodeMiner XslNodeMiner;
typedef int (*XslMinerReady)(void);
typedef size_t (*XslMinerTemplate)(XslNetwork, XslStore *, const XslIndexedHeader *, uint64_t now,
                                   const XslHash payout, uint8_t *buffer, XslHeaderContext *);
typedef void (*XslMinerCommitted)(const XslIndexedHeader *);

typedef struct { XslNumericPeer relay, observer; } XslPublicMiningPeers;

/* One coordinator with optional parallel RandomX lanes. Zero threads selects
 * the legacy cached light VM unless full_memory is set. Zero blocks means
 * continuous work, not a disabled worker. Public networks require an
 * explicit relay and observer pair. Ready, Prepare and Committed run on the coordinator
 * except Ready may also run under the cancellation lock on a hashing lane.
 * Ready authorizes starting work. Prepare reads within a store snapshot and
 * owns any mempool locking. Committed sees only durable blocks. */
XslNodeMiner *xsl_node_miner_start(XslNetwork, const char *database, const XslHash payout,
                                   unsigned blocks, unsigned threads, int full_memory,
                                   const XslPublicMiningPeers *,
                                   XslMinerReady, XslMinerTemplate, XslMinerCommitted,
                                   XslActiveChanged);
void xsl_node_miner_stop(XslNodeMiner *);

#endif
