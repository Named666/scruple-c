#ifndef SCRUPLE_NODE_MINER_H
#define SCRUPLE_NODE_MINER_H

#include "mining.h"
#include "store.h"

typedef struct XslNodeMiner XslNodeMiner;
typedef int (*XslMinerReady)(void);
typedef size_t (*XslMinerTemplate)(XslStore *, const XslIndexedHeader *, uint64_t now,
                                   const XslHash payout, uint8_t *buffer, XslHeaderContext *);
typedef void (*XslMinerCommitted)(const XslIndexedHeader *);

/* One bounded devnet worker. The callbacks run on the worker thread.
 * Ready authorizes starting work. Prepare reads within a store snapshot and
 * owns any mempool locking. Committed sees only durable blocks. */
XslNodeMiner *xsl_node_miner_start(const char *database, const XslHash payout,
                                   unsigned blocks, XslMinerReady, XslMinerTemplate, XslMinerCommitted);
void xsl_node_miner_stop(XslNodeMiner *);

#endif
