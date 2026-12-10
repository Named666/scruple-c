#ifndef SCRUPLE_NODE_MINER_H
#define SCRUPLE_NODE_MINER_H

#include "mining.h"

typedef struct XslNodeMiner XslNodeMiner;
typedef int (*XslMinerReady)(void);
typedef void (*XslMinerCommitted)(const XslIndexedHeader *);

/* One bounded devnet worker. The callbacks run on the worker thread.
 * Ready authorizes starting new work; committed sees only durable blocks. */
XslNodeMiner *xsl_node_miner_start(const char *database, const XslHash payout,
                                   unsigned blocks, XslMinerReady, XslMinerCommitted);
void xsl_node_miner_stop(XslNodeMiner *);

#endif
