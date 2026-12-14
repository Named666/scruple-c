#ifndef XSL_MINER_DOMINANCE_H
#define XSL_MINER_DOMINANCE_H

#include "commitment.h"

enum { XSL_DOMINANCE_WINDOW = 100, XSL_DOMINANCE_RANKS = 8 };

typedef struct {
    uint64_t height;
    uint8_t version; /* 0 = unknown payout; 1 or 2 = canonical output. */
    XslHash hash;
} XslBlockMiner;

typedef struct {
    uint8_t version;
    XslHash hash;
    size_t blocks_won;
} XslMinerRank;

typedef struct {
    size_t window, unique_miners, count;
    XslMinerRank top[XSL_DOMINANCE_RANKS];
} XslMinerDominance;

/* Supply the latest available active blocks (at most 100) newest first.
 * Genesis never counts. Gaps due to pruned bodies are permitted, but order
 * must be strictly descending. Out remains unchanged on failure. */
int xsl_miner_dominance(const XslBlockMiner *, size_t, XslMinerDominance *);

#endif
