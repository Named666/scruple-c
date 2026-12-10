#ifndef SCRUPLE_MINING_H
#define SCRUPLE_MINING_H

#include "proof.h"

enum { XSL_MAX_BLOCK_BYTES = 1000000 };

typedef enum {
    XSL_MINE_FOUND, XSL_MINE_EXHAUSTED, XSL_MINE_BAD_TEMPLATE, XSL_MINE_RESOURCE
} XslMineStatus;

/* Search at most attempts nonces starting at the supplied block's nonce.
 * On success update only the wire header nonce and return the block ID.
 * On all other outcomes block and id are unchanged. Template source is trusted
 * for branch, target, seed, and transaction consensus, not for wire validity. */
XslMineStatus xsl_mine_block(XslProof *, const XslHash seed, uint8_t *block,
                            size_t len, uint64_t attempts, XslHash id);

#endif
