#ifndef SCRUPLE_MINING_H
#define SCRUPLE_MINING_H

#include "proof.h"
#include "block.h"


typedef enum {
    XSL_MINE_FOUND, XSL_MINE_EXHAUSTED, XSL_MINE_BAD_TEMPLATE, XSL_MINE_RESOURCE
} XslMineStatus;

/* Search at most attempts nonces starting at the supplied block's nonce.
 * On success update only the wire header nonce and return the block ID.
 * On all other outcomes block and id are unchanged. Template source is trusted
 * for branch, target, seed, and transaction consensus, not for wire validity. */
XslMineStatus xsl_mine_block(XslProof *, const XslHash seed, uint8_t *block,
                            size_t len, uint64_t attempts, XslHash id);

enum { XSL_COINBASE_TEMPLATE_MAX = XSL_HEADER_SIZE + 1 + 1 + XSL_VARINT_MAX + 1 + 1 +
                                   XSL_HASH_SIZE + XSL_VARINT_MAX };

/* Construct an empty-mempool block with one reward output. The caller
 * provides a contextual header (parent, target, timestamp, and nonce);
 * this sets its Merkle commitment. Returns length, or zero on error. */
size_t xsl_build_coinbase_template(const XslHeader *, uint64_t height, uint8_t payout_version,
                                   const XslHash payout, uint8_t block[static XSL_COINBASE_TEMPLATE_MAX]);

/* Build for the supplied branch: max(now, MTP+1), LWMA, and exact epoch seed.
 * Fails if context or timestamp is invalid. No mempool transactions are packed. */
size_t xsl_prepare_coinbase_template(XslNetwork, const XslIndexedHeader *, XslHeaderLookup,
                                     void *, uint64_t now, uint8_t payout_version,
                                     const XslHash payout,
                                     uint8_t block[static XSL_COINBASE_TEMPLATE_MAX],
                                     XslHeaderContext *);

#endif
