#ifndef SCRUPLE_DIFFICULTY_H
#define SCRUPLE_DIFFICULTY_H

#include "commitment.h"

/* Targets and work are exposed as unsigned 32-byte big-endian values.
 * Invalid compact encodings return zero without modifying the output. */
int xsl_target_from_bits(uint32_t bits, XslHash target);
uint32_t xsl_target_bits(const XslHash target);
int xsl_work_from_bits(uint32_t bits, XslHash work);

/* floor((2^256 - 1) / difficulty), clamped at the network block target.
 * Zero difficulty or invalid bits fail without modifying out. */
int xsl_pool_share_target(uint64_t difficulty, uint32_t bits, XslHash out);

/* Add two big-endian cumulative-work values with saturation. out can alias inputs. */
void xsl_add_chain_work(const XslHash a, const XslHash b, XslHash out);

/* Headers must be ordered oldest to newest. At most the last 61 are used.
 * Returns zero for an invalid network identifier, not a compact target. */
uint32_t xsl_next_target(XslNetwork, const XslHeader *history, size_t count);

/* Returns zero while the genesis seed is in use. */
uint64_t xsl_epoch_seed_height(uint64_t block_height);

#endif
