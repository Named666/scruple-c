#ifndef XSL_POOL_WORK_H
#define XSL_POOL_WORK_H
#include "commitment.h"

typedef struct {
    XslHeader header;
    uint8_t seed[XSL_HASH_SIZE], network_target[XSL_HASH_SIZE], share_target[XSL_HASH_SIZE];
    uint64_t difficulty, first_nonce, last_nonce;
} XslPoolJob;

/* Protocol v1 work, independent of its transport. Decode header/seed hex
 * and validate message shape before calling. Optional declared bits must
 * match the header; the optional big-endian target is advisory, but must
 * match difficulty after clamping at the network target. Height, ID and
 * clean_jobs stay in the session layer. Failure leaves out unchanged. */
int xsl_pool_job(const XslHeader *, const uint8_t seed[static XSL_HASH_SIZE],
                 const uint32_t *declared_bits, const uint8_t *advisory_target,
                 uint64_t difficulty, uint64_t first, uint64_t last, XslPoolJob *out);

/* VarDiff changes the next chunk without resetting the lane's cursor.
 * Only the caller's copy of the job changes; do not share it mutably. */
int xsl_pool_retarget(XslPoolJob *, uint64_t difficulty);

typedef struct { uint64_t next_nonce, step; int exhausted; } XslPoolLane;

/* Interleave disjoint lanes starting at first + index and stepping by
 * workers. Lanes past the inclusive range initialize exhausted. */
int xsl_pool_lane(const XslPoolJob *, uint64_t index, uint64_t workers, XslPoolLane *);

typedef int (*XslPoolHash)(void *, const uint8_t seed[static XSL_HASH_SIZE],
                            const XslHeader *, uint8_t digest[static XSL_HASH_SIZE]);
typedef int (*XslPoolCancel)(void *);
typedef void (*XslPoolHit)(void *, uint64_t nonce,
                            const uint8_t digest[static XSL_HASH_SIZE], int block_candidate);

typedef enum {
    XSL_POOL_MORE, XSL_POOL_EXHAUSTED, XSL_POOL_CANCELLED, XSL_POOL_HASH_ERROR, XSL_POOL_INVALID
} XslPoolScan;

/* Visit at most budget nonces, emitting every qualifying share in the
 * lane (including network-target hits), not just the first. Cancelling
 * before a hash leaves that nonce unvisited; a hash completed just before
 * cancellation counts but cannot emit a stale hit. A hash failure leaves
 * its nonce unvisited. The session owns thread scheduling and stale jobs. */
XslPoolScan xsl_pool_scan(const XslPoolJob *, XslPoolLane *, uint64_t budget,
                         XslPoolHash, void *hash_context, XslPoolCancel, XslPoolHit,
                         void *event_context, uint64_t *hashed);
#endif
