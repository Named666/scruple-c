#ifndef SCRUPLE_HEADER_INDEX_H
#define SCRUPLE_HEADER_INDEX_H

#include "difficulty.h"

enum { XSL_MAX_FUTURE_BLOCK_TIME = 1200 };

typedef struct {
    XslHeader header;
    XslHash id, chain_work;
    uint64_t height;
} XslIndexedHeader;

/* Return nonzero for an already validated header by its exact ID, in the
 * selected network's index. The view must be stable during validation. */
typedef int (*XslHeaderLookup)(void *, const XslHash id, XslIndexedHeader *);

typedef enum {
    XSL_HEADER_OK, XSL_HEADER_NETWORK, XSL_HEADER_VERSION, XSL_HEADER_PARENT,
    XSL_HEADER_HISTORY, XSL_HEADER_TIME, XSL_HEADER_BITS,
    XSL_HEADER_LOW_WORK, XSL_HEADER_RESOURCE
} XslHeaderStatus;

typedef struct {
    XslIndexedHeader entry;
    XslHash seed;
} XslHeaderContext;

/* Install genesis explicitly; its cumulative work is 1 in the Rust index. */
int xsl_genesis_entry(XslNetwork, XslIndexedHeader *);

/* Check parent, median time, local future horizon, expected compact target,
 * branch-specific seed, and cumulative work. Does not do RandomX hashing.
 * Missing ancestor data is XSL_HEADER_HISTORY, not grounds to invalidate
 * the header. The result is unchanged on failure. */
XslHeaderStatus xsl_check_header_context(XslNetwork, const XslHeader *, uint64_t now,
                                         XslHeaderLookup, void *, XslHeaderContext *);

#endif
