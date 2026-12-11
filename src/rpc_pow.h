#ifndef SCRUPLE_RPC_POW_H
#define SCRUPLE_RPC_POW_H

#include "mining.h"

enum { XSL_RPC_POW_MAX_THREADS = 64 };

typedef struct XslRpcPow XslRpcPow;

/* A job owns one RandomX epoch allocation. Worker VMs borrow it; destroying
 * or reconfiguring the job is only safe after search has returned. */
XslRpcPow *xsl_rpc_pow_create(unsigned threads, int full_memory);
void xsl_rpc_pow_destroy(XslRpcPow *);

/* Search the header's starting nonce and subsequent strides. The cancel
 * callback may run concurrently on any worker and must be thread-safe.
 * On success set the found nonce and report the total hashes across workers. */
XslMineStatus xsl_rpc_pow_search(XslRpcPow *, const XslHash seed, XslHeader *,
                                 uint64_t *hashes, XslMiningCancel cancel, void *context);

/* Split an exact contiguous nonce range over workers (zero: unbounded).
 * Exhaustion/cancellation never changes the header. */
XslMineStatus xsl_rpc_pow_search_bounded(XslRpcPow *, const XslHash seed, XslHeader *,
                                         uint64_t attempts, uint64_t *hashes,
                                         XslMiningCancel cancel, void *context);

#endif
