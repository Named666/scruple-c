#ifndef XSL_POOL_WORKERS_H
#define XSL_POOL_WORKERS_H
#include "pool_work.h"

typedef struct XslPoolWorkers XslPoolWorkers;
typedef struct {
    uint64_t ticket, nonce;
    XslHash digest;
    int block;
} XslPoolHitRecord;
enum { XSL_POOL_WORKER_MAX = 64 };

/* One supervisor owns the epoch; workers borrow it only until joined. All
 * calls below except the internal workers run on the session owner thread. */
XslPoolWorkers *xsl_pool_workers_start(unsigned lanes, int full_memory);
/* Cancel, join all workers and return the final total hash count. */
uint64_t xsl_pool_workers_stop(XslPoolWorkers *);
void xsl_pool_workers_job(XslPoolWorkers *, uint64_t ticket, const XslPoolJob *, int restart);
void xsl_pool_workers_reset(XslPoolWorkers *);
int xsl_pool_workers_take(XslPoolWorkers *, int block, XslPoolHitRecord *);
uint64_t xsl_pool_workers_hashes(XslPoolWorkers *);
int xsl_pool_workers_failed(XslPoolWorkers *);
#endif
