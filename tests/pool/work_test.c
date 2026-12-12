#include "pool_work.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t count, hits[8];
    unsigned calls;
    int cancel_after, fail, block_candidates;
} Probe;

static int hash(void *ctx, const XslHash seed, const XslHeader *header, XslHash digest)
{
    Probe *p = ctx;
    assert(seed[0] == 12 && header->timestamp == 42);
    ++p->calls;
    memset(digest, header->nonce % 2 ? 0xff : 0, XSL_HASH_SIZE);
    return !p->fail;
}

static int cancel(void *ctx)
{
    Probe *p = ctx;
    return p->cancel_after && p->calls >= (unsigned)p->cancel_after;
}

static void hit(void *ctx, uint64_t nonce, const XslHash digest, int block)
{
    Probe *p = ctx;
    assert(p->count < 8 && digest[0] == (nonce % 2 ? 0xff : 0));
    p->hits[p->count++] = nonce;
    p->block_candidates += block;
}

int main(void)
{
    XslHeader h = {.target_bits = 0x01010000, .timestamp = 42};
    XslHash seed = {12}, target = {0};
    uint32_t wrong_bits = h.target_bits ^ 1;
    XslPoolJob job = {0};
    XslPoolLane lane;
    uint64_t hashed;
    assert(!xsl_pool_job(&h, seed, &wrong_bits, NULL, 1, 0, 8, &job));
    assert(!xsl_pool_job(&h, seed, NULL, NULL, 0, 0, 8, &job));
    assert(!xsl_pool_job(&h, seed, NULL, NULL, 1, 8, 0, &job));
    assert(!xsl_pool_job(&h, seed, NULL, target, 1, 0, 8, &job));
    assert(job.last_nonce == 0 && job.difficulty == 0);
    h.target_bits = 0x207fffff;
    assert(xsl_pool_job(&h, seed, &h.target_bits, target, 32, 0, 4, &job));
    assert(!memcmp(job.share_target, job.network_target, sizeof target));
    h.target_bits = 0x01010000;
    assert(xsl_pool_job(&h, seed, NULL, NULL, 1, UINT64_MAX - 4, UINT64_MAX, &job));
    assert(!xsl_pool_lane(&job, 2, 2, &lane));
    assert(xsl_pool_lane(&job, 5, 6, &lane) && lane.exhausted);
    assert(xsl_pool_lane(&job, 0, 2, &lane));
    Probe p = {0};
    assert(xsl_pool_scan(&job, &lane, 1, hash, &p, cancel, hit, &p, &hashed) == XSL_POOL_MORE);
    assert(hashed == 1 && p.hits[0] == UINT64_MAX - 4 && p.count == 1);
    assert(xsl_pool_retarget(&job, 2));
    assert(xsl_pool_scan(&job, &lane, 4, hash, &p, cancel, hit, &p, &hashed) == XSL_POOL_EXHAUSTED);
    assert(hashed == 2 && p.count == 1 && lane.exhausted);
    assert(xsl_pool_lane(&job, 1, 2, &lane));
    p = (Probe){.cancel_after = 1};
    assert(xsl_pool_scan(&job, &lane, 3, hash, &p, cancel, hit, &p, &hashed) == XSL_POOL_CANCELLED);
    assert(hashed == 1 && p.count == 0 && lane.next_nonce == UINT64_MAX - 1);
    p = (Probe){.fail = 1};
    assert(xsl_pool_scan(&job, &lane, 1, hash, &p, cancel, hit, &p, &hashed) == XSL_POOL_HASH_ERROR);
    assert(hashed == 0 && lane.next_nonce == UINT64_MAX - 1);
    p = (Probe){0};
    assert(xsl_pool_scan(&job, &lane, 1, hash, &p, cancel, hit, &p, &hashed) == XSL_POOL_EXHAUSTED);
    assert(hashed == 1 && p.count == 1 && p.block_candidates == 1);
    puts("pool work: normative targets, clamping, lanes, VarDiff, overflow, cancellation passed");
    return 0;
}
