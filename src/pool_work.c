#include "pool_work.h"
#include "difficulty.h"

#include <string.h>

int xsl_pool_retarget(XslPoolJob *job, uint64_t difficulty)
{
    if (!job || !difficulty ||
        !xsl_pool_share_target(difficulty, job->header.target_bits, job->share_target)) return 0;
    job->difficulty = difficulty;
    return 1;
}

int xsl_pool_job(const XslHeader *header, const uint8_t seed[static XSL_HASH_SIZE],
                 const uint32_t *declared_bits, const uint8_t *advisory_target,
                 uint64_t difficulty, uint64_t first, uint64_t last, XslPoolJob *out)
{
    if (!header || !out || first > last ||
        (declared_bits && *declared_bits != header->target_bits)) return 0;
    XslPoolJob job = {.header = *header, .first_nonce = first, .last_nonce = last};
    if (!xsl_target_from_bits(header->target_bits, job.network_target) ||
        !xsl_pool_retarget(&job, difficulty)) return 0;
    if (advisory_target) {
        const uint8_t *effective = memcmp(advisory_target, job.network_target, XSL_HASH_SIZE) < 0
            ? job.network_target : advisory_target;
        if (memcmp(effective, job.share_target, XSL_HASH_SIZE)) return 0;
    }
    memcpy(job.seed, seed, sizeof job.seed);
    *out = job;
    return 1;
}

int xsl_pool_lane(const XslPoolJob *job, uint64_t index, uint64_t workers, XslPoolLane *lane)
{
    if (!job || !lane || !workers || index >= workers || job->last_nonce < job->first_nonce)
        return 0;
    *lane = (XslPoolLane){.step = workers, .exhausted = index > job->last_nonce - job->first_nonce};
    if (!lane->exhausted) lane->next_nonce = job->first_nonce + index;
    return 1;
}

XslPoolScan xsl_pool_scan(const XslPoolJob *job, XslPoolLane *lane, uint64_t budget,
                         XslPoolHash hash, void *hash_ctx, XslPoolCancel cancel, XslPoolHit hit,
                         void *events, uint64_t *hashed)
{
    if (hashed) *hashed = 0;
    if (!job || !lane || !lane->step || !hash || !hit || !hashed ||
        (!lane->exhausted && (lane->next_nonce < job->first_nonce || lane->next_nonce > job->last_nonce)))
        return XSL_POOL_INVALID;
    XslHeader header = job->header;
    while (!lane->exhausted && *hashed < budget) {
        if (cancel && cancel(events)) return XSL_POOL_CANCELLED;
        uint8_t digest[XSL_HASH_SIZE];
        header.nonce = lane->next_nonce;
        if (!hash(hash_ctx, job->seed, &header, digest)) return XSL_POOL_HASH_ERROR;
        ++*hashed;
        if (lane->step > job->last_nonce - lane->next_nonce) lane->exhausted = 1;
        else lane->next_nonce += lane->step;
        if (cancel && cancel(events)) return XSL_POOL_CANCELLED;
        if (memcmp(digest, job->share_target, sizeof digest) <= 0)
            hit(events, header.nonce, digest,
                memcmp(digest, job->network_target, sizeof digest) <= 0);
    }
    return lane->exhausted ? XSL_POOL_EXHAUSTED : XSL_POOL_MORE;
}
