#include "pool_work.h"
#include "proof.h"
#include "difficulty.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint64_t nonce; XslHash digest; int block; } Hit;
typedef struct { Hit values[64]; size_t count; } Hits;

static void hex(const XslHash digest)
{
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) printf("%02x", (unsigned)digest[i]);
}

static int randomx_hash(void *ctx, const XslHash seed, const XslHeader *h, XslHash out)
{
    return xsl_proof_hash(ctx, seed, h, out);
}

static void record(void *ctx, uint64_t nonce, const XslHash digest, int block)
{
    Hits *hits = ctx;
    if (hits->count >= sizeof hits->values / sizeof hits->values[0]) abort();
    Hit *h = &hits->values[hits->count++];
    h->nonce = nonce;
    memcpy(h->digest, digest, sizeof h->digest);
    h->block = block;
}

static int by_nonce(const void *a, const void *b)
{
    uint64_t x = ((const Hit *)a)->nonce, y = ((const Hit *)b)->nonce;
    return (x > y) - (x < y);
}

int main(void)
{
    XslProof *proof = xsl_proof_create();
    if (!proof) return 1;
    char op;
    uint32_t bits;
    uint64_t difficulty;
    while (scanf(" %c %" SCNx32 " %" SCNu64, &op, &bits, &difficulty) == 3) {
        XslHash target;
        if (op == 't') {
            if (xsl_pool_share_target(difficulty, bits, target)) {
                hex(target);
                putchar('\n');
            } else puts("invalid");
        } else if (op == 'w') {
            uint64_t first, last, lanes;
            if (scanf(" %" SCNu64 " %" SCNu64 " %" SCNu64, &first, &last, &lanes) != 3 ||
                first > last || last - first >= 64 || !lanes || lanes > 8) return 2;
            XslHeader h = {.version = 1, .timestamp = 1796256000, .target_bits = bits, .nonce = 77};
            XslHash seed;
            memset(seed, 0x5a, sizeof seed);
            memset(h.prev_hash, 0x11, sizeof h.prev_hash);
            memset(h.merkle_root, 0x22, sizeof h.merkle_root);
            XslPoolJob job;
            if (!xsl_pool_job(&h, seed, &bits, NULL, difficulty, first, last, &job)) return 2;
            Hits hits = {0};
            uint64_t hashed = 0;
            for (uint64_t i = 0; i < lanes; ++i) {
                XslPoolLane lane;
                uint64_t count;
                if (!xsl_pool_lane(&job, i, lanes, &lane)) return 2;
                XslPoolScan result;
                do {
                    result = xsl_pool_scan(&job, &lane, 3, randomx_hash, proof, NULL, record, &hits, &count);
                    hashed += count;
                } while (result == XSL_POOL_MORE);
                if (result != XSL_POOL_EXHAUSTED) return 1;
            }
            qsort(hits.values, hits.count, sizeof *hits.values, by_nonce);
            printf("%" PRIu64, hashed);
            for (size_t i = 0; i < hits.count; ++i) {
                printf(" %" PRIu64 ":", hits.values[i].nonce);
                hex(hits.values[i].digest);
                printf(":%d", hits.values[i].block);
            }
            putchar('\n');
        } else return 2;
    }
    xsl_proof_destroy(proof);
    return ferror(stdin) ? 1 : 0;
}
