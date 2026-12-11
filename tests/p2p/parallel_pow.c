/* Deterministic nonce coverage with the RandomX API stubbed at link time. */
#include "rpc_pow.h"

#include <assert.h>
#include <pthread.h>
#include <randomx.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct randomx_cache { int unused; };
struct randomx_dataset { int unused; };
struct randomx_vm { int unused; };

static unsigned seen[20], caches, datasets, releases;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t first, winner;
static int winning, cancel_after_dataset;

randomx_flags randomx_get_flags(void) { return RANDOMX_FLAG_DEFAULT; }
randomx_cache *randomx_alloc_cache(randomx_flags flags)
{
    assert(flags == RANDOMX_FLAG_DEFAULT);
    ++caches;
    return calloc(1, sizeof(randomx_cache));
}
void randomx_init_cache(randomx_cache *c, const void *key, size_t len)
{
    assert(c && key && len == XSL_HASH_SIZE);
}
void randomx_release_cache(randomx_cache *c) { free(c); }
randomx_dataset *randomx_alloc_dataset(randomx_flags flags)
{
    assert(flags == RANDOMX_FLAG_DEFAULT);
    ++datasets;
    return calloc(1, sizeof(randomx_dataset));
}
unsigned long randomx_dataset_item_count(void) { return 16; }
void randomx_init_dataset(randomx_dataset *d, randomx_cache *c, unsigned long at, unsigned long n)
{
    assert(d && c && n && at + n <= randomx_dataset_item_count());
}
void randomx_release_dataset(randomx_dataset *d) { ++releases; free(d); }
randomx_vm *randomx_create_vm(randomx_flags flag, randomx_cache *c, randomx_dataset *d)
{
    assert((flag == RANDOMX_FLAG_FULL_MEM && d && !c) ||
           (flag == RANDOMX_FLAG_DEFAULT && c && !d));
    return calloc(1, sizeof(randomx_vm));
}
void randomx_destroy_vm(randomx_vm *vm) { free(vm); }
void randomx_calculate_hash(randomx_vm *vm, const void *input, size_t len, void *out)
{
    XslHeader h;
    assert(vm && xsl_header_decode(input, len, &h) == XSL_WIRE_OK);
    uint64_t offset = h.nonce - first;
    assert(offset < sizeof seen / sizeof seen[0]);
    pthread_mutex_lock(&lock);
    assert(!seen[offset]++);
    pthread_mutex_unlock(&lock);
    memset(out, winning && h.nonce == winner ? 0 : 255, XSL_HASH_SIZE);
}

static int cancel(void *ctx)
{
    (void)ctx;
    return cancel_after_dataset && datasets > releases;
}

int main(void)
{
    XslRpcPow *pow = xsl_rpc_pow_create(4, 0);
    assert(pow);
    XslHash seed = {1};
    XslHeader h = {.version = 1, .target_bits = 0x1f0fffff};
    uint64_t hashes;
    first = h.nonce = UINT64_MAX - 2;
    assert(xsl_rpc_pow_search_bounded(pow, seed, &h, 7, &hashes, NULL, NULL) == XSL_MINE_EXHAUSTED);
    assert(h.nonce == first && hashes == 7 && caches == 1);
    for (unsigned i = 0; i < 7; ++i) assert(seen[i] == 1);
    memset(seen, 0, sizeof seen);
    assert(xsl_rpc_pow_search_bounded(pow, seed, &h, 2, &hashes, NULL, NULL) == XSL_MINE_EXHAUSTED);
    assert(h.nonce == first && hashes == 2 && caches == 1);
    assert(seen[0] && seen[1] && !seen[2]);

    memset(seen, 0, sizeof seen);
    winning = 1;
    winner = first + 5;
    assert(xsl_rpc_pow_search_bounded(pow, seed, &h, 7, &hashes, NULL, NULL) == XSL_MINE_FOUND);
    assert(h.nonce == winner && hashes && hashes <= 7 && caches == 1);
    xsl_rpc_pow_destroy(pow);

    pow = xsl_rpc_pow_create(3, 1);
    assert(pow);
    h.nonce = first;
    cancel_after_dataset = 1;
    assert(xsl_rpc_pow_search_bounded(pow, seed, &h, 7, &hashes, cancel, NULL) == XSL_MINE_CANCELLED);
    assert(datasets == 1 && releases == 1 && !hashes && h.nonce == first);
    cancel_after_dataset = 0;
    memset(seen, 0, sizeof seen);
    assert(xsl_rpc_pow_search_bounded(pow, seed, &h, 7, &hashes, cancel, NULL) == XSL_MINE_FOUND);
    assert(datasets == 2 && releases == 1 && h.nonce == winner);
    xsl_rpc_pow_destroy(pow);
    assert(releases == 2);
    puts("Parallel work covers exact bounded ranges, wraps at uint64, and releases cancelled datasets.");
    return 0;
}
