#include "rpc_pow.h"

#include <pthread.h>
#include <randomx.h>
#include <stdlib.h>
#include <string.h>

struct XslRpcPow {
    randomx_flags flags;
    unsigned threads;
    int full_memory, initialized;
    randomx_cache *cache;
    randomx_dataset *dataset;
    XslHash seed;
};

typedef struct {
    XslRpcPow *pow;
    XslMiningCancel cancel;
    void *context;
    XslHeader start;
    XslHash target;
    pthread_mutex_t lock;
    uint64_t nonce, attempts;
    int solved, failed;
} Search;

typedef struct { Search *search; unsigned index; uint64_t hashes; int initialized; } Worker;

XslRpcPow *xsl_rpc_pow_create(unsigned threads, int full_memory)
{
    if (!threads || threads > XSL_RPC_POW_MAX_THREADS) return NULL;
    XslRpcPow *pow = calloc(1, sizeof *pow);
    if (pow) {
        pow->flags = randomx_get_flags();
        pow->threads = threads;
        pow->full_memory = full_memory;
    }
    return pow;
}

static void clear_epoch(XslRpcPow *pow)
{
    if (pow->dataset) randomx_release_dataset(pow->dataset);
    if (pow->cache) randomx_release_cache(pow->cache);
    pow->dataset = NULL;
    pow->cache = NULL;
    pow->initialized = 0;
}

void xsl_rpc_pow_destroy(XslRpcPow *pow)
{
    if (!pow) return;
    clear_epoch(pow);
    free(pow);
}

static int cancelled(const Search *s)
{
    return s->cancel && s->cancel(s->context);
}

static void *init_dataset(void *opaque)
{
    Worker *w = opaque;
    Search *s = w->search;
    XslRpcPow *pow = s->pow;
    unsigned long total = randomx_dataset_item_count();
    unsigned long at = total * (uint64_t)w->index / pow->threads;
    unsigned long end = total * ((uint64_t)w->index + 1) / pow->threads;
    for (; at < end;) {
        pthread_mutex_lock(&s->lock);
        int failed = s->failed;
        pthread_mutex_unlock(&s->lock);
        if (failed || cancelled(s)) return NULL;
        unsigned long step = end - at > 65536 ? 65536 : end - at;
        randomx_init_dataset(pow->dataset, pow->cache, at, step);
        at += step;
    }
    w->initialized = 1;
    return NULL;
}

static void *mine_nonce(void *opaque)
{
    Worker *w = opaque;
    Search *s = w->search;
    XslRpcPow *pow = s->pow;
    uint64_t offset = w->index;
    if (s->attempts && offset >= s->attempts) return NULL;
    randomx_flags flags = pow->flags;
    if (pow->full_memory) flags = (randomx_flags)(flags | RANDOMX_FLAG_FULL_MEM);
    randomx_vm *vm = randomx_create_vm(flags, pow->cache, pow->dataset);
    if (!vm) {
        pthread_mutex_lock(&s->lock);
        s->failed = 1;
        pthread_mutex_unlock(&s->lock);
        return NULL;
    }
    XslHeader h = s->start;
    h.nonce += w->index;
    do {
        pthread_mutex_lock(&s->lock);
        int done = s->solved || s->failed;
        pthread_mutex_unlock(&s->lock);
        if (done || cancelled(s)) break;
        uint8_t raw[XSL_HEADER_SIZE];
        XslHash digest;
        xsl_header_encode(&h, raw);
        randomx_calculate_hash(vm, raw, sizeof raw, digest);
        ++w->hashes;
        if (memcmp(digest, s->target, XSL_HASH_SIZE) <= 0) {
            pthread_mutex_lock(&s->lock);
            if (!s->solved) { s->nonce = h.nonce; s->solved = 1; }
            pthread_mutex_unlock(&s->lock);
            break;
        }
        if (s->attempts && s->attempts - offset <= pow->threads) break;
        offset += pow->threads;
        h.nonce += pow->threads;
    } while (1);
    randomx_destroy_vm(vm);
    return NULL;
}

/* The caller runs one lane itself. Every spawned worker is joined before
 * its stack, shared cache, dataset or synchronization objects are freed. */
static int run_workers(Search *s, Worker *workers, void *(*work)(void *))
{
    pthread_t threads[XSL_RPC_POW_MAX_THREADS - 1];
    unsigned n = 0;
    for (unsigned i = 0; i < s->pow->threads; ++i)
        workers[i] = (Worker){.search = s, .index = i};
    for (; n + 1 < s->pow->threads; ++n) {
        if (pthread_create(&threads[n], NULL, work, &workers[n + 1]) != 0) {
            pthread_mutex_lock(&s->lock);
            s->failed = 1;
            pthread_mutex_unlock(&s->lock);
            break;
        }
    }
    int started = n + 1 == s->pow->threads;
    if (started) work(&workers[0]);
    for (unsigned i = 0; i < n; ++i) pthread_join(threads[i], NULL);
    return started;
}

static XslMineStatus prepare_epoch(Search *s, const XslHash seed)
{
    XslRpcPow *pow = s->pow;
    if (cancelled(s)) return XSL_MINE_CANCELLED;
    if (pow->initialized && !memcmp(pow->seed, seed, XSL_HASH_SIZE)) return XSL_MINE_FOUND;
    clear_epoch(pow);
    pow->cache = randomx_alloc_cache(pow->flags);
    if (!pow->cache) return XSL_MINE_RESOURCE;
    randomx_init_cache(pow->cache, seed, XSL_HASH_SIZE);
    if (cancelled(s)) return XSL_MINE_CANCELLED;
    if (pow->full_memory) {
        pow->dataset = randomx_alloc_dataset(pow->flags);
        if (!pow->dataset) return XSL_MINE_RESOURCE;
        Worker workers[XSL_RPC_POW_MAX_THREADS];
        if (!run_workers(s, workers, init_dataset)) return XSL_MINE_RESOURCE;
        for (unsigned i = 0; i < pow->threads; ++i)
            if (!workers[i].initialized) return XSL_MINE_CANCELLED;
        randomx_release_cache(pow->cache);
        pow->cache = NULL;
    }
    memcpy(pow->seed, seed, XSL_HASH_SIZE);
    pow->initialized = 1;
    return XSL_MINE_FOUND;
}

XslMineStatus xsl_rpc_pow_search_bounded(XslRpcPow *pow, const XslHash seed, XslHeader *header,
                                         uint64_t attempts, uint64_t *hashes,
                                         XslMiningCancel cancel, void *context)
{
    Search s = {.pow = pow, .cancel = cancel, .context = context, .start = *header, .attempts = attempts};
    *hashes = 0;
    if (!xsl_target_from_bits(header->target_bits, s.target)) return XSL_MINE_BAD_TEMPLATE;
    if (pthread_mutex_init(&s.lock, NULL) != 0) return XSL_MINE_RESOURCE;
    XslMineStatus result = prepare_epoch(&s, seed);
    if (result == XSL_MINE_FOUND) {
        Worker workers[XSL_RPC_POW_MAX_THREADS];
        int ok = run_workers(&s, workers, mine_nonce);
        for (unsigned i = 0; i < pow->threads; ++i) *hashes += workers[i].hashes;
        if (cancelled(&s)) result = XSL_MINE_CANCELLED;
        else if (!ok || s.failed) result = XSL_MINE_RESOURCE;
        else if (!s.solved) result = attempts ? XSL_MINE_EXHAUSTED : XSL_MINE_RESOURCE;
        else header->nonce = s.nonce;
    } else if (!pow->initialized) {
        /* Cancelled dataset initialization can leave a large partial epoch. */
        clear_epoch(pow);
    }
    pthread_mutex_destroy(&s.lock);
    return result;
}

XslMineStatus xsl_rpc_pow_search(XslRpcPow *pow, const XslHash seed, XslHeader *header,
                                uint64_t *hashes, XslMiningCancel cancel, void *context)
{
    return xsl_rpc_pow_search_bounded(pow, seed, header, 0, hashes, cancel, context);
}
