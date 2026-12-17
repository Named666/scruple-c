#include "pool_workers.h"
#include <pthread.h>
#include <randomx.h>
#include <stdlib.h>
#include <string.h>

enum { SHARES = 256, BLOCKS = 16, CHUNK = 8 };
typedef struct {
    XslPoolHitRecord *items;
    size_t front, count, limit;
} Queue;

struct XslPoolWorkers {
    pthread_mutex_t lock;
    pthread_cond_t change;
    pthread_t supervisor;
    XslPoolHitRecord blocks[BLOCKS], shares[SHARES];
    Queue priority, ordinary;
    XslPoolJob job;
    unsigned lanes;
    uint64_t ticket, generation, total;
    int stop, failed, full_memory;
};

typedef struct {
    XslPoolWorkers *w;
    uint64_t generation, ticket;
    unsigned lane;
    XslPoolJob job;
    randomx_cache *cache;
    randomx_dataset *dataset;
    int prepared;
    randomx_flags flags;
} Task;

static int valid(const Task *t)
{
    return !t->w->stop && !t->w->failed && t->w->generation == t->generation;
}

static void fail(XslPoolWorkers *w)
{
    pthread_mutex_lock(&w->lock);
    w->failed = 1;
    pthread_cond_signal(&w->change);
    pthread_mutex_unlock(&w->lock);
}

static int cancelled(void *opaque)
{
    Task *t = opaque;
    pthread_mutex_lock(&t->w->lock);
    int result = !valid(t);
    pthread_mutex_unlock(&t->w->lock);
    return result;
}

static int hash(void *vm, const uint8_t seed[static XSL_HASH_SIZE], const XslHeader *h,
                uint8_t digest[static XSL_HASH_SIZE])
{
    (void)seed; /* Each VM is tied to the task's epoch. */
    unsigned char raw[XSL_HEADER_SIZE];
    xsl_header_encode(h, raw);
    randomx_calculate_hash(vm, raw, sizeof raw, digest);
    return 1;
}

static void hit(void *opaque, uint64_t nonce, const uint8_t digest[static XSL_HASH_SIZE], int block)
{
    Task *t = opaque;
    XslPoolWorkers *w = t->w;
    pthread_mutex_lock(&w->lock);
    if (valid(t)) {
        Queue *q = block ? &w->priority : &w->ordinary;
        if (block && q->count == q->limit) {
            q->front = (q->front + 1) % q->limit;
            --q->count;
        }
        if (q->count < q->limit) {
            XslPoolHitRecord *out = &q->items[(q->front + q->count++) % q->limit];
            *out = (XslPoolHitRecord){.ticket = t->ticket, .nonce = nonce, .block = block};
            memcpy(out->digest, digest, sizeof out->digest);
        }
    }
    pthread_mutex_unlock(&w->lock);
}

static void *scan(void *opaque)
{
    Task *t = opaque;
    XslPoolWorkers *w = t->w;
    XslPoolLane lane;
    if (!xsl_pool_lane(&t->job, t->lane, w->lanes, &lane) || lane.exhausted || cancelled(t)) return NULL;
    randomx_vm *vm = randomx_create_vm(t->flags, t->cache, t->dataset);
    if (!vm) { fail(w); return NULL; }
    for (;;) {
        pthread_mutex_lock(&w->lock);
        int active = valid(t);
        uint64_t difficulty = w->job.difficulty;
        pthread_mutex_unlock(&w->lock);
        if (!active) break;
        if (difficulty != t->job.difficulty && !xsl_pool_retarget(&t->job, difficulty)) {
            fail(w);
            break;
        }
        uint64_t hashes;
        XslPoolScan result = xsl_pool_scan(&t->job, &lane, CHUNK, hash, vm, cancelled, hit, t, &hashes);
        pthread_mutex_lock(&w->lock);
        w->total += hashes;
        pthread_mutex_unlock(&w->lock);
        if (result != XSL_POOL_MORE) break;
    }
    randomx_destroy_vm(vm);
    return NULL;
}

static void *init_lane(void *opaque)
{
    Task *t = opaque;
    unsigned long total = randomx_dataset_item_count();
    unsigned long at = total * (uint64_t)t->lane / t->w->lanes;
    unsigned long end = total * ((uint64_t)t->lane + 1) / t->w->lanes;
    while (at < end) {
        /* A new job for the same epoch can reuse this preparation. */
        pthread_mutex_lock(&t->w->lock);
        int abort = t->w->stop || t->w->failed || !t->w->ticket ||
                    memcmp(t->w->job.seed, t->job.seed, sizeof t->job.seed);
        pthread_mutex_unlock(&t->w->lock);
        if (abort) return NULL;
        unsigned long n = end - at > 65536 ? 65536 : end - at;
        randomx_init_dataset(t->dataset, t->cache, at, n);
        at += n;
    }
    t->prepared = 1;
    return NULL;
}

static int init_dataset(Task base)
{
    Task tasks[XSL_POOL_WORKER_MAX];
    pthread_t threads[XSL_POOL_WORKER_MAX - 1];
    unsigned n = 0, lanes = base.w->lanes;
    tasks[0] = base;
    for (; n + 1 < lanes; ++n) {
        tasks[n + 1] = base;
        tasks[n + 1].lane = n + 1;
        if (pthread_create(&threads[n], NULL, init_lane, &tasks[n + 1])) {
            fail(base.w);
            break;
        }
    }
    init_lane(&tasks[0]);
    for (unsigned i = 0; i < n; ++i) pthread_join(threads[i], NULL);
    if (n + 1 != lanes) return 0;
    for (unsigned i = 0; i < lanes; ++i) if (!tasks[i].prepared) return 0;
    return 1;
}

static void *supervise(void *opaque)
{
    XslPoolWorkers *w = opaque;
    randomx_cache *cache = NULL;
    randomx_dataset *dataset = NULL;
    int prepared = 0;
    randomx_flags flags = randomx_get_flags();
    XslHash seed;
    uint64_t last = 0;
    for (;;) {
        pthread_mutex_lock(&w->lock);
        while (!w->stop && !w->failed && (last == w->generation || !w->ticket))
            pthread_cond_wait(&w->change, &w->lock);
        int stop = w->stop || w->failed;
        Task base = {.w = w, .generation = w->generation, .ticket = w->ticket,
                     .job = w->job, .flags = flags};
        last = w->generation;
        pthread_mutex_unlock(&w->lock);
        if (stop) break;
        if (!prepared || memcmp(base.job.seed, seed, sizeof seed)) {
            prepared = 0;
            if (!cache) cache = randomx_alloc_cache(flags);
            if (!cache) { fail(w); break; }
            randomx_init_cache(cache, base.job.seed, sizeof seed);
            if (w->full_memory) {
                if (!dataset) dataset = randomx_alloc_dataset(flags);
                if (!dataset) { fail(w); break; }
                base.cache = cache;
                base.dataset = dataset;
                if (!init_dataset(base)) continue;
                randomx_release_cache(cache);
                cache = NULL;
            }
            memcpy(seed, base.job.seed, sizeof seed);
            prepared = 1;
        }
        if (cancelled(&base)) continue;
        base.cache = cache;
        base.dataset = dataset;
        if (w->full_memory) base.flags = (randomx_flags)(flags | RANDOMX_FLAG_FULL_MEM);
        Task tasks[XSL_POOL_WORKER_MAX];
        pthread_t threads[XSL_POOL_WORKER_MAX - 1];
        unsigned n = 0;
        for (unsigned i = 1; i < w->lanes && i <= base.job.last_nonce - base.job.first_nonce; ++i) {
            tasks[i] = base;
            tasks[i].lane = i;
            if (pthread_create(&threads[n], NULL, scan, &tasks[i])) { fail(w); break; }
            ++n;
        }
        scan(&base);
        for (unsigned i = 0; i < n; ++i) pthread_join(threads[i], NULL);
    }
    if (dataset) randomx_release_dataset(dataset);
    if (cache) randomx_release_cache(cache);
    return NULL;
}

XslPoolWorkers *xsl_pool_workers_start(unsigned lanes, int full_memory)
{
    if (!lanes || lanes > XSL_POOL_WORKER_MAX) return NULL;
    XslPoolWorkers *w = calloc(1, sizeof *w);
    if (!w) return NULL;
    w->lanes = lanes;
    w->full_memory = full_memory;
    w->priority = (Queue){.items = w->blocks, .limit = BLOCKS};
    w->ordinary = (Queue){.items = w->shares, .limit = SHARES};
    if (pthread_mutex_init(&w->lock, NULL)) { free(w); return NULL; }
    if (pthread_cond_init(&w->change, NULL)) {
        pthread_mutex_destroy(&w->lock);
        free(w);
        return NULL;
    }
    if (pthread_create(&w->supervisor, NULL, supervise, w)) {
        pthread_cond_destroy(&w->change);
        pthread_mutex_destroy(&w->lock);
        free(w);
        return NULL;
    }
    return w;
}

uint64_t xsl_pool_workers_stop(XslPoolWorkers *w)
{
    if (!w) return 0;
    pthread_mutex_lock(&w->lock);
    w->stop = 1;
    pthread_cond_signal(&w->change);
    pthread_mutex_unlock(&w->lock);
    pthread_join(w->supervisor, NULL);
    uint64_t total = w->total;
    pthread_cond_destroy(&w->change);
    pthread_mutex_destroy(&w->lock);
    free(w);
    return total;
}

void xsl_pool_workers_job(XslPoolWorkers *w, uint64_t ticket, const XslPoolJob *job, int restart)
{
    pthread_mutex_lock(&w->lock);
    if (restart || ticket != w->ticket) {
        ++w->generation;
        w->ticket = ticket;
        pthread_cond_signal(&w->change);
    }
    w->job = *job;
    pthread_mutex_unlock(&w->lock);
}

void xsl_pool_workers_reset(XslPoolWorkers *w)
{
    pthread_mutex_lock(&w->lock);
    ++w->generation;
    w->ticket = 0;
    w->priority.count = w->ordinary.count = 0;
    pthread_cond_signal(&w->change);
    pthread_mutex_unlock(&w->lock);
}

int xsl_pool_workers_take(XslPoolWorkers *w, int block, XslPoolHitRecord *out)
{
    pthread_mutex_lock(&w->lock);
    Queue *q = block ? &w->priority : &w->ordinary;
    int found = q->count != 0;
    if (found) {
        *out = q->items[q->front];
        q->front = (q->front + 1) % q->limit;
        --q->count;
    }
    pthread_mutex_unlock(&w->lock);
    return found;
}

uint64_t xsl_pool_workers_hashes(XslPoolWorkers *w)
{
    pthread_mutex_lock(&w->lock);
    uint64_t hashes = w->total;
    pthread_mutex_unlock(&w->lock);
    return hashes;
}

int xsl_pool_workers_failed(XslPoolWorkers *w)
{
    pthread_mutex_lock(&w->lock);
    int failed = w->failed;
    pthread_mutex_unlock(&w->lock);
    return failed;
}
