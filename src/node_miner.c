#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "node_miner.h"
#include "peer_relay.h"
#include "sqi_verify_ref.h"
#include "store.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { DEVNET_BATCH = 64, TESTNET_BATCH = 65536, OBSERVER_POLL_MS = 2000 };
struct XslNodeMiner {
    XslNetwork net;
    XslTestnetMiningPeers testnet;
    XslStore *store;
    XslProof *proof;
    XslRpcPow *parallel;
    XslHash payout;
    unsigned remaining;
    int continuous;
    XslMinerReady ready;
    XslMinerTemplate prepare;
    XslMinerCommitted committed;
    XslActiveChanged active_changed;
    pthread_mutex_t lock;
    pthread_t thread;
    int stopping;
};

typedef struct {
    XslNodeMiner *miner;
    XslIndexedHeader parent;
    int64_t next_observer;
    unsigned polls;
    pthread_mutex_t gate;
    int cancelled;
} Work;

static int should_stop(XslNodeMiner *miner)
{
    pthread_mutex_lock(&miner->lock);
    int stop = miner->stopping;
    pthread_mutex_unlock(&miner->lock);
    return stop;
}

static int synced(XslStore *store, XslIndexedHeader *tip)
{
    XslIndexedHeader best;
    return xsl_store_tip(store, tip) && xsl_store_best_header(store, &best, NULL) &&
           memcmp(tip->id, best.id, XSL_HASH_SIZE) == 0;
}

static int transport_ready(const XslNodeMiner *miner)
{
    return miner->net == XSL_TESTNET ?
        xsl_relay_endpoint_ready(&miner->testnet.relay) : miner->ready();
}

static int same_parent(XslNodeMiner *miner, const XslNumericPeer *peer,
                       const XslIndexedHeader *parent)
{
    XslSyncProgress observed;
    return !should_stop(miner) &&
           xsl_peer_probe_tip(peer, miner->net, miner->store, &observed) == XSL_SYNC_AT_PEER_END &&
           xsl_peer_matches_tip(parent, &observed);
}

static int agrees(XslNodeMiner *miner, const XslIndexedHeader *parent)
{
    if (miner->net != XSL_TESTNET) return 1;
    XslIndexedHeader current;
    return transport_ready(miner) &&
           same_parent(miner, &miner->testnet.observer, parent) &&
           same_parent(miner, &miner->testnet.relay, parent) &&
           synced(miner->store, &current) &&
           memcmp(current.id, parent->id, XSL_HASH_SIZE) == 0;
}

static void pause_worker(XslNodeMiner *miner, unsigned steps)
{
    const struct timespec pause = {0, 200000000};
    while (steps-- && !should_stop(miner)) (void)nanosleep(&pause, NULL);
}

static void log_block(const char *label, const XslIndexedHeader *block)
{
    char hash[2 * XSL_HASH_SIZE + 1];
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i)
        (void)snprintf(hash + 2 * i, 3, "%02x", (unsigned)block->id[i]);
    fprintf(stderr, "%s %" PRIu64 " %s.\n", label, block->height, hash);
}

static int publish(XslNodeMiner *miner, const XslIndexedHeader *block)
{
    if (miner->net != XSL_TESTNET) {
        miner->committed(block);
        return 1;
    }
    log_block("Mined testnet block", block);
    if (!xsl_relay_tip_to(&miner->testnet.relay, block)) {
        fputs("Testnet miner stopped: committed block could not be queued for its relay.\n", stderr);
        return 0;
    }
    for (unsigned i = 0; i < 8 && !should_stop(miner); ++i) {
        XslObservedBlock observed = xsl_peer_probe_block(&miner->testnet.observer,
                                                          miner->net, miner->store, block);
        if (observed != XSL_OBSERVED_UNKNOWN && !should_stop(miner)) {
            log_block(observed == XSL_OBSERVED_TIP ? "Observer reported active testnet block" :
                      "Observer's reported testnet tip descends from block", block);
            return 1;
        }
        pause_worker(miner, 5);
    }
    fputs("Testnet miner stopped: observer did not link its reported tip to the committed block.\n", stderr);
    return 0;
}

static int64_t miner_now_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int cancel_work(void *opaque)
{
    Work *work = opaque;
    XslNodeMiner *miner = work->miner;
    if (should_stop(miner)) return 1;
    /* Check persistent chain state periodically; the commit operation checks
     * the parent and best header atomically even between polls. */
    if (work->polls++ % 8) return 0;
    XslIndexedHeader tip;
    if (!transport_ready(miner) || !synced(miner->store, &tip) ||
        memcmp(tip.id, work->parent.id, XSL_HASH_SIZE) != 0) return 1;
    if (miner->net != XSL_TESTNET) return 0;

    int64_t now = miner_now_ms();
    if (now < 0) return 1;
    if (now < work->next_observer) return 0;
    if (!same_parent(miner, &miner->testnet.observer, &work->parent)) {
        fputs("Testnet mining cancelled: observer no longer reports this parent.\n", stderr);
        return 1;
    }
    /* Pace successful probes from completion, not from the start of I/O. */
    now = miner_now_ms();
    if (now < 0 || should_stop(miner)) return 1;
    work->next_observer = now + OBSERVER_POLL_MS;
    return 0;
}

/* Only one lane may poll chain/observer state. If a probe is in flight all
 * lanes wait, and once stale no lane may resume this batch. */
static int cancel_parallel(void *opaque)
{
    Work *work = opaque;
    pthread_mutex_lock(&work->gate);
    if (!work->cancelled) work->cancelled = cancel_work(work);
    int cancelled = work->cancelled;
    pthread_mutex_unlock(&work->gate);
    return cancelled;
}

static XslMineStatus search_batch(XslNodeMiner *miner, const XslHeaderContext *context,
                                 uint8_t *bytes, size_t length, unsigned budget,
                                 XslHash id, Work *work)
{
    if (!miner->parallel)
        return xsl_mine_block_cancellable(miner->proof, context->seed, bytes, length,
                                          budget, id, cancel_work, work);
    XslHeader candidate = context->entry.header;
    if (pthread_mutex_init(&work->gate, NULL) != 0) return XSL_MINE_RESOURCE;
    uint64_t hashes;
    XslMineStatus result = xsl_rpc_pow_search_bounded(miner->parallel, context->seed, &candidate,
                                                     budget, &hashes, cancel_parallel, work);
    pthread_mutex_destroy(&work->gate);
    if (result == XSL_MINE_FOUND) {
        xsl_header_encode(&candidate, bytes);
        xsl_header_id(&candidate, id);
    }
    return result;
}

static void *mine(void *opaque)
{
    XslNodeMiner *miner = opaque;
    uint8_t *bytes = malloc(XSL_MAX_BLOCK_BYTES);
    if (!bytes) { fputs("Could not allocate the mining template.\n", stderr); return NULL; }
    uint64_t nonce = 0;
    unsigned budget = miner->net == XSL_TESTNET ? TESTNET_BATCH : DEVNET_BATCH;
    int waiting = 0;
    while ((miner->continuous || miner->remaining) && !should_stop(miner)) {
        XslIndexedHeader parent, found;
        XslHeaderContext context;
        time_t now = time(NULL);
        if (now < 0) break;
        size_t length = 0;
        if (transport_ready(miner) && xsl_store_read_begin(miner->store)) {
            if (synced(miner->store, &parent))
                length = miner->prepare(miner->net, miner->store, &parent, (uint64_t)now,
                                        miner->payout, bytes, &context);
            if (!xsl_store_read_end(miner->store)) length = 0;
        }
        if (length && !agrees(miner, &parent)) {
            if (!waiting) fputs("Testnet mining waiting for both peers to report the same validated parent.\n", stderr);
            waiting = 1;
            length = 0;
        }
        if (length) {
            waiting = 0;
            if (miner->net == XSL_TESTNET && !xsl_mining_random_nonce(&nonce)) {
                fputs("Testnet mining stopped: OS nonce entropy unavailable.\n", stderr);
                break;
            }
            context.entry.header.nonce = nonce;
            xsl_header_encode(&context.entry.header, bytes);
            nonce += budget;
            Work work = {.miner = miner, .parent = parent};
            if (miner->net == XSL_TESTNET) {
                int64_t started = miner_now_ms();
                if (started < 0) break;
                work.next_observer = started + OBSERVER_POLL_MS;
            }
            XslHash id;
            XslMineStatus outcome = search_batch(miner, &context, bytes, length, budget, id, &work);
            if (outcome == XSL_MINE_FOUND) {
                XslHeader header;
                now = time(NULL);
                if (!should_stop(miner) && transport_ready(miner) && agrees(miner, &parent) && now >= 0 &&
                    xsl_header_decode(bytes, XSL_HEADER_SIZE, &header) == XSL_WIRE_OK &&
                    xsl_verify_header(miner->proof, miner->net, &header, (uint64_t)now,
                                      xsl_store_header, miner->store, &found) == XSL_HEADER_OK &&
                    memcmp(id, found.id, XSL_HASH_SIZE) == 0 && !should_stop(miner) &&
                    xsl_store_connect_mined(miner->store, &found, bytes, length,
                                             xsl_verify_signature_reference, NULL, NULL) == XSL_STORE_OK) {
                    if (!miner->continuous) --miner->remaining;
                    if (miner->active_changed) miner->active_changed(miner->store);
                    if (!publish(miner, &found)) break;
                }
            } else if (outcome != XSL_MINE_CANCELLED && outcome != XSL_MINE_EXHAUSTED) {
                fputs("Mining stopped: template or RandomX error.\n", stderr);
                break;
            }
        }
        pause_worker(miner, miner->net == XSL_TESTNET ? 15 : 1);
    }
    free(bytes);
    /* The daemon keeps serving after this bounded mining job ends. */
    xsl_rpc_pow_destroy(miner->parallel);
    miner->parallel = NULL;
    return NULL;
}

XslNodeMiner *xsl_node_miner_start(XslNetwork net, const char *database, const XslHash payout,
                                   unsigned blocks, unsigned threads, int full_memory,
                                   const XslTestnetMiningPeers *testnet,
                                   XslMinerReady ready, XslMinerTemplate prepare,
                                   XslMinerCommitted committed, XslActiveChanged active_changed)
{
    if (threads > XSL_RPC_POW_MAX_THREADS || !ready || !prepare || !committed ||
        ((net == XSL_TESTNET) != (testnet != NULL)) ||
        (net != XSL_TESTNET && net != XSL_DEVNET) ||
        (testnet && (!testnet->relay.host[0] || !testnet->observer.host[0] ||
                     xsl_peer_same(&testnet->relay, &testnet->observer)))) return NULL;
    XslNodeMiner *miner = calloc(1, sizeof *miner);
    if (!miner) return NULL;
    if (pthread_mutex_init(&miner->lock, NULL) != 0) { free(miner); return NULL; }
    miner->net = net;
    if (testnet) miner->testnet = *testnet;
    memcpy(miner->payout, payout, XSL_HASH_SIZE);
    miner->remaining = blocks;
    miner->continuous = blocks == 0;
    miner->ready = ready;
    miner->prepare = prepare;
    miner->committed = committed;
    miner->active_changed = active_changed;
    miner->proof = xsl_proof_create();
    int configured_pow = threads || full_memory;
    if (configured_pow) miner->parallel = xsl_rpc_pow_create(threads ? threads : 1, full_memory);
    if (miner->proof && (!configured_pow || miner->parallel) &&
        xsl_store_open(database, net, &miner->store) == XSL_STORE_OK &&
        pthread_create(&miner->thread, NULL, mine, miner) == 0)
        return miner;
    xsl_store_close(miner->store);
    xsl_proof_destroy(miner->proof);
    xsl_rpc_pow_destroy(miner->parallel);
    pthread_mutex_destroy(&miner->lock);
    free(miner);
    return NULL;
}

void xsl_node_miner_stop(XslNodeMiner *miner)
{
    if (!miner) return;
    pthread_mutex_lock(&miner->lock);
    miner->stopping = 1;
    pthread_mutex_unlock(&miner->lock);
    pthread_join(miner->thread, NULL);
    xsl_store_close(miner->store);
    xsl_proof_destroy(miner->proof);
    xsl_rpc_pow_destroy(miner->parallel);
    pthread_mutex_destroy(&miner->lock);
    free(miner);
}
