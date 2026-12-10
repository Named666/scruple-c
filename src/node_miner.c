#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "node_miner.h"
#include "sqi_verify_ref.h"
#include "store.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { NONCE_BATCH = 64 };
struct XslNodeMiner {
    XslStore *store;
    XslProof *proof;
    XslHash payout;
    unsigned remaining;
    XslMinerReady ready;
    XslMinerTemplate prepare;
    XslMinerCommitted committed;
    pthread_mutex_t lock;
    pthread_t thread;
    int stopping;
};

typedef struct {
    XslNodeMiner *miner;
    XslHash parent;
    unsigned polls;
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

static int cancel_work(void *opaque)
{
    Work *work = opaque;
    if (should_stop(work->miner)) return 1;
    /* Check persistent chain state periodically; the commit operation checks
     * the parent and best header atomically even between polls. */
    if (work->polls++ % 8) return 0;
    XslIndexedHeader tip;
    return !work->miner->ready() || !synced(work->miner->store, &tip) ||
           memcmp(tip.id, work->parent, XSL_HASH_SIZE) != 0;
}

static void *mine(void *opaque)
{
    XslNodeMiner *miner = opaque;
    uint8_t *bytes = malloc(XSL_MAX_BLOCK_BYTES);
    if (!bytes) { fputs("Could not allocate the mining template.\n", stderr); return NULL; }
    uint64_t nonce = 0;
    while (miner->remaining && !should_stop(miner)) {
        XslIndexedHeader parent, found;
        XslHeaderContext context;
        time_t now = time(NULL);
        if (now < 0) break;
        size_t length = 0;
        if (miner->ready() && xsl_store_read_begin(miner->store)) {
            if (synced(miner->store, &parent))
                length = miner->prepare(miner->store, &parent, (uint64_t)now,
                                        miner->payout, bytes, &context);
            if (!xsl_store_read_end(miner->store)) length = 0;
        }
        if (length) {
            context.entry.header.nonce = nonce;
            xsl_header_encode(&context.entry.header, bytes);
            nonce += NONCE_BATCH;
            Work work = {.miner = miner};
            memcpy(work.parent, parent.id, XSL_HASH_SIZE);
            XslHash id;
            XslMineStatus outcome = xsl_mine_block_cancellable(
                miner->proof, context.seed, bytes, length, NONCE_BATCH, id, cancel_work, &work);
            if (outcome == XSL_MINE_FOUND) {
                XslHeader header;
                now = time(NULL);
                if (!should_stop(miner) && miner->ready() && now >= 0 &&
                    xsl_header_decode(bytes, XSL_HEADER_SIZE, &header) == XSL_WIRE_OK &&
                    xsl_verify_header(miner->proof, XSL_DEVNET, &header, (uint64_t)now,
                                      xsl_store_header, miner->store, &found) == XSL_HEADER_OK &&
                    memcmp(id, found.id, XSL_HASH_SIZE) == 0 &&
                    xsl_store_connect_mined(miner->store, &found, bytes, length,
                                             xsl_verify_signature_reference, NULL, NULL) == XSL_STORE_OK) {
                    --miner->remaining;
                    miner->committed(&found);
                }
            } else if (outcome != XSL_MINE_CANCELLED && outcome != XSL_MINE_EXHAUSTED) {
                fputs("Devnet mining stopped: template or RandomX error.\n", stderr);
                break;
            }
        }
        const struct timespec pause = {0, 200000000};
        (void)nanosleep(&pause, NULL);
    }
    free(bytes);
    return NULL;
}

XslNodeMiner *xsl_node_miner_start(const char *database, const XslHash payout,
                                   unsigned blocks, XslMinerReady ready, XslMinerTemplate prepare,
                                   XslMinerCommitted committed)
{
    if (!blocks || !ready || !prepare || !committed) return NULL;
    XslNodeMiner *miner = calloc(1, sizeof *miner);
    if (!miner) return NULL;
    if (pthread_mutex_init(&miner->lock, NULL) != 0) { free(miner); return NULL; }
    memcpy(miner->payout, payout, XSL_HASH_SIZE);
    miner->remaining = blocks;
    miner->ready = ready;
    miner->prepare = prepare;
    miner->committed = committed;
    miner->proof = xsl_proof_create();
    if (miner->proof && xsl_store_open(database, XSL_DEVNET, &miner->store) == XSL_STORE_OK &&
        pthread_create(&miner->thread, NULL, mine, miner) == 0)
        return miner;
    xsl_store_close(miner->store);
    xsl_proof_destroy(miner->proof);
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
    pthread_mutex_destroy(&miner->lock);
    free(miner);
}
