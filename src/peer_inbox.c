#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_inbox.h"
#include "peer_sync.h"
#include "sqi_verify_ref.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { CAPACITY = 8, PENDING_CAPACITY = 256, PENDING_BYTES = 64 * 1024 * 1024 };

typedef struct {
    uint8_t *bytes;
    size_t len;
    uint64_t origin;
    int headers;
} Candidate;

typedef struct {
    Candidate candidate;
    XslIndexedHeader header;
} Pending;

struct XslPeerInbox {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    pthread_t worker;
    Candidate queue[CAPACITY];
    size_t first, count;
    /* These fields are private to the validation worker until it joins. */
    Pending pending[PENDING_CAPACITY];
    size_t pending_count, pending_bytes;
    int stop;
    XslNetwork network;
    XslStore *store;
    XslProof *proof;
    XslBlockEvents events;
    XslInboxProgress on_progress;
};

XslStoreStatus xsl_node_commit_block(XslNetwork net, XslStore *store, const XslIndexedHeader *checked,
                                     const uint8_t *bytes, size_t len, uint64_t origin, int local,
                                     const XslBlockEvents *events, XslBlockStatus *body,
                                     int *became_tip, XslPrunedReorg *pruned)
{
    *became_tip = 0;
    XslDisconnectedBranch detached;
    XslStoreStatus status = xsl_store_submit_tracked(store, checked, bytes, len,
                                                    xsl_verify_signature_reference,
                                                    NULL, body, became_tip, &detached, pruned);
    if (status != XSL_STORE_OK || !*became_tip) return status;
    if (events->active_changed) events->active_changed(store);
    XslIndexedHeader head;
    if (events->on_tip && (local || (xsl_store_best_header(store, &head, NULL) &&
                                     checked->height >= head.height)))
        events->on_tip(origin, checked);
    if (events->on_reorg && detached.previous_tip.height)
        events->on_reorg(net, store, &detached);
    return status;
}

static void submit(XslPeerInbox *inbox, Candidate candidate, const XslIndexedHeader *checked)
{
    int became_tip;
    XslStoreStatus status = xsl_node_commit_block(inbox->network, inbox->store, checked,
        candidate.bytes, candidate.len, candidate.origin, 0, &inbox->events, NULL, &became_tip, NULL);
    if (status == XSL_STORE_OK && inbox->on_progress)
        inbox->on_progress(candidate.origin, NULL, 0, 0);
    if (status == XSL_STORE_OK && became_tip)
        fprintf(stderr, "Accepted announced block at height %" PRIu64 ".\n", checked->height);
    else if (status == XSL_STORE_IO)
        fputs("Could not persist announced block.\n", stderr);
}

/* Ordered by height; equal-height arrivals keep their existing priority. */
static void remove_pending(XslPeerInbox *inbox, size_t i)
{
    free(inbox->pending[i].candidate.bytes);
    inbox->pending_bytes -= inbox->pending[i].candidate.len;
    --inbox->pending_count;
    memmove(inbox->pending + i, inbox->pending + i + 1,
            (inbox->pending_count - i) * sizeof inbox->pending[0]);
}

static int defer(XslPeerInbox *inbox, Candidate candidate, const XslIndexedHeader *header)
{
    size_t i = 0;
    for (size_t j = 0; j < inbox->pending_count; ++j) {
        if (!memcmp(inbox->pending[j].header.id, header->id, XSL_HASH_SIZE)) return 0;
        if (inbox->pending[j].header.height <= header->height) i = j + 1;
    }
    if (xsl_check_block_body_commitment(candidate.bytes, candidate.len, header->id) != XSL_BLOCK_OK)
        return 0;
    /* Only evict strictly higher candidates, and do so only if the new one fits. */
    if (i == PENDING_CAPACITY) return 0;
    size_t keep = inbox->pending_count, bytes = inbox->pending_bytes;
    while (keep == PENDING_CAPACITY || candidate.len > PENDING_BYTES - bytes) {
        if (keep == i) return 0;
        bytes -= inbox->pending[--keep].candidate.len;
    }
    while (inbox->pending_count > keep) remove_pending(inbox, inbox->pending_count - 1);
    memmove(inbox->pending + i + 1, inbox->pending + i, (keep - i) * sizeof inbox->pending[0]);
    inbox->pending[i] = (Pending){candidate, *header};
    ++inbox->pending_count;
    inbox->pending_bytes += candidate.len;
    fprintf(stderr, "Queued committed body at height %" PRIu64 " pending its parent.\n", header->height);
    return 1;
}

/* Return 1 only when pending storage takes ownership of candidate.bytes. */
static int validate(XslPeerInbox *inbox, Candidate candidate)
{
    XslHeader raw;
    if (xsl_header_decode(candidate.bytes, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK) return 0;
    XslHash id;
    xsl_header_id(&raw, id);
    if (xsl_store_block_validated(inbox->store, id) != 0 ||
        xsl_store_invalid_header(inbox->store, id) != 0) return 0;
    int parent = xsl_store_block_validated(inbox->store, raw.prev_hash);
    if (parent < 0) return 0;
    XslIndexedHeader checked;
    int known = xsl_store_header(inbox->store, id, &checked);
    if (!parent) return known && defer(inbox, candidate, &checked);
    if (!known) {
        time_t now = time(NULL);
        if (now < 0 || xsl_verify_header(inbox->proof, inbox->network, &raw, (uint64_t)now,
                                       xsl_store_header, inbox->store, &checked) != XSL_HEADER_OK)
            return 0;
    }
    submit(inbox, candidate, &checked);
    return 0;
}

static void drain(XslPeerInbox *inbox)
{
    /* A child's height always exceeds its parent's, so a forward pass can
     * apply a whole ready chain. Invalid markers and committed bodies may
     * also have changed due to the separate outbound sync worker. */
    for (size_t i = 0; i < inbox->pending_count;) {
        Pending *item = &inbox->pending[i];
        int present = xsl_store_block_validated(inbox->store, item->header.id);
        int invalid = xsl_store_invalid_header(inbox->store, item->header.id);
        if (present == 1 || invalid == 1) {
            remove_pending(inbox, i);
        } else if (present == 0 && invalid == 0 &&
                   xsl_store_block_validated(inbox->store, item->header.header.prev_hash) == 1) {
            submit(inbox, item->candidate, &item->header);
            remove_pending(inbox, i);
        } else {
            ++i;
        }
    }
}

static void *consume(void *opaque)
{
    XslPeerInbox *inbox = opaque;
    pthread_mutex_lock(&inbox->lock);
    while (!inbox->stop) {
        if (!inbox->count) {
            struct timespec until;
            if (inbox->pending_count && clock_gettime(CLOCK_REALTIME, &until) == 0) {
                ++until.tv_sec;
                (void)pthread_cond_timedwait(&inbox->ready, &inbox->lock, &until);
            } else {
                pthread_cond_wait(&inbox->ready, &inbox->lock);
            }
        }
        if (inbox->stop) break;
        Candidate next = {0};
        if (inbox->count) {
            next = inbox->queue[inbox->first];
            inbox->first = (inbox->first + 1) % CAPACITY;
            --inbox->count;
        }
        pthread_mutex_unlock(&inbox->lock);
        if (next.bytes && next.headers) {
            unsigned accepted;
            XslSyncStatus status = xsl_peer_accept_headers(inbox->network, inbox->store,
                                                          inbox->proof, next.bytes, next.len,
                                                          &accepted);
            if (inbox->on_progress) {
                const size_t count = (next.len - 2) / XSL_HEADER_SIZE;
                XslIndexedHeader tip, *verified = NULL;
                XslHeader raw;
                if (status == XSL_SYNC_AT_PEER_END &&
                    xsl_header_decode(next.bytes + next.len - XSL_HEADER_SIZE,
                                      XSL_HEADER_SIZE, &raw) == XSL_WIRE_OK) {
                    XslHash id;
                    xsl_header_id(&raw, id);
                    if (xsl_store_header(inbox->store, id, &tip)) verified = &tip;
                }
                inbox->on_progress(next.origin, verified, count, accepted);
            }
            if (accepted)
                fprintf(stderr, "Registered %u requested live headers.\n", accepted);
            free(next.bytes);
        } else if (next.bytes && !validate(inbox, next)) {
            free(next.bytes);
        }
        drain(inbox);
        pthread_mutex_lock(&inbox->lock);
    }
    pthread_mutex_unlock(&inbox->lock);
    return NULL;
}

XslPeerInbox *xsl_peer_inbox_start(XslNetwork net, const char *database, XslBlockEvents events,
                                   XslInboxProgress on_progress)
{
    XslPeerInbox *inbox = calloc(1, sizeof *inbox);
    if (!inbox) return NULL;
    inbox->network = net;
    inbox->events = events;
    inbox->on_progress = on_progress;
    if (xsl_store_open(database, net, &inbox->store) != XSL_STORE_OK) goto fail;
    inbox->proof = xsl_proof_create();
    if (!inbox->proof || pthread_mutex_init(&inbox->lock, NULL) != 0) goto fail;
    if (pthread_cond_init(&inbox->ready, NULL) != 0) goto mutex;
    if (pthread_create(&inbox->worker, NULL, consume, inbox) == 0) return inbox;
    pthread_cond_destroy(&inbox->ready);
mutex:
    pthread_mutex_destroy(&inbox->lock);
fail:
    xsl_proof_destroy(inbox->proof);
    xsl_store_close(inbox->store);
    free(inbox);
    return NULL;
}

static int offer(XslPeerInbox *inbox, uint64_t origin, const uint8_t *bytes, size_t length, int headers)
{
    int queued = 0;
    pthread_mutex_lock(&inbox->lock);
    if (!inbox->stop && inbox->count < CAPACITY) {
        uint8_t *copy = malloc(length);
        if (copy) {
            memcpy(copy, bytes, length);
            size_t pos = (inbox->first + inbox->count) % CAPACITY;
            inbox->queue[pos] = (Candidate){copy, length, origin, headers};
            ++inbox->count;
            queued = 1;
            pthread_cond_signal(&inbox->ready);
        }
    }
    pthread_mutex_unlock(&inbox->lock);
    return queued;
}

int xsl_peer_inbox_offer(XslPeerInbox *inbox, uint64_t origin, const uint8_t *bytes, size_t length)
{
    return length > XSL_HEADER_SIZE && length <= XSL_MAX_BLOCK_BYTES &&
           offer(inbox, origin, bytes, length, 0);
}

int xsl_peer_inbox_headers(XslPeerInbox *inbox, uint64_t origin, const uint8_t *headers, size_t length)
{
    return length >= 2 + XSL_HEADER_SIZE && length <= XSL_HEADERS_BYTES &&
           offer(inbox, origin, headers, length, 1);
}

void xsl_peer_inbox_stop(XslPeerInbox *inbox)
{
    pthread_mutex_lock(&inbox->lock);
    inbox->stop = 1;
    pthread_cond_signal(&inbox->ready);
    pthread_mutex_unlock(&inbox->lock);
    pthread_join(inbox->worker, NULL);
    for (size_t i = 0; i < inbox->count; ++i)
        free(inbox->queue[(inbox->first + i) % CAPACITY].bytes);
    while (inbox->pending_count) remove_pending(inbox, inbox->pending_count - 1);
    pthread_cond_destroy(&inbox->ready);
    pthread_mutex_destroy(&inbox->lock);
    xsl_proof_destroy(inbox->proof);
    xsl_store_close(inbox->store);
    free(inbox);
}
