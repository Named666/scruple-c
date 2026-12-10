#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_inbox.h"
#include "proof.h"
#include "sqi_verify_ref.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { CAPACITY = 8 };

typedef struct {
    uint8_t *bytes;
    size_t len;
    uint64_t origin;
} Candidate;

struct XslPeerInbox {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    pthread_t worker;
    Candidate queue[CAPACITY];
    size_t first, count;
    int stop;
    XslNetwork network;
    XslStore *store;
    XslProof *proof;
    XslCommittedTip on_tip;
};

static void validate(XslPeerInbox *inbox, Candidate candidate)
{
    XslHeader raw;
    if (xsl_header_decode(candidate.bytes, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK) return;
    XslHash id;
    xsl_header_id(&raw, id);
    if (xsl_store_has_block(inbox->store, id) != 0 ||
        xsl_store_has_block(inbox->store, raw.prev_hash) != 1 ||
        xsl_store_invalid_header(inbox->store, id) != 0) return;
    XslIndexedHeader checked;
    if (!xsl_store_header(inbox->store, id, &checked)) {
        time_t now = time(NULL);
        if (now < 0 || xsl_verify_header(inbox->proof, inbox->network, &raw, (uint64_t)now,
                                       xsl_store_header, inbox->store, &checked) != XSL_HEADER_OK)
            return;
    }
    int became_tip = 0;
    XslStoreStatus status = xsl_store_submit(inbox->store, &checked, candidate.bytes,
                                            candidate.len, xsl_verify_signature_reference,
                                            NULL, NULL, &became_tip);
    if (status == XSL_STORE_OK && became_tip) {
        fprintf(stderr, "Accepted announced block at height %" PRIu64 ".\n", checked.height);
        if (inbox->on_tip) inbox->on_tip(candidate.origin, &checked);
    } else if (status == XSL_STORE_IO)
        fputs("Could not persist announced block.\n", stderr);
}

static void *consume(void *opaque)
{
    XslPeerInbox *inbox = opaque;
    pthread_mutex_lock(&inbox->lock);
    while (!inbox->stop) {
        if (!inbox->count) {
            pthread_cond_wait(&inbox->ready, &inbox->lock);
            continue;
        }
        Candidate next = inbox->queue[inbox->first];
        inbox->first = (inbox->first + 1) % CAPACITY;
        --inbox->count;
        pthread_mutex_unlock(&inbox->lock);
        validate(inbox, next);
        free(next.bytes);
        pthread_mutex_lock(&inbox->lock);
    }
    pthread_mutex_unlock(&inbox->lock);
    return NULL;
}

XslPeerInbox *xsl_peer_inbox_start(XslNetwork net, const char *database, XslCommittedTip on_tip)
{
    XslPeerInbox *inbox = calloc(1, sizeof *inbox);
    if (!inbox) return NULL;
    inbox->network = net;
    inbox->on_tip = on_tip;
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

void xsl_peer_inbox_offer(XslPeerInbox *inbox, uint64_t origin, const uint8_t *bytes, size_t length)
{
    if (length <= XSL_HEADER_SIZE || length > XSL_MAX_BLOCK_BYTES) return;
    pthread_mutex_lock(&inbox->lock);
    if (!inbox->stop && inbox->count < CAPACITY) {
        uint8_t *copy = malloc(length);
        if (copy) {
            memcpy(copy, bytes, length);
            size_t pos = (inbox->first + inbox->count) % CAPACITY;
            inbox->queue[pos] = (Candidate){copy, length, origin};
            ++inbox->count;
            pthread_cond_signal(&inbox->ready);
        }
    }
    pthread_mutex_unlock(&inbox->lock);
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
    pthread_cond_destroy(&inbox->ready);
    pthread_mutex_destroy(&inbox->lock);
    xsl_proof_destroy(inbox->proof);
    xsl_store_close(inbox->store);
    free(inbox);
}
