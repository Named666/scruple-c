#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_follow.h"
#include "sqi_verify_ref.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    XslFollowPeer address;
    int64_t due;
    unsigned failures;
} Retry;

struct XslFollow {
    Retry peers[XSL_FOLLOW_MAX];
    size_t count;
    XslNetwork network;
    XslStore *store;
    XslProof *proof;
    pthread_t worker;
    pthread_mutex_t lock;
    int stop, socket;
};

static int64_t seconds(void)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0 ? (int64_t)now.tv_sec : -1;
}

static int stopped(XslFollow *loop)
{
    pthread_mutex_lock(&loop->lock);
    int value = loop->stop;
    pthread_mutex_unlock(&loop->lock);
    return value;
}

static void round_peer(XslFollow *loop, Retry *peer)
{
    int fd = xsl_peer_connect(peer->address.host, peer->address.port);
    XslSyncStatus status = XSL_SYNC_IO;
    XslSyncProgress progress = {0};
    if (fd >= 0) {
        pthread_mutex_lock(&loop->lock);
        if (!loop->stop) loop->socket = fd;
        int run = !loop->stop;
        pthread_mutex_unlock(&loop->lock);
        if (run)
            status = xsl_peer_sync(fd, loop->network, loop->store, loop->proof,
                                   xsl_verify_signature_reference, NULL, XSL_SYNC_MAX_BODIES, &progress);
        pthread_mutex_lock(&loop->lock);
        loop->socket = -1;
        close(fd);
        pthread_mutex_unlock(&loop->lock);
    }
    int64_t now = seconds();
    if (status == XSL_SYNC_MORE || status == XSL_SYNC_AT_PEER_END) {
        peer->failures = 0;
        peer->due = now + (status == XSL_SYNC_MORE ? 1 : 5);
        if (progress.headers || progress.bodies)
            fprintf(stderr, "Synced %u headers and %u blocks from %s port %s.\n",
                    progress.headers, progress.bodies, peer->address.host, peer->address.port);
    } else {
        if (peer->failures < 5) ++peer->failures;
        /* Same failed-dial schedule as the Rust v0.0.6 peer manager.
         * This implementation keeps explicitly configured peers forever. */
        int delay = 15 << peer->failures;
        peer->due = now + delay;
        if (peer->failures == 1 && !stopped(loop))
            fprintf(stderr, "Sync peer %s port %s unavailable; retrying in %d seconds.\n",
                    peer->address.host, peer->address.port, delay);
    }
}

static void *follow(void *arg)
{
    XslFollow *loop = arg;
    while (!stopped(loop)) {
        int64_t now = seconds();
        if (now < 0) break;
        for (size_t i = 0; i < loop->count && !stopped(loop); ++i) {
            if (loop->peers[i].due <= now) round_peer(loop, &loop->peers[i]);
        }
        const struct timespec delay = {0, 250000000};
        (void)nanosleep(&delay, NULL);
    }
    return NULL;
}

XslFollow *xsl_follow_start(XslNetwork net, const char *path, const XslFollowPeer *peers, size_t count)
{
    if (count == 0 || count > XSL_FOLLOW_MAX) return NULL;
    XslFollow *loop = calloc(1, sizeof *loop);
    if (!loop) return NULL;
    loop->socket = -1;
    loop->network = net;
    loop->count = count;
    for (size_t i = 0; i < count; ++i) loop->peers[i].address = peers[i];
    if (xsl_store_open(path, net, &loop->store) != XSL_STORE_OK) goto fail;
    loop->proof = xsl_proof_create();
    if (!loop->proof || pthread_mutex_init(&loop->lock, NULL)) goto fail;
    if (pthread_create(&loop->worker, NULL, follow, loop) != 0) {
        pthread_mutex_destroy(&loop->lock);
        goto fail;
    }
    return loop;
fail:
    xsl_proof_destroy(loop->proof);
    xsl_store_close(loop->store);
    free(loop);
    return NULL;
}

void xsl_follow_stop(XslFollow *loop)
{
    pthread_mutex_lock(&loop->lock);
    loop->stop = 1;
    if (loop->socket >= 0) (void)shutdown(loop->socket, SHUT_RDWR);
    pthread_mutex_unlock(&loop->lock);
    pthread_join(loop->worker, NULL);
    pthread_mutex_destroy(&loop->lock);
    xsl_proof_destroy(loop->proof);
    xsl_store_close(loop->store);
    free(loop);
}
