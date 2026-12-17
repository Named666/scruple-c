#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "peer_feeler.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

enum { QUEUED = 32 };

typedef struct { uint64_t session; XslNumericPeer addr; } Job;

struct XslPeerFeelers {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    pthread_t worker;
    XslNetwork network;
    XslFeelerVerified verified;
    void *context;
    Job queue[QUEUED], current;
    size_t first, count;
    int stop;
};

static int is_loopback(const XslNumericPeer *peer)
{
    return !strncmp(peer->host, "127.", 4) || !strcmp(peer->host, "::1");
}

int xsl_feeler_candidate(const char *host, const char *port,
                         const XslNumericPeer *source, XslNumericPeer *out)
{
    struct in_addr v4;
    struct in6_addr v6;
    int v4_numeric = inet_pton(AF_INET, host, &v4) == 1;
    int v6_numeric = !v4_numeric && inet_pton(AF_INET6, host, &v6) == 1;
    const int source_loopback = is_loopback(source);
    XslNumericPeer candidate, announced;
    if (!xsl_peer_numeric(source->host, port, &candidate) ||
        !xsl_peer_gossip_scope(&candidate, source)) return 0;
    if ((v4_numeric && v4.s_addr == 0) ||
        (v6_numeric && IN6_IS_ADDR_UNSPECIFIED(&v6))) {
        /* Wildcard is the sole inferred announcement on loopback. */
    } else if (source_loopback) return 0;
    else if (v4_numeric || v6_numeric) {
        if (!xsl_peer_numeric(host, port, &announced) || is_loopback(&announced)) return 0;
    } else {
        static const char hostname[] =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-";
        if (!*host || strspn(host, hostname) != strlen(host)) return 0;
    }
    *out = candidate;
    return 1;
}

static void *worker(void *opaque)
{
    XslPeerFeelers *p = opaque;
    pthread_mutex_lock(&p->lock);
    while (!p->stop) {
        if (!p->count) {
            pthread_cond_wait(&p->ready, &p->lock);
            continue;
        }
        const Job job = p->queue[p->first];
        p->current = job;
        p->first = (p->first + 1) % QUEUED;
        --p->count;
        pthread_mutex_unlock(&p->lock);
        int valid = xsl_peer_reachable(&job.addr, p->network);
        pthread_mutex_lock(&p->lock);
        if (valid && !p->stop) {
            pthread_mutex_unlock(&p->lock);
            p->verified(p->context, job.session, &job.addr);
            pthread_mutex_lock(&p->lock);
        }
        p->current.session = 0;
    }
    pthread_mutex_unlock(&p->lock);
    return NULL;
}

XslPeerFeelers *xsl_feeler_start(XslNetwork net, XslFeelerVerified verified, void *context)
{
    XslPeerFeelers *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    p->network = net;
    p->verified = verified;
    p->context = context;
    if (pthread_mutex_init(&p->lock, NULL) != 0) goto fail;
    if (pthread_cond_init(&p->ready, NULL) != 0) goto mutex;
    if (pthread_create(&p->worker, NULL, worker, p) != 0) goto cond;
    return p;
cond:
    pthread_cond_destroy(&p->ready);
mutex:
    pthread_mutex_destroy(&p->lock);
fail:
    free(p);
    return NULL;
}

void xsl_feeler_enqueue(XslPeerFeelers *p, uint64_t id, const XslNumericPeer *addr)
{
    if (!p || !id) return;
    pthread_mutex_lock(&p->lock);
    if (p->stop || p->count == QUEUED ||
        (p->current.session && xsl_peer_same(addr, &p->current.addr))) goto done;
    for (size_t i = 0; i < p->count; ++i)
        if (xsl_peer_same(addr, &p->queue[(p->first + i) % QUEUED].addr)) goto done;
    p->queue[(p->first + p->count++) % QUEUED] = (Job){id, *addr};
    pthread_cond_signal(&p->ready);
done:
    pthread_mutex_unlock(&p->lock);
}

void xsl_feeler_stop(XslPeerFeelers *p)
{
    if (!p) return;
    pthread_mutex_lock(&p->lock);
    p->stop = 1;
    pthread_cond_signal(&p->ready);
    pthread_mutex_unlock(&p->lock);
    pthread_join(p->worker, NULL);
    pthread_cond_destroy(&p->ready);
    pthread_mutex_destroy(&p->lock);
    free(p);
}
