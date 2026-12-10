#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_follow.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    XslFollow *manager;
    XslFollowPeer address;
    pthread_t worker;
    int socket;
} Connection;

struct XslFollow {
    Connection peers[XSL_FOLLOW_MAX];
    size_t started;
    XslFollowSession session;
    void *context;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int stop;
};

/* Only the connection thread closes its socket. Shutdown interrupts I/O
 * without racing a later dial that could reuse the descriptor. */
static void *follow(void *arg)
{
    Connection *p = arg;
    XslFollow *m = p->manager;
    const char *host = p->address.host, *port = p->address.port;
    unsigned failures = 0;
    pthread_mutex_lock(&m->lock);
    while (!m->stop) {
        pthread_mutex_unlock(&m->lock);
        int fd = xsl_peer_connect(host, port);
        pthread_mutex_lock(&m->lock);
        if (m->stop) {
            if (fd >= 0) close(fd);
            break;
        }
        p->socket = fd;
        pthread_mutex_unlock(&m->lock);
        int negotiated = fd >= 0 && m->session(fd, host, port, m->context);
        pthread_mutex_lock(&m->lock);
        p->socket = -1;
        if (fd >= 0) close(fd);
        if (m->stop) break;

        if (negotiated) failures = 0;
        if (failures < 5) ++failures;
        int delay = 15 << failures; /* Scruple Rust failed-dial schedule: 30–480s. */
        if (failures == 1)
            fprintf(stderr, "Sync peer %s port %s %s; retrying in %d seconds.\n",
                    host, port, negotiated ? "disconnected" : "unavailable", delay);
        struct timespec until;
        if (clock_gettime(CLOCK_MONOTONIC, &until) != 0) break;
        until.tv_sec += delay;
        while (!m->stop && pthread_cond_timedwait(&m->changed, &m->lock, &until) == 0) {}
    }
    pthread_mutex_unlock(&m->lock);
    return NULL;
}

XslFollow *xsl_follow_start(const XslFollowPeer *peers, size_t count,
                           XslFollowSession session, void *context)
{
    if (!session || count > XSL_FOLLOW_MAX || (count && !peers)) return NULL;
    XslFollow *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->session = session;
    m->context = context;
    if (pthread_mutex_init(&m->lock, NULL) != 0) goto fail;
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) goto mutex;
    int cond_ready = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
                     pthread_cond_init(&m->changed, &attr) == 0;
    pthread_condattr_destroy(&attr);
    if (!cond_ready) goto mutex;
    for (size_t i = 0; i < count; ++i) {
        Connection *p = &m->peers[i];
        p->manager = m;
        p->address = peers[i];
        p->socket = -1;
        if (pthread_create(&p->worker, NULL, follow, p) != 0) {
            xsl_follow_stop(m);
            return NULL;
        }
        ++m->started;
    }
    return m;
mutex:
    pthread_mutex_destroy(&m->lock);
fail:
    free(m);
    return NULL;
}

int xsl_follow_add(XslFollow *m, const XslFollowPeer *address)
{
    if (!m || !address || !address->host[0] || !address->port[0]) return 0;
    pthread_mutex_lock(&m->lock);
    if (m->stop) {
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    for (size_t i = 0; i < m->started; ++i) {
        if (!strcmp(m->peers[i].address.host, address->host) &&
            !strcmp(m->peers[i].address.port, address->port)) {
            pthread_mutex_unlock(&m->lock);
            return 1;
        }
    }
    if (m->started >= XSL_FOLLOW_MAX) {
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    Connection *p = &m->peers[m->started];
    p->manager = m;
    p->address = *address;
    p->socket = -1;
    if (pthread_create(&p->worker, NULL, follow, p) != 0) {
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    ++m->started;
    pthread_mutex_unlock(&m->lock);
    return 1;
}

void xsl_follow_stop(XslFollow *m)
{
    pthread_mutex_lock(&m->lock);
    m->stop = 1;
    for (size_t i = 0; i < m->started; ++i)
        if (m->peers[i].socket >= 0) (void)shutdown(m->peers[i].socket, SHUT_RDWR);
    pthread_cond_broadcast(&m->changed);
    pthread_mutex_unlock(&m->lock);
    for (size_t i = 0; i < m->started; ++i) pthread_join(m->peers[i].worker, NULL);
    pthread_cond_destroy(&m->changed);
    pthread_mutex_destroy(&m->lock);
    free(m);
}
