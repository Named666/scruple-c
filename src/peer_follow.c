#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_follow.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct XslFollowLink {
    XslFollow *manager;
    XslFollowPeer address;
    pthread_t worker;
    int socket, dns_seed, hello;
} Connection;

struct XslFollow {
    Connection peers[XSL_FOLLOW_MAX];
    size_t started, seed_count, community_online;
    int defer_seed;
    XslFollowPeer seeds[XSL_FOLLOW_SEEDS_MAX];
    pthread_t resolver;
    int resolver_started;
    XslFollowSession session;
    void *context;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int stop;
};

static int numeric_endpoint(const struct sockaddr *addr, XslFollowPeer *out)
{
    int family = addr->sa_family;
    const void *bytes;
    unsigned port;
    if (family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
        uint32_t bits = ntohl(a->sin_addr.s_addr);
        if (!bits || bits == UINT32_MAX || IN_MULTICAST(bits)) return 0;
        bytes = &a->sin_addr;
        port = ntohs(a->sin_port);
    } else if (family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_UNSPECIFIED(&a->sin6_addr) || IN6_IS_ADDR_MULTICAST(&a->sin6_addr) ||
            a->sin6_scope_id) return 0;
        bytes = &a->sin6_addr;
        port = ntohs(a->sin6_port);
    } else return 0;
    return port && inet_ntop(family, bytes, out->host, sizeof out->host) &&
           snprintf(out->port, sizeof out->port, "%u", port) > 0;
}

static int same_peer(const XslFollowPeer *a, const XslFollowPeer *b)
{
    return !strcmp(a->host, b->host) && strtoul(a->port, NULL, 10) == strtoul(b->port, NULL, 10);
}

static int remote_endpoint(int fd, XslFollowPeer *out)
{
    struct sockaddr_storage addr;
    socklen_t len = sizeof addr;
    return getpeername(fd, (struct sockaddr *)&addr, &len) == 0 &&
           numeric_endpoint((struct sockaddr *)&addr, out);
}

/* Among hostname aliases, only one negotiated session may own an endpoint. */
static int duplicate_socket(const XslFollow *m, int fd)
{
    XslFollowPeer remote;
    if (!remote_endpoint(fd, &remote)) return 0;
    for (size_t i = 0; i < m->started; ++i) {
        XslFollowPeer other;
        if (m->peers[i].socket >= 0 && remote_endpoint(m->peers[i].socket, &other) &&
            same_peer(&remote, &other)) return 1;
    }
    return 0;
}

enum { SEED_GRACE_SECONDS = 12, SEED_COMMUNITY_MIN = 4 };

void xsl_follow_hello(XslFollowLink *p)
{
    if (!p) return;
    XslFollow *m = p->manager;
    pthread_mutex_lock(&m->lock);
    if (!p->hello) {
        p->hello = 1;
        if (!p->dns_seed) ++m->community_online;
    }
    pthread_mutex_unlock(&m->lock);
}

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
        while (!m->stop && p->dns_seed && m->community_online >= SEED_COMMUNITY_MIN)
            pthread_cond_wait(&m->changed, &m->lock);
        if (m->stop) break;
        pthread_mutex_unlock(&m->lock);
        int fd = xsl_peer_connect(host, port);
        pthread_mutex_lock(&m->lock);
        if (m->stop) {
            if (fd >= 0) close(fd);
            break;
        }
        if (fd >= 0 && duplicate_socket(m, fd)) {
            close(fd);
            fd = -1;
        }
        p->socket = fd;
        pthread_mutex_unlock(&m->lock);
        int negotiated = fd >= 0 && m->session(fd, host, port, p, m->context);
        pthread_mutex_lock(&m->lock);
        if (p->hello && !p->dns_seed &&
            --m->community_online == SEED_COMMUNITY_MIN - 1)
            pthread_cond_broadcast(&m->changed);
        p->hello = 0;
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

/* Caller holds the lock. Published slots are immutable until shutdown. */
static int spawn_peer(XslFollow *m, const XslFollowPeer *address, int dns_seed)
{
    Connection *p = &m->peers[m->started];
    p->manager = m;
    p->address = *address;
    p->socket = -1;
    p->dns_seed = dns_seed;
    if (pthread_create(&p->worker, NULL, follow, p) != 0) return 0;
    ++m->started;
    return 1;
}

typedef struct {
    XslFollowPeer addresses[XSL_FOLLOW_MAX];
    size_t count;
} SeedAnswers;

static SeedAnswers resolve_seed(const XslFollowPeer *seed)
{
    SeedAnswers answers = {0};
    struct addrinfo hints = {0}, *list = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    if (getaddrinfo(seed->host, seed->port, &hints, &list) != 0) return answers;
    for (const struct addrinfo *a = list; a && answers.count < XSL_FOLLOW_MAX; a = a->ai_next) {
        XslFollowPeer peer;
        if (!numeric_endpoint(a->ai_addr, &peer)) continue;
        size_t i = 0;
        while (i < answers.count && !same_peer(&peer, &answers.addresses[i])) ++i;
        if (i == answers.count) answers.addresses[answers.count++] = peer;
    }
    freeaddrinfo(list);
    return answers;
}

static int wait_locked(XslFollow *m, unsigned seconds)
{
    struct timespec until;
    if (clock_gettime(CLOCK_MONOTONIC, &until) != 0) return 0;
    until.tv_sec += seconds;
    while (!m->stop && pthread_cond_timedwait(&m->changed, &m->lock, &until) == 0) {}
    return !m->stop;
}

/* Expand usable A/AAAA records into numeric candidates. Interleave seed
 * lists so one large answer cannot consume every available slot. */
static void *bootstrap(void *opaque)
{
    XslFollow *m = opaque;
    pthread_mutex_lock(&m->lock);
    if (m->defer_seed && !wait_locked(m, SEED_GRACE_SECONDS)) goto done;
    while (!m->stop && m->started < XSL_FOLLOW_MAX) {
        if (m->community_online >= SEED_COMMUNITY_MIN) {
            if (!wait_locked(m, 30)) break;
            continue;
        }
        SeedAnswers answers[XSL_FOLLOW_SEEDS_MAX];
        for (size_t i = 0; i < m->seed_count && !m->stop; ++i) {
            pthread_mutex_unlock(&m->lock);
            answers[i] = resolve_seed(&m->seeds[i]);
            pthread_mutex_lock(&m->lock);
        }
        if (m->stop) break;
        if (m->community_online >= SEED_COMMUNITY_MIN) continue;
        for (size_t row = 0; row < XSL_FOLLOW_MAX && m->started < XSL_FOLLOW_MAX; ++row) {
            for (size_t i = 0; i < m->seed_count && m->started < XSL_FOLLOW_MAX; ++i) {
                if (row >= answers[i].count) continue;
                const XslFollowPeer *peer = &answers[i].addresses[row];
                size_t j = 0;
                while (j < m->started && !same_peer(&m->peers[j].address, peer)) ++j;
                if (j != m->started || !spawn_peer(m, peer, 1)) continue;
                fprintf(stderr, "Bootstrap endpoint %s port %s.\n", peer->host, peer->port);
            }
        }
        if (m->started == XSL_FOLLOW_MAX) break;
        if (!wait_locked(m, 30)) break;
    }
done:
    pthread_mutex_unlock(&m->lock);
    return NULL;
}

XslFollow *xsl_follow_start(const XslFollowPeer *peers, size_t count,
                           const XslFollowPeer *seeds, size_t seed_count,
                           XslFollowSession session, void *context)
{
    if (!session || count > XSL_FOLLOW_MAX ||
        seed_count > XSL_FOLLOW_SEEDS_MAX) return NULL;
    XslFollow *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->session = session;
    m->context = context;
    m->seed_count = seed_count;
    m->defer_seed = count >= SEED_COMMUNITY_MIN;
    if (seed_count) memcpy(m->seeds, seeds, seed_count * sizeof *seeds);
    if (pthread_mutex_init(&m->lock, NULL) != 0) goto fail;
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) goto mutex;
    int cond_ready = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
                     pthread_cond_init(&m->changed, &attr) == 0;
    pthread_condattr_destroy(&attr);
    if (!cond_ready) goto mutex;
    pthread_mutex_lock(&m->lock);
    int ready = 1;
    for (size_t i = 0; i < count && ready; ++i) ready = spawn_peer(m, &peers[i], 0);
    if (ready && seed_count && count < XSL_FOLLOW_MAX) {
        m->resolver_started = pthread_create(&m->resolver, NULL, bootstrap, m) == 0;
        ready = m->resolver_started;
    }
    pthread_mutex_unlock(&m->lock);
    if (!ready) {
        xsl_follow_stop(m);
        return NULL;
    }
    return m;
mutex:
    pthread_mutex_destroy(&m->lock);
fail:
    free(m);
    return NULL;
}

XslFollowAdd xsl_follow_add_saved(XslFollow *m, const XslFollowPeer *address,
                                   XslFollowSave save, void *context)
{
    if (!m || !address || !address->host[0] || !address->port[0]) return XSL_FOLLOW_UNAVAILABLE;
    pthread_mutex_lock(&m->lock);
    XslFollowAdd result = XSL_FOLLOW_UNAVAILABLE;
    if (!m->stop) {
        size_t i = 0;
        for (; i < m->started; ++i) {
            Connection *p = &m->peers[i];
            if (same_peer(&p->address, address)) break;
            XslFollowPeer remote;
            if (save && p->socket >= 0 && remote_endpoint(p->socket, &remote) &&
                same_peer(&remote, address)) break;
        }
        if (i == XSL_FOLLOW_MAX) result = XSL_FOLLOW_FULL;
        else if (save && !save(context)) result = XSL_FOLLOW_SAVE;
        else if (i < m->started || spawn_peer(m, address, 0)) result = XSL_FOLLOW_ADDED;
    }
    pthread_mutex_unlock(&m->lock);
    return result;
}

int xsl_follow_add(XslFollow *m, const XslFollowPeer *address)
{
    return xsl_follow_add_saved(m, address, NULL, NULL) == XSL_FOLLOW_ADDED;
}

void xsl_follow_stop(XslFollow *m)
{
    pthread_mutex_lock(&m->lock);
    m->stop = 1;
    for (size_t i = 0; i < m->started; ++i)
        if (m->peers[i].socket >= 0) (void)shutdown(m->peers[i].socket, SHUT_RDWR);
    pthread_cond_broadcast(&m->changed);
    pthread_mutex_unlock(&m->lock);
    if (m->resolver_started) pthread_join(m->resolver, NULL);
    for (size_t i = 0; i < m->started; ++i) pthread_join(m->peers[i].worker, NULL);
    pthread_cond_destroy(&m->changed);
    pthread_mutex_destroy(&m->lock);
    free(m);
}
