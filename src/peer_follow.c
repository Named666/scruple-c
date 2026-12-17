#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_follow.h"
#include "peer_address_scope.h"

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
    XslFollowPeer address, replacement;
    pthread_t worker;
    int socket, dns_seed, explicit_peer, hello, retire, parked, seed_idle;
    int64_t connected_ms;
    long connected_subms_ns;
} Connection;

struct XslFollow {
    Connection peers[XSL_FOLLOW_MAX];
    size_t started, seed_count, operator_seed_count, community_online;
    int defer_seed;
    int64_t next_retire_ms, verified_until;
    XslFollowPeer verified;
    XslFollowAllowed verified_allowed;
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
        if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) {
            family = AF_INET;
            bytes = a->sin6_addr.s6_addr + 12;
        } else bytes = &a->sin6_addr;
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

enum { SEED_GRACE_SECONDS = 12, SEED_COMMUNITY_MIN = 4,
       SEED_MIN_AGE_MS = 20000, SEED_RETIRE_PERIOD_MS = 5000,
       SEED_RECONNECT_SECONDS = 45,
       VERIFIED_FRESH_MS = 60000 };

typedef struct { unsigned char prefix[4]; size_t bytes; } Subnet;

static Subnet subnet(const char *host)
{
    struct in_addr v4;
    struct in6_addr v6;
    Subnet prefix = {{0}, 0};
    if (inet_pton(AF_INET, host, &v4) != 1) {
        if (inet_pton(AF_INET6, host, &v6) != 1) return prefix;
        if (!IN6_IS_ADDR_V4MAPPED(&v6)) {
            if (!IN6_IS_ADDR_LOOPBACK(&v6)) {
                memcpy(prefix.prefix, v6.s6_addr, 4);
                prefix.bytes = 4;
            }
            return prefix;
        }
        memcpy(&v4, v6.s6_addr + 12, 4);
    }
    if ((ntohl(v4.s_addr) >> 24) != 127) {
        memcpy(prefix.prefix, &v4.s_addr, 2);
        prefix.bytes = 2;
    }
    return prefix;
}

static int same_subnet(Subnet a, Subnet b)
{
    return a.bytes && a.bytes == b.bytes && !memcmp(a.prefix, b.prefix, a.bytes);
}

/* Disallow duplicates, even if the slot is still dialing or in backoff.
 * Native or mapped IPv4 use /16; native IPv6 uses /32. Like Rust, loopback
 * sessions can coexist for a local multi-node setup. */
static int verified_eligible_locked(const XslFollow *m, const XslFollowPeer *candidate,
                                    XslFollowAllowed allowed)
{
    if (m->started != XSL_FOLLOW_MAX || !allowed(candidate->host)) return 0;
    Subnet target = subnet(candidate->host);
    for (size_t i = 0; i < m->started; ++i) {
        const Connection *p = &m->peers[i];
        XslFollowPeer remote;
        if (!p->hello || p->retire || p->parked || same_peer(&p->address, candidate)) return 0;
        if (p->socket >= 0 && remote_endpoint(p->socket, &remote)) {
            if (same_peer(&remote, candidate) ||
                (!p->dns_seed && same_subnet(target, subnet(remote.host)))) return 0;
        } else if (!p->dns_seed && same_subnet(target, subnet(p->address.host))) return 0;
    }
    return 1;
}

static int verified_ready_locked(XslFollow *m, int64_t now)
{
    if (!m->verified_allowed || now >= m->verified_until ||
        !verified_eligible_locked(m, &m->verified, m->verified_allowed)) {
        m->verified_allowed = NULL;
        return 0;
    }
    return 1;
}

void xsl_follow_offer_verified(XslFollow *m, const XslFollowPeer *candidate, int64_t now,
                              XslFollowAllowed allowed)
{
    if (!m || !candidate || !allowed || now < 0 || now > INT64_MAX - VERIFIED_FRESH_MS) return;
    pthread_mutex_lock(&m->lock);
    if (!m->stop && m->community_online < SEED_COMMUNITY_MIN &&
        !verified_ready_locked(m, now) && verified_eligible_locked(m, candidate, allowed)) {
        m->verified = *candidate;
        m->verified_until = now + VERIFIED_FRESH_MS;
        m->verified_allowed = allowed;
    }
    pthread_mutex_unlock(&m->lock);
}

static int idle_seed(const Connection *p, int64_t now)
{
    return p->dns_seed && p->hello && p->seed_idle && !p->retire &&
           p->connected_ms >= 0 && now >= p->connected_ms &&
           now - p->connected_ms >= SEED_MIN_AGE_MS;
}

static int retirement_due_locked(XslFollowLink *p, int64_t now)
{
    XslFollow *m = p->manager;
    if (m->stop || now < m->next_retire_ms ||
        !idle_seed(p, now) ||
        (m->community_online < SEED_COMMUNITY_MIN && !verified_ready_locked(m, now))) return 0;
    Connection *oldest = NULL;
    for (size_t i = 0; i < m->started; ++i) {
        Connection *other = &m->peers[i];
        if (!idle_seed(other, now)) continue;
        if (!oldest || other->connected_ms < oldest->connected_ms ||
            (other->connected_ms == oldest->connected_ms &&
             other->connected_subms_ns < oldest->connected_subms_ns)) oldest = other;
    }
    return oldest == p;
}

int xsl_follow_seed_due(XslFollowLink *p, int64_t now, int idle)
{
    if (!p || !p->dns_seed) return 0;
    XslFollow *m = p->manager;
    pthread_mutex_lock(&m->lock);
    p->seed_idle = idle;
    int due = retirement_due_locked(p, now);
    pthread_mutex_unlock(&m->lock);
    return due;
}

int xsl_follow_seed_retire(XslFollowLink *p, int64_t now)
{
    XslFollow *m = p->manager;
    pthread_mutex_lock(&m->lock);
    int retire = p->dns_seed && retirement_due_locked(p, now);
    if (retire) {
        if (m->community_online < SEED_COMMUNITY_MIN) {
            p->replacement = m->verified;
            m->verified_allowed = NULL;
        }
        p->retire = 1;
        m->next_retire_ms = now + SEED_RETIRE_PERIOD_MS;
    }
    pthread_mutex_unlock(&m->lock);
    return retire;
}

int xsl_follow_community(const XslFollowLink *p)
{
    /* The session owner pins its assignment until it closes its socket. */
    return p && !p->dns_seed;
}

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
/* Count unsuccessful attempts until HELLO, but only a failed TCP dial
 * may release a learned slot. A rejection after TCP needs its backoff. */
static unsigned retry_seconds(const Connection *p, unsigned *failures,
                               int tcp_failed, int negotiated)
{
    if (negotiated) {
        *failures = 0;
        return p->dns_seed ? SEED_RECONNECT_SECONDS : 30;
    }
    if (*failures < 5) ++*failures;
    if (tcp_failed && !p->explicit_peer && !p->dns_seed && *failures >= 3) return 0;
    return 15u << *failures;
}

static void *follow(void *arg)
{
    Connection *p = arg;
    XslFollow *m = p->manager;
    unsigned failures = 0;
    pthread_mutex_lock(&m->lock);
    while (!m->stop) {
        while (!m->stop && (p->parked ||
               (p->dns_seed && m->community_online >= SEED_COMMUNITY_MIN)))
            pthread_cond_wait(&m->changed, &m->lock);
        if (m->stop) break;
        const char *host = p->address.host, *port = p->address.port;
        pthread_mutex_unlock(&m->lock);
        int fd = xsl_peer_connect(host, port);
        int tcp_failed = fd < 0;
        pthread_mutex_lock(&m->lock);
        if (m->stop) {
            if (fd >= 0) close(fd);
            break;
        }
        if (fd >= 0 && duplicate_socket(m, fd)) {
            close(fd);
            fd = -1;
        }
        struct timespec connected;
        p->connected_ms = clock_gettime(CLOCK_MONOTONIC, &connected) == 0 ?
            (int64_t)connected.tv_sec * 1000 + connected.tv_nsec / 1000000 : -1;
        p->connected_subms_ns = p->connected_ms >= 0 ? connected.tv_nsec % 1000000 : 0;
        p->socket = fd;
        pthread_mutex_unlock(&m->lock);
        int negotiated = fd >= 0 && m->session(fd, host, port, p, m->context);
        pthread_mutex_lock(&m->lock);
        if (p->hello && !p->dns_seed &&
            --m->community_online == SEED_COMMUNITY_MIN - 1)
            pthread_cond_broadcast(&m->changed);
        p->hello = 0;
        p->seed_idle = 0;
        p->socket = -1;
        if (fd >= 0) close(fd);
        if (m->stop) break;

        if (p->retire) {
            fprintf(stderr, "Released DNS seed %s port %s.\n", host, port);
            p->retire = 0;
            if (p->replacement.host[0]) {
                p->address = p->replacement;
                p->replacement = (XslFollowPeer){0};
                p->dns_seed = 0;
                p->explicit_peer = 0;
                fprintf(stderr, "Scheduled verified peer %s port %s after DNS graduation.\n",
                        p->address.host, p->address.port);
            } else p->parked = 1;
            failures = 0;
            continue;
        }
        unsigned delay = retry_seconds(p, &failures, tcp_failed, negotiated);
        if (!delay) {
            fprintf(stderr, "Released unreachable learned peer %s port %s.\n", host, port);
            p->parked = 1;
            failures = 0;
            continue;
        }
        if (negotiated && p->dns_seed)
            fprintf(stderr, "DNS seed %s port %s disconnected; cooling down for %u seconds.\n",
                    host, port, delay);
        else if (negotiated || failures == 1)
            fprintf(stderr, "Sync peer %s port %s %s; retrying in %u seconds.\n",
                    host, port, negotiated ? "disconnected" : "unavailable", delay);
        struct timespec until;
        if (clock_gettime(CLOCK_MONOTONIC, &until) != 0) break;
        until.tv_sec += delay;
        while (!m->stop && pthread_cond_timedwait(&m->changed, &m->lock, &until) == 0) {}
    }
    pthread_mutex_unlock(&m->lock);
    return NULL;
}

/* Caller holds the lock. Reassign only after a worker closes its former
 * socket and parks; the address is immutable during each assignment. */
static Connection *available_slot(XslFollow *m)
{
    for (size_t i = 0; i < m->started; ++i)
        if (m->peers[i].parked) return &m->peers[i];
    return m->started < XSL_FOLLOW_MAX ? &m->peers[m->started] : NULL;
}

typedef enum { LEARNED_PEER, EXPLICIT_PEER, DNS_SEED_PEER } PeerSource;

static int spawn_peer(XslFollow *m, const XslFollowPeer *address, PeerSource source)
{
    Connection *p = available_slot(m);
    if (!p) return 0;
    int reuse = p->parked;
    p->manager = m;
    p->address = *address;
    p->socket = -1;
    p->dns_seed = source == DNS_SEED_PEER;
    p->explicit_peer = source == EXPLICIT_PEER;
    if (reuse) {
        p->parked = 0;
        pthread_cond_broadcast(&m->changed);
        return 1;
    }
    if (pthread_create(&p->worker, NULL, follow, p) != 0) return 0;
    ++m->started;
    return 1;
}

/* A managed numeric slot reserves its subnet while dialing or retrying.
 * For explicit hostnames use the actual remote endpoint once connected.
 * Different loopback endpoints do not compete for a subnet. */
static int discovered_slot_allowed(const XslFollow *m, const XslFollowPeer *address)
{
    Subnet target = subnet(address->host);
    if (!target.bytes) return 1;
    for (size_t i = 0; i < m->started; ++i) {
        const Connection *p = &m->peers[i];
        if (p->parked) continue;
        XslFollowPeer remote;
        const char *host = p->socket >= 0 && remote_endpoint(p->socket, &remote) ?
                           remote.host : p->address.host;
        if (same_subnet(target, subnet(host))) return 0;
    }
    return 1;
}

/* Caller holds the manager lock. Return the existing slot, if any. */
static size_t managed_peer(const XslFollow *m, const XslFollowPeer *address)
{
    for (size_t i = 0; i < m->started; ++i) {
        const Connection *p = &m->peers[i];
        if (p->parked) continue;
        if (same_peer(&p->address, address)) return i;
        XslFollowPeer remote;
        if (p->socket >= 0 && remote_endpoint(p->socket, &remote) &&
            same_peer(&remote, address)) return i;
    }
    return m->started;
}

static int new_automatic_candidate(const XslFollow *m, const XslFollowPeer *address)
{
    return managed_peer(m, address) == m->started && discovered_slot_allowed(m, address);
}

static int start_saved_peers(XslFollow *m, const XslFollowPeer *saved, size_t count)
{
    for (size_t i = 0; i < count && available_slot(m); ++i) {
        if (new_automatic_candidate(m, &saved[i]) && !spawn_peer(m, &saved[i], LEARNED_PEER)) return 0;
    }
    return 1;
}

enum { SEED_ANSWER_MAX = 32 };

typedef struct {
    XslFollowPeer addresses[SEED_ANSWER_MAX];
    size_t count;
} SeedAnswers;

static SeedAnswers resolve_seed(const XslFollowPeer *seed, int require_public)
{
    SeedAnswers answers = {0};
    struct addrinfo hints = {0}, *list = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    if (getaddrinfo(seed->host, seed->port, &hints, &list) != 0) return answers;
    for (const struct addrinfo *a = list; a && answers.count < SEED_ANSWER_MAX; a = a->ai_next) {
        XslFollowPeer peer;
        if (!numeric_endpoint(a->ai_addr, &peer) ||
            (require_public && !xsl_peer_public_ip(peer.host))) continue;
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

static void schedule_seed_answers(XslFollow *m, const SeedAnswers *answers)
{
    for (size_t row = 0; row < SEED_ANSWER_MAX && available_slot(m); ++row) {
        for (size_t i = 0; i < m->seed_count && available_slot(m); ++i) {
            if (row >= answers[i].count) continue;
            const XslFollowPeer *peer = &answers[i].addresses[row];
            if (!new_automatic_candidate(m, peer) || !spawn_peer(m, peer, DNS_SEED_PEER)) continue;
            fprintf(stderr, "Bootstrap endpoint %s port %s.\n", peer->host, peer->port);
        }
    }
}

/* Expand usable A/AAAA records into numeric candidates. Interleave seed
 * lists so one large answer cannot consume every available slot. */
static void *bootstrap(void *opaque)
{
    XslFollow *m = opaque;
    pthread_mutex_lock(&m->lock);
    if (m->defer_seed && !wait_locked(m, SEED_GRACE_SECONDS)) goto done;
    while (!m->stop) {
        if (!available_slot(m) || m->community_online >= SEED_COMMUNITY_MIN) {
            if (!wait_locked(m, 30)) break;
            continue;
        }
        SeedAnswers answers[XSL_FOLLOW_SEEDS_MAX];
        for (size_t i = 0; i < m->seed_count && !m->stop; ++i) {
            pthread_mutex_unlock(&m->lock);
            answers[i] = resolve_seed(&m->seeds[i], i >= m->operator_seed_count);
            pthread_mutex_lock(&m->lock);
        }
        if (m->stop) break;
        if (m->community_online >= SEED_COMMUNITY_MIN) continue;
        schedule_seed_answers(m, answers);
        if (!wait_locked(m, 30)) break;
    }
done:
    pthread_mutex_unlock(&m->lock);
    return NULL;
}

XslFollow *xsl_follow_start(const XslFollowPeer *peers, size_t count,
                           const XslFollowPeer *saved, size_t saved_count,
                           const XslFollowPeer *seeds, size_t seed_count, size_t operator_seed_count,
                           XslFollowSession session, void *context)
{
    if (!session || count > XSL_FOLLOW_MAX || seed_count > XSL_FOLLOW_SEEDS_MAX ||
        operator_seed_count > seed_count ||
        (count && !peers) || (saved_count && !saved) || (seed_count && !seeds)) return NULL;
    XslFollow *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->session = session;
    m->context = context;
    m->seed_count = seed_count;
    m->operator_seed_count = operator_seed_count;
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
    for (size_t i = 0; i < count && ready; ++i) ready = spawn_peer(m, &peers[i], EXPLICIT_PEER);
    if (ready) ready = start_saved_peers(m, saved, saved_count);
    m->defer_seed = m->started >= SEED_COMMUNITY_MIN;
    if (ready && seed_count) {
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

static XslFollowAdd add_peer(XslFollow *m, const XslFollowPeer *address, int discovered,
                             XslFollowSave save, void *context)
{
    if (!m || !address || !address->host[0] || !address->port[0]) return XSL_FOLLOW_UNAVAILABLE;
    pthread_mutex_lock(&m->lock);
    XslFollowAdd result = XSL_FOLLOW_UNAVAILABLE;
    if (!m->stop) {
        size_t i = managed_peer(m, address);
        if (i == m->started && !available_slot(m)) result = XSL_FOLLOW_FULL;
        else if (i == m->started && discovered && !discovered_slot_allowed(m, address))
            result = XSL_FOLLOW_UNAVAILABLE;
        else if (save && !save(context)) result = XSL_FOLLOW_SAVE;
        else if (i < m->started) {
            if (!discovered) m->peers[i].explicit_peer = 1;
            result = XSL_FOLLOW_ADDED;
        } else if (spawn_peer(m, address, discovered ? LEARNED_PEER : EXPLICIT_PEER))
            result = XSL_FOLLOW_ADDED;
    }
    pthread_mutex_unlock(&m->lock);
    return result;
}

XslFollowAdd xsl_follow_add_saved(XslFollow *m, const XslFollowPeer *address,
                                  XslFollowSave save, void *context)
{
    return add_peer(m, address, 0, save, context);
}

int xsl_follow_add(XslFollow *m, const XslFollowPeer *address)
{
    return add_peer(m, address, 1, NULL, NULL) == XSL_FOLLOW_ADDED;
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
