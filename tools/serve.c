#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "store.h"
#include "p2p_wire.h"
#ifdef XSL_FOLLOW_ENABLED
#include "peer_follow.h"
#include "peer_feeler.h"
#include "peer_inbox.h"
#include "peer_relay.h"
#include "mempool.h"
#include "sqi_verify_ref.h"
#include "sqisign.h"
#include "peer_sync.h"
#include "node_miner.h"
#include "node_rpc.h"
#include "wire_internal.h"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { HEADER_BATCH = 512, LOCATOR_MAX = 64, IO_TIMEOUT_MS = 30000,
       INBOUND_PER_IP_MAX = 4 };
#ifdef XSL_FOLLOW_ENABLED
enum { INBOUND_MAX = XSL_RELAY_INBOUND_MAX };
static size_t inbound_limit = XSL_INBOUND_DEFAULT;
static int seed_mode;
#else
enum { INBOUND_MAX = 128 };
static const size_t inbound_limit = INBOUND_MAX;
#endif
enum { RATE_WINDOW_SECONDS = 10, GET_HEADERS_LIMIT = 32, GET_BLOCK_LIMIT = 512,
       GET_PEERS_LIMIT = 8, PEERS_MAX = 64, PEER_ADDRESS_MAX = 128 };
#ifndef NI_MAXHOST
#define NI_MAXHOST 1025
#endif
static volatile sig_atomic_t stopping;

typedef struct {
    char ip[NI_MAXHOST];
    unsigned count;
} IpSessions;

typedef struct {
    int fd;
    XslNetwork network;
    char *database;
    char *external_addr;
    char remote_ip[NI_MAXHOST];
    size_t slot, ip_slot;
    int active, served_peers, serving_sync;
    int64_t connected_ms, last_sync_ms;
#ifdef XSL_FOLLOW_ENABLED
    XslRelayPeer *relay;
#endif
} PeerTask;

struct XslFollowLink;
static int run_session(int fd, XslNetwork, XslStore *, const char *external_addr,
                       const char *outbound_host, const char *outbound_port, PeerTask *inbound,
                       struct XslFollowLink *link);

#ifdef XSL_FOLLOW_ENABLED
enum { INBOUND_DRAIN_MAX = XSL_RELAY_DRAIN_MAX };
#else
enum { INBOUND_DRAIN_MAX = 0 };
#endif
enum { INBOUND_WORKERS = INBOUND_MAX + INBOUND_DRAIN_MAX };
static pthread_mutex_t admission_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t admission_changed = PTHREAD_COND_INITIALIZER;
static PeerTask *inbound_workers[INBOUND_WORKERS];
static size_t inbound_sessions, inbound_workers_count;
static IpSessions sessions_by_ip[INBOUND_MAX];
#ifdef XSL_FOLLOW_ENABLED
/* The session lock protects access to the inbox pointer through shutdown. */
static pthread_mutex_t sessions_mutex = PTHREAD_MUTEX_INITIALIZER;
static XslPeerInbox *inbox;
static XslMempool *mempool;
static XslFollow *follow_manager;
static pthread_mutex_t follow_manager_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t mempool_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Protected by mempool_mutex. A newly admitted entry already matches the
 * tip at which it was verified, so a same-tip refresh needs only expiry. */
static XslHash pool_tip;
static int pool_tip_known;
#endif

typedef struct {
    time_t start;
    unsigned get_headers, get_block, get_peers, announcements, transactions;
} RequestWindow;

static void stop_server(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static int64_t clock_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int transfer(int fd, void *buffer, size_t length, int writing)
{
    uint8_t *bytes = buffer;
    int64_t now = clock_ms();
    if (now < 0) return 0;
    int64_t deadline = now + IO_TIMEOUT_MS;
    while (length) {
        now = clock_ms();
        if (now < 0 || now >= deadline) return 0;
        struct pollfd p = {fd, writing ? POLLOUT : POLLIN, 0};
        int ready = poll(&p, 1, (int)(deadline - now));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(p.revents & p.events)) return 0;
        ssize_t n = writing ? send(fd, bytes, length, 0) : recv(fd, bytes, length, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return 0;
        bytes += (size_t)n;
        length -= (size_t)n;
    }
    return 1;
}

static int send_frame(int fd, XslNetwork net, uint8_t kind, const uint8_t *payload, size_t length)
{
    uint8_t header[XSL_P2P_FRAME_HEADER_SIZE];
    return xsl_p2p_frame_header_encode(net, kind, length, header, sizeof header) == XSL_P2P_OK &&
           transfer(fd, header, sizeof header, 1) &&
           (!length || transfer(fd, (void *)payload, length, 1));
}

static int send_hello(int fd, XslNetwork net, XslStore *store, const char *external_addr)
{
    XslIndexedHeader tip;
    uint8_t payload[XSL_P2P_HELLO_FIXED_SIZE + PEER_ADDRESS_MAX];
    size_t length;
    if (!xsl_store_tip(store, &tip)) return 0;
    size_t addr_len = external_addr ? strlen(external_addr) : 0;
    XslP2pHello hello = {tip.height, {0}, (const uint8_t *)external_addr, addr_len};
    memcpy(hello.tip, tip.id, sizeof hello.tip);
    return xsl_p2p_hello_encode(&hello, payload, sizeof payload, &length) == XSL_P2P_OK &&
           send_frame(fd, net, XSL_P2P_MSG_HELLO, payload, length);
}

static int send_peers(int fd, XslNetwork net, const char *const *peers, size_t count)
{
    uint8_t payload[2 + PEERS_MAX * (2 + PEER_ADDRESS_MAX)];
    size_t length = 2;
    payload[0] = (uint8_t)count;
    payload[1] = (uint8_t)(count >> 8);
    for (size_t i = 0; i < count; ++i) {
        size_t n = strlen(peers[i]);
        payload[length++] = (uint8_t)n;
        payload[length++] = (uint8_t)(n >> 8);
        memcpy(payload + length, peers[i], n);
        length += n;
    }
    return send_frame(fd, net, XSL_P2P_MSG_PEERS, payload, length);
}

static int split_endpoint(const char *address, char *host, size_t capacity, char service[6],
                          int allow_zero)
{
    const char *port;
    size_t host_len;
    if (!address || !*address) return 0;
    if (*address == '[') {
        const char *end = strchr(address, ']');
        if (!end || end[1] != ':' || !end[2]) return 0;
        host_len = (size_t)(end - address - 1);
        if (!host_len || host_len >= capacity) return 0;
        memcpy(host, address + 1, host_len);
        port = end + 2;
    } else {
        const char *colon = strrchr(address, ':');
        if (!colon || colon == address || !colon[1]) return 0;
        host_len = (size_t)(colon - address);
        if (host_len >= capacity || memchr(address, ':', host_len)) return 0;
        memcpy(host, address, host_len);
        port = colon + 1;
    }
    if (strlen(port) > 5 || strspn(port, "0123456789") != strlen(port)) return 0;
    strcpy(service, port);
    host[host_len] = '\0';
    unsigned long n = strtoul(service, NULL, 10);
    return (allow_zero || n > 0) && n <= 65535;
}

static int split_address(const char *address, char *host, size_t capacity, char service[6])
{
    return split_endpoint(address, host, capacity, service, 0);
}

static int numeric_peer_address(const char *address)
{
    char host[INET6_ADDRSTRLEN], service[6];
    if (!split_address(address, host, sizeof host, service)) return 0;
    struct addrinfo hints = {0}, *result = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(host, service, &hints, &result) != 0) return 0;
    int valid = 0;
    for (const struct addrinfo *ai = result; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET && ai->ai_addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)ai->ai_addr;
            uint32_t ip = ntohl(sa->sin_addr.s_addr);
            if (ip != INADDR_ANY && !IN_MULTICAST(ip)) valid = 1;
        } else if (ai->ai_family == AF_INET6 && ai->ai_addrlen >= sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)ai->ai_addr;
            if (!IN6_IS_ADDR_UNSPECIFIED(&sa->sin6_addr) &&
                !IN6_IS_ADDR_MULTICAST(&sa->sin6_addr)) valid = 1;
        }
    }
    freeaddrinfo(result);
    return valid;
}

#ifdef XSL_FOLLOW_ENABLED
static void endpoint_text(char *, size_t, const char *, const char *);
static int gossip_address(const char *, const XslNumericPeer *);
#endif

static int send_stored_peers(int fd, XslNetwork net, XslStore *store, const char *external_addr)
{
    char storage[PEERS_MAX][PEER_ADDRESS_MAX + 1];
    const char *peers[PEERS_MAX];
    size_t count = 0, selected = 0;
    if (!xsl_store_peers(store, storage, PEERS_MAX, &count)) return 0;
#ifdef XSL_FOLLOW_ENABLED
    XslNumericPeer remote, community[XSL_FOLLOW_MAX];
    char endpoints[XSL_FOLLOW_MAX][PEER_ADDRESS_MAX + 1];
    if (!xsl_peer_remote(fd, &remote)) return 0;
    if (seed_mode) {
        size_t live = xsl_relay_community(community);
        for (size_t i = 0; i < live; ++i) {
            if (!xsl_peer_gossip_scope(&community[i], &remote)) continue;
            endpoint_text(endpoints[selected], sizeof endpoints[selected], community[i].host, community[i].port);
            if (!external_addr || strcmp(external_addr, endpoints[selected])) {
                peers[selected] = endpoints[selected];
                ++selected;
            }
        }
    }
#endif
    for (size_t i = 0; i < count && selected < PEERS_MAX; ++i) {
        if (!numeric_peer_address(storage[i]) ||
            (external_addr && !strcmp(external_addr, storage[i]))) continue;
#ifdef XSL_FOLLOW_ENABLED
        if (!gossip_address(storage[i], &remote)) continue;
        size_t j = 0;
        for (; j < selected && strcmp(peers[j], storage[i]); ++j) {}
        if (j != selected) continue;
#endif
        peers[selected++] = storage[i];
    }
    return send_peers(fd, net, peers, selected);
}

static int send_headers(int fd, XslNetwork net, XslStore *store,
                        const uint8_t *payload, size_t length)
{
    if (length < 2) return 0;
    size_t count = (size_t)payload[0] | ((size_t)payload[1] << 8);
    if (count > LOCATOR_MAX || length != 2 + count * XSL_HASH_SIZE) return 0;
    uint8_t answer[2 + HEADER_BATCH * XSL_HEADER_SIZE];
    size_t n;
    if (!xsl_store_headers_after(store, payload + 2, count, answer + 2, HEADER_BATCH, &n))
        return 0;
    answer[0] = (uint8_t)n;
    answer[1] = (uint8_t)(n >> 8);
    return send_frame(fd, net, XSL_P2P_MSG_HEADERS, answer, 2 + n * XSL_HEADER_SIZE);
}

static int take_request(RequestWindow *window, uint8_t kind)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    if (!window->start || now.tv_sec - window->start >= RATE_WINDOW_SECONDS) {
        window->start = now.tv_sec;
        window->get_headers = 0;
        window->get_block = 0;
        window->get_peers = 0;
        window->announcements = 0;
        window->transactions = 0;
    }
    unsigned *count, limit;
    if (kind == XSL_P2P_MSG_GET_HEADERS) {
        count = &window->get_headers;
        limit = GET_HEADERS_LIMIT;
    } else if (kind == XSL_P2P_MSG_GET_BLOCK) {
        count = &window->get_block;
        limit = GET_BLOCK_LIMIT;
    } else if (kind == XSL_P2P_MSG_BLOCK) {
        count = &window->announcements;
        limit = 16; /* Local intake budget; not a port of Rust scoring. */
    } else if (kind == XSL_P2P_MSG_TX_STEM || kind == XSL_P2P_MSG_TX_FLUFF ||
               kind == XSL_P2P_MSG_TX_BUMP || kind == XSL_P2P_MSG_DSPROOF) {
        count = &window->transactions;
        limit = 256;
    } else {
        count = &window->get_peers;
        limit = GET_PEERS_LIMIT;
    }
    if (*count >= limit) return 0;
    ++*count;
    return 1;
}

#ifdef XSL_FOLLOW_ENABLED
static int gossip_address(const char *text, const XslNumericPeer *source)
{
    char host[INET6_ADDRSTRLEN], port[6];
    XslNumericPeer candidate;
    return split_address(text, host, sizeof host, port) &&
           (*text != '[' || strchr(host, ':')) && xsl_peer_numeric(host, port, &candidate) && xsl_peer_gossip_scope(&candidate, source);
}

static void follow_discovered_peer(const char *address)
{
    XslFollowPeer peer;
    if (!split_address(address, peer.host, sizeof peer.host, peer.port)) return;
    pthread_mutex_lock(&follow_manager_mutex);
    if (follow_manager) (void)xsl_follow_add(follow_manager, &peer);
    pthread_mutex_unlock(&follow_manager_mutex);
}
#endif

static int remember_peer_message(int fd, XslStore *store, const uint8_t *payload, size_t length,
                                 const char *external_addr, const char *outbound_host,
                                 const char *outbound_port)
{
#ifdef XSL_FOLLOW_ENABLED
    XslNumericPeer source = {0};
    if (!xsl_peer_remote(fd, &source)) return 0;
#else
    (void)fd;
    (void)external_addr;
    (void)outbound_host;
    (void)outbound_port;
#endif
    if (length < 2) return 0;
    size_t count = (size_t)payload[0] | ((size_t)payload[1] << 8);
    if (count > PEERS_MAX) return 0;
    size_t offset = 2;
    for (size_t i = 0; i < count; ++i) {
        if (length - offset < 2) return 0;
        size_t n = (size_t)payload[offset] | ((size_t)payload[offset + 1] << 8);
        offset += 2;
        if (!n || n > PEER_ADDRESS_MAX || n > length - offset ||
            memchr(payload + offset, '\0', n)) return 0;
        char address[PEER_ADDRESS_MAX + 1];
        memcpy(address, payload + offset, n);
        address[n] = '\0';
#ifdef XSL_FOLLOW_ENABLED
        if (gossip_address(address, &source)) {
#else
        if (numeric_peer_address(address)) {
#endif
            /* A peer may gossip our own HELLO address back to us. Do not
             * retain it as a candidate, especially for a port-zero bind. */
            if (!external_addr || strcmp(address, external_addr)) {
                if (xsl_store_peer_remember(store, address) < 0) return 0;
#ifdef XSL_FOLLOW_ENABLED
                int same_dial = 0;
                if (outbound_host && outbound_port) {
                    char peer_host[INET6_ADDRSTRLEN], peer_port[6];
                    same_dial = split_address(address, peer_host, sizeof peer_host, peer_port) &&
                                !strcmp(peer_host, outbound_host) &&
                                !strcmp(peer_port, outbound_port);
                }
                if (!same_dial) follow_discovered_peer(address);
#endif
            }
        }
        offset += n;
    }
    return offset == length;
}

/* admission_mutex protects the slot, IP count and socket lifetime. The
 * worker alone closes a registered descriptor; rotation only shuts it down. */
static void uncount_session(PeerTask *task)
{
    if (!task->active) return;
    IpSessions *ip = &sessions_by_ip[task->ip_slot];
    if (--ip->count == 0) ip->ip[0] = 0;
    --inbound_sessions;
    task->active = 0;
}

#ifdef XSL_FOLLOW_ENABLED
static int inbound_syncing(const PeerTask *p, int64_t now)
{
    return p->serving_sync || (p->last_sync_ms >= 0 && now - p->last_sync_ms < 15000) ||
           (p->relay && xsl_relay_inflight(p->relay, now));
}

static int evict_before(const PeerTask *a, const PeerTask *b, int64_t now)
{
    int sync_a = inbound_syncing(a, now), sync_b = inbound_syncing(b, now);
    if (sync_a != sync_b) return sync_a < sync_b;
    if (a->served_peers != b->served_peers) return a->served_peers > b->served_peers;
    int dup_a = sessions_by_ip[a->ip_slot].count > 1, dup_b = sessions_by_ip[b->ip_slot].count > 1;
    if (dup_a != dup_b) return dup_a > dup_b;
    return a->connected_ms < b->connected_ms;
}

static PeerTask *rotation_victim(int64_t now)
{
    if (!seed_mode && inbound_limit < 16) return NULL;
    PeerTask *best = NULL;
    for (size_t i = 0; i < INBOUND_WORKERS; ++i) {
        PeerTask *p = inbound_workers[i];
        if (!p || !p->active) continue;
        if (!seed_mode && (inbound_syncing(p, now) || now - p->connected_ms < 300000)) continue;
        if (!best || evict_before(p, best, now)) best = p;
    }
    return best;
}

/* The accept loop calls this every five seconds. The admission lock pins
 * the task and descriptor; the relay lock prevents racing new body claims. */
static void rotate_idle_seed_peers(int64_t now)
{
    if (!seed_mode || now < 0) return;
    XslNumericPeer candidates[XSL_FOLLOW_MAX];
    size_t community = xsl_relay_community(candidates);
    if (community < 4) return;
    pthread_mutex_lock(&admission_mutex);
    size_t soft = inbound_limit > 1 ? inbound_limit / 2 : 1;
    for (unsigned n = 0; n < 4 && inbound_sessions > soft; ++n) {
        PeerTask *oldest = NULL;
        for (size_t i = 0; i < INBOUND_WORKERS; ++i) {
            PeerTask *p = inbound_workers[i];
            if (!p || !p->active || !p->relay || !p->served_peers ||
                now - p->connected_ms < 45000 || inbound_syncing(p, now) ||
                (oldest && p->connected_ms >= oldest->connected_ms)) continue;
            XslNumericPeer remote;
            if (!xsl_peer_remote(p->fd, &remote)) continue;
            size_t gossipable = 0;
            for (size_t j = 0; j < community; ++j)
                if (xsl_peer_gossip_scope(&candidates[j], &remote)) ++gossipable;
            if (gossipable >= 4) oldest = p;
        }
        if (!oldest || !xsl_relay_retire_idle(oldest->relay, now)) break;
        (void)shutdown(oldest->fd, SHUT_RDWR);
        uncount_session(oldest);
    }
    pthread_mutex_unlock(&admission_mutex);
}

/* Called without a relay lock. Admission can inspect an in-flight body
 * safely until the session owner clears this pointer before freeing it. */
static void identify_inbound_relay(PeerTask *peer, XslRelayPeer *relay)
{
    if (!peer) return;
    pthread_mutex_lock(&admission_mutex);
    peer->relay = relay;
    pthread_mutex_unlock(&admission_mutex);
}

static void record_peer_list(PeerTask *peer)
{
    if (!peer) return;
    pthread_mutex_lock(&admission_mutex);
    if (peer->active) peer->served_peers = 1;
    pthread_mutex_unlock(&admission_mutex);
}

static void mark_sync_serving(PeerTask *peer, int serving)
{
    if (!peer) return;
    pthread_mutex_lock(&admission_mutex);
    if (peer->active) {
        peer->serving_sync = serving;
        int64_t now = clock_ms();
        if (now >= 0) peer->last_sync_ms = now;
    }
    pthread_mutex_unlock(&admission_mutex);
}
#endif

static int claim_session(PeerTask *task)
{
    int allowed = 0;
    int64_t now = clock_ms();
    if (now < 0) return 0;
    pthread_mutex_lock(&admission_mutex);
    if (!inbound_limit) goto done;
    /* Keep retirement overhead bounded even when a busy seed rotates rapidly. */
    if (inbound_workers_count >= inbound_limit + INBOUND_DRAIN_MAX) goto done;
    size_t worker = 0;
    while (worker < INBOUND_WORKERS && inbound_workers[worker]) ++worker;
    if (worker == INBOUND_WORKERS) goto done;

    const char *ip = task->remote_ip;
    size_t ip_slot = 0;
    while (ip_slot < INBOUND_MAX &&
           (!sessions_by_ip[ip_slot].count || strcmp(sessions_by_ip[ip_slot].ip, ip))) ++ip_slot;
    if (ip_slot < INBOUND_MAX && sessions_by_ip[ip_slot].count >= INBOUND_PER_IP_MAX) {
#ifdef XSL_FOLLOW_ENABLED
        if (strncmp(ip, "127.", 4) && strcmp(ip, "::1")) goto done;
#else
        goto done;
#endif
    }
    if (inbound_sessions >= inbound_limit) {
#ifdef XSL_FOLLOW_ENABLED
        PeerTask *victim = rotation_victim(now);
        if (!victim) goto done;
        (void)shutdown(victim->fd, SHUT_RDWR);
        uncount_session(victim);
#else
        goto done;
#endif
    }
    if (ip_slot == INBOUND_MAX) {
        for (ip_slot = 0; ip_slot < INBOUND_MAX && sessions_by_ip[ip_slot].count; ++ip_slot) {}
        if (ip_slot == INBOUND_MAX) goto done;
    }
    if (!sessions_by_ip[ip_slot].count)
        (void)snprintf(sessions_by_ip[ip_slot].ip, sizeof sessions_by_ip[ip_slot].ip, "%s", ip);
    ++sessions_by_ip[ip_slot].count;
    ++inbound_sessions;
    task->slot = worker;
    task->ip_slot = ip_slot;
    task->active = 1;
    task->connected_ms = now;
    task->last_sync_ms = -1;
    inbound_workers[worker] = task;
    ++inbound_workers_count;
    allowed = 1;
done:
    pthread_mutex_unlock(&admission_mutex);
    return allowed;
}

static void release_session(PeerTask *task)
{
    pthread_mutex_lock(&admission_mutex);
    uncount_session(task);
    inbound_workers[task->slot] = NULL;
    --inbound_workers_count;
    close(task->fd);
    pthread_cond_signal(&admission_changed);
    pthread_mutex_unlock(&admission_mutex);
}

static void stop_inbound(void)
{
    pthread_mutex_lock(&admission_mutex);
    for (size_t i = 0; i < INBOUND_WORKERS; ++i)
        if (inbound_workers[i]) (void)shutdown(inbound_workers[i]->fd, SHUT_RDWR);
    while (inbound_workers_count) pthread_cond_wait(&admission_changed, &admission_mutex);
    pthread_mutex_unlock(&admission_mutex);
}

static void *peer_worker(void *opaque)
{
    PeerTask *task = opaque;
    XslStore *store = NULL;
    int flags = fcntl(task->fd, F_GETFL);
    if (flags >= 0 && fcntl(task->fd, F_SETFL, flags | O_NONBLOCK) == 0 &&
        xsl_store_open(task->database, task->network, &store) == XSL_STORE_OK) {
        (void)run_session(task->fd, task->network, store, task->external_addr, NULL, NULL, task, NULL);
        xsl_store_close(store);
    }
    release_session(task);
    free(task->database);
    free(task->external_addr);
    free(task);
    return NULL;
}

#ifdef XSL_FOLLOW_ENABLED
enum { SYNC_TICK_MS = 15000, HEADER_REPLY_MS = 15000, HEADER_INTERVAL_MS = 5000,
       HEADER_PAGES_MAX = 256 };
#ifndef XSL_LIVE_HEADER_PAGE
#define XSL_LIVE_HEADER_PAGE XSL_HEADERS_MAX
#endif

typedef struct {
    uint8_t locator[XSL_LOCATOR_BYTES];
    XslHash target, cursor;
    size_t len;
    unsigned pages;
    int64_t expires, retry_after, next_poll;
    int validating, continuation, has_target, outbound;
} HeaderRequest;

enum { PING_INTERVAL_MS = 30000, PING_TIMEOUT_MS = 30000 };
typedef struct {
    int64_t last_read, ping_expires, next_peer_poll;
    uint8_t token[8];
    int handshaken;
} Heartbeat;

static void endpoint_text(char *out, size_t capacity, const char *host, const char *port)
{
    (void)snprintf(out, capacity, strchr(host, ':') ? "[%s]:%s" : "%s:%s",
                   host, port);
}

static int keepalive(int fd, XslNetwork net, XslRelayPeer *peer, Heartbeat *hb, int64_t now)
{
    if (!hb->handshaken) return now - hb->last_read < IO_TIMEOUT_MS;
    if (hb->ping_expires) return now < hb->ping_expires;
    if (now - hb->last_read < PING_INTERVAL_MS) return 1;
    uint64_t token = (uint64_t)now ^ xsl_relay_id(peer);
    for (size_t i = 0; i < sizeof hb->token; ++i)
        hb->token[i] = (uint8_t)(token >> (8 * i));
    if (!send_frame(fd, net, XSL_P2P_MSG_PING, hb->token, sizeof hb->token)) return 0;
    hb->ping_expires = now + PING_TIMEOUT_MS;
    return 1;
}

/* Use the last verified page as the first locator entry even on a fork;
 * keep the existing best-path entries and genesis fallback. */
static int send_header_request(int fd, XslNetwork net, XslStore *store,
                               HeaderRequest *r, int64_t now, const uint8_t *cursor)
{
    if (!xsl_peer_locator(store, r->locator, &r->len)) return 0;
    if (cursor && memcmp(cursor, r->locator + 2, XSL_HASH_SIZE)) {
        size_t count = (r->len - 2) / XSL_HASH_SIZE;
        if (count < XSL_LOCATOR_MAX) {
            memmove(r->locator + 2 + XSL_HASH_SIZE, r->locator + 2, count * XSL_HASH_SIZE);
            r->len += XSL_HASH_SIZE;
            ++count;
        } else {
            memmove(r->locator + 2 + XSL_HASH_SIZE, r->locator + 2, (count - 2) * XSL_HASH_SIZE);
        }
        memcpy(r->locator + 2, cursor, XSL_HASH_SIZE);
        r->locator[0] = (uint8_t)count;
        r->locator[1] = 0;
    }
    if (!send_frame(fd, net, XSL_P2P_MSG_GET_HEADERS, r->locator, r->len)) return 0;
    r->expires = now + HEADER_REPLY_MS;
    r->retry_after = now + HEADER_INTERVAL_MS;
    ++r->pages;
    return 1;
}

static int advance_headers(int fd, XslNetwork net, XslStore *store, HeaderRequest *r, int64_t now)
{
    if (!r->continuation || now < r->retry_after) return 1;
    r->continuation = 0;
    XslIndexedHeader known;
    if (r->has_target && (xsl_store_header(store, r->target, &known) ||
                          xsl_store_invalid_header(store, r->target) != 0)) return 1;
    return send_header_request(fd, net, store, r, now, r->cursor);
}


/* An unknown announced dependency can request headers before the next
 * periodic tick. The socket thread remains the only writer. */
static int request_ancestry(int fd, XslNetwork net, XslStore *store, HeaderRequest *pending,
                            const uint8_t *body, size_t len)
{
    int64_t now = clock_ms();
    if (now < 0 || now < pending->expires || now < pending->retry_after ||
        pending->validating || pending->continuation || len <= XSL_HEADER_SIZE) return 1;
    XslHeader raw;
    XslIndexedHeader known;
    XslHash id;
    if (xsl_header_decode(body, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK ||
        xsl_store_block_validated(store, raw.prev_hash) != 0) return 1;
    xsl_header_id(&raw, id);
    if (xsl_store_header(store, id, &known) || xsl_store_invalid_header(store, id) != 0) return 1;
    memcpy(pending->target, id, XSL_HASH_SIZE);
    pending->has_target = 1;
    pending->pages = 0;
    return send_header_request(fd, net, store, pending, now, NULL);
}

typedef struct {
    XslHash requested, batch_tip;
    int64_t expires, retry_after;
    int submitted;
} BodyRequest;

/* Follow the verified best path, only through this peer's validated batch.
 * Keep one request in flight until the exact body is durable, not just read. */
static int download_body(int fd, XslNetwork net, XslStore *store, XslRelayPeer *peer,
                         BodyRequest *pending, int64_t now)
{
    enum { BODY_REPLY_MS = 15000 };
    XslHash peer_tip, missing;
    uint64_t height;
    if (!xsl_relay_download_tip(peer, peer_tip, &height)) return 1;
    if (pending->expires) {
        int present = xsl_store_block_validated(store, pending->requested);
        if (present < 0) return 0;
        if (!present && now < pending->expires) return 1;
        pending->expires = 0;
        xsl_relay_release(peer);
        pending->retry_after = !present ? now + SYNC_TICK_MS : 0;
    }
    if (now < pending->retry_after && !memcmp(pending->batch_tip, peer_tip, XSL_HASH_SIZE))
        return 1;
    pending->retry_after = 0;
    int found = xsl_store_next_body_through(store, height, peer_tip, missing);
    if (found <= 0) return found == 0;
    if (!xsl_relay_claim(peer, missing, now, now + BODY_REPLY_MS)) return 1;
    memcpy(pending->requested, missing, XSL_HASH_SIZE);
    memcpy(pending->batch_tip, peer_tip, XSL_HASH_SIZE);
    pending->expires = now + BODY_REPLY_MS;
    pending->submitted = 0;
    return send_frame(fd, net, XSL_P2P_MSG_GET_BLOCK, missing, XSL_HASH_SIZE);
}

/* Poll on Rust's cadence without replacing an ancestry/continuation request.
 * A lagging inbound peer isn't useful for header repair. An outbound peer is
 * polled even if its HELLO advertised an old height. */
static int repair_tick(int fd, XslNetwork net, XslStore *store, XslRelayPeer *peer,
                       HeaderRequest *headers, BodyRequest *body, int64_t now)
{
    if (!headers->next_poll || now < headers->next_poll) return 1;
    headers->next_poll = now + SYNC_TICK_MS;
    if (!download_body(fd, net, store, peer, body, now)) return 0;
    if (now < headers->expires || now < headers->retry_after ||
        headers->validating || headers->continuation) return 1;
    if (!headers->outbound) {
        XslIndexedHeader best;
        if (!xsl_store_best_header(store, &best, NULL)) return 0;
        if (xsl_relay_height(peer) < best.height) return 1;
    }
    headers->has_target = 0;
    headers->pages = 0;
    return send_header_request(fd, net, store, headers, now, NULL);
}

static int is_requested(const BodyRequest *pending, const uint8_t *payload, size_t len)
{
    XslHeader raw;
    XslHash id;
    if (!pending->expires || clock_ms() >= pending->expires || len <= XSL_HEADER_SIZE ||
        xsl_header_decode(payload, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK)
        return 0;
    xsl_header_id(&raw, id);
    return !memcmp(id, pending->requested, XSL_HASH_SIZE);
}

/* Caller has pinned the latest active tip and holds the pool mutex. */
static int prune_pool_locked(XslStore *store, const XslIndexedHeader *tip, uint64_t now)
{
    if (pool_tip_known && !memcmp(pool_tip, tip->id, XSL_HASH_SIZE)) {
        (void)xsl_mempool_prune_expired(mempool, now);
        return 1;
    }
    size_t removed;
    uint64_t height = tip->height == UINT64_MAX ? UINT64_MAX : tip->height + 1;
    if (!xsl_mempool_prune(mempool, now, height, xsl_store_utxo, store, &removed)) return 0;
    if (removed) fprintf(stderr, "Removed %zu stale or expired mempool entries.\n", removed);
    memcpy(pool_tip, tip->id, XSL_HASH_SIZE);
    pool_tip_known = 1;
    return 1;
}

static void prune_after_tip(XslStore *store)
{
    int64_t now = clock_ms();
    if (now < 0) return;
    pthread_mutex_lock(&mempool_mutex);
    int occupied = xsl_mempool_count(mempool) || xsl_mempool_dsproofs(mempool, NULL, 0);
    pthread_mutex_unlock(&mempool_mutex);
    if (!occupied || !xsl_store_tip_guard_begin(store)) return;
    XslIndexedHeader current;
    if (xsl_store_tip(store, &current)) {
        pthread_mutex_lock(&mempool_mutex);
        (void)prune_pool_locked(store, &current, (uint64_t)(now / 1000));
        pthread_mutex_unlock(&mempool_mutex);
    }
    (void)xsl_store_read_end(store);
}

static XslMempoolStatus admit_current_tx(XslNetwork net, XslStore *store,
                                            const uint8_t *bytes, size_t size,
                                            XslHash id, uint64_t *fee,
                                            XslBlockStatus *validation, int *stale)
{
    XslIndexedHeader tip, current;
    XslMempoolPreflight *candidate = NULL;
    *validation = XSL_BLOCK_BACKEND;
    *stale = 0;
    XslMempoolStatus status = XSL_MEMPOOL_BACKEND;

    if (!xsl_store_read_begin(store)) return XSL_MEMPOOL_BACKEND;
    if (xsl_store_tip(store, &tip) && tip.height < UINT64_MAX)
        status = xsl_mempool_preflight(net, bytes, size, tip.height + 1,
                                       xsl_store_utxo, store, validation, &candidate);
    if (!xsl_store_read_end(store)) status = XSL_MEMPOOL_BACKEND;
    if (status == XSL_MEMPOOL_ACCEPTED)
        status = xsl_mempool_verify(candidate, xsl_verify_signature_reference, NULL, validation);

    if (status == XSL_MEMPOOL_ACCEPTED) {
        int64_t now = clock_ms();
        if (now < 0 || !xsl_store_tip_guard_begin(store)) status = XSL_MEMPOOL_BACKEND;
        else {
            if (!xsl_store_tip(store, &current)) status = XSL_MEMPOOL_BACKEND;
            else if (memcmp(current.id, tip.id, XSL_HASH_SIZE)) {
                *stale = 1;
                status = XSL_MEMPOOL_BACKEND;
            } else {
                pthread_mutex_lock(&mempool_mutex);
                if (prune_pool_locked(store, &current, (uint64_t)(now / 1000)))
                    status = xsl_mempool_commit(mempool, candidate, (uint64_t)(now / 1000),
                                                validation, id, fee);
                else status = XSL_MEMPOOL_BACKEND;
                pthread_mutex_unlock(&mempool_mutex);
            }
            if (!xsl_store_read_end(store)) status = XSL_MEMPOOL_BACKEND;
        }
    }
    xsl_mempool_preflight_free(candidate);
    return status;
}

static int verify_relay_signature(void *ctx, const uint8_t key[XSL_SQISIGN_KEY_BYTES],
                                 const XslHash digest, const uint8_t sig[XSL_SQISIGN_SIG_BYTES])
{
    return xsl_sqi_mempool_hints(key, sig) &&
           xsl_verify_signature_reference(ctx, key, digest, sig) == 1;
}

/* Match Rust's relay-only public-key checks for unused cosigners. This is
 * not a consensus rule: blocks still use the unmodified verifier. */
static int bump_cosigners(const uint8_t *bundle, size_t len)
{
    XslTxBumpWire bump;
    XslTxWire tx;
    XslWireAuth authors[XSL_MAX_TX_IO];
    XslTxFields fields = {.authors = authors};
    if (xsl_tx_bump_inspect(bundle, len, &bump) != XSL_WIRE_OK ||
        xsl_read_tx_fields(bundle, bump.tx_len, &fields, &tx) != XSL_WIRE_OK) return 0;
    for (size_t i = 0; i < tx.auth_count; ++i) {
        const XslWireAuth *auth = &authors[i];
        if (auth->version != 2) continue;
        size_t next = 0;
        for (size_t j = 0; j < auth->key_count; ++j) {
            if (next < auth->threshold && auth->signatures[next * (1 + XSL_SQISIGN_SIG_BYTES)] == j)
                ++next;
            else if (!xsl_sqi_validate_public_curve(auth->keys + j * XSL_SQISIGN_KEY_BYTES))
                return 0;
        }
    }
    return 1;
}

static void relay_local_dsproofs(uint64_t origin, const uint8_t *raw, size_t len,
                                  const XslDsProofSummary *rows, size_t n)
{
    if (!n) return;
    uint8_t *buffer = malloc(XSL_MAX_DSPROOF_BYTES);
    if (!buffer) return;
    for (size_t i = 0; i < n; ++i) {
        XslDsProofWire proof = {.point = rows[i].point, .conflicting_tx = raw, .tx_len = len};
        memcpy(proof.original_id, rows[i].original_id, XSL_HASH_SIZE);
        size_t written = xsl_dsproof_encode(&proof, buffer, XSL_MAX_DSPROOF_BYTES);
        if (written) xsl_relay_dsproof(origin, buffer, written);
    }
    free(buffer);
}

static XslMempoolStatus admit_current_bump(XslNetwork net, XslStore *store,
                                           const uint8_t *raw, size_t len,
                                           XslRbfOutcome *out, int *stale, uint64_t origin)
{
    XslIndexedHeader tip, current;
    XslMempoolBump *candidate = NULL;
    *out = (XslRbfOutcome){.validation = XSL_BLOCK_BACKEND};
    *stale = 0;
    XslMempoolStatus status = XSL_MEMPOOL_BACKEND;
    if (!xsl_store_read_begin(store)) return status;
    if (xsl_store_tip(store, &tip) && tip.height < UINT64_MAX)
        status = xsl_mempool_bump_prepare(net, raw, len, tip.height + 1, xsl_store_utxo, store,
                                          &out->validation, &candidate);
    if (!xsl_store_read_end(store)) status = XSL_MEMPOOL_BACKEND;
    if (status == XSL_MEMPOOL_ACCEPTED)
        status = xsl_mempool_bump_verify(candidate, verify_relay_signature, NULL, &out->validation);
    if (status == XSL_MEMPOOL_ACCEPTED && !bump_cosigners(raw, len)) {
        out->validation = XSL_BLOCK_POLICY;
        status = XSL_MEMPOOL_INVALID;
    }
    XslDsProofSummary *alerts = NULL;
    if (status == XSL_MEMPOOL_ACCEPTED) {
        alerts = malloc(XSL_MAX_TX_IO * sizeof *alerts);
        int64_t now = clock_ms();
        if (now < 0 || !xsl_store_tip_guard_begin(store)) status = XSL_MEMPOOL_BACKEND;
        else {
            if (!xsl_store_tip(store, &current)) status = XSL_MEMPOOL_BACKEND;
            else if (memcmp(current.id, tip.id, XSL_HASH_SIZE)) {
                *stale = 1;
                status = XSL_MEMPOOL_BACKEND;
            } else {
                pthread_mutex_lock(&mempool_mutex);
                if (prune_pool_locked(store, &current, (uint64_t)(now / 1000)))
                    status = xsl_mempool_bump_commit(mempool, candidate, (uint64_t)(now / 1000), out,
                                                     alerts, alerts ? XSL_MAX_TX_IO : 0);
                else status = XSL_MEMPOOL_BACKEND;
                pthread_mutex_unlock(&mempool_mutex);
            }
            if (!xsl_store_read_end(store)) status = XSL_MEMPOOL_BACKEND;
        }
    }
    if (status == XSL_MEMPOOL_INVALID && out->alert_count)
        relay_local_dsproofs(origin, raw, out->bytes, alerts, out->alert_count);
    free(alerts);
    xsl_mempool_bump_free(candidate);
    return status;
}

static int admit_current_dsproof(XslNetwork net, XslStore *store, const uint8_t *raw, size_t len)
{
    XslIndexedHeader tip;
    XslPendingDsProof *proof = NULL;
    XslMempoolStatus status = XSL_MEMPOOL_BACKEND;
    if (!xsl_store_read_begin(store)) return 0;
    if (xsl_store_tip(store, &tip) && tip.height < UINT64_MAX)
        status = xsl_mempool_dsproof_prepare(net, raw, len, tip.height + 1, xsl_store_utxo, store,
                                             &proof);
    if (!xsl_store_read_end(store)) status = XSL_MEMPOOL_BACKEND;
    if (status == XSL_MEMPOOL_ACCEPTED) {
        pthread_mutex_lock(&mempool_mutex);
        int wanted = xsl_mempool_dsproof_wants(mempool, proof);
        pthread_mutex_unlock(&mempool_mutex);
        status = wanted ? xsl_mempool_dsproof_verify(proof, verify_relay_signature, NULL)
                        : XSL_MEMPOOL_ALREADY_KNOWN;
    }
    int accepted = 0;
    if (status == XSL_MEMPOOL_ACCEPTED && xsl_store_tip_guard_begin(store)) {
        XslIndexedHeader current;
        int64_t now = clock_ms();
        if (now >= 0 && xsl_store_tip(store, &current) &&
            !memcmp(current.id, tip.id, XSL_HASH_SIZE)) {
            pthread_mutex_lock(&mempool_mutex);
            if (prune_pool_locked(store, &current, (uint64_t)(now / 1000)))
                accepted = xsl_mempool_dsproof_commit(mempool, proof) == XSL_MEMPOOL_ACCEPTED;
            pthread_mutex_unlock(&mempool_mutex);
        }
        if (!xsl_store_read_end(store)) accepted = 0;
    }
    xsl_mempool_dsproof_free(proof);
    return accepted;
}

/* Admission rejects the conflict regardless of proof delivery. This
 * side effect is deliberately skipped by offline reorg readmission. */
static XslMempoolStatus originate_conflict(XslNetwork net, XslStore *store, uint64_t origin,
                                             const uint8_t *raw, size_t len, XslMempoolStatus initial,
                                             XslBlockStatus *validation)
{
    if (initial != XSL_MEMPOOL_CONFLICT &&
        !(initial == XSL_MEMPOOL_INVALID &&
          (*validation == XSL_BLOCK_FEE || *validation == XSL_BLOCK_POLICY))) return initial;

    XslPendingDsProof *pending = NULL;
    XslIndexedHeader tip;
    XslMempoolStatus checked = XSL_MEMPOOL_BACKEND;
    if (!xsl_store_read_begin(store)) return initial;
    if (xsl_store_tip(store, &tip) && tip.height < UINT64_MAX)
        checked = xsl_mempool_dsproof_prepare_tx(net, raw, len, tip.height + 1,
                                                 xsl_store_utxo, store, &pending);
    if (!xsl_store_read_end(store)) checked = XSL_MEMPOOL_BACKEND;
    if (checked != XSL_MEMPOOL_ACCEPTED) goto done;

    int conflict;
    pthread_mutex_lock(&mempool_mutex);
    size_t alerts = xsl_mempool_dsproof_candidates(mempool, pending, &conflict);
    pthread_mutex_unlock(&mempool_mutex);
    if (!conflict) goto done;
    initial = XSL_MEMPOOL_CONFLICT;
    if (!alerts) goto done;
    checked = xsl_mempool_dsproof_verify(pending, verify_relay_signature, NULL);
    if (checked != XSL_MEMPOOL_ACCEPTED) {
        if (checked == XSL_MEMPOOL_INVALID) {
            *validation = XSL_BLOCK_SIGNATURE;
            initial = checked;
        }
        goto done;
    }

    XslDsProofSummary *rows = malloc(XSL_MAX_TX_IO * sizeof *rows);
    size_t n = 0;
    if (rows && xsl_store_tip_guard_begin(store)) {
        int64_t now = clock_ms();
        XslIndexedHeader active;
        if (now >= 0 && xsl_store_tip(store, &active) && !memcmp(tip.id, active.id, XSL_HASH_SIZE)) {
            pthread_mutex_lock(&mempool_mutex);
            if (prune_pool_locked(store, &active, (uint64_t)(now / 1000)))
                n = xsl_mempool_dsproof_commit_local(mempool, pending, rows, XSL_MAX_TX_IO);
            pthread_mutex_unlock(&mempool_mutex);
        }
        if (!xsl_store_read_end(store)) n = 0;
    }
    relay_local_dsproofs(origin, raw, len, rows, n);
    free(rows);
done:
    xsl_mempool_dsproof_free(pending);
    return initial;
}

enum { REORG_BODY_BUDGET = 4096, REORG_TX_BUDGET = 4096 };

typedef struct {
    XslNetwork net;
    XslStore *store;
    size_t visited, restored;
    int unavailable;
} Requeue;

static void requeue_spend(void *opaque, const uint8_t *bytes, size_t body_len, size_t size)
{
    (void)body_len;
    Requeue *job = opaque;
    if (stopping || job->unavailable || job->visited == REORG_TX_BUDGET ||
        !size || bytes[0] != 0) return; /* Skip the validated coinbase. */
    ++job->visited;
    XslHash id;
    uint64_t fee;
    XslBlockStatus validation;
    int stale;
    XslMempoolStatus status = admit_current_tx(job->net, job->store, bytes, size, id, &fee,
                                               &validation, &stale);
    if (status == XSL_MEMPOOL_ACCEPTED) {
        ++job->restored;
        xsl_relay_requeued(id, bytes, size);
    } else if (status == XSL_MEMPOOL_BACKEND) job->unavailable = 1;
}

static void requeue_detached(XslNetwork net, XslStore *store, const XslDisconnectedBranch *detached)
{
    uint8_t *buffer = malloc(XSL_MAX_BLOCK_BYTES);
    if (!buffer) return;
    Requeue job = {.net = net, .store = store};
    XslIndexedHeader at = detached->previous_tip;
    size_t bodies = 0;
    /* Rust visits the old tip first, walking down to the fork point, with
     * normal wire order inside a block. Bodies are retained by immutable
     * hash; admission independently guards the currently active snapshot. */
    while (at.height > detached->fork_height && !stopping && !job.unavailable &&
           bodies < REORG_BODY_BUDGET && job.visited < REORG_TX_BUDGET) {
        size_t length;
        XslBlockWire block;
        if (xsl_store_block(store, at.id, buffer, XSL_MAX_BLOCK_BYTES, &length) != 1 ||
            xsl_scan_block(buffer, length, &block, requeue_spend, &job) != XSL_WIRE_OK)
            break;
        ++bodies;
        if (at.height - 1 == detached->fork_height) break;
        XslIndexedHeader parent;
        if (!xsl_store_header(store, at.header.prev_hash, &parent) ||
            parent.height != at.height - 1) break;
        at = parent;
    }
    free(buffer);
    if (job.restored)
        fprintf(stderr, "Readmitted %zu detached mempool transactions.\n", job.restored);
    if (bodies == REORG_BODY_BUDGET || job.visited == REORG_TX_BUDGET)
        fputs("Detached mempool readmission reached its work limit.\n", stderr);
}

typedef struct {
    const char *database, *external, *listen_port;
    const struct sockaddr *listener;
    socklen_t listener_length;
    XslNetwork network;
    const XslNumericPeer *excluded_observer;
} FeelerContext;

static FeelerContext feeler_context;
static XslPeerFeelers *feelers;
static int mining_endpoint_is_self(const XslNumericPeer *, const struct sockaddr *,
                                  socklen_t, const char *, const char *);

static void verify_peer_reachability(uint64_t session, const char *advertised,
                                     const XslNumericPeer *remote)
{
    char host[PEER_ADDRESS_MAX + 1], port[6];
    XslNumericPeer endpoint;
    if (feelers && split_address(advertised, host, sizeof host, port) &&
        (*advertised != '[' || strchr(host, ':')) &&
        xsl_feeler_candidate(host, port, remote, &endpoint) &&
        !xsl_relay_ip_banned(endpoint.host) &&
        (!feeler_context.excluded_observer ||
         !xsl_peer_same(&endpoint, feeler_context.excluded_observer)) &&
        !mining_endpoint_is_self(&endpoint, feeler_context.listener, feeler_context.listener_length,
                                feeler_context.listen_port, feeler_context.external))
        xsl_feeler_enqueue(feelers, session, &endpoint);
}

static int allow_verified_peer(const char *numeric_host)
{
    return !xsl_relay_ip_banned(numeric_host);
}

static void publish_feeler(void *opaque, uint64_t session, const XslNumericPeer *endpoint)
{
    const FeelerContext *ctx = opaque;
    if (xsl_relay_ip_banned(endpoint->host)) return;
    XslStore *store = NULL;
    if (xsl_store_open(ctx->database, ctx->network, &store) != XSL_STORE_OK) return;
    char advertised[PEER_ADDRESS_MAX + 1];
    endpoint_text(advertised, sizeof advertised, endpoint->host, endpoint->port);
    if (xsl_relay_feeler(session, advertised) &&
        xsl_store_peer_remember(store, advertised) >= 0) {
        XslFollowPeer peer = {0};
        (void)snprintf(peer.host, sizeof peer.host, "%s", endpoint->host);
        (void)snprintf(peer.port, sizeof peer.port, "%s", endpoint->port);
        pthread_mutex_lock(&follow_manager_mutex);
        xsl_follow_offer_verified(follow_manager, &peer, clock_ms(), allow_verified_peer);
        pthread_mutex_unlock(&follow_manager_mutex);
    }
    xsl_store_close(store);
}

static int relay_ready(int fd, XslNetwork net, XslStore *store, XslRelayPeer *peer,
                       HeaderRequest *ancestry, BodyRequest *download, Heartbeat *heartbeat,
                       uint8_t *payload, XslFollowLink *link)
{
    for (;;) {
        struct pollfd events[] = {{fd, POLLIN, 0}, {xsl_relay_wake_fd(peer), POLLIN, 0}};
        int64_t now = clock_ms();
        if (now < 0 || !keepalive(fd, net, peer, heartbeat, now) ||
            !advance_headers(fd, net, store, ancestry, now)) return 0;
        if (heartbeat->handshaken && heartbeat->next_peer_poll &&
            now >= heartbeat->next_peer_poll) {
            if (!send_frame(fd, net, XSL_P2P_MSG_GET_PEERS, NULL, 0)) return 0;
            heartbeat->next_peer_poll = now + 30000;
        }
        xsl_relay_tick();
        if (download->expires && now >= download->expires &&
            !download_body(fd, net, store, peer, download, now)) return 0;
        if (!repair_tick(fd, net, store, peer, ancestry, download, now)) return 0;
        int sync_idle = !download->expires && !ancestry->expires &&
                        !ancestry->validating && !ancestry->continuation;
        if (xsl_follow_seed_due(link, now, sync_idle) &&
            xsl_store_read_begin(store)) {
            XslIndexedHeader active, best;
            int caught_up = xsl_store_tip(store, &active) && xsl_store_best_header(store, &best, NULL) &&
                            !memcmp(active.id, best.id, XSL_HASH_SIZE);
            caught_up = xsl_store_read_end(store) && caught_up;
            if (caught_up && xsl_follow_seed_retire(link, now)) return 0;
        }
        int64_t deadline = heartbeat->ping_expires ? heartbeat->ping_expires :
                           heartbeat->last_read +
                               (heartbeat->handshaken ? PING_INTERVAL_MS : IO_TIMEOUT_MS);
        if (download->expires && download->expires < deadline) deadline = download->expires;
        if (ancestry->next_poll && ancestry->next_poll < deadline) deadline = ancestry->next_poll;
        if (ancestry->continuation && ancestry->retry_after < deadline)
            deadline = ancestry->retry_after;
        int wait_ms = (int)(deadline - now);
        if (wait_ms > 200) wait_ms = 200; /* Dandelion embargo maintenance cadence. */
        int ready = poll(events, 2, wait_ms);
        if (ready < 0 && errno == EINTR) continue;
        if (ready == 0) continue;
        if (ready < 0) return 0;
        if (events[1].revents & POLLIN) {
            XslHash ids[XSL_RELAY_QUEUE];
            size_t n = xsl_relay_take(peer, ids, XSL_RELAY_QUEUE);
            for (size_t i = 0; i < n; ++i) {
                size_t len;
                int found = xsl_store_block(store, ids[i], payload, XSL_MAX_BLOCK_BYTES, &len);
                if (found < 0 || (found && !send_frame(fd, net, XSL_P2P_MSG_BLOCK, payload, len)))
                    return 0;
            }
            XslRelayTx txs[XSL_RELAY_TX_QUEUE];
            size_t tx_count = xsl_relay_take_txs(peer, txs, XSL_RELAY_TX_QUEUE);
            for (size_t i = 0; i < tx_count; ++i) {
                int sent = send_frame(fd, net, txs[i].kind, txs[i].bytes, txs[i].len);
                xsl_relay_tx_free(&txs[i]);
                if (!sent) {
                    for (size_t j = i + 1; j < tx_count; ++j) xsl_relay_tx_free(&txs[j]);
                    return 0;
                }
            }
            size_t new_batch;
            if (xsl_relay_take_headers(peer, &new_batch)) {
                uint64_t height;
                ancestry->validating = 0;
                ancestry->continuation = new_batch == XSL_LIVE_HEADER_PAGE &&
                    ancestry->pages < HEADER_PAGES_MAX &&
                    xsl_relay_download_tip(peer, ancestry->cursor, &height);
            }
            now = clock_ms();
            if (now < 0 || !download_body(fd, net, store, peer, download, now)) return 0;
        }
        if (events[0].revents & POLLIN) return 1;
        if (events[0].revents & (POLLHUP | POLLERR | POLLNVAL)) return 0;
    }
}
#endif

static int run_session(int fd, XslNetwork net, XslStore *store, const char *external_addr,
                       const char *outbound_host, const char *outbound_port, PeerTask *inbound,
                       struct XslFollowLink *link)
{
#ifndef XSL_FOLLOW_ENABLED
    (void)link;
#endif
    int handshaken = 0;
#ifdef XSL_FOLLOW_ENABLED
    XslRelayPeer *relay = xsl_relay_open();
    if (!relay) return 0;
    identify_inbound_relay(inbound, relay);
    XslNumericPeer endpoint = {0};
    char remote[PEER_ADDRESS_MAX + 1] = {0}, dial[sizeof ((XslPeerReport *)0)->address] = {0};
    if (xsl_peer_remote(fd, &endpoint)) {
        endpoint_text(remote, sizeof remote, endpoint.host, endpoint.port);
        if (outbound_host) xsl_relay_set_endpoint(relay, &endpoint);
    }
    if (outbound_host) endpoint_text(dial, sizeof dial, outbound_host, outbound_port);
    xsl_relay_identify(relay, outbound_host ? dial : remote, outbound_host != NULL, clock_ms());
    xsl_relay_set_socket(relay, fd);
    xsl_relay_set_ip(relay, endpoint.host);
    if (xsl_relay_ip_banned(endpoint.host)) { xsl_relay_close(relay); return 0; }
    HeaderRequest ancestry = {.outbound = outbound_host != NULL};
    BodyRequest download = {0};
    Heartbeat heartbeat = {0};
    heartbeat.last_read = clock_ms();
#else
    (void)outbound_host;
    (void)outbound_port;
    (void)inbound;
#endif

    uint8_t *payload = malloc(XSL_P2P_MAX_FRAME_PAYLOAD);
    if (!payload) goto done;
    int ok = send_hello(fd, net, store, external_addr);
    RequestWindow window = {0};
    uint8_t header[XSL_P2P_FRAME_HEADER_SIZE];
    while (ok) {
#ifdef XSL_FOLLOW_ENABLED
        if (heartbeat.last_read < 0 ||
            !relay_ready(fd, net, store, relay, &ancestry, &download, &heartbeat, payload, link)) break;
#endif
        XslP2pFrameHeader frame;
        if (!transfer(fd, header, sizeof header, 0)) break;
        XslP2pStatus frame_status = xsl_p2p_frame_header_decode(net, header, sizeof header, &frame);
        if (frame_status != XSL_P2P_OK) {
#ifdef XSL_FOLLOW_ENABLED
            if (frame_status == XSL_P2P_BAD_MAGIC)
                (void)xsl_relay_penalize_ip(endpoint.host, 100, "bad P2P magic");
            else if (frame_status == XSL_P2P_OVERSIZED) {
                uint32_t length = (uint32_t)header[5] | ((uint32_t)header[6] << 8) |
                                  ((uint32_t)header[7] << 16) | ((uint32_t)header[8] << 24);
                char reason[96];
                (void)snprintf(reason, sizeof reason, "oversized P2P frame (%u bytes)", length);
                (void)xsl_relay_penalize_ip(endpoint.host, 100, reason);
            }
#endif
            break;
        }
        if (frame.kind == XSL_P2P_MSG_BLOCK && frame.payload_len > XSL_MAX_BLOCK_BYTES) {
#ifdef XSL_FOLLOW_ENABLED
            (void)xsl_relay_penalize_ip(endpoint.host, 100, "block payload exceeds MAX_BLOCK_SIZE");
#endif
            break;
        }
        if (frame.payload_len > XSL_P2P_MAX_FRAME_PAYLOAD) break;
        if (frame.payload_len && !transfer(fd, payload, frame.payload_len, 0)) break;
#ifdef XSL_FOLLOW_ENABLED
        if (!handshaken && frame.kind != XSL_P2P_MSG_HELLO &&
            frame.kind != XSL_P2P_MSG_PING && frame.kind != XSL_P2P_MSG_PONG) {
            char reason[96];
            (void)snprintf(reason, sizeof reason, "P2P message kind %u received before HELLO", frame.kind);
            if (xsl_relay_penalize_ip(endpoint.host, 25, reason)) break;
            continue;
        }
        heartbeat.last_read = clock_ms();
        if (heartbeat.last_read < 0) break;
        int matched_pong = frame.kind == XSL_P2P_MSG_PONG && heartbeat.ping_expires &&
                           frame.payload_len == sizeof heartbeat.token &&
                           !memcmp(payload, heartbeat.token, sizeof heartbeat.token);
        xsl_relay_traffic(relay, heartbeat.last_read,
                matched_pong ? heartbeat.last_read - (heartbeat.ping_expires - PING_TIMEOUT_MS) : -1);
#endif
        if (frame.kind == XSL_P2P_MSG_HELLO) {
            XslP2pHello peer;
            if (xsl_p2p_hello_decode(payload, frame.payload_len, &peer) != XSL_P2P_OK) {
#ifdef XSL_FOLLOW_ENABLED
                if (xsl_relay_penalize_ip(endpoint.host, 50, "malformed HELLO")) break;
                continue;
#else
                break;
#endif
            }
            if (handshaken) continue; /* Rust accepts one HELLO per session. */
            /* Record receipt before sending follow-up requests. A seed may
             * close after HELLO without accepting GET_PEERS or GET_HEADERS. */
            handshaken = 1;
#ifdef XSL_FOLLOW_ENABLED
            char claimed[PEER_ADDRESS_MAX + 1] = {0};
            const char *advertised = NULL;
            if (peer.address_len && !memchr(peer.address, 0, peer.address_len)) {
                memcpy(claimed, peer.address, peer.address_len);
                if (gossip_address(claimed, &endpoint)) advertised = claimed;
            }
            if (!advertised && outbound_host && xsl_peer_gossip_scope(&endpoint, &endpoint))
                advertised = remote;
            xsl_relay_hello(relay, peer.height, advertised);
            if (xsl_follow_community(link) && xsl_peer_gossip_scope(&endpoint, &endpoint))
                xsl_relay_mark_community(relay);
            if (!advertised && inbound && claimed[0])
                verify_peer_reachability(xsl_relay_id(relay), claimed, &endpoint);
            xsl_follow_hello(link);
            heartbeat.handshaken = 1;
            heartbeat.next_peer_poll = heartbeat.last_read + 30000;
            if (!send_frame(fd, net, XSL_P2P_MSG_GET_PEERS, NULL, 0)) break;
            ancestry.next_poll = heartbeat.last_read + SYNC_TICK_MS;
            /* A resumed body fetch may get an empty HEADERS reply. Use
             * HELLO only to identify a locally verified header. */
            XslIndexedHeader known;
            if (peer.height && xsl_store_header(store, peer.tip, &known) &&
                known.height == peer.height)
                xsl_relay_download_from(relay, &known);
            if (outbound_host) {
                fprintf(stderr, "Sync peer %s port %s connected.\n", outbound_host, outbound_port);
                if (!send_header_request(fd, net, store, &ancestry, heartbeat.last_read, NULL))
                    break;
            }
#endif
        } else if (frame.kind == XSL_P2P_MSG_PING) {
            if (frame.payload_len != 8) {
#ifdef XSL_FOLLOW_ENABLED
                if (xsl_relay_penalize_ip(endpoint.host, 50, "malformed PING")) break;
                continue;
#else
                break;
#endif
            }
            if (!send_frame(fd, net, XSL_P2P_MSG_PONG, payload, 8)) break;
#ifdef XSL_FOLLOW_ENABLED
        } else if (frame.kind == XSL_P2P_MSG_PONG) {
            if (frame.payload_len != 8) {
                if (xsl_relay_penalize_ip(endpoint.host, 50, "malformed PONG")) break;
                continue;
            }
            if (matched_pong) heartbeat.ping_expires = 0;
#endif
        } else if (handshaken && frame.kind == XSL_P2P_MSG_GET_HEADERS) {
            if (frame.payload_len < 2) {
#ifdef XSL_FOLLOW_ENABLED
                if (xsl_relay_penalize_ip(endpoint.host, 50, "malformed GET_HEADERS")) break;
                continue;
#else
                break;
#endif
            }
            size_t n = (size_t)payload[0] | ((size_t)payload[1] << 8);
            if (n > LOCATOR_MAX || frame.payload_len != 2 + n * XSL_HASH_SIZE) {
#ifdef XSL_FOLLOW_ENABLED
                if (xsl_relay_penalize_ip(endpoint.host, 50, "malformed GET_HEADERS")) break;
                continue;
#else
                break;
#endif
            }
            if (!take_request(&window, frame.kind)) continue;
#ifdef XSL_FOLLOW_ENABLED
            XslIndexedHeader remote_head;
            if (n && xsl_store_header(store, payload + 2, &remote_head))
                xsl_relay_seen(relay, remote_head.height);
#endif
#ifdef XSL_FOLLOW_ENABLED
            mark_sync_serving(inbound, 1);
#endif
            int headers_sent = send_headers(fd, net, store, payload, frame.payload_len);
#ifdef XSL_FOLLOW_ENABLED
            mark_sync_serving(inbound, 0);
#endif
            if (!headers_sent) break;
        } else if (handshaken && frame.kind == XSL_P2P_MSG_GET_BLOCK) {
            if (frame.payload_len != XSL_HASH_SIZE) {
#ifdef XSL_FOLLOW_ENABLED
                if (xsl_relay_penalize_ip(endpoint.host, 50, "malformed GET_BLOCK")) break;
                continue;
#else
                break;
#endif
            }
            if (!take_request(&window, frame.kind)) continue;
            uint8_t *block = malloc(XSL_MAX_BLOCK_BYTES);
            size_t block_len = 0;
            if (!block) break;
            int found = xsl_store_block(store, payload, block, XSL_MAX_BLOCK_BYTES, &block_len);
            ok = found >= 0;
            if (found == 1) {
#ifdef XSL_FOLLOW_ENABLED
                mark_sync_serving(inbound, 1);
#endif
                ok = send_frame(fd, net, XSL_P2P_MSG_BLOCK, block, block_len);
#ifdef XSL_FOLLOW_ENABLED
                mark_sync_serving(inbound, 0);
#endif
            }
            free(block);
#ifdef XSL_FOLLOW_ENABLED
        } else if (handshaken && frame.kind == XSL_P2P_MSG_BLOCK) {
            int requested = is_requested(&download, payload, frame.payload_len);
            if (requested ? download.submitted : !take_request(&window, frame.kind)) continue;
            if (!requested && !request_ancestry(fd, net, store, &ancestry, payload,
                                                frame.payload_len)) break;
            pthread_mutex_lock(&sessions_mutex);
            int queued = inbox && xsl_peer_inbox_offer(inbox, xsl_relay_id(relay), payload,
                                                       frame.payload_len);
            pthread_mutex_unlock(&sessions_mutex);
            if (requested) download.submitted = queued;
        } else if (handshaken && frame.kind == XSL_P2P_MSG_HEADERS) {
            int64_t now = clock_ms();
            if (now < 0 || now >= ancestry.expires) continue;
            ancestry.expires = 0;
            if (!xsl_peer_header_reply(payload, frame.payload_len, ancestry.locator, ancestry.len)) {
                (void)xsl_relay_penalize_ip(endpoint.host, 100, "malformed HEADERS");
                continue;
            }
            if (frame.payload_len == 2) {
                /* Empty is not evidence for a new tip. Retry only within an
                 * already verified range (for example after a headers-only run). */
                if (!download_body(fd, net, store, relay, &download, now)) break;
                continue;
            }
            pthread_mutex_lock(&sessions_mutex);
            ancestry.validating = inbox && xsl_peer_inbox_headers(inbox, xsl_relay_id(relay),
                                                                    payload, frame.payload_len);
            pthread_mutex_unlock(&sessions_mutex);
        } else if (handshaken &&
                   frame.kind == XSL_P2P_MSG_DSPROOF) {
            if (frame.payload_len > XSL_MAX_DSPROOF_BYTES) {
                (void)xsl_relay_penalize_ip(endpoint.host, 50, "DSProof exceeds MAX_DSPROOF_LEN");
                continue;
            }
            if (!take_request(&window, frame.kind)) continue;
            if (admit_current_dsproof(net, store, payload, frame.payload_len))
                xsl_relay_dsproof(xsl_relay_id(relay), payload, frame.payload_len);
        } else if (handshaken &&
                   frame.kind == XSL_P2P_MSG_TX_BUMP) {
            if (frame.payload_len > XSL_MAX_TX_BUMP_BYTES) {
                (void)xsl_relay_penalize_ip(endpoint.host, 50, "TxBump exceeds MAX_TX_BUMP_LEN");
                continue;
            }
            if (!take_request(&window, frame.kind)) continue;
            XslRbfOutcome accepted;
            int stale;
            if (admit_current_bump(net, store, payload, frame.payload_len, &accepted, &stale,
                                   xsl_relay_id(relay)) ==
                XSL_MEMPOOL_ACCEPTED)
                xsl_relay_bump(xsl_relay_id(relay), accepted.txid, accepted.replaced,
                               accepted.replaced_count, payload, frame.payload_len);
        } else if (handshaken &&
                   (frame.kind == XSL_P2P_MSG_TX_STEM || frame.kind == XSL_P2P_MSG_TX_FLUFF)) {
            if (frame.payload_len > XSL_MAX_TRANSACTION_BYTES) {
                (void)xsl_relay_penalize_ip(endpoint.host, 50, "transaction exceeds MAX_TX_SIZE");
                continue;
            }
            if (!take_request(&window, frame.kind)) continue;
            XslBlockStatus validation;
            XslHash txid;
            uint64_t fee;
            int stale;
            XslMempoolStatus accepted = admit_current_tx(net, store, payload, frame.payload_len,
                                                        txid, &fee, &validation, &stale);
            if (!stale)
                (void)originate_conflict(net, store, xsl_relay_id(relay), payload,
                                           frame.payload_len, accepted, &validation);
            if (accepted == XSL_MEMPOOL_ACCEPTED ||
                (accepted == XSL_MEMPOOL_ALREADY_KNOWN &&
                 frame.kind == XSL_P2P_MSG_TX_FLUFF))
                xsl_relay_tx(xsl_relay_id(relay), frame.kind,
                             payload, frame.payload_len, 1);
#endif
        } else if (handshaken && frame.kind == XSL_P2P_MSG_GET_PEERS) {
            if (frame.payload_len) {
#ifdef XSL_FOLLOW_ENABLED
                if (xsl_relay_penalize_ip(endpoint.host, 50, "malformed GET_PEERS")) break;
                continue;
#else
                break;
#endif
            }
            if (!take_request(&window, frame.kind)) continue;
            if (!send_stored_peers(fd, net, store, external_addr)) break;
#ifdef XSL_FOLLOW_ENABLED
            record_peer_list(inbound);
#endif
        } else if (handshaken && frame.kind == XSL_P2P_MSG_PEERS) {
            if (!take_request(&window, XSL_P2P_MSG_GET_PEERS)) continue;
            if (!remember_peer_message(fd, store, payload, frame.payload_len, external_addr,
                                       outbound_host, outbound_port)) break;
        } else if (handshaken) {
#ifdef XSL_FOLLOW_ENABLED
            char reason[96];
            (void)snprintf(reason, sizeof reason, "unknown P2P message kind %u", frame.kind);
            (void)xsl_relay_penalize_ip(endpoint.host, 50, reason);
#endif
        }
    }
done:
    free(payload);
#ifdef XSL_FOLLOW_ENABLED
    identify_inbound_relay(inbound, NULL);
    xsl_relay_close(relay);
#endif
    return handshaken;
}

#ifdef XSL_FOLLOW_ENABLED
typedef struct {
    XslNetwork network;
    const char *database, *external_addr, *listen_port, *advertise;
    const XslNumericPeer *mining_observer;
    const struct sockaddr *listener_address;
    socklen_t listener_length;
} OutboundContext;

static int read_mining_hash(const char *text, XslHash out)
{
    static const char digits[] = "0123456789abcdef";
    if (strlen(text) != 2 * XSL_HASH_SIZE) return 0;
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        const char *a = strchr(digits, text[2 * i]);
        const char *b = strchr(digits, text[2 * i + 1]);
        if (!a || !b) return 0;
        out[i] = (uint8_t)((a - digits) * 16 + (b - digits));
    }
    return 1;
}

static size_t prepare_mining_template_to(XslNetwork net, XslStore *store, const XslIndexedHeader *parent,
                                      uint64_t now, uint8_t version, const XslHash payout, uint8_t *bytes,
                                         XslHeaderContext *context, uint64_t *future_min)
{
    int64_t mono = clock_ms();
    if (mono < 0) return 0;
    pthread_mutex_lock(&mempool_mutex);
    (void)xsl_mempool_prune_expired(mempool, (uint64_t)(mono / 1000));
    size_t length = xsl_prepare_mempool_template(net, parent, xsl_store_header,
                                                xsl_store_utxo, store, now, version, payout,
                                                mempool, bytes, context, future_min);
    pthread_mutex_unlock(&mempool_mutex);
    return length;
}

static size_t prepare_mining_template(XslNetwork net, XslStore *store, const XslIndexedHeader *parent,
                                      uint64_t now, const XslHash payout, uint8_t *bytes,
                                      XslHeaderContext *context)
{
    return prepare_mining_template_to(net, store, parent, now, 1, payout, bytes, context, NULL);
}

static int parse_rpc_address(const char *text, const char **host, const char **port)
{
    if (!strncmp(text, "127.0.0.1:", 10)) {
        *host = "127.0.0.1";
        *port = text + 10;
    } else if (!strncmp(text, "[::1]:", 6)) {
        *host = "::1";
        *port = text + 6;
    } else return 0;
    size_t n = strlen(*port);
    return n && n <= 5 && strspn(*port, "0123456789") == n && strtoul(*port, NULL, 10) <= 65535;
}

static size_t rpc_read_proofs(XslDsProofSummary *rows, size_t cap)
{
    pthread_mutex_lock(&mempool_mutex);
    size_t count = xsl_mempool_dsproofs(mempool, rows, cap);
    pthread_mutex_unlock(&mempool_mutex);
    return count;
}

static int rpc_read_tx(const XslHash hash, XslMempoolSnapshot *snapshot)
{
    int64_t now = clock_ms();
    if (now < 0) return -1;
    pthread_mutex_lock(&mempool_mutex);
    int found = xsl_mempool_snapshot(mempool, hash, (uint64_t)(now / 1000), snapshot);
    pthread_mutex_unlock(&mempool_mutex);
    return found;
}

static const char *rpc_submit_tx(XslNetwork net, XslStore *store, const uint8_t *bytes,
                                  size_t size, int fast_fluff, XslHash id, uint64_t *fee)
{
    const char *unavailable = "Could not validate transaction against active chain";
    int stale;
    XslBlockStatus validation;
    XslMempoolStatus status = admit_current_tx(net, store, bytes, size, id, fee,
                                               &validation, &stale);
    if (stale) return "active chain changed during transaction verification; retry";
    status = originate_conflict(net, store, 0, bytes, size, status, &validation);
    if (status == XSL_MEMPOOL_ACCEPTED || status == XSL_MEMPOOL_ALREADY_KNOWN) {
        xsl_relay_tx(0, fast_fluff ? XSL_P2P_MSG_TX_FLUFF : XSL_P2P_MSG_TX_STEM, bytes, size, 0);
        return NULL;
    }
    if (status == XSL_MEMPOOL_CONFLICT) return "invalid transaction: double-spend conflict in mempool";
    if (status == XSL_MEMPOOL_FULL) return "mempool full: transaction fee rate too low to displace existing entries";
    if (status != XSL_MEMPOOL_INVALID) return unavailable;
    switch (validation) {
    case XSL_BLOCK_COINBASE: return "invalid transaction: unexpected coinbase tx";
    case XSL_BLOCK_SPENT: return "invalid transaction: missing or immature input";
    case XSL_BLOCK_SIGNATURE: return "invalid transaction: SQIsign verification failed";
    case XSL_BLOCK_POLICY: return "invalid transaction: non-standard transaction";
    case XSL_BLOCK_FEE: return "invalid transaction: transaction fee too low";
    default: return "invalid transaction: failed transaction validation";
    }
}

static const char *rpc_submit_bump(XslNetwork net, XslStore *store, const uint8_t *raw, size_t len,
                                   XslRbfOutcome *out, char error[192])
{
    int stale;
    XslMempoolStatus status = admit_current_bump(net, store, raw, len, out, &stale, 0);
    if (stale) return "active chain changed during transaction verification; retry";
    if (status == XSL_MEMPOOL_ACCEPTED || status == XSL_MEMPOOL_ALREADY_KNOWN) {
        xsl_relay_bump(0, out->txid, out->replaced, out->replaced_count, raw, len);
        return NULL;
    }
    if (status == XSL_MEMPOOL_FULL)
        return "mempool full: transaction fee rate too low to displace existing entries";
    if (status != XSL_MEMPOOL_INVALID) return "Could not validate fee bump against active chain";
    switch (out->rejection) {
    case XSL_RBF_RATE: return "invalid transaction: RBF bump fee rate too low: must exceed replaced tx by at least 1 grain/B";
    case XSL_RBF_ABSOLUTE:
        (void)snprintf(error, 192,
                       "transaction fee too low: %" PRIu64 " grains < minimum %" PRIu64
                       " grains for %zu B (1 grain/B)", out->fee, out->minimum_fee, out->bytes);
        return error;
    case XSL_RBF_OWNER: return "invalid transaction: RBF bump modifies or removes a payment output without valid owner shrink proof";
    case XSL_RBF_PROOF_SIGNATURE: return "invalid transaction: SQIsign verification failed for owner shrink proof";
    case XSL_RBF_NONE: break;
    }
    if (out->validation == XSL_BLOCK_SIGNATURE) return "invalid transaction: SQIsign verification failed";
    if (out->validation == XSL_BLOCK_SPENT) return "invalid transaction: missing or immature input";
    if (out->validation == XSL_BLOCK_POLICY) return "invalid transaction: non-standard transaction";
    if (out->validation == XSL_BLOCK_FEE) return "invalid transaction: transaction fee too low";
    return "invalid transaction: fee bump validation failed";
}

static const XslBlockEvents block_events = {
    xsl_relay_tip, prune_after_tip, requeue_detached
};

static const char *submitted_header_error(XslHeaderStatus status)
{
    switch (status) {
    case XSL_HEADER_PARENT: return "unknown parent block";
    case XSL_HEADER_NETWORK: return "unsupported network";
    case XSL_HEADER_VERSION: return "invalid block header version";
    case XSL_HEADER_HISTORY: return "could not resolve block header history";
    case XSL_HEADER_TIME: return "invalid timestamp";
    case XSL_HEADER_BITS: return "unexpected target_bits";
    case XSL_HEADER_LOW_WORK: return "invalid RandomX proof-of-work";
    case XSL_HEADER_RESOURCE: return "RandomX or storage resource unavailable";
    case XSL_HEADER_OK: return NULL;
    }
    return "invalid block header";
}

static const char *rpc_submit_block(XslNetwork net, XslStore *store, XslProof **proof,
                                      const uint8_t *bytes, size_t size, const XslBlockWire *block,
                                      XslIndexedHeader *accepted, int *became_tip, int active_only,
                                      char error[192])
{
    static const char unavailable[] = "Could not read block chain state";
    if (!xsl_store_read_begin(store)) return unavailable;
    XslHash id;
    xsl_header_id(&block->header, id);
    const char *failure = unavailable;
    int invalid = xsl_store_invalid_header(store, id);
    int prior = xsl_store_invalid_header(store, block->header.prev_hash);
    int duplicate = xsl_store_block_validated(store, id);
    int parent = xsl_store_block_validated(store, block->header.prev_hash);
    XslHeaderContext context;
    int known = 0;
    if (invalid < 0 || prior < 0 || duplicate < 0 || parent < 0) goto lookup_done;
    if (invalid) failure = "invalid block: block was previously marked invalid";
    else if (prior) failure = "invalid block: block builds on an invalidated ancestor";
    else if (duplicate) failure = "block already known";
    else if (!parent) failure = "unknown parent block";
    else {
        known = xsl_store_header(store, id, accepted);
        if (known) failure = NULL;
        else {
            time_t now = time(NULL);
            if (now >= 0)
                failure = submitted_header_error(xsl_check_header_context(
                    net, &block->header, (uint64_t)now, xsl_store_header, store, &context));
        }
    }
lookup_done:
    if (!xsl_store_read_end(store)) return unavailable;
    if (failure) return failure;
    /* Resolve seed and ancestry in one snapshot, but never retain that
     * snapshot during RandomX. The writer rechecks header/parent eligibility. */
    if (!known) {
        if (!*proof) *proof = xsl_proof_create();
        if (!*proof) return "RandomX resource unavailable";
        XslProofStatus pow = xsl_proof_verify(*proof, context.seed, &block->header);
        if (pow == XSL_PROOF_TOO_HIGH) return "invalid RandomX proof-of-work";
        if (pow != XSL_PROOF_VALID) return "RandomX resource unavailable";
        *accepted = context.entry;
    }
    XslBlockStatus body = XSL_BLOCK_BACKEND;
    XslPrunedReorg pruned = {0};
    if (active_only) {
        /* The writer atomically checks active parent and best header again.
         * A stale local solution must not become a stored losing fork. */
        XslStoreStatus status = xsl_store_connect_mined(store, accepted, bytes, size,
                                                        xsl_verify_signature_reference, NULL, &body);
        if (status == XSL_STORE_STALE) return "active mining tip changed; retry";
        if (status != XSL_STORE_OK) return "Could not commit active mined block";
        *became_tip = 1;
        prune_after_tip(store);
        xsl_relay_tip(0, accepted);
        return NULL;
    }
    XslStoreStatus result = xsl_node_commit_block(net, store, accepted, bytes, size, 0, 1,
                                                  &block_events, &body, became_tip, &pruned);
    if (result == XSL_STORE_OK) return NULL;
    if (result == XSL_STORE_DUPLICATE) return "block already known";
    if (result == XSL_STORE_STALE) return "unknown parent block";
    if (result == XSL_STORE_INVALID_HEADER) return "invalid block: invalidated header or ancestor";
    if (result == XSL_STORE_PRUNED) {
        (void)snprintf(error, 192, "cannot reorg to height %" PRIu64 " below pruned height %" PRIu64,
                       pruned.fork_height, pruned.pruned_below);
        return error;
    }
    if (result != XSL_STORE_BODY) return "Could not commit block";
    if (body == XSL_BLOCK_MERKLE) return "merkle root mismatch";
    if (body == XSL_BLOCK_COINBASE && !block->tx_count) return "invalid coinbase: block has no transactions";
    if (body == XSL_BLOCK_DUPLICATE_TX) return "invalid transaction: duplicate txid in block";
    return "invalid block: body validation failed";
}

static int rpc_read_pool(XslStore *store, uint64_t next_height, XslMempoolSummary **rows,
                          size_t *count, size_t *bytes)
{
    int64_t now = clock_ms();
    if (now < 0) return 0;
    pthread_mutex_lock(&mempool_mutex);
    int ok = xsl_mempool_summarize(mempool, (uint64_t)(now / 1000), next_height,
                                   xsl_store_utxo, store, rows, count, bytes);
    pthread_mutex_unlock(&mempool_mutex);
    return ok;
}

typedef struct { XslHash hash; XslRpcAddress *requested; } PendingAddress;
typedef struct { PendingAddress *rows; size_t count; } PendingAddressFilter;

static int pending_address_cmp(const void *left, const void *right)
{
    const PendingAddress *a = left, *b = right;
    return memcmp(a->hash, b->hash, XSL_HASH_SIZE);
}

static void mark_pending_address(void *opaque, const XslHash hash)
{
    PendingAddressFilter *filter = opaque;
    PendingAddress key;
    memcpy(key.hash, hash, XSL_HASH_SIZE);
    PendingAddress *match = bsearch(&key, filter->rows, filter->count, sizeof key,
                                    pending_address_cmp);
    if (match) match->requested->seen = 1;
}

static int rpc_seen_pool(XslStore *store, uint64_t next_height, XslRpcAddress *rows, size_t count)
{
    size_t pending = 0;
    for (size_t i = 0; i < count; ++i) if (!rows[i].seen) ++pending;
    if (!pending) return 1;
    int64_t now = clock_ms();
    if (now < 0 || pending > SIZE_MAX / sizeof(PendingAddress)) return 0;
    PendingAddress *keys = malloc(pending * sizeof *keys);
    if (!keys) return 0;
    size_t at = 0;
    for (size_t i = 0; i < count; ++i) {
        if (rows[i].seen) continue;
        memcpy(keys[at].hash, rows[i].hash, XSL_HASH_SIZE);
        keys[at++].requested = &rows[i];
    }
    qsort(keys, at, sizeof *keys, pending_address_cmp);
    PendingAddressFilter filter = {keys, at};
    pthread_mutex_lock(&mempool_mutex);
    int ok = xsl_mempool_visit_outputs(mempool, (uint64_t)(now / 1000), next_height,
                                       xsl_store_utxo, store, mark_pending_address, &filter);
    pthread_mutex_unlock(&mempool_mutex);
    free(keys);
    return ok;
}

static int rpc_pool_history(XslStore *store, uint64_t next_height,
                            XslMempoolHistoryVisitor visit, void *context)
{
    int64_t now = clock_ms();
    if (now < 0) return 0;
    pthread_mutex_lock(&mempool_mutex);
    int ok = xsl_mempool_visit_history(mempool, (uint64_t)(now / 1000), next_height,
                                       xsl_store_utxo, store, visit, context);
    pthread_mutex_unlock(&mempool_mutex);
    return ok;
}

static int parse_miner_peer(const char *text, XslNumericPeer *out)
{
    char host[64], port[6];
    return split_address(text, host, sizeof host, port) && xsl_peer_numeric(host, port, out);
}

/* No peer authentication exists in HELLO. At minimum reject our own
 * listener and our externally advertised identity as relay/observer. */
static int mining_endpoint_is_self(const XslNumericPeer *peer, const struct sockaddr *addr,
                                   socklen_t length, const char *service, const char *external)
{
    XslNumericPeer own;
    if (external && parse_miner_peer(external, &own) && xsl_peer_same(peer, &own)) return 1;
    if (strcmp(peer->port, service)) return 0;
    char local[64];
    if (getnameinfo(addr, length, local, sizeof local, NULL, 0, NI_NUMERICHOST) != 0)
        return 1;
    if (xsl_peer_numeric(local, service, &own)) return xsl_peer_same(peer, &own);
    /* A wildcard listener covers local addresses, including loopback aliases
     * not enumerated by getifaddrs. Avoid false acceptance on a lookup error. */
    if (!strncmp(peer->host, "127.", 4) || !strcmp(peer->host, "::1")) return 1;
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0) return 1;
    int self = 0;
    for (struct ifaddrs *i = interfaces; i && !self; i = i->ifa_next) {
        if (!i->ifa_addr) continue;
        int family = i->ifa_addr->sa_family;
        socklen_t n = family == AF_INET ? sizeof(struct sockaddr_in) :
                      family == AF_INET6 ? sizeof(struct sockaddr_in6) : 0;
        if (n && getnameinfo(i->ifa_addr, n, local, sizeof local, NULL, 0, NI_NUMERICHOST) == 0 &&
            xsl_peer_numeric(local, service, &own) && xsl_peer_same(peer, &own)) self = 1;
    }
    freeifaddrs(interfaces);
    return self;
}

typedef struct { XslStore *store; const char *endpoint; } SaveRpcPeer;

static int save_rpc_peer(void *opaque)
{
    const SaveRpcPeer *save = opaque;
    return xsl_store_peer_remember(save->store, save->endpoint) >= 0;
}

static const char *rpc_add_peer(void *opaque, XslStore *store, const char *text, char error[256])
{
    const OutboundContext *ctx = opaque;
    char host[XSL_FOLLOW_HOST_MAX], port[6];
    if (!split_address(text, host, sizeof host, port) ||
        strspn(host, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-._:") != strlen(host))
        return "invalid peer address";

    XslNumericPeer endpoint;
    if (!xsl_peer_numeric(host, port, &endpoint)) {
        struct addrinfo hints = {0}, *answers = NULL;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICSERV;
        int result = getaddrinfo(host, port, &hints, &answers);
        if (result) {
            (void)snprintf(error, 256, "failed to resolve peer %s: %s", text, gai_strerror(result));
            return error;
        }
        char numeric[INET6_ADDRSTRLEN];
        int ok = answers && getnameinfo(answers->ai_addr, answers->ai_addrlen, numeric, sizeof numeric,
                                       NULL, 0, NI_NUMERICHOST) == 0 &&
                 xsl_peer_numeric(numeric, port, &endpoint);
        freeaddrinfo(answers);
        if (!ok) return "invalid peer address";
    }
    if (mining_endpoint_is_self(&endpoint, ctx->listener_address, ctx->listener_length,
                                 ctx->listen_port, ctx->external_addr)) return "cannot connect to self";
    if (xsl_relay_ip_banned(endpoint.host)) {
        (void)snprintf(error, 256, "peer IP %s is currently banned", endpoint.host);
        return error;
    }
    if (ctx->mining_observer && xsl_peer_same(&endpoint, ctx->mining_observer))
        return "testnet mining observer cannot be an outbound peer";
    char canonical[PEER_ADDRESS_MAX + 1];
    endpoint_text(canonical, sizeof canonical, endpoint.host, endpoint.port);
    XslFollowPeer follow = {{0}, {0}};
    memcpy(follow.host, endpoint.host, sizeof endpoint.host);
    memcpy(follow.port, endpoint.port, sizeof endpoint.port);
    SaveRpcPeer save = {store, canonical};
    pthread_mutex_lock(&follow_manager_mutex);
    XslFollowAdd status = xsl_follow_add_saved(follow_manager, &follow, save_rpc_peer, &save);
    pthread_mutex_unlock(&follow_manager_mutex);
    if (status == XSL_FOLLOW_ADDED) return NULL;
    if (status == XSL_FOLLOW_FULL) return "outbound peer slot limit reached";
    if (status == XSL_FOLLOW_SAVE) return "Could not save peer";
    return "Could not schedule outbound peer";
}

static void relay_mined(const XslIndexedHeader *block)
{
    char hash[2 * XSL_HASH_SIZE + 1];
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i)
        (void)snprintf(hash + 2 * i, 3, "%02x", (unsigned)block->id[i]);
    fprintf(stderr, "Mined devnet block %" PRIu64 " %s.\n", block->height, hash);
    xsl_relay_tip(0, block);
    xsl_relay_progress(0, NULL, 0, 0);
}

static int self_connection(int fd, const OutboundContext *ctx)
{
    struct sockaddr_storage remote, local;
    socklen_t rlen = sizeof remote, llen = sizeof local;
    char addr[NI_MAXHOST], local_addr[NI_MAXHOST], port[6];
    if (getpeername(fd, (struct sockaddr *)&remote, &rlen) != 0 ||
        getnameinfo((struct sockaddr *)&remote, rlen, addr, sizeof addr, port, sizeof port,
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) return 0;
    if (ctx->external_addr) {
        char advertised[NI_MAXHOST], service[6];
        if (split_address(ctx->external_addr, advertised, sizeof advertised, service) &&
            !strcmp(addr, advertised) && strtoul(port, NULL, 10) == strtoul(service, NULL, 10))
            return 1;
    }
    return !strcmp(port, ctx->listen_port) &&
           getsockname(fd, (struct sockaddr *)&local, &llen) == 0 &&
           getnameinfo((struct sockaddr *)&local, llen, local_addr, sizeof local_addr, NULL, 0,
                       NI_NUMERICHOST) == 0 && !strcmp(addr, local_addr);
}

static int outbound_session(int fd, const char *host, const char *port,
                            XslFollowLink *link, void *opaque)
{
    const OutboundContext *ctx = opaque;
    if (self_connection(fd, ctx)) return 0;
    XslNumericPeer remote;
    if (ctx->mining_observer && xsl_peer_remote(fd, &remote) &&
        xsl_peer_same(&remote, ctx->mining_observer)) return 0;
    XslStore *store = NULL;
    if (xsl_store_open(ctx->database, ctx->network, &store) != XSL_STORE_OK) return 0;
    int negotiated = run_session(fd, ctx->network, store, ctx->advertise, host, port, NULL, link);
    xsl_store_close(store);
    return negotiated;
}
#endif

static int listen_on(const char *host, const char *service)
{
    struct addrinfo hints = {0}, *list = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    if (getaddrinfo(host, service, &hints, &list) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *ai = list; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int yes = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 16) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

#ifdef XSL_FOLLOW_ENABLED
enum { NODE_PATH_MAX = 4096 };
typedef struct {
    const char *network, *directory, *bind, *port;
    int enable_mainnet_mining;
    char host_storage[NI_MAXHOST], port_storage[6];
    char database[NODE_PATH_MAX];
} NamedNode;

/* Skip operands while reading the named form. The common parser below still
 * owns the validation of every peer, storage, privacy and mining flag. */
static int node_option_arity(const char *key)
{
    static const char *const flags[] = {"--no-listen", "--no-dns-seeds", "--seed-mode", "--txindex",
        "--mining-full-memory", "--experimental-mainnet", "--enable-mainnet-mining"};
    static const char *const one[] = {"--network", "--data-dir", "--p2p", "--rpc", "--peer",
        "--sync-peer", "--seed", "--external-addr", "--max-inbound", "--prune", "--rpc-token", "--rpc-cookie",
        "--mining-threads"};
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; ++i)
        if (!strcmp(key, flags[i])) return 0;
    for (size_t i = 0; i < sizeof one / sizeof one[0]; ++i)
        if (!strcmp(key, one[i])) return 1;
    if (!strcmp(key, "--mine-devnet")) return 2;
    if (!strcmp(key, "--mine-testnet")) return 4;
    return -1;
}

static int parse_named_node(int argc, char **argv, NamedNode *out)
{
    const char *p2p = NULL;
    int no_listen = 0, mainnet_opt_in = 0;
    for (int i = 2; i < argc;) {
        const char *key = argv[i];
        int arity = node_option_arity(key);
        if (arity < 0 || arity >= argc - i) {
            fprintf(stderr, "Unknown option or missing operand: %s\n", key);
            return 0;
        }
        const char **value = !strcmp(key, "--network") ? &out->network :
                             !strcmp(key, "--data-dir") ? &out->directory :
                             !strcmp(key, "--p2p") ? &p2p : NULL;
        if (value) {
            if (*value || !argv[i + 1][0] || !strncmp(argv[i + 1], "--", 2)) {
                fprintf(stderr, "Missing or duplicate value for %s.\n", key);
                return 0;
            }
            *value = argv[i + 1];
        }
        if (!strcmp(key, "--no-listen")) no_listen = 1;
        if (!strcmp(key, "--experimental-mainnet")) {
            if (mainnet_opt_in) return 0;
            mainnet_opt_in = 1;
        }
        if (!strcmp(key, "--enable-mainnet-mining")) {
            if (out->enable_mainnet_mining) return 0;
            out->enable_mainnet_mining = 1;
        }
        i += arity + 1;
    }
    if (!out->network || (strcmp(out->network, "devnet") && strcmp(out->network, "testnet") &&
                          strcmp(out->network, "mainnet"))) {
        fputs("Use node --network devnet, testnet or mainnet.\n", stderr);
        return 0;
    }
    if ((!strcmp(out->network, "mainnet")) != mainnet_opt_in) {
        fputs("Use --experimental-mainnet only with node --network mainnet.\n", stderr);
        return 0;
    }
    if (out->enable_mainnet_mining && !mainnet_opt_in) {
        fputs("--enable-mainnet-mining requires experimental mainnet.\n", stderr);
        return 0;
    }
    if (mainnet_opt_in && !out->directory) {
        fputs("Experimental mainnet requires an explicit --data-dir DIR.\n", stderr);
        return 0;
    }
    if (!out->directory) out->directory = "./data";
    out->bind = no_listen ? "127.0.0.1" : "0.0.0.0";
    out->port = no_listen ? "0" : !strcmp(out->network, "testnet") ? "28333" : "18333";
    if (p2p) {
        if (!split_endpoint(p2p, out->host_storage, sizeof out->host_storage, out->port_storage, 1) ||
            ((*p2p == '[') != (strchr(out->host_storage, ':') != NULL))) {
            fputs("--p2p requires HOST:PORT or [IPv6]:PORT.\n", stderr);
            return 0;
        }
        out->bind = out->host_storage;
        out->port = out->port_storage;
    }
    int n = snprintf(out->database, sizeof out->database, "%s/chain.sqlite3", out->directory);
    if (n < 0 || (size_t)n >= sizeof out->database) {
        fputs("Data directory path is too long.\n", stderr);
        return 0;
    }
    return 1;
}

static int ensure_named_directory(const char *directory)
{
    char path[NODE_PATH_MAX];
    int n = snprintf(path, sizeof path, "%s/chain.redb", directory);
    if (n < 0 || (size_t)n >= sizeof path) return 0;
    struct stat marker;
    if (lstat(path, &marker) == 0) {
        fputs("Choose a separate C node data directory; this directory holds a Rust chain.\n", stderr);
        return 0;
    }
    if (errno != ENOENT) return 0;
    size_t length = strlen(directory);
    memcpy(path, directory, length + 1);
    for (char *p = path + 1;; ++p) {
        if (*p != '/' && *p) continue;
        char end = *p;
        *p = 0;
        int ok = mkdir(path, 0777) == 0 ||
                 (errno == EEXIST && stat(path, &marker) == 0 && S_ISDIR(marker.st_mode));
        *p = end;
        if (!ok) return 0;
        if (!end) break;
    }
    return 1;
}
#endif

int main(int argc, char **argv)
{
    const char *network_name, *database, *bind, *bind_port;
    int first_option = 5;
#ifdef XSL_FOLLOW_ENABLED
    int named = argc > 1 && !strcmp(argv[1], "node");
    NamedNode launch = {0};
    if (named ? !parse_named_node(argc, argv, &launch) :
                argc < 5 || !strcmp(argv[1], "mainnet")) {
        fprintf(stderr, "Usage: %s testnet|devnet CHAIN_DB BIND_ADDRESS PORT"
                        " [--external-addr IP:PORT] [--sync-peer HOST:PORT ...]"
                        " [--seed HOST:PORT ...] [--no-dns-seeds] [--txindex]"
                        " [--max-inbound COUNT] [--no-listen] [--seed-mode] [--prune COUNT]"
                        " [--rpc LOOPBACK:PORT] [--mine-devnet PAYOUT_HASH BLOCKS|continuous]"
                        " [--mine-testnet PAYOUT_HASH BLOCKS|continuous RELAY_IP:PORT OBSERVER_IP:PORT]"
                        " [--mining-threads COUNT] [--mining-full-memory]\n"
                        "       %s node --network devnet|testnet|mainnet [--experimental-mainnet]"
                        " [--enable-mainnet-mining] [--data-dir DIR] [--p2p HOST:PORT]"
                        " [--rpc LOOPBACK:PORT] [--peer HOST:PORT ...] [node options]\n", argv[0], argv[0]);
        return 2;
    }
    XslFollowPeer upstream[XSL_FOLLOW_MAX], seeds[XSL_FOLLOW_SEEDS_MAX];
    size_t upstream_count = 0, seed_count = 0;
    int no_dns_seeds = 0, no_listen = 0, configured_inbound = 0;
    XslHash mining_payout;
    unsigned mining_blocks = 0, mining_threads = 0;
    int mining_full_memory = 0, mining_requested = 0;
    const char *rpc_host = NULL, *rpc_port = NULL, *rpc_token_arg = NULL;
    char rpc_token[XSL_RPC_TOKEN_MAX + 1] = {0};
    const char *rpc_cookie_mirror = NULL;
    XslTestnetMiningPeers mining_peers;
    int testnet_mining = 0;
    uint64_t prune = 0;
#else
    if (argc < 5) {
        fprintf(stderr, "Usage: %s mainnet|testnet|devnet CHAIN_DB BIND_ADDRESS PORT"
                        " [--external-addr IP:PORT] [--peer IP:PORT ...] [--txindex]\n", argv[0]);
        return 2;
    }
#endif
#ifdef XSL_FOLLOW_ENABLED
    if (named) {
        network_name = launch.network;
        database = launch.database;
        bind = launch.bind;
        bind_port = launch.port;
        first_option = 2;
    } else
#endif
    {
        network_name = argv[1];
        database = argv[2];
        bind = argv[3];
        bind_port = argv[4];
    }
    XslNetwork net;
    if (!strcmp(network_name, "mainnet")) net = XSL_MAINNET;
    else if (!strcmp(network_name, "testnet")) net = XSL_TESTNET;
    else if (!strcmp(network_name, "devnet")) net = XSL_DEVNET;
    else return 2;
    const char *external_addr = NULL;
    int txindex = 0;
#ifndef XSL_FOLLOW_ENABLED
    size_t peer_count = 0;
    const char *peers[PEERS_MAX];
#endif
    for (int i = first_option; i < argc; ++i) {
        if (!strcmp(argv[i], "--txindex") && !txindex) {
            txindex = 1;
            continue;
        }
#ifdef XSL_FOLLOW_ENABLED
        if (named && (!strcmp(argv[i], "--experimental-mainnet") ||
                      !strcmp(argv[i], "--enable-mainnet-mining"))) continue;
        if (named && (!strcmp(argv[i], "--network") || !strcmp(argv[i], "--data-dir") ||
                      !strcmp(argv[i], "--p2p"))) {
            ++i; /* Already checked by parse_named_node(). */
            continue;
        }
        if (!strcmp(argv[i], "--no-listen")) {
            no_listen = 1;
            continue;
        }
        if (!strcmp(argv[i], "--seed-mode")) {
            seed_mode = 1;
            continue;
        }
        if (!strcmp(argv[i], "--prune")) {
            const char *text = i + 1 < argc ? argv[++i] : "";
            errno = 0;
            uintmax_t n = strtoumax(text, NULL, 10);
            if (!*text || strspn(text, "0123456789") != strlen(text) || errno || n > UINT64_MAX) {
                fputs("--prune requires a block count.\n", stderr);
                return 2;
            }
            if (n < 288) {
                fprintf(stderr, "--prune %" PRIuMAX " is too small: must be >= 288 blocks "
                                "(deeper reorgs would be impossible)\n", n);
                return 2;
            }
            prune = (uint64_t)n;
            continue;
        }
        if (!strcmp(argv[i], "--max-inbound")) {
            const char *text = i + 1 < argc ? argv[++i] : "";
            errno = 0;
            unsigned long long n = strtoull(text, NULL, 10);
            if (!*text || strspn(text, "0123456789") != strlen(text) || errno) {
                fputs("--max-inbound requires a nonnegative connection count.\n", stderr);
                return 2;
            }
            inbound_limit = n > INBOUND_MAX ? INBOUND_MAX : (size_t)n;
            configured_inbound = 1;
            continue;
        }
        if (!strcmp(argv[i], "--rpc-cookie")) {
            if (rpc_cookie_mirror || i + 1 == argc || !argv[i + 1][0] ||
                !strncmp(argv[i + 1], "--", 2)) {
                fputs("--rpc-cookie requires an additional output path.\n", stderr);
                return 2;
            }
            rpc_cookie_mirror = argv[++i];
            continue;
        }
        if (!strcmp(argv[i], "--rpc-token")) {
            if (rpc_token_arg || i + 1 == argc || !strncmp(argv[i + 1], "--", 2)) {
                fputs("--rpc-token requires a single token or private token file.\n", stderr);
                return 2;
            }
            rpc_token_arg = argv[++i];
            continue;
        }
        if (!strcmp(argv[i], "--rpc")) {
            if (rpc_host || i + 1 == argc || !parse_rpc_address(argv[++i], &rpc_host, &rpc_port)) {
                fputs("--rpc requires a literal loopback endpoint: 127.0.0.1:PORT or [::1]:PORT.\n", stderr);
                return 2;
            }
            continue;
        }
        if (!strcmp(argv[i], "--mining-full-memory") && !mining_full_memory) {
            mining_full_memory = 1;
            continue;
        }
        if (!strcmp(argv[i], "--mining-threads")) {
            const char *text = i + 1 < argc ? argv[++i] : "";
            errno = 0;
            unsigned long n = strtoul(text, NULL, 10);
            if (mining_threads || !*text || strspn(text, "0123456789") != strlen(text) ||
                errno || !n || n > XSL_RPC_POW_MAX_THREADS) {
                fprintf(stderr, "--mining-threads requires one count from 1 to %d.\n",
                        XSL_RPC_POW_MAX_THREADS);
                return 2;
            }
            mining_threads = (unsigned)n;
            continue;
        }
        int devnet_flag = !strcmp(argv[i], "--mine-devnet");
        int testnet_flag = !strcmp(argv[i], "--mine-testnet");
        if (devnet_flag || testnet_flag) {
            int args = testnet_flag ? 4 : 2;
            if (mining_requested || i + args >= argc ||
                net != (testnet_flag ? XSL_TESTNET : XSL_DEVNET)) {
                fputs("Use one mining mode on its matching network, with all required arguments.\n",
                      stderr);
                return 2;
            }
            const char *count = argv[i + 2];
            errno = 0;
            int continuous = !strcmp(count, "continuous");
            unsigned long n = continuous ? 0 : strtoul(count, NULL, 10);
            if (!read_mining_hash(argv[i + 1], mining_payout) ||
                (!continuous && (!*count || strspn(count, "0123456789") != strlen(count) ||
                                 errno || n == 0 || n > 100))) {
                fputs("Mining requires a 64-digit payout hash and 1–100 blocks or 'continuous'.\n",
                      stderr);
                return 2;
            }
            if (testnet_flag &&
                (!parse_miner_peer(argv[i + 3], &mining_peers.relay) ||
                 !parse_miner_peer(argv[i + 4], &mining_peers.observer) ||
                 xsl_peer_same(&mining_peers.relay, &mining_peers.observer))) {
                fputs("Testnet mining needs two distinct numeric relay and observer endpoints.\n", stderr);
                return 2;
            }
            mining_requested = 1;
            testnet_mining = testnet_flag;
            mining_blocks = (unsigned)n;
            i += args;
            continue;
        }
        if (!strcmp(argv[i], "--no-dns-seeds")) {
            no_dns_seeds = 1;
            continue;
        }
        if (!strcmp(argv[i], "--seed") && i + 1 < argc && seed_count < XSL_FOLLOW_MAX) {
            XslFollowPeer seed;
            if (!split_address(argv[++i], seed.host, sizeof seed.host, seed.port)) {
                fputs("Seeds must use HOST:PORT or [IPv6]:PORT with a nonzero port.\n", stderr);
                return 2;
            }
            seeds[seed_count++] = seed;
            continue;
        }
        if ((!strcmp(argv[i], "--sync-peer") || !strcmp(argv[i], "--peer")) &&
            i + 1 < argc && upstream_count < XSL_FOLLOW_MAX) {
            XslFollowPeer peer;
            if (!split_address(argv[++i], peer.host, sizeof peer.host, peer.port)) {
                fputs("Sync peers must use HOST:PORT or [IPv6]:PORT with a nonzero port.\n", stderr);
                return 2;
            }
            for (size_t j = 0; j < upstream_count; ++j) {
                if (!strcmp(peer.host, upstream[j].host) &&
                    strtoul(peer.port, NULL, 10) == strtoul(upstream[j].port, NULL, 10)) {
                    fputs("Duplicate sync peer.\n", stderr);
                    return 2;
                }
            }
            upstream[upstream_count++] = peer;
            continue;
        }
        if (!strcmp(argv[i], "--external-addr") && i + 1 < argc && !external_addr) {
            external_addr = argv[++i];
            if (strlen(external_addr) > PEER_ADDRESS_MAX || !numeric_peer_address(external_addr)) {
                fputs("External address must be a numeric IP:port or [IPv6]:port.\n", stderr);
                return 2;
            }
            continue;
        }
        fputs("Invalid or excessive sync-peer option.\n", stderr);
        return 2;
#else
        if (!strcmp(argv[i], "--external-addr") && i + 1 < argc && !external_addr) {
            external_addr = argv[++i];
            if (strlen(external_addr) > PEER_ADDRESS_MAX || !numeric_peer_address(external_addr)) {
                fputs("External address must be a numeric IP:port or [IPv6]:port.\n", stderr);
                return 2;
            }
        } else if (!strcmp(argv[i], "--peer") && i + 1 < argc && peer_count < PEERS_MAX) {
            const char *peer = argv[++i];
            if (strlen(peer) > PEER_ADDRESS_MAX || !numeric_peer_address(peer)) {
                fputs("Peer address must be a numeric IP:port or [IPv6]:port.\n", stderr);
                return 2;
            }
            int duplicate = 0;
            for (size_t j = 0; j < peer_count; ++j)
                if (!strcmp(peers[j], peer)) duplicate = 1;
            if (!duplicate) peers[peer_count++] = peer;
        } else {
            fputs("Invalid or excessive peer option.\n", stderr);
            return 2;
        }
#endif
    }

#ifdef XSL_FOLLOW_ENABLED
    if ((mining_threads || mining_full_memory) && !mining_requested) {
        fputs("Mining options require --mine-devnet or --mine-testnet.\n", stderr);
        return 2;
    }
    if (named && !rpc_host) {
        rpc_host = "127.0.0.1";
        rpc_port = net == XSL_TESTNET ? "28332" : "18332";
    }
    if (rpc_cookie_mirror && !rpc_host) {
        fputs("--rpc-cookie requires a loopback RPC listener.\n", stderr);
        return 2;
    }
    int inline_rpc_token = 0;
    if ((rpc_token_arg && !rpc_host) ||
        (rpc_host && !xsl_rpc_resolve_token(rpc_token_arg, getenv("SCRUPLE_RPC_TOKEN"),
                                           rpc_token, &inline_rpc_token))) {
        fputs("Invalid static RPC credential: provide 32–512 printable non-whitespace ASCII characters, "
              "or a private mode-0600 token file owned by this user.\n", stderr);
        return 2;
    }
    if (inline_rpc_token)
        fputs("[warn] Inline --rpc-token may be visible in process listings or shell history; "
              "prefer a private token file or SCRUPLE_RPC_TOKEN.\n", stderr);
    if (prune && txindex) {
        fputs("--txindex cannot be combined with --prune (pruned nodes discard historical block bodies "
              "needed by get_tx)\n", stderr);
        return 2;
    }
    if (!configured_inbound && seed_mode) inbound_limit = 256;
    if (no_listen) { inbound_limit = 0; seed_mode = 0; }
    if (testnet_mining) {
        size_t place = upstream_count;
        for (size_t i = 0; i < upstream_count; ++i) {
            XslNumericPeer candidate;
            if (!xsl_peer_numeric(upstream[i].host, upstream[i].port, &candidate)) continue;
            if (xsl_peer_same(&candidate, &mining_peers.observer)) {
                fputs("The testnet observer is not an outbound sync peer.\n", stderr);
                return 2;
            }
            if (xsl_peer_same(&candidate, &mining_peers.relay) && place == upstream_count)
                place = i;
        }
        if (place == upstream_count) {
            if (upstream_count == XSL_FOLLOW_MAX) {
                fputs("No outbound slot remains for the configured testnet mining relay.\n", stderr);
                return 2;
            }
            ++upstream_count;
        }
        memmove(upstream + 1, upstream, place * sizeof *upstream);
        memcpy(upstream[0].host, mining_peers.relay.host, sizeof mining_peers.relay.host);
        memcpy(upstream[0].port, mining_peers.relay.port, sizeof mining_peers.relay.port);
    }
    size_t operator_seed_count = seed_count;
    if (net != XSL_DEVNET && !no_dns_seeds) {
        static const XslFollowPeer mainnet_seeds[] = {
            {"seed1.scruple.money", "18333"},
            {"seed2.scruple.money", "18333"},
            {"seed3.scruple.money", "18333"}
        };
        static const XslFollowPeer testnet_seeds[] = {
            {"seed1.testnet.scruple.money", "28333"},
            {"seed2.testnet.scruple.money", "28333"},
            {"seed3.testnet.scruple.money", "28333"}
        };
        const XslFollowPeer *defaults = net == XSL_MAINNET ? mainnet_seeds : testnet_seeds;
        size_t defaults_count = net == XSL_MAINNET ? sizeof mainnet_seeds / sizeof mainnet_seeds[0] :
                                                    sizeof testnet_seeds / sizeof testnet_seeds[0];
        for (size_t i = 0; i < defaults_count; ++i) seeds[seed_count++] = defaults[i];
    }
#endif
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, stop_server);
    signal(SIGTERM, stop_server);
    XslStore *setup_store = NULL;
#ifdef XSL_FOLLOW_ENABLED
    if (named && !ensure_named_directory(launch.directory)) {
        fputs("Could not prepare the C node data directory.\n", stderr);
        return 1;
    }
#endif
    if (xsl_store_open(database, net, &setup_store) != XSL_STORE_OK) {
        fputs("Could not open chain store.\n", stderr);
        return 1;
    }
    XslStoreStatus verified_store = xsl_store_check_retained_active(setup_store);
    if (verified_store != XSL_STORE_OK) {
        fputs(verified_store == XSL_STORE_FORMAT ?
              "Retained active chain is incomplete; refusing to start.\n" :
              "Could not verify retained active chain.\n", stderr);
        xsl_store_close(setup_store);
        return 1;
    }
#ifdef XSL_FOLLOW_ENABLED
    enum { SAVED_PEER_MAX = 256 };
    char saved_peers[SAVED_PEER_MAX][129];
    XslFollowPeer saved_upstream[SAVED_PEER_MAX];
    size_t saved_peer_count = 0, saved_upstream_count = 0;
    if (!xsl_store_peers(setup_store, saved_peers, SAVED_PEER_MAX, &saved_peer_count)) {
        fputs("Could not read saved peer book.\n", stderr);
        xsl_store_close(setup_store);
        return 1;
    }
    char external_host[INET6_ADDRSTRLEN], external_port[6];
    int has_external = external_addr &&
                       split_address(external_addr, external_host, sizeof external_host, external_port);
    for (size_t i = 0; i < saved_peer_count; ++i) {
        XslFollowPeer peer;
        if (!numeric_peer_address(saved_peers[i]) ||
            !split_address(saved_peers[i], peer.host, sizeof peer.host, peer.port)) continue;
        if (has_external && !strcmp(peer.host, external_host) &&
            strtoul(peer.port, NULL, 10) == strtoul(external_port, NULL, 10)) continue;
        saved_upstream[saved_upstream_count++] = peer;
    }
    for (size_t i = 0; i < upstream_count; ++i) {
        char address[PEER_ADDRESS_MAX + 1];
        int n = strchr(upstream[i].host, ':') ?
            snprintf(address, sizeof address, "[%s]:%s", upstream[i].host, upstream[i].port) :
            snprintf(address, sizeof address, "%s:%s", upstream[i].host, upstream[i].port);
        if (n > 0 && (size_t)n < sizeof address && numeric_peer_address(address) &&
            xsl_store_peer_remember(setup_store, address) < 0) {
            fputs("Could not persist configured sync peer.\n", stderr);
            xsl_store_close(setup_store);
            return 1;
        }
    }
#endif
#ifndef XSL_FOLLOW_ENABLED
    for (size_t i = 0; i < peer_count; ++i) {
        if (xsl_store_peer_remember(setup_store, peers[i]) < 0) {
            fputs("Could not persist configured peer.\n", stderr);
            xsl_store_close(setup_store);
            return 1;
        }
    }
#endif
#ifdef XSL_FOLLOW_ENABLED
    uint64_t below;
    if (!xsl_store_pruned_below(setup_store, &below) ||
        (txindex && below)) {
        fputs("Cannot enable --txindex on a pruned database.\n", stderr);
        xsl_store_close(setup_store);
        return 1;
    }
    if (!prune && xsl_store_prune_configure(setup_store, 0) != XSL_STORE_OK) {
        fputs("Could not disable block pruning.\n", stderr);
        xsl_store_close(setup_store);
        return 1;
    }
#endif
    if (!xsl_store_txindex_enable(setup_store, txindex)) {
        fputs("Could not configure transaction index.\n", stderr);
        xsl_store_close(setup_store);
        return 1;
    }
#ifdef XSL_FOLLOW_ENABLED
    if (prune && xsl_store_prune_configure(setup_store, prune) != XSL_STORE_OK) {
        fputs("Could not configure block pruning.\n", stderr);
        xsl_store_close(setup_store);
        return 1;
    }
#endif
    xsl_store_close(setup_store);
    int listener = listen_on(bind, bind_port);
    if (listener < 0) {
        fputs("Could not bind P2P listener.\n", stderr);
        return 1;
    }
#ifdef XSL_FOLLOW_ENABLED
    mempool = xsl_mempool_new(net, XSL_DEFAULT_MEMPOOL_BYTES, XSL_DEFAULT_MEMPOOL_TTL_SECONDS);
    if (!mempool) {
        fputs("Could not initialize transaction mempool.\n", stderr);
        close(listener);
        return 1;
    }
#endif
    struct sockaddr_storage local;
    socklen_t local_len = sizeof local;
    char service[6];
    if (getsockname(listener, (struct sockaddr *)&local, &local_len) != 0 ||
        getnameinfo((struct sockaddr *)&local, local_len, NULL, 0,
                    service, sizeof service, NI_NUMERICSERV) != 0) {
        close(listener);
        return 1;
    }
    const char *advertised = external_addr;
#ifdef XSL_FOLLOW_ENABLED
    char listen_address[PEER_ADDRESS_MAX + 1], bound_host[NI_MAXHOST];
    if (!inbound_limit) advertised = NULL;
    else if (!advertised) {
        if (getnameinfo((struct sockaddr *)&local, local_len, bound_host, sizeof bound_host,
                        NULL, 0, NI_NUMERICHOST) != 0 ||
            strlen(bound_host) + strlen(service) + 3 > PEER_ADDRESS_MAX) {
            fputs("Could not format the bound P2P endpoint.\n", stderr);
            close(listener);
            xsl_mempool_free(mempool);
            return 1;
        }
        /* Rust advertises the effective bind address by default, including
         * the kernel-selected port and a wildcard when that is the bind. */
        endpoint_text(listen_address, sizeof listen_address, bound_host, service);
        advertised = listen_address;
    }
    if (testnet_mining &&
        (mining_endpoint_is_self(&mining_peers.relay, (struct sockaddr *)&local, local_len,
                                 service, external_addr) ||
         mining_endpoint_is_self(&mining_peers.observer, (struct sockaddr *)&local, local_len,
                                 service, external_addr))) {
        fputs("Testnet mining cannot use this node as its own relay or observer.\n", stderr);
        close(listener);
        xsl_mempool_free(mempool);
        return 2;
    }
    inbox = xsl_peer_inbox_start(net, database, block_events, xsl_relay_progress);
    if (!inbox) {
        fputs("Could not start inbound block validation.\n", stderr);
        close(listener);
        xsl_mempool_free(mempool);
        mempool = NULL;
        return 1;
    }
    OutboundContext outbound = {net, database, external_addr, service,
                                advertised,
                                testnet_mining ? &mining_peers.observer : NULL,
                                (const struct sockaddr *)&local, local_len};
    XslFollow *manager = xsl_follow_start(upstream, upstream_count,
                                           saved_upstream, saved_upstream_count,
                                           seeds, seed_count, operator_seed_count,
                                           outbound_session, &outbound);
    if (!manager) {
        xsl_peer_inbox_stop(inbox);
        fputs("Could not start outbound sync.\n", stderr);
        close(listener);
        return 1;
    }
    pthread_mutex_lock(&follow_manager_mutex);
    follow_manager = manager;
    pthread_mutex_unlock(&follow_manager_mutex);
    XslNodeMiner *miner = mining_requested ?
        xsl_node_miner_start(net, database, mining_payout, mining_blocks,
                             mining_threads, mining_full_memory,
                             testnet_mining ? &mining_peers : NULL, xsl_relay_has_hello,
                             prepare_mining_template, relay_mined, prune_after_tip) :
        NULL;
    if (miner && (mining_threads || mining_full_memory))
        fprintf(stderr, "Standalone miner: %u RandomX worker(s), %s mode.\n",
                mining_threads ? mining_threads : 1, mining_full_memory ? "full-memory" : "light");
    if (miner && !mining_blocks)
        fputs("Standalone miner: continuous mode (no block limit).\n", stderr);
    int mining_failed = mining_requested && !miner;
    if (mining_failed) {
        fputs("Could not start the mining worker.\n", stderr);
        stopping = 1;
    }
    XslRpc *rpc = NULL;
    int rpc_failed = 0;
    if (inbound_limit && !stopping) {
        feeler_context = (FeelerContext){database, external_addr, service,
                           (const struct sockaddr *)&local, local_len, net, outbound.mining_observer};
        feelers = xsl_feeler_start(net, publish_feeler, &feeler_context);
        if (!feelers) {
            fputs("Could not start peer reachability worker.\n", stderr);
            rpc_failed = 1;
            stopping = 1;
        }
    }
    if (rpc_host && !stopping) {
        char bound[6];
        rpc = xsl_rpc_start(net, database, rpc_host, rpc_port, xsl_relay_connected, rpc_read_pool, rpc_read_tx, rpc_read_proofs, rpc_submit_tx,
                            rpc_submit_block, rpc_submit_bump, prepare_mining_template_to, rpc_seen_pool, rpc_pool_history,
                            rpc_add_peer, &outbound, rpc_token, rpc_cookie_mirror,
                            launch.enable_mainnet_mining, bound);
        xsl_rpc_clear_token(rpc_token);
        if (!rpc) {
            fputs("Could not start local RPC or write its private cookie.\n", stderr);
            rpc_failed = 1;
            stopping = 1;
        } else {
            fprintf(stderr, "RPC listening on %s%s%s:%s.\n",
                    strchr(rpc_host, ':') ? "[" : "", rpc_host,
                    strchr(rpc_host, ':') ? "]" : "", bound);
        }
    }
#endif
#ifdef XSL_FOLLOW_ENABLED
    fprintf(stderr, "Serving stored headers and blocks on %s:%s; up to %zu peers (%u per IP);"
                    " %zu explicit outbound endpoints, %zu seed names.\n",
            bind, service, inbound_limit, INBOUND_PER_IP_MAX, upstream_count, seed_count);
#else
    fprintf(stderr, "Serving stored headers and blocks on %s:%s; up to %zu peers (%u per IP); %zu peer hints.\n",
            bind, service, inbound_limit, INBOUND_PER_IP_MAX, peer_count);
#endif
#ifdef XSL_FOLLOW_ENABLED
    int64_t next_rotation = clock_ms() + 5000;
#endif
    while (!stopping) {
#ifdef XSL_FOLLOW_ENABLED
        int64_t now = clock_ms();
        if (seed_mode && now >= next_rotation) {
            rotate_idle_seed_peers(now);
            next_rotation = now + 5000;
        }
#endif
        struct pollfd p = {listener, POLLIN, 0};
        int ready = poll(&p, 1, 500);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(p.revents & POLLIN)) continue;
        struct sockaddr_storage remote;
        socklen_t remote_len = sizeof remote;
        int peer = accept(listener, (struct sockaddr *)&remote, &remote_len);
        if (peer < 0) { if (errno == EINTR) continue; break; }
        PeerTask *task = calloc(1, sizeof *task);
        if (!task) { close(peer); continue; }
        int identified = getnameinfo((struct sockaddr *)&remote, remote_len,
                                     task->remote_ip, sizeof task->remote_ip, NULL, 0,
                                     NI_NUMERICHOST) == 0;
#ifdef XSL_FOLLOW_ENABLED
        XslNumericPeer numeric;
        if (xsl_peer_remote(peer, &numeric)) {
            if (xsl_relay_ip_banned(numeric.host)) {
                free(task);
                close(peer);
                continue;
            }
            (void)snprintf(task->remote_ip, sizeof task->remote_ip, "%s", numeric.host);
            identified = 1;
        }
#endif
        if (!identified) {
            free(task);
            close(peer);
            continue;
        }
        task->fd = peer;
        task->network = net;
        task->database = strdup(database);
        task->external_addr = advertised ? strdup(advertised) : NULL;
        if (!task->database || (advertised && !task->external_addr) || !claim_session(task)) {
            free(task->database);
            free(task->external_addr);
            free(task);
            close(peer);
            continue;
        }
        pthread_attr_t attr;
        pthread_t thread;
        int attr_ready = pthread_attr_init(&attr) == 0;
        int created = attr_ready &&
                      pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0 &&
                      pthread_create(&thread, &attr, peer_worker, task) == 0;
        if (attr_ready) (void)pthread_attr_destroy(&attr);
        if (!created) {
            release_session(task);
            free(task->database);
            free(task->external_addr);
            free(task);
        }
    }
    close(listener);
#ifdef XSL_FOLLOW_ENABLED
    /* Cancel mining before other workers can delay shutdown. Keep the
     * peer manager alive until any already committed block is queued. */
    xsl_node_miner_stop(miner);
#endif
    stop_inbound();
#ifdef XSL_FOLLOW_ENABLED
    xsl_feeler_stop(feelers);
    xsl_rpc_stop(rpc);
    pthread_mutex_lock(&sessions_mutex);
    XslPeerInbox *closing = inbox;
    inbox = NULL;
    pthread_mutex_unlock(&sessions_mutex);
    pthread_mutex_lock(&follow_manager_mutex);
    XslFollow *closing_manager = follow_manager;
    follow_manager = NULL;
    pthread_mutex_unlock(&follow_manager_mutex);
    if (closing_manager) xsl_follow_stop(closing_manager);
    xsl_peer_inbox_stop(closing);
#endif
#ifdef XSL_FOLLOW_ENABLED
    return mining_failed || rpc_failed ? 1 : 0;
#else
    return 0;
#endif
}
