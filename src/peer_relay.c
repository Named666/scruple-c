#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_relay.h"
#include "peer_follow.h"
#include "p2p_wire.h"
#include "mempool.h"
#include "wire_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

enum { SESSION_MAX = XSL_RELAY_SESSION_MAX, MAX_BEHIND = 16, STEM_POOL_MAX = 1024, FLUFFED_CACHE_MAX = 8192 };
#define STEM_EMBARGO_SECONDS UINT64_C(20)

typedef struct { XslHash txid; uint8_t *bytes; size_t len; uint64_t deadline; } StemEntry;
typedef struct { uint64_t sender, target; } StemSenderRoute;

struct XslRelayPeer {
    uint64_t id, height;
    int pipefd[2], hello, retiring, community;
    XslNumericPeer endpoint;
    XslPeerReport report;
    XslHash queued[XSL_RELAY_QUEUE];
    size_t count;
    XslRelayTx tx_queued[XSL_RELAY_TX_QUEUE];
    size_t tx_count;
    XslHash batch_tip, requested;
    uint64_t batch_height;
    size_t new_batch_size;
    int header_ready;
    int64_t claim_expires;
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static XslRelayPeer *peers[SESSION_MAX];
static uint64_t last_id;
static uint64_t stem_epoch_started, stem_epoch_peer;
static StemEntry stem_pool[STEM_POOL_MAX];
static StemSenderRoute stem_routes[SESSION_MAX];
static size_t stem_route_count, stem_route_next;
static size_t stem_count;
static XslHash fluffed_txids[FLUFFED_CACHE_MAX];
static size_t fluffed_count, fluffed_next;

static int wake_peer(XslRelayPeer *p)
{
    const uint8_t wake = 1;
    ssize_t sent;
    do { sent = write(p->pipefd[1], &wake, 1); } while (sent < 0 && errno == EINTR);
    return sent == 1 || (sent < 0 && errno == EAGAIN);
}

static void wake_downloaders(const XslRelayPeer *except)
{
    for (size_t i = 0; i < SESSION_MAX; ++i)
        if (peers[i] && peers[i] != except && peers[i]->batch_height) (void)wake_peer(peers[i]);
}

static int nonblocking_pipe(int fds[2])
{
    if (pipe(fds) != 0) return 0;
    for (size_t i = 0; i < 2; ++i) {
        if (fcntl(fds[i], F_SETFL, O_NONBLOCK) != 0 ||
            fcntl(fds[i], F_SETFD, FD_CLOEXEC) != 0) {
            close(fds[0]);
            close(fds[1]);
            return 0;
        }
    }
    return 1;
}

XslRelayPeer *xsl_relay_open(void)
{
    XslRelayPeer *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    if (!nonblocking_pipe(p->pipefd)) {
        free(p);
        return NULL;
    }
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX && last_id != UINT64_MAX; ++i) {
        if (!peers[i]) {
            p->id = ++last_id;
            peers[i] = p;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    if (p->id) return p;
    xsl_relay_close(p);
    return NULL;
}

void xsl_relay_close(XslRelayPeer *p)
{
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        if (peers[i] == p) {
            peers[i] = NULL;
            if (p->claim_expires) wake_downloaders(p);
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    for (size_t i = 0; i < p->tx_count; ++i) free(p->tx_queued[i].bytes);
    close(p->pipefd[0]);
    close(p->pipefd[1]);
    free(p);
}

uint64_t xsl_relay_id(const XslRelayPeer *p) { return p->id; }
int xsl_relay_wake_fd(const XslRelayPeer *p) { return p->pipefd[0]; }

void xsl_relay_identify(XslRelayPeer *p, const char *address, int outbound, int64_t now)
{
    pthread_mutex_lock(&lock);
    p->report.id = p->id;
    p->report.outbound = outbound;
    p->report.connected_ms = p->report.last_seen_ms = now;
    p->report.rtt_ms = -1;
    (void)snprintf(p->report.address, sizeof p->report.address, "%s", address);
    pthread_mutex_unlock(&lock);
}

void xsl_relay_traffic(XslRelayPeer *p, int64_t now, int64_t rtt)
{
    pthread_mutex_lock(&lock);
    p->report.last_seen_ms = now;
    if (rtt >= 0) p->report.rtt_ms = rtt;
    pthread_mutex_unlock(&lock);
}

void xsl_relay_hello(XslRelayPeer *p, uint64_t height, const char *advertised)
{
    pthread_mutex_lock(&lock);
    if (!p->hello && advertised && *advertised)
        (void)snprintf(p->report.advertised, sizeof p->report.advertised, "%s", advertised);
    p->hello = 1;
    if (p->height < height) p->height = height;
    pthread_mutex_unlock(&lock);
}

int xsl_relay_feeler(uint64_t id, const char *endpoint)
{
    int accepted = 0;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        XslRelayPeer *p = peers[i];
        if (p && p->id == id && p->hello && !p->report.outbound && !p->report.advertised[0]) {
            (void)snprintf(p->report.advertised, sizeof p->report.advertised, "%s", endpoint);
            accepted = 1;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    return accepted;
}

static int peer_by_id(const void *a, const void *b)
{
    uint64_t x = ((const XslPeerReport *)a)->id, y = ((const XslPeerReport *)b)->id;
    return (x > y) - (x < y);
}

size_t xsl_relay_report(XslPeerReport *rows, size_t cap)
{
    size_t n = 0, copied = 0;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        const XslRelayPeer *p = peers[i];
        if (!p || !p->report.id) continue;
        if (copied < cap) {
            rows[copied] = p->report;
            rows[copied++].height = p->height;
        }
        ++n;
    }
    pthread_mutex_unlock(&lock);
    if (copied > 1) qsort(rows, copied, sizeof *rows, peer_by_id);
    return n;
}

void xsl_relay_seen(XslRelayPeer *p, uint64_t height)
{
    pthread_mutex_lock(&lock);
    if (p->height < height) p->height = height;
    pthread_mutex_unlock(&lock);
}

uint64_t xsl_relay_height(XslRelayPeer *p)
{
    pthread_mutex_lock(&lock);
    uint64_t height = p->height;
    pthread_mutex_unlock(&lock);
    return height;
}

static void set_download_tip(XslRelayPeer *p, const XslIndexedHeader *tip)
{
    memcpy(p->batch_tip, tip->id, XSL_HASH_SIZE);
    p->batch_height = tip->height;
    if (p->height < tip->height) p->height = tip->height;
    (void)wake_peer(p);
}

void xsl_relay_download_from(XslRelayPeer *p, const XslIndexedHeader *tip)
{
    pthread_mutex_lock(&lock);
    set_download_tip(p, tip);
    pthread_mutex_unlock(&lock);
}

void xsl_relay_progress(uint64_t origin, const XslIndexedHeader *tip, size_t count, unsigned added)
{
    pthread_mutex_lock(&lock);
    if (!count) {
        wake_downloaders(NULL);
    } else {
        for (size_t i = 0; i < SESSION_MAX; ++i) {
            XslRelayPeer *p = peers[i];
            if (p && p->id == origin) {
                p->header_ready = 1;
                p->new_batch_size = tip && added ? count : 0;
                if (tip) set_download_tip(p, tip);
                else (void)wake_peer(p);
                break;
            }
        }
    }
    pthread_mutex_unlock(&lock);
}

int xsl_relay_take_headers(XslRelayPeer *p, size_t *new_batch_size)
{
    pthread_mutex_lock(&lock);
    int ready = p->header_ready;
    *new_batch_size = ready ? p->new_batch_size : 0;
    p->header_ready = 0;
    pthread_mutex_unlock(&lock);
    return ready;
}

int xsl_relay_download_tip(XslRelayPeer *p, XslHash tip, uint64_t *height)
{
    pthread_mutex_lock(&lock);
    *height = p->batch_height;
    memcpy(tip, p->batch_tip, XSL_HASH_SIZE);
    pthread_mutex_unlock(&lock);
    return *height != 0;
}

int xsl_relay_claim(XslRelayPeer *p, const XslHash id, int64_t now, int64_t expires)
{
    pthread_mutex_lock(&lock);
    if (p->retiring) {
        pthread_mutex_unlock(&lock);
        return 0;
    }
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        const XslRelayPeer *other = peers[i];
        if (other && other != p && other->claim_expires > now &&
            !memcmp(other->requested, id, XSL_HASH_SIZE)) {
            pthread_mutex_unlock(&lock);
            return 0;
        }
    }
    memcpy(p->requested, id, XSL_HASH_SIZE);
    p->claim_expires = expires;
    pthread_mutex_unlock(&lock);
    return 1;
}

int xsl_relay_inflight(const XslRelayPeer *peer, int64_t now)
{
    pthread_mutex_lock(&lock);
    int pending = peer->claim_expires > now;
    pthread_mutex_unlock(&lock);
    return pending;
}

int xsl_relay_retire_idle(XslRelayPeer *p, int64_t now)
{
    pthread_mutex_lock(&lock);
    int idle = !p->retiring && p->hello && p->claim_expires <= now;
    if (idle) p->retiring = 1;
    pthread_mutex_unlock(&lock);
    return idle;
}

void xsl_relay_release(XslRelayPeer *p)
{
    pthread_mutex_lock(&lock);
    p->claim_expires = 0;
    wake_downloaders(p);
    pthread_mutex_unlock(&lock);
}

size_t xsl_relay_take(XslRelayPeer *p, XslHash *out, size_t capacity)
{
    pthread_mutex_lock(&lock);
    size_t n = p->count < capacity ? p->count : capacity;
    memcpy(out, p->queued, n * sizeof *out);
    p->count -= n;
    if (p->count)
        memmove(p->queued, p->queued + n, p->count * sizeof *out);
    else if (!p->tx_count) {
        uint8_t wake[256];
        ssize_t got;
        do { got = read(p->pipefd[0], wake, sizeof wake); } while (got > 0 || (got < 0 && errno == EINTR));
    }
    pthread_mutex_unlock(&lock);
    return n;
}

size_t xsl_relay_take_txs(XslRelayPeer *p, XslRelayTx *out, size_t capacity)
{
    pthread_mutex_lock(&lock);
    size_t n = p->tx_count < capacity ? p->tx_count : capacity;
    if (n) {
        memcpy(out, p->tx_queued, n * sizeof *out);
        p->tx_count -= n;
        if (p->tx_count) memmove(p->tx_queued, p->tx_queued + n, p->tx_count * sizeof *out);
    }
    if (!p->tx_count && !p->count) {
        uint8_t wake[256]; ssize_t got;
        do { got = read(p->pipefd[0], wake, sizeof wake); } while (got > 0 || (got < 0 && errno == EINTR));
    }
    pthread_mutex_unlock(&lock);
    return n;
}

void xsl_relay_tx_free(XslRelayTx *tx)
{
    if (!tx) return;
    free(tx->bytes); tx->bytes = NULL; tx->len = 0;
}

static int random_word(uint64_t *out)
{
    uint8_t *p = (uint8_t *)out;
    size_t done = 0;
    while (done < sizeof *out) {
        ssize_t n = getrandom(p + done, sizeof *out - done, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        done += (size_t)n;
    }
    return 1;
}

static int random_below(uint64_t bound, uint64_t *out)
{
    if (!bound || !out) return 0;
    uint64_t limit = UINT64_MAX - (UINT64_MAX % bound);
    uint64_t value;
    do { if (!random_word(&value)) return 0; } while (value >= limit);
    *out = value % bound;
    return 1;
}

static uint64_t monotonic_seconds(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) return 0;
    return (uint64_t)ts.tv_sec;
}

static int relay_txid(const uint8_t *bytes, size_t len, XslHash txid)
{
    XslOutPoint inputs[XSL_MAX_TX_IO];
    XslOutput outputs[XSL_MAX_TX_IO];
    XslWireAuth auth[XSL_MAX_TX_IO];
    XslTxFields fields = {inputs, outputs, auth};
    XslTxWire tx;
    if (xsl_read_tx_fields(bytes, len, &fields, &tx) != XSL_WIRE_OK) return 0;
    xsl_wire_txid(bytes, tx.body_len, txid);
    return 1;
}

static int is_fluffed(const XslHash id)
{
    for (size_t i = 0; i < fluffed_count; ++i)
        if (!memcmp(fluffed_txids[i], id, XSL_HASH_SIZE)) return 1;
    return 0;
}

static void remember_fluffed(const XslHash id)
{
    if (is_fluffed(id)) return;
    size_t slot;
    if (fluffed_count < FLUFFED_CACHE_MAX) slot = fluffed_count++;
    else { slot = fluffed_next; fluffed_next = (fluffed_next + 1) % FLUFFED_CACHE_MAX; }
    memcpy(fluffed_txids[slot], id, 32);
}

static size_t stem_find(const XslHash id)
{
    for (size_t i = 0; i < stem_count; ++i)
        if (!memcmp(stem_pool[i].txid, id, 32)) return i;
    return SIZE_MAX;
}

static void stem_remove(size_t index)
{
    free(stem_pool[index].bytes);
    if (index + 1 != stem_count) stem_pool[index] = stem_pool[stem_count - 1];
    memset(&stem_pool[--stem_count], 0, sizeof stem_pool[0]);
}

static int queue_tx_locked(uint64_t origin, uint8_t kind, const uint8_t *bytes,
                           size_t len, size_t selected)
{
    int queued = 0;
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        XslRelayPeer *p = peers[i];
        if (!p || !p->hello || p->id == origin || p->tx_count == XSL_RELAY_TX_QUEUE ||
            (kind == XSL_P2P_MSG_TX_STEM && i != selected)) continue;
        uint8_t *copy = malloc(len);
        if (!copy) continue;
        memcpy(copy, bytes, len);
        if (!p->tx_count && !wake_peer(p)) { free(copy); continue; }
        p->tx_queued[p->tx_count++] = (XslRelayTx){kind, copy, len};
        queued = 1;
    }
    return queued;
}

static void fluff_locked(uint64_t origin, const XslHash id, const uint8_t *bytes, size_t len)
{
    if (is_fluffed(id)) return;
    remember_fluffed(id);
    size_t pending = stem_find(id);
    if (pending != SIZE_MAX) stem_remove(pending);
    (void)queue_tx_locked(origin, XSL_P2P_MSG_TX_FLUFF, bytes, len, SIZE_MAX);
}

static int ready_peer_index(uint64_t id)
{
    for (size_t i = 0; i < SESSION_MAX; ++i)
        if (peers[i] && peers[i]->hello && peers[i]->id == id) return (int)i;
    return -1;
}

static size_t random_peer_index(uint64_t exclude)
{
    size_t candidates[SESSION_MAX], count = 0;
    /* Rust chooses an outbound stem whenever one is eligible. Keep the
     * epoch and per-sender route stable once chosen. */
    for (int prefer_outbound = 1; !count && prefer_outbound >= 0; --prefer_outbound) {
        for (size_t i = 0; i < SESSION_MAX; ++i) {
            XslRelayPeer *p = peers[i];
            if (p && p->hello && p->id != exclude && (!prefer_outbound || p->report.outbound))
                candidates[count++] = i;
        }
    }
    if (!count) return SIZE_MAX;
    uint64_t choice;
    if (!random_below((uint64_t)count, &choice)) return SIZE_MAX;
    return candidates[(size_t)choice];
}

static void clear_stem_routes(void)
{
    memset(stem_routes, 0, sizeof stem_routes);
    stem_route_count = 0;
    stem_route_next = 0;
}

static size_t select_stem_peer(uint64_t sender, uint64_t now)
{
    int current_valid = ready_peer_index(stem_epoch_peer) >= 0;
    if (!stem_epoch_started || now < stem_epoch_started ||
        now - stem_epoch_started >= 600 || !current_valid) {
        stem_epoch_started = now;
        clear_stem_routes();
        size_t selected = random_peer_index(0);
        stem_epoch_peer = selected == SIZE_MAX ? 0 : peers[selected]->id;
    }
    int current = ready_peer_index(stem_epoch_peer);
    if (current >= 0 && stem_epoch_peer != sender) return (size_t)current;

    for (size_t i = 0; i < stem_route_count; ++i) {
        if (stem_routes[i].sender != sender) continue;
        int target = ready_peer_index(stem_routes[i].target);
        if (target >= 0 && stem_routes[i].target != sender) return (size_t)target;
        break;
    }
    size_t selected = random_peer_index(sender);
    if (selected == SIZE_MAX) return SIZE_MAX;
    if (stem_route_count < SESSION_MAX) {
        stem_routes[stem_route_count++] = (StemSenderRoute){sender, peers[selected]->id};
    } else {
        stem_routes[stem_route_next] = (StemSenderRoute){sender, peers[selected]->id};
        stem_route_next = (stem_route_next + 1) % SESSION_MAX;
    }
    return selected;
}

void xsl_relay_dsproof(uint64_t origin, const uint8_t *bytes, size_t len)
{
    if (!bytes || !len || len > XSL_MAX_DSPROOF_BYTES) return;
    pthread_mutex_lock(&lock);
    (void)queue_tx_locked(origin, XSL_P2P_MSG_DSPROOF, bytes, len, SIZE_MAX);
    pthread_mutex_unlock(&lock);
}

void xsl_relay_bump(uint64_t origin, const XslHash id, XslHash *replaced, size_t count,
                    const uint8_t *bytes, size_t len)
{
    if (!bytes || !len || len > XSL_MAX_TX_BUMP_BYTES) return;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < count; ++i) {
        size_t pending = stem_find(replaced[i]);
        if (pending != SIZE_MAX) stem_remove(pending);
    }
    if (!is_fluffed(id)) {
        remember_fluffed(id);
        (void)queue_tx_locked(origin, XSL_P2P_MSG_TX_BUMP, bytes, len, SIZE_MAX);
    }
    pthread_mutex_unlock(&lock);
}

void xsl_relay_tx(uint64_t origin, uint8_t kind, const uint8_t *bytes, size_t len, int forwarded)
{
    if (!bytes || !len || len > XSL_MAX_TRANSACTION_BYTES ||
        (kind != XSL_P2P_MSG_TX_STEM && kind != XSL_P2P_MSG_TX_FLUFF)) return;
    XslHash id;
    if (!relay_txid(bytes, len, id)) return;
    pthread_mutex_lock(&lock);
    if (kind == XSL_P2P_MSG_TX_FLUFF) {
        fluff_locked(origin, id, bytes, len);
        pthread_mutex_unlock(&lock);
        return;
    }
    if (is_fluffed(id)) { pthread_mutex_unlock(&lock); return; }

    uint64_t now = monotonic_seconds(), chance = 0;
    /* Rust forwards an inbound stem with probability 0.85, otherwise it fluffs. */
    if (forwarded && (!now || !random_below(10000, &chance) || chance >= 8500)) {
        fluff_locked(origin, id, bytes, len);
        pthread_mutex_unlock(&lock);
        return;
    }

    size_t selected = select_stem_peer(origin, now);
    size_t pending = stem_find(id);
    if (pending == SIZE_MAX && (stem_count == STEM_POOL_MAX || (forwarded && selected == SIZE_MAX))) {
        fluff_locked(origin, id, bytes, len);
        pthread_mutex_unlock(&lock);
        return;
    }
    if (pending == SIZE_MAX) {
        uint8_t *saved = malloc(len);
        if (!saved) {
            fluff_locked(origin, id, bytes, len);
            pthread_mutex_unlock(&lock);
            return;
        }
        memcpy(saved, bytes, len);
        pending = stem_count++;
        memcpy(stem_pool[pending].txid, id, 32);
        stem_pool[pending].bytes = saved;
        stem_pool[pending].len = len;
        stem_pool[pending].deadline = now + STEM_EMBARGO_SECONDS;
    }
    if (selected != SIZE_MAX) (void)queue_tx_locked(origin, XSL_P2P_MSG_TX_STEM, bytes, len, selected);
    else if (forwarded) fluff_locked(origin, id, bytes, len);
    /* Retain a locally originated stem without peers until its embargo. */
    pthread_mutex_unlock(&lock);
}

void xsl_relay_requeued(const XslHash id, const uint8_t *bytes, size_t len)
{
    if (!bytes || !len || len > XSL_MAX_TRANSACTION_BYTES) return;
    pthread_mutex_lock(&lock);
    size_t pending = stem_find(id);
    if (pending != SIZE_MAX) stem_remove(pending);
    remember_fluffed(id);
    /* Deliberately bypass old dedup once for the verified re-admission. */
    (void)queue_tx_locked(0, XSL_P2P_MSG_TX_FLUFF, bytes, len, SIZE_MAX);
    pthread_mutex_unlock(&lock);
}

void xsl_relay_tick(void)
{
    uint64_t now = monotonic_seconds();
    if (!now) return;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < stem_count;) {
        StemEntry *entry = &stem_pool[i];
        if (now < entry->deadline) { ++i; continue; }
        XslHash id;
        uint8_t *bytes = entry->bytes;
        size_t len = entry->len;
        memcpy(id, entry->txid, 32);
        entry->bytes = NULL;
        if (!is_fluffed(id)) {
            remember_fluffed(id);
            (void)queue_tx_locked(0, XSL_P2P_MSG_TX_FLUFF, bytes, len, SIZE_MAX);
        }
        free(bytes);
        if (i + 1 != stem_count) stem_pool[i] = stem_pool[stem_count - 1];
        memset(&stem_pool[--stem_count], 0, sizeof stem_pool[0]);
    }
    pthread_mutex_unlock(&lock);
}

void xsl_relay_set_endpoint(XslRelayPeer *peer, const XslNumericPeer *endpoint)
{
    pthread_mutex_lock(&lock);
    peer->endpoint = *endpoint;
    pthread_mutex_unlock(&lock);
}

void xsl_relay_mark_community(XslRelayPeer *p)
{
    pthread_mutex_lock(&lock);
    if (p->hello && p->report.outbound && p->endpoint.host[0]) p->community = 1;
    pthread_mutex_unlock(&lock);
}

size_t xsl_relay_community(XslNumericPeer rows[XSL_FOLLOW_MAX])
{
    size_t count = 0;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX && count < XSL_FOLLOW_MAX; ++i) {
        const XslRelayPeer *p = peers[i];
        if (!p || !p->community || p->retiring) continue;
        const XslNumericPeer *ep = &p->endpoint;
        size_t j = 0;
        for (; j < count; ++j)
            if (!strcmp(ep->host, rows[j].host) && !strcmp(ep->port, rows[j].port)) break;
        if (j == count) rows[count++] = *ep;
    }
    pthread_mutex_unlock(&lock);
    return count;
}

static XslRelayPeer *find_endpoint(const XslNumericPeer *endpoint)
{
    if (!endpoint->host[0]) return NULL;
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        XslRelayPeer *p = peers[i];
        if (p && p->hello && !strcmp(p->endpoint.host, endpoint->host) &&
            !strcmp(p->endpoint.port, endpoint->port)) return p;
    }
    return NULL;
}

int xsl_relay_endpoint_ready(const XslNumericPeer *endpoint)
{
    pthread_mutex_lock(&lock);
    int ready = find_endpoint(endpoint) != NULL;
    pthread_mutex_unlock(&lock);
    return ready;
}

int xsl_relay_tip_to(const XslNumericPeer *endpoint, const XslIndexedHeader *tip)
{
    pthread_mutex_lock(&lock);
    XslRelayPeer *p = find_endpoint(endpoint);
    int queued = p && p->count < XSL_RELAY_QUEUE && (p->count || wake_peer(p));
    if (queued) memcpy(p->queued[p->count++], tip->id, XSL_HASH_SIZE);
    pthread_mutex_unlock(&lock);
    return queued;
}

int xsl_relay_has_hello(void)
{
    int ready = 0;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX && !ready; ++i)
        ready = peers[i] && peers[i]->hello;
    pthread_mutex_unlock(&lock);
    return ready;
}

size_t xsl_relay_connected(void)
{
    size_t count = 0;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX; ++i)
        if (peers[i] && peers[i]->hello) ++count;
    pthread_mutex_unlock(&lock);
    return count;
}

void xsl_relay_tip(uint64_t origin, const XslIndexedHeader *tip)
{
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < SESSION_MAX; ++i) {
        XslRelayPeer *p = peers[i];
        if (!p || !p->hello) continue;
        if (p->id == origin) {
            if (p->height < tip->height) p->height = tip->height;
            continue;
        }
        if (p->count == XSL_RELAY_QUEUE ||
            (tip->height > p->height && tip->height - p->height > MAX_BEHIND)) continue;
        if (p->count == 0 && !wake_peer(p)) continue;
        memcpy(p->queued[p->count++], tip->id, XSL_HASH_SIZE);
    }
    pthread_mutex_unlock(&lock);
}
