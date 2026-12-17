/* Deterministic cancellation check: no nonce search or real peer I/O. */
#define _POSIX_C_SOURCE 200809L
#define clock_gettime fixture_clock
#include "../../src/node_miner.c"
#undef clock_gettime
#include <assert.h>

static int64_t time_ms;
static int probes, peer_ready = 1, relay_ready = 1, relay_check, peer_drop;
static XslIndexedHeader local;

int fixture_clock(clockid_t clock, struct timespec *out)
{
    assert(clock == CLOCK_MONOTONIC);
    if (time_ms < 0) return -1;
    out->tv_sec = (time_t)(time_ms / 1000);
    out->tv_nsec = (long)(time_ms % 1000) * 1000000L;
    return 0;
}

int xsl_store_tip(XslStore *store, XslIndexedHeader *tip)
{
    (void)store;
    *tip = local;
    return 1;
}

int xsl_store_best_header(XslStore *store, XslIndexedHeader *tip, int *body)
{
    (void)body;
    return xsl_store_tip(store, tip);
}

XslSyncStatus xsl_peer_probe_tip(const XslNumericPeer *p, XslNetwork net, XslStore *s,
                                XslSyncProgress *observed)
{
    (void)s;
    assert(net == XSL_TESTNET && !strcmp(p->port, "28334"));
    ++probes;
    if (!peer_ready) return XSL_SYNC_IO;
    observed->peer_height = local.height + (unsigned)peer_drop;
    memcpy(observed->peer_tip, local.id, sizeof local.id);
    return XSL_SYNC_AT_PEER_END;
}

int xsl_peer_matches_tip(const XslIndexedHeader *tip, const XslSyncProgress *observed)
{
    return tip->height == observed->peer_height &&
           !memcmp(tip->id, observed->peer_tip, XSL_HASH_SIZE);
}

int xsl_relay_endpoint_ready(const XslNumericPeer *p)
{
    assert(!strcmp(p->port, "28333"));
    ++relay_check;
    return relay_ready;
}

static int ready(void) { return relay_ready; }

static int poll_again(Work *w)
{
    w->polls = 0;
    return cancel_work(w);
}

int main(void)
{
    XslNodeMiner m = {.net = XSL_TESTNET, .ready = ready,
        .public_peers = {.relay = {"127.0.0.1", "28333"}, .observer = {"127.0.0.1", "28334"}}};
    assert(!pthread_mutex_init(&m.lock, NULL));
    local.height = 50;
    local.id[0] = 1;
    Work w = {.miner = &m, .parent = local, .next_observer = OBSERVER_POLL_MS};
    time_ms = OBSERVER_POLL_MS - 1;
    assert(!poll_again(&w) && probes == 0);
    time_ms = OBSERVER_POLL_MS;
    assert(!poll_again(&w) && probes == 1 && w.next_observer == 2 * OBSERVER_POLL_MS);
    for (unsigned i = 0; i < 30; ++i) assert(!poll_again(&w));
    assert(probes == 1);
    time_ms += OBSERVER_POLL_MS;
    peer_drop = 1;
    assert(poll_again(&w) && probes == 2);
    peer_drop = 0;
    peer_ready = 0;
    assert(poll_again(&w) && probes == 3);
    peer_ready = 1;
    local.id[0] = 2;
    assert(poll_again(&w) && probes == 3);
    local = w.parent;
    relay_ready = 0;
    assert(poll_again(&w) && probes == 3 && relay_check > 0);
    relay_ready = 1;
    time_ms = -1;
    assert(poll_again(&w) && probes == 3);
    m.stopping = 1;
    assert(cancel_work(&w) && probes == 3);
    m.stopping = 0;
    m.net = XSL_DEVNET;
    assert(!poll_again(&w) && probes == 3);
    assert(!pthread_mutex_destroy(&m.lock));
    m.net = XSL_TESTNET;
    time_ms = 3 * OBSERVER_POLL_MS;
    peer_ready = 0;
    assert(!pthread_mutex_init(&w.gate, NULL));
    w.polls = 0;
    assert(cancel_parallel(&w) && probes == 4);
    peer_ready = 1;
    assert(cancel_parallel(&w) && probes == 4); /* Sticky across lanes. */
    assert(!pthread_mutex_destroy(&w.gate));
    puts("Miner cancels on missing/stale observer, local tip, relay loss and stop; devnet does not probe.");
    return 0;
}
