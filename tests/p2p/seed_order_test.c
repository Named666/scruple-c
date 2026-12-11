/* Exercise the production arbiter with a fake clock and no network sockets. */
#include "../../src/peer_follow.c"
#include <assert.h>

int xsl_peer_connect(const char *address, const char *port)
{
    (void)address;
    (void)port;
    assert(!"this fixture must not dial peers");
    return -1;
}

int main(void)
{
    XslFollow m = {.lock = PTHREAD_MUTEX_INITIALIZER, .started = 5,
                   .community_online = SEED_COMMUNITY_MIN};
    XslFollowLink *newer = &m.peers[0], *older = &m.peers[1];
    XslFollowLink *busy = &m.peers[2], *no_hello = &m.peers[3];
    XslFollowLink *young = &m.peers[4];
    *newer = (Connection){.manager = &m, .dns_seed = 1, .hello = 1, .connected_ms = 3000};
    *older = (Connection){.manager = &m, .dns_seed = 1, .hello = 1, .connected_ms = 2000};
    *busy = (Connection){.manager = &m, .dns_seed = 1, .hello = 1, .connected_ms = 1000};
    *no_hello = (Connection){.manager = &m, .dns_seed = 1};
    *young = (Connection){.manager = &m, .dns_seed = 1, .hello = 1, .connected_ms = 9000};

    int64_t t = 24000;
    assert(xsl_follow_seed_due(older, t, 1));
    assert(!xsl_follow_seed_due(newer, t, 1));
    assert(!xsl_follow_seed_due(busy, t, 0));
    assert(!xsl_follow_seed_due(no_hello, t, 1));
    assert(!xsl_follow_seed_due(young, t, 1));
    assert(!xsl_follow_seed_retire(newer, t)); /* Recheck, not first poller. */
    newer->connected_ms = older->connected_ms;
    newer->connected_subms_ns = 500;
    assert(!xsl_follow_seed_due(newer, t, 1)); /* Same millisecond, newer instant. */
    assert(xsl_follow_seed_retire(older, t));
    assert(!xsl_follow_seed_retire(newer, t + SEED_RETIRE_PERIOD_MS - 1));

    t += SEED_RETIRE_PERIOD_MS;
    assert(xsl_follow_seed_due(busy, t, 1));
    assert(!xsl_follow_seed_due(newer, t, 1));
    assert(!xsl_follow_seed_due(busy, t, 0)); /* Pending work changes the winner. */
    assert(xsl_follow_seed_due(newer, t, 1));
    --m.community_online;
    assert(!xsl_follow_seed_retire(newer, t));
    assert(!xsl_follow_seed_due(newer, t, 1));

    pthread_mutex_destroy(&m.lock);
    puts("Seed graduation prefers the oldest eligible idle seed.");
    return 0;
}
