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

static int allowed_now = 1;
static int allowed(const char *host)
{
    return allowed_now && strcmp(host, "198.51.100.200");
}

static void bounded_candidate(void)
{
    XslFollow m = {.lock = PTHREAD_MUTEX_INITIALIZER, .started = XSL_FOLLOW_MAX,
                   .community_online = 3};
    int64_t now = 24000;
    for (size_t i = 0; i < m.started; ++i) {
        Connection *p = &m.peers[i];
        *p = (Connection){.manager = &m, .dns_seed = i >= 3, .hello = 1,
                          .seed_idle = 1, .connected_ms = (int64_t)i, .socket = -1};
        strcpy(p->address.host, i < 3 ? "203.0.113.1" : "127.0.0.1");
        snprintf(p->address.port, sizeof p->address.port, "%zu", 24000 + i);
    }
    XslFollowLink *oldest = &m.peers[3], *second = &m.peers[4];
    XslFollowPeer same = m.peers[7].address, banned = {"198.51.100.200", "30000"};
    XslFollowPeer collision = {"203.0.120.5", "30000"}, candidate = {"198.51.100.100", "30000"};
    assert(same_subnet(subnet("203.0.113.1"), subnet("::ffff:203.0.120.5")));
    assert(same_subnet(subnet("2001:db8:ab::1"), subnet("2001:db8:cd::2")));
    assert(!same_subnet(subnet("2001:db8::1"), subnet("2001:db9::2")));
    assert(!same_subnet(subnet("127.0.0.1"), subnet("127.1.0.1")));
    assert(!same_subnet(subnet("::1"), subnet("::1")));
    xsl_follow_offer_verified(&m, &same, now, allowed);
    xsl_follow_offer_verified(&m, &banned, now, allowed);
    xsl_follow_offer_verified(&m, &collision, now, allowed);
    assert(!m.verified_allowed && !xsl_follow_seed_due(oldest, now, 1));
    m.peers[7].hello = 0;
    xsl_follow_offer_verified(&m, &candidate, now, allowed);
    assert(!m.verified_allowed);
    m.peers[7].hello = 1;

    xsl_follow_offer_verified(&m, &candidate, now, allowed);
    assert(m.verified_allowed);
    assert(!xsl_follow_seed_due(oldest, now + VERIFIED_FRESH_MS, 1));
    now += VERIFIED_FRESH_MS;
    xsl_follow_offer_verified(&m, &candidate, now, allowed);
    assert(xsl_follow_seed_due(oldest, now, 1));
    allowed_now = 0; /* Ban state changes between nomination and retirement. */
    assert(!xsl_follow_seed_retire(oldest, now));
    allowed_now = 1;
    xsl_follow_offer_verified(&m, &candidate, now, allowed);
    assert(!xsl_follow_seed_due(second, now, 1));
    assert(!xsl_follow_seed_due(oldest, now, 0)); /* Protect a pending block. */
    assert(xsl_follow_seed_due(second, now, 1));
    assert(xsl_follow_seed_retire(second, now));
    assert(same_peer(&second->replacement, &candidate));
    assert(!m.verified_allowed);
    assert(!xsl_follow_seed_retire(oldest, now + SEED_RETIRE_PERIOD_MS));
    pthread_mutex_destroy(&m.lock);
}

static void discovered_diversity(void)
{
    XslFollow m = {.lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
                   .started = 4};
    m.peers[0] = (Connection){.address = {"198.51.100.1", "28333"}, .socket = -1};
    m.peers[1] = (Connection){.address = {"2001:db8::1", "28333"}, .socket = -1};
    m.peers[2] = (Connection){.address = {"127.0.0.1", "28333"}, .socket = -1};
    m.peers[3] = (Connection){.socket = -1, .parked = 1};
    XslFollowPeer v4 = {"198.51.200.2", "28334"}, mapped = {"::ffff:198.51.200.2", "28334"},
                  v6 = {"2001:db8:34::1", "28334"}, diverse = {"2001:db9::2", "28333"},
                  local = {"127.0.0.1", "28334"};
    assert(xsl_follow_add(&m, &m.peers[0].address));
    assert(!xsl_follow_add(&m, &v4) && !xsl_follow_add(&m, &mapped) && !xsl_follow_add(&m, &v6));
    assert(m.peers[3].parked);
    assert(xsl_follow_add(&m, &diverse) && same_peer(&m.peers[3].address, &diverse));
    m.peers[3].parked = 1; /* Reset the fake slot without starting a worker. */
    assert(xsl_follow_add(&m, &local) && same_peer(&m.peers[3].address, &local));
    m.peers[3].parked = 1;
    assert(xsl_follow_add_saved(&m, &v4, NULL, NULL) == XSL_FOLLOW_ADDED &&
           same_peer(&m.peers[3].address, &v4));
    pthread_cond_destroy(&m.changed);
    pthread_mutex_destroy(&m.lock);
}

static void startup_diversity(void)
{
    XslFollow m = {.lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
                   .started = 5, .seed_count = 2};
    m.peers[0] = (Connection){.address = {"198.51.100.1", "28333"}, .socket = -1};
    m.peers[1] = (Connection){.address = {"198.51.200.1", "28333"}, .socket = -1};
    for (size_t i = 2; i < m.started; ++i)
        m.peers[i] = (Connection){.socket = -1, .parked = 1};
    XslFollowPeer saved[12];
    for (size_t i = 0; i < 10; ++i) saved[i] = (XslFollowPeer){"::ffff:198.51.9.8", "28334"};
    saved[10] = (XslFollowPeer){"2001:db8:12::1", "28333"};
    saved[11] = (XslFollowPeer){"2001:db8:13::1", "28333"};
    assert(start_saved_peers(&m, saved, 12));
    assert(same_peer(&m.peers[2].address, &saved[10]) && !m.peers[2].dns_seed);
    assert(m.peers[3].parked);
    SeedAnswers answers[2] = {0};
    answers[0].count = 10;
    for (size_t i = 0; i < 9; ++i)
        answers[0].addresses[i] = (XslFollowPeer){"2001:db8:ff::1", "28333"};
    answers[0].addresses[9] = (XslFollowPeer){"203.0.113.2", "28333"};
    answers[1].count = 2;
    answers[1].addresses[0] = (XslFollowPeer){"2001:db9::1", "28333"};
    answers[1].addresses[1] = (XslFollowPeer){"2001:db9::2", "28333"};
    schedule_seed_answers(&m, answers);
    assert(m.peers[3].dns_seed && same_peer(&m.peers[3].address, &answers[1].addresses[0]));
    assert(m.peers[4].dns_seed && same_peer(&m.peers[4].address, &answers[0].addresses[9]));
    pthread_cond_destroy(&m.changed);
    pthread_mutex_destroy(&m.lock);
}

static void retry_budget(void)
{
    Connection learned = {0}, configured = {.explicit_peer = 1}, dns = {.dns_seed = 1};
    unsigned failures = 0;
    assert(retry_seconds(&learned, &failures, 1, 0) == 30);
    assert(retry_seconds(&learned, &failures, 1, 0) == 60);
    assert(retry_seconds(&learned, &failures, 1, 0) == 0);
    assert(retry_seconds(&learned, &failures, 0, 0) == 240); /* Handshake rejection. */
    assert(retry_seconds(&learned, &failures, 0, 1) == 30 && failures == 0);
    assert(retry_seconds(&learned, &failures, 1, 0) == 30);
    failures = 2;
    assert(retry_seconds(&configured, &failures, 1, 0) == 120);
    assert(retry_seconds(&dns, &failures, 1, 0) == 240);
    assert(retry_seconds(&dns, &failures, 0, 1) == 45 && failures == 0);

    XslFollow m = {.lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
                   .started = 2};
    m.peers[0] = (Connection){.address = {"127.0.0.1", "28333"}, .socket = -1};
    m.peers[1] = (Connection){.socket = -1, .parked = 1};
    XslFollowPeer replacement = {"127.0.0.1", "28334"};
    assert(xsl_follow_add_saved(&m, &m.peers[0].address, NULL, NULL) == XSL_FOLLOW_ADDED);
    assert(m.peers[0].explicit_peer && m.peers[1].parked);
    assert(xsl_follow_add(&m, &replacement) && !m.peers[1].explicit_peer);
    pthread_cond_destroy(&m.changed);
    pthread_mutex_destroy(&m.lock);
}

static void builtin_address_scope(void)
{
    const char *blocked[] = {"0.0.0.2", "10.2.3.4", "127.1.2.3", "169.254.1.1",
                            "172.16.0.1", "192.168.0.1", "100.127.255.1",
                            "198.19.0.1", "239.0.0.1", "240.0.0.1", "::",
                            "::1", "ff02::1", "fc00::1", "fe80::1", "fec0::1",
                            "100::1", "2001:2::1", "::ffff:0:192.0.2.1",
                            "64:ff9b:1::1", "::ffff:10.0.0.1", "not-numeric"};
    const char *allowed[] = {"192.0.2.10", "203.0.113.20", "100.128.0.1",
                             "2001:db8::1", "::ffff:192.0.2.10"};
    for (size_t i = 0; i < sizeof blocked / sizeof blocked[0]; ++i)
        assert(!xsl_peer_public_ip(blocked[i]));
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; ++i)
        assert(xsl_peer_public_ip(allowed[i]));
    const XslFollowPeer local = {"127.0.0.1", "28333"}, mapped = {"::ffff:127.0.0.1", "28333"},
                         example = {"192.0.2.10", "28333"};
    assert(resolve_seed(&local, 0).count == 1 && resolve_seed(&local, 1).count == 0);
    assert(resolve_seed(&mapped, 0).count == 1 && resolve_seed(&mapped, 1).count == 0);
    assert(resolve_seed(&example, 1).count == 1);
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
    bounded_candidate();
    discovered_diversity();
    startup_diversity();
    builtin_address_scope();
    puts("Built-in DNS seeds require public address classes; local operator seeds still work.");
    retry_budget();
    puts("Learned peers release unreachable slots; handshake failures and explicit peers retain backoff.");
    puts("Saved peers and DNS answers skip subnet clashes without wasting available slots.");
    puts("Live gossip requires a diverse subnet; explicit and loopback peers are exempt.");
    puts("Seed graduation selects the oldest idle seed and requires a fresh eligible replacement below four.");
    return 0;
}
