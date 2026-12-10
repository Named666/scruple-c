#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_sync.h"
#include "mining.h"
#include "sqi_verify_ref.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Transitional local listener: one bounded session at a time. A separate
 * process may update this store; replies always read committed state. */
static int serve(XslNetwork net, const char *path, const char *address, const char *port)
{
    struct addrinfo hints = {0}, *ai = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(address, port, &hints, &ai) != 0) return 1;
    int listener = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    XslStore *store = NULL;
    if (listener < 0) { freeaddrinfo(ai); return 1; }
    int ready = bind(listener, ai->ai_addr, ai->ai_addrlen) == 0 && listen(listener, 4) == 0;
    freeaddrinfo(ai);
    if (!ready) { perror("loopback listener"); goto done; }
    if (xsl_store_open(path, net, &store) != XSL_STORE_OK) {
        fputs("Cannot open chain store.\n", stderr);
        goto done;
    }
    struct sockaddr_storage local;
    socklen_t n = sizeof local;
    char service[6];
    if (getsockname(listener, (struct sockaddr *)&local, &n) != 0 ||
        getnameinfo((struct sockaddr *)&local, n, NULL, 0, service, sizeof service, NI_NUMERICSERV))
        goto done;
    printf("listening %s %s\n", address, service);
    if (fflush(stdout) != 0) goto done;
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            perror("accept");
            break;
        }
        int flags = fcntl(fd, F_GETFL);
        XslSyncStatus status = XSL_SYNC_IO;
        if (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0)
            status = xsl_peer_serve(fd, net, store);
        close(fd);
        if (status == XSL_SYNC_STORE) {
            fputs("Could not read peer-serving state.\n", stderr);
            break;
        }
    }
done:
    xsl_store_close(store);
    close(listener);
    return 1;
}

typedef struct {
    unsigned attempts;
    uint64_t start_nonce;
    uint64_t fixture_time;
    int fixed_clock;
} MineBudget;

typedef struct {
    const char *address, *port;
} MinePeer;

/* Canonical numeric addresses make the verifier and the relay unambiguous
 * (including IPv4-mapped aliases). Operators must choose separate nodes. */
static int mining_ip(const char *s, char out[INET6_ADDRSTRLEN])
{
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, s, &v4) != 1) {
        if (inet_pton(AF_INET6, s, &v6) != 1) return 0;
        if (!IN6_IS_ADDR_V4MAPPED(&v6))
            return !IN6_IS_ADDR_UNSPECIFIED(&v6) && !IN6_IS_ADDR_MULTICAST(&v6) &&
                   inet_ntop(AF_INET6, &v6, out, INET6_ADDRSTRLEN) != NULL;
        memcpy(&v4, v6.s6_addr + 12, sizeof v4);
    }
    uint32_t n = ntohl(v4.s_addr);
    return n && n != UINT32_MAX && !IN_MULTICAST(n) &&
           inet_ntop(AF_INET, &v4, out, INET6_ADDRSTRLEN) != NULL;
}

static int random_start(MineBudget *budget)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return 0;
    uint8_t *out = (uint8_t *)&budget->start_nonce;
    size_t got = 0;
    while (got < sizeof budget->start_nonce) {
        ssize_t n = read(fd, out + got, sizeof budget->start_nonce - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return 0; }
        got += (size_t)n;
    }
    close(fd);
    /* Keep the entire contiguous nonce budget within the u64 range. */
    if (budget->start_nonce > UINT64_MAX - (budget->attempts - 1))
        budget->start_nonce -= budget->attempts - 1;
    return 1;
}

static int number(const char *s, uint64_t max, uint64_t *out)
{
    if (!*s || strspn(s, "0123456789") != strlen(s)) return 0;
    errno = 0;
    uintmax_t v = strtoumax(s, NULL, 10);
    if (errno || v > max) return 0;
    *out = (uint64_t)v;
    return 1;
}

static void print_entry(const char *label, const XslIndexedHeader *h)
{
    printf("%s %" PRIu64 " ", label, h->height);
    for (size_t i = 0; i < sizeof h->id; ++i) printf("%02x", (unsigned)h->id[i]);
    putchar('\n');
}

static int hex_digit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static int read_hash(const char *str, XslHash hash)
{
    if (strlen(str) != 64) return 0;
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_digit(str[2*i]), lo = hex_digit(str[2*i + 1]);
        if (hi < 0 || lo < 0) return 0;
        hash[i] = (uint8_t)(hi * 16 + lo);
    }
    return 1;
}

static int active_ready(XslStore *store, XslIndexedHeader *tip)
{
    XslIndexedHeader best;
    return xsl_store_tip(store, tip) && xsl_store_best_header(store, &best, NULL) &&
           memcmp(tip->id, best.id, 32) == 0;
}

static int matching_tip(const XslIndexedHeader *tip, const XslSyncProgress *peer)
{
    return tip->height == peer->peer_height && memcmp(tip->id, peer->peer_tip, XSL_HASH_SIZE) == 0;
}

static XslSyncStatus sync_peer(int fd, XslNetwork net, XslStore *store, XslProof *proof,
                               unsigned limit, XslSyncProgress *progress)
{
    return xsl_peer_sync(fd, net, store, proof, xsl_verify_signature_reference, NULL, limit, progress);
}

static int agrees(const MinePeer *peer, XslNetwork net, XslStore *store, XslProof *proof,
                  const XslIndexedHeader *parent)
{
    int fd = xsl_peer_connect(peer->address, peer->port);
    if (fd < 0) return 0;
    XslSyncProgress progress;
    XslSyncStatus status = sync_peer(fd, net, store, proof, 0, &progress);
    close(fd);
    XslIndexedHeader active;
    return status == XSL_SYNC_AT_PEER_END && matching_tip(parent, &progress) &&
           active_ready(store, &active) && memcmp(parent->id, active.id, XSL_HASH_SIZE) == 0;
}

static int observe(const MinePeer *peer, XslNetwork net, XslStore *store, const XslIndexedHeader *mined)
{
    for (unsigned i = 0; i < 6; ++i) {
        int fd = xsl_peer_connect(peer->address, peer->port);
        if (fd < 0) return 0;
        XslSyncProgress progress;
        XslSyncStatus status = xsl_peer_read_tip(fd, net, store, &progress);
        close(fd);
        if (status != XSL_SYNC_AT_PEER_END) return 0;
        if (matching_tip(mined, &progress)) return 1;
        if (progress.peer_height >= mined->height) return 0;
        if (i < 5) sleep(1);
    }
    return 0;
}

static int mine_once(XslNetwork net, XslStore *store, XslProof *proof,
                     const MinePeer *relay, const MinePeer *observer, const XslHash payout,
                     const MineBudget *budget, const XslSyncProgress *initial)
{
    XslIndexedHeader parent, current, mined;
    if (!active_ready(store, &parent) || !matching_tip(&parent, initial)) {
        fputs("Mining requires a complete active tip matching the peer's HELLO.\n", stderr);
        return 1;
    }
    if (observer && !agrees(observer, net, store, proof, &parent)) {
        fputs("Mining requires the observer to agree with the validated parent.\n", stderr);
        return 1;
    }
    time_t now = time(NULL);
    uint8_t raw[XSL_COINBASE_TEMPLATE_MAX];
    XslHeaderContext ready;
    size_t len = now < 0 ? 0 : xsl_prepare_coinbase_template(net, &parent, xsl_store_header,
                store, budget->fixed_clock ? budget->fixture_time : (uint64_t)now, 1, payout, raw, &ready);
    if (!len) { fputs("Could not build a contextual template.\n", stderr); return 1; }
    XslHeader candidate = ready.entry.header;
    if (budget->fixed_clock && xsl_check_header_context(net, &candidate, (uint64_t)now,
                                         xsl_store_header, store, &ready) != XSL_HEADER_OK) {
        fputs("Fixture timestamp fails the current wall-clock consensus rules.\n", stderr);
        return 1;
    }
    candidate.nonce = budget->start_nonce;
    xsl_header_encode(&candidate, raw);
    XslHash id;
    XslMineStatus solved = xsl_mine_block(proof, ready.seed, raw, len, budget->attempts, id);
    if (solved == XSL_MINE_EXHAUSTED) { puts("nonce budget exhausted"); return 3; }
    if (solved != XSL_MINE_FOUND) { fputs("Mining failed.\n", stderr); return 1; }

    /* Reconnect and refresh immediately before committing. A peer can still
     * change its tip after our last response; TCP writes are not acceptance. */
    if (observer && !agrees(observer, net, store, proof, &parent)) {
        fputs("Discarded candidate: observer no longer agrees with the parent.\n", stderr);
        return 1;
    }
    int fd = xsl_peer_connect(relay->address, relay->port);
    if (fd < 0) { fputs("Could not recheck peer before relay.\n", stderr); return 1; }
    XslSyncProgress refreshed;
    XslSyncStatus fresh = sync_peer(fd, net, store, proof,
                                    observer ? 0 : XSL_SYNC_MAX_BODIES, &refreshed);
    int result = 1;
    if (fresh != XSL_SYNC_AT_PEER_END || !active_ready(store, &current) ||
        memcmp(current.id, parent.id, 32) != 0 ||
        !matching_tip(&current, &refreshed)) {
        fputs("Discarded candidate: peer sync incomplete or parent changed.\n", stderr);
        goto done;
    }
    XslHeader header;
    now = time(NULL);
    if (now < 0 || xsl_header_decode(raw, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK ||
        xsl_verify_header(proof, net, &header, (uint64_t)now, xsl_store_header, store, &mined) != XSL_HEADER_OK ||
        memcmp(id, mined.id, 32) != 0 ||
        xsl_store_connect_mined(store, &mined, raw, len, xsl_verify_signature_reference, NULL, NULL) != XSL_STORE_OK) {
        fputs("Mined candidate failed local validation or its parent changed.\n", stderr);
        goto done;
    }
    print_entry("mined", &mined);
    if (!xsl_peer_announce_block(fd, net, raw, len)) {
        fputs("Block committed locally; relay write failed.\n", stderr);
        goto done;
    }
    puts("announced");
    result = 0;
done:
    close(fd);
    if (result == 0 && observer) {
        if (observe(observer, net, store, &mined))
            print_entry("observer-tip", &mined);
        else {
            fputs("Block committed and relayed; observer did not report it as the active tip.\n", stderr);
            result = 4;
        }
    }
    return result;
}

static int usage(void)
{
    fputs("Usage: scruple-c-sync devnet|testnet CHAIN_DB IP PORT [MAX_BODIES]\n"
          "       scruple-c-sync devnet|testnet CHAIN_DB LOOPBACK PORT --mine-once"
          " PAYOUT_HASH MAX_NONCES [START_NONCE [FIXTURE_TIME]]\n"
          "       scruple-c-sync testnet CHAIN_DB RELAY_IP PORT --mine-testnet-once"
          " PAYOUT_HASH MAX_NONCES OBSERVER_IP PORT\n"
          "       scruple-c-sync devnet|testnet CHAIN_DB LOOPBACK PORT --serve\n", stderr);
    return 2;
}

int main(int argc, char **argv)
{
    uint64_t port, observer_port, limit = XSL_SYNC_MAX_BODIES, attempts = 0;
    XslHash payout;
    MineBudget budget = {0};
    int mining = argc >= 8 && argc <= 10 && !strcmp(argv[5], "--mine-once");
    int testnet_mining = argc == 10 && !strcmp(argv[5], "--mine-testnet-once");
    XslNetwork net;
    if (argc >= 2 && !strcmp(argv[1], "devnet")) net = XSL_DEVNET;
    else if (argc >= 2 && !strcmp(argv[1], "testnet")) net = XSL_TESTNET;
    else return usage();
    if (argc == 6 && !strcmp(argv[5], "--serve")) {
        if (!number(argv[4], 65535, &port) ||
            (strcmp(argv[3], "127.0.0.1") && strcmp(argv[3], "::1"))) {
            fputs("Serving requires a numeric loopback address and port.\n", stderr);
            return 2;
        }
        if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 1;
        return serve(net, argv[2], argv[3], argv[4]);
    }
    if (argc < 5 || (argc > 6 && !mining && !testnet_mining) || !number(argv[4], 65535, &port) || !port ||
        (argc == 6 && !number(argv[5], XSL_SYNC_MAX_BODIES, &limit)) ||
        (mining && (!read_hash(argv[6], payout) || !number(argv[7], 65536, &attempts) || !attempts ||
                    (argc >= 9 && !number(argv[8], UINT64_MAX - (attempts - 1), &budget.start_nonce)) ||
                    (argc == 10 && !number(argv[9], UINT64_MAX, &budget.fixture_time))))) {
        return usage();
    }
    if (mining && strcmp(argv[3], "127.0.0.1") && strcmp(argv[3], "::1")) {
        fputs("Mining and relay are enabled only for isolated loopback.\n", stderr);
        return 2;
    }
    char relay_ip[INET6_ADDRSTRLEN], observer_ip[INET6_ADDRSTRLEN];
    MinePeer relay = {argv[3], argv[4]}, observer = {NULL, NULL};
    if (testnet_mining) {
        if (net != XSL_TESTNET || !read_hash(argv[6], payout) ||
            !number(argv[7], 65536, &attempts) || !attempts ||
            !number(argv[9], 65535, &observer_port) || !observer_port ||
            !mining_ip(relay.address, relay_ip) || !mining_ip(argv[8], observer_ip))
            return usage();
        if (port == observer_port && !strcmp(relay_ip, observer_ip)) {
            fputs("Relay and observer must be separate endpoints.\n", stderr);
            return 2;
        }
        relay.address = relay_ip;
        observer = (MinePeer){observer_ip, argv[9]};
    }
    budget.attempts = (unsigned)attempts;
    budget.fixed_clock = mining && argc == 10;
    if (testnet_mining && !random_start(&budget)) {
        fputs("Could not draw a starting nonce.\n", stderr);
        return 1;
    }
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 1;
    XslStore *store = NULL;
    XslStoreStatus opened = xsl_store_open(argv[2], net, &store);
    if (opened != XSL_STORE_OK) {
        fprintf(stderr, "chain store open: %d\n", (int)opened);
        return 1;
    }
    XslProof *proof = xsl_proof_create();
    int fd = proof ? xsl_peer_connect(relay.address, relay.port) : -1;
    int result = 1;
    if (fd < 0) fputs("Cannot connect to the peer or allocate RandomX.\n", stderr);
    else {
        static const char *const messages[] = {
            "peer-end", "more", "I/O timeout or disconnect", "protocol mismatch",
            "header verification failed", "block validation failed", "store error"
        };
        XslSyncProgress progress;
        XslSyncStatus status = sync_peer(fd, net, store, proof, (unsigned)limit, &progress);
        XslIndexedHeader tip, best;
        if (status == XSL_SYNC_AT_PEER_END || status == XSL_SYNC_MORE) {
            if (xsl_store_tip(store, &tip) && xsl_store_best_header(store, &best, NULL)) {
                print_entry("active", &tip);
                print_entry("best", &best);
                printf("%s %u %u\n", messages[status], progress.headers, progress.bodies);
                result = 0;
            }
        } else fprintf(stderr, "peer sync: %s\n", messages[status]);
        close(fd);
        if ((mining || testnet_mining) && result == 0) {
            if (status == XSL_SYNC_AT_PEER_END)
                result = mine_once(net, store, proof, &relay,
                                   testnet_mining ? &observer : NULL, payout, &budget, &progress);
            else {
                fputs("Finish syncing before mining.\n", stderr);
                result = 1;
            }
        }
    }
    xsl_proof_destroy(proof);
    xsl_store_close(store);
    return result;
}
