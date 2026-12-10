#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_sync.h"
#include "mining.h"
#include "sqi_verify_ref.h"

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

static int open_peer(const char *address, const char *port)
{
    struct addrinfo hints = {0}, *result = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(address, port, &hints, &result) != 0) return -1;
    int fd = -1;
    for (const struct addrinfo *ai = result; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL);
        if (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0) {
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
            if (errno == EINPROGRESS) {
                struct pollfd p = {fd, POLLOUT, 0};
                int err;
                socklen_t n = sizeof err;
                if (poll(&p, 1, 5000) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &n) == 0 &&
                    err == 0) break;
            }
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    return fd;
}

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

static int mine_once(XslNetwork net, XslStore *store, XslProof *proof,
                     const char *address, const char *port, const XslHash payout, const MineBudget *budget,
                     const XslSyncProgress *initial)
{
    XslIndexedHeader parent, current, mined;
    if (!active_ready(store, &parent) || parent.height != initial->peer_height ||
        memcmp(parent.id, initial->peer_tip, 32) != 0) {
        fputs("Mining requires a complete active tip matching the peer's HELLO.\n", stderr);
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
    int fd = open_peer(address, port);
    if (fd < 0) { fputs("Could not recheck peer before relay.\n", stderr); return 1; }
    XslSyncProgress refreshed;
    XslSyncStatus fresh = xsl_peer_sync(fd, net, store, proof, xsl_verify_signature_reference,
                                        NULL, XSL_SYNC_MAX_BODIES, &refreshed);
    int result = 1;
    if (fresh != XSL_SYNC_AT_PEER_END || !active_ready(store, &current) ||
        memcmp(current.id, parent.id, 32) != 0 ||
        current.height != refreshed.peer_height || memcmp(current.id, refreshed.peer_tip, 32) != 0) {
        fputs("Discarded candidate: peer sync incomplete or parent changed.\n", stderr);
        goto done;
    }
    XslHeader header;
    now = time(NULL);
    if (now < 0 || xsl_header_decode(raw, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK ||
        xsl_verify_header(proof, net, &header, (uint64_t)now, xsl_store_header, store, &mined) != XSL_HEADER_OK ||
        memcmp(id, mined.id, 32) != 0 ||
        xsl_store_connect(store, &mined, raw, len, xsl_verify_signature_reference, NULL, NULL) != XSL_STORE_OK) {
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
    return result;
}

static int usage(void)
{
    fputs("Usage: scruple-c-sync devnet|testnet CHAIN_DB IP PORT [MAX_BODIES]\n"
          "       scruple-c-sync devnet|testnet CHAIN_DB LOOPBACK PORT --mine-once"
          " PAYOUT_HASH MAX_NONCES [START_NONCE [FIXTURE_TIME]]\n"
          "       scruple-c-sync devnet|testnet CHAIN_DB LOOPBACK PORT --serve\n", stderr);
    return 2;
}

int main(int argc, char **argv)
{
    uint64_t port, limit = XSL_SYNC_MAX_BODIES, attempts = 0;
    XslHash payout;
    MineBudget budget = {0};
    int mining = argc >= 8 && argc <= 10 && !strcmp(argv[5], "--mine-once");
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
    if (argc < 5 || (argc > 6 && !mining) || !number(argv[4], 65535, &port) || !port ||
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
    budget.attempts = (unsigned)attempts;
    budget.fixed_clock = argc == 10;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 1;
    XslStore *store = NULL;
    XslStoreStatus opened = xsl_store_open(argv[2], net, &store);
    if (opened != XSL_STORE_OK) {
        fprintf(stderr, "chain store open: %d\n", (int)opened);
        return 1;
    }
    XslProof *proof = xsl_proof_create();
    int fd = proof ? open_peer(argv[3], argv[4]) : -1;
    int result = 1;
    if (fd < 0) fputs("Cannot connect to the peer or allocate RandomX.\n", stderr);
    else {
        static const char *const messages[] = {
            "peer-end", "more", "I/O timeout or disconnect", "protocol mismatch",
            "header verification failed", "block validation failed", "store error"
        };
        XslSyncProgress progress;
        XslSyncStatus status = xsl_peer_sync(fd, net, store, proof,
                                             xsl_verify_signature_reference, NULL, (unsigned)limit, &progress);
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
        if (mining && result == 0) {
            if (status == XSL_SYNC_AT_PEER_END)
                result = mine_once(net, store, proof, argv[3], argv[4], payout, &budget, &progress);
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
