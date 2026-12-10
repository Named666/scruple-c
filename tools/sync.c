#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_sync.h"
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

static int number(const char *s, unsigned max, unsigned *out)
{
    if (!*s || strspn(s, "0123456789") != strlen(s)) return 0;
    errno = 0;
    unsigned long v = strtoul(s, NULL, 10);
    if (errno || v > max) return 0;
    *out = (unsigned)v;
    return 1;
}

static void print_entry(const char *label, const XslIndexedHeader *h)
{
    printf("%s %" PRIu64 " ", label, h->height);
    for (size_t i = 0; i < sizeof h->id; ++i) printf("%02x", (unsigned)h->id[i]);
    putchar('\n');
}

int main(int argc, char **argv)
{
    unsigned port, limit = XSL_SYNC_MAX_BODIES;
    XslNetwork net;
    if (argc < 5 || argc > 6 || !number(argv[4], 65535, &port) || !port ||
        (argc == 6 && !number(argv[5], XSL_SYNC_MAX_BODIES, &limit))) {
        fputs("Usage: scruple-c-sync devnet|testnet CHAIN_DB IP PORT [MAX_BODIES]\n", stderr);
        return 2;
    }
    if (!strcmp(argv[1], "devnet")) net = XSL_DEVNET;
    else if (!strcmp(argv[1], "testnet")) net = XSL_TESTNET;
    else return 2;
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
                                             xsl_verify_signature_reference, NULL, limit, &progress);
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
    }
    xsl_proof_destroy(proof);
    xsl_store_close(store);
    return result;
}
