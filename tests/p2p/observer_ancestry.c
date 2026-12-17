#define _POSIX_C_SOURCE 200809L
#include "peer_sync.h"
#include "p2p_wire.h"
#include "commitment.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum Scenario {
    EXACT, DESCENDANT, EXTRA_HEADER, DIFFERENT_TIP, ROOT_MISS, BROKEN_LINK,
    SHORT_REPLY, BAD_ENVELOPE, CONFLICTING_TIP, BEHIND, DISTANT, WRONG_NETWORK
};

typedef struct {
    int listener;
    enum Scenario scenario;
    XslIndexedHeader block;
} Fixture;

int xsl_store_tip(XslStore *store, XslIndexedHeader *tip)
{
    assert(!store);
    *tip = (XslIndexedHeader){0};
    return 1;
}

static void transfer(int fd, void *buf, size_t size, int writing)
{
    uint8_t *p = buf;
    while (size) {
        ssize_t n = writing ? write(fd, p, size) : read(fd, p, size);
        assert(n > 0);
        p += (size_t)n;
        size -= (size_t)n;
    }
}

static void frame(int fd, XslNetwork net, uint8_t kind, void *data, size_t size)
{
    uint8_t prefix[XSL_P2P_FRAME_HEADER_SIZE];
    assert(xsl_p2p_frame_header_encode(net, kind, size, prefix, sizeof prefix) == XSL_P2P_OK);
    transfer(fd, prefix, sizeof prefix, 1);
    transfer(fd, data, size, 1);
}

static void *respond(void *opaque)
{
    Fixture *fixture = opaque;
    enum Scenario scenario = fixture->scenario;
    int fd = accept(fixture->listener, NULL, NULL);
    assert(fd >= 0);
    const struct timeval timeout = {2, 0};
    assert(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    uint8_t prefix[XSL_P2P_FRAME_HEADER_SIZE];
    uint8_t buf[XSL_P2P_HELLO_FIXED_SIZE];
    XslP2pFrameHeader incoming;
    transfer(fd, prefix, sizeof prefix, 0);
    assert(xsl_p2p_frame_header_decode(XSL_TESTNET, prefix, sizeof prefix, &incoming) == XSL_P2P_OK);
    assert(incoming.kind == XSL_P2P_MSG_HELLO && incoming.payload_len == sizeof buf);
    transfer(fd, buf, sizeof buf, 0);

    XslP2pHello hello = {.height = fixture->block.height};
    memcpy(hello.tip, fixture->block.id, XSL_HASH_SIZE);
    uint8_t reply[2 + 3 * XSL_HEADER_SIZE] = {2, 0};
    if (scenario >= DESCENDANT && scenario <= BAD_ENVELOPE) {
        XslHeader h = {.version = 1};
        memcpy(h.prev_hash, fixture->block.id, XSL_HASH_SIZE);
        if (scenario == ROOT_MISS) h.prev_hash[0] ^= 1;
        xsl_header_encode(&h, reply + 2);
        xsl_header_id(&h, h.prev_hash);
        if (scenario == BROKEN_LINK) h.prev_hash[0] ^= 1;
        xsl_header_encode(&h, reply + 2 + XSL_HEADER_SIZE);
        xsl_header_id(&h, hello.tip);
        hello.height += 2;
        if (scenario == DIFFERENT_TIP) hello.tip[0] ^= 1;
        if (scenario == EXTRA_HEADER) {
            memcpy(h.prev_hash, hello.tip, XSL_HASH_SIZE);
            xsl_header_encode(&h, reply + 2 + 2 * XSL_HEADER_SIZE);
            reply[0] = 3;
        }
        if (scenario == SHORT_REPLY) reply[0] = 1;
    }
    if (scenario == CONFLICTING_TIP) hello.tip[0] ^= 1;
    if (scenario == BEHIND) --hello.height;
    if (scenario == DISTANT) hello.height += XSL_HEADERS_MAX + 1;
    size_t len;
    assert(xsl_p2p_hello_encode(&hello, buf, sizeof buf, &len) == XSL_P2P_OK);
    frame(fd, scenario == WRONG_NETWORK ? XSL_DEVNET : XSL_TESTNET, XSL_P2P_MSG_HELLO, buf, len);
    if (scenario >= DESCENDANT && scenario <= BAD_ENVELOPE) {
        uint8_t locator[2 + XSL_HASH_SIZE];
        transfer(fd, prefix, sizeof prefix, 0);
        assert(xsl_p2p_frame_header_decode(XSL_TESTNET, prefix, sizeof prefix, &incoming) == XSL_P2P_OK);
        assert(incoming.kind == XSL_P2P_MSG_GET_HEADERS && incoming.payload_len == sizeof locator);
        transfer(fd, locator, sizeof locator, 0);
        assert(locator[0] == 1 && !locator[1] &&
               !memcmp(locator + 2, fixture->block.id, XSL_HASH_SIZE));
        size_t bytes = 2 + reply[0] * XSL_HEADER_SIZE;
        frame(fd, XSL_TESTNET, XSL_P2P_MSG_HEADERS, reply, bytes - (scenario == BAD_ENVELOPE));
    }
    ssize_t end = read(fd, prefix, sizeof prefix);
    assert(end == 0 || (scenario == WRONG_NETWORK && end < 0 && errno == ECONNRESET));
    close(fd);
    return NULL;
}

static int probe_rust(const char *port, const char *hash)
{
    XslNumericPeer peer;
    XslIndexedHeader block = {.height = 1};
    if (!xsl_peer_numeric("127.0.0.1", port, &peer) || strlen(hash) != 2 * XSL_HASH_SIZE)
        return 2;
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        unsigned value;
        if (sscanf(hash + 2 * i, "%2x", &value) != 1) return 2;
        block.id[i] = (uint8_t)value;
    }
    if (xsl_peer_probe_block(&peer, XSL_DEVNET, NULL, &block) != XSL_OBSERVED_ANCESTOR)
        return 1;
    block.id[0] ^= 1;
    if (xsl_peer_probe_block(&peer, XSL_DEVNET, NULL, &block) != XSL_OBSERVED_UNKNOWN)
        return 1;
    puts("Official Rust peer linked block 1 to its advanced tip, but not a different hash.");
    return 0;
}

int main(int argc, char **argv)
{
    assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    if (argc == 3) return probe_rust(argv[1], argv[2]);
    if (argc != 1) return 2;
    Fixture fixture = {.block = {.height = 32}};
    fixture.block.id[0] = 42;
    fixture.listener = socket(AF_INET, SOCK_STREAM, 0);
    assert(fixture.listener >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    assert(!bind(fixture.listener, (struct sockaddr *)&addr, sizeof addr));
    assert(!getsockname(fixture.listener, (struct sockaddr *)&addr, &len));
    assert(!listen(fixture.listener, 1));
    XslNumericPeer peer = {"127.0.0.1", ""};
    snprintf(peer.port, sizeof peer.port, "%u", (unsigned)ntohs(addr.sin_port));
    for (int scenario = EXACT; scenario <= WRONG_NETWORK; ++scenario) {
        fixture.scenario = (enum Scenario)scenario;
        pthread_t server;
        assert(!pthread_create(&server, NULL, respond, &fixture));
        XslObservedBlock result = xsl_peer_probe_block(&peer, XSL_TESTNET, NULL, &fixture.block);
        assert(!pthread_join(server, NULL));
        assert(result == (scenario == EXACT ? XSL_OBSERVED_TIP
            : scenario <= EXTRA_HEADER ? XSL_OBSERVED_ANCESTOR : XSL_OBSERVED_UNKNOWN));
    }
    close(fixture.listener);
    puts("Observer linked exact tip and descendants; rejected forks, incomplete evidence and wrong network.");
    return 0;
}
