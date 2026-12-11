#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "peer_sync.h"
#include "p2p_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
    WAIT_MS = 15000, SESSION_MS = 240000, SKIP_FRAMES_MAX = 64, SKIP_BYTES_MAX = 2 * XSL_P2P_MAX_FRAME_PAYLOAD,
    REQUESTS_MAX = 24
};

static int connect_address(const struct addrinfo *ai, int timeout)
{
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0) {
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) return fd;
        if (errno == EINPROGRESS) {
            struct pollfd p = {fd, POLLOUT, 0};
            int err = 0;
            socklen_t n = sizeof err;
            if (poll(&p, 1, timeout) == 1 &&
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &n) == 0 && err == 0)
                return fd;
        }
    }
    close(fd);
    return -1;
}

static int connect_addresses(const struct addrinfo *result, int timeout)
{
    for (const struct addrinfo *ai = result; ai; ai = ai->ai_next) {
        int fd = connect_address(ai, timeout);
        if (fd >= 0) return fd;
    }
    return -1;
}

int xsl_peer_connect(const char *address, const char *port)
{
    const int families[] = {AF_INET, AF_INET6};
    for (size_t i = 0; i < sizeof families / sizeof families[0]; ++i) {
        struct addrinfo hints = {0}, *result = NULL;
        hints.ai_family = families[i];
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICSERV;
        if (getaddrinfo(address, port, &hints, &result) != 0) continue;
        int fd = connect_addresses(result, 5000);
        freeaddrinfo(result);
        if (fd >= 0) return fd;
    }
    return -1;
}

int xsl_peer_numeric(const char *host, const char *port, XslNumericPeer *out)
{
    struct in_addr v4;
    struct in6_addr v6;
    XslNumericPeer peer = {{0}, {0}};
    if (!*port || strlen(port) > 5 || strspn(port, "0123456789") != strlen(port))
        return 0;
    unsigned long n = strtoul(port, NULL, 10);
    if (!n || n > 65535) return 0;
    (void)snprintf(peer.port, sizeof peer.port, "%lu", n);
    if (inet_pton(AF_INET, host, &v4) != 1) {
        if (inet_pton(AF_INET6, host, &v6) != 1) return 0;
        if (!IN6_IS_ADDR_V4MAPPED(&v6)) {
            if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_MULTICAST(&v6) ||
                !inet_ntop(AF_INET6, &v6, peer.host, sizeof peer.host)) return 0;
            *out = peer;
            return 1;
        }
        memcpy(&v4, v6.s6_addr + 12, sizeof v4);
    }
    uint32_t ip = ntohl(v4.s_addr);
    if (!ip || ip == UINT32_MAX || IN_MULTICAST(ip) ||
        !inet_ntop(AF_INET, &v4, peer.host, sizeof peer.host)) return 0;
    *out = peer;
    return 1;
}

int xsl_peer_same(const XslNumericPeer *a, const XslNumericPeer *b)
{
    return !strcmp(a->host, b->host) && !strcmp(a->port, b->port);
}

int xsl_peer_remote(int fd, XslNumericPeer *out)
{
    struct sockaddr_storage remote;
    socklen_t length = sizeof remote;
    char host[64], port[6];
    return getpeername(fd, (struct sockaddr *)&remote, &length) == 0 &&
           getnameinfo((struct sockaddr *)&remote, length, host, sizeof host, port, sizeof port,
                       NI_NUMERICHOST | NI_NUMERICSERV) == 0 &&
           xsl_peer_numeric(host, port, out);
}

static int loopback(const char *host)
{
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) return (ntohl(v4.s_addr) >> 24) == 127;
    return inet_pton(AF_INET6, host, &v6) == 1 && IN6_IS_ADDR_LOOPBACK(&v6);
}

int xsl_peer_gossip_scope(const XslNumericPeer *target, const XslNumericPeer *source)
{
    if (strtoul(target->port, NULL, 10) < 1024 || !source->host[0]) return 0;
    if (loopback(source->host)) return 1;
    struct in_addr v4;
    if (inet_pton(AF_INET, target->host, &v4) == 1) {
        uint32_t ip = ntohl(v4.s_addr);
        unsigned a = ip >> 24, b = (ip >> 16) & 255U;
        return a != 0 && a != 10 && a != 127 && a < 224 &&
               !(a == 172 && b >= 16 && b <= 31) && !(a == 192 && b == 168) &&
               !(a == 169 && b == 254) && !(a == 100 && b >= 64 && b <= 127) &&
               !(a == 198 && (b == 18 || b == 19));
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, target->host, &v6) != 1 ||
        IN6_IS_ADDR_LOOPBACK(&v6) || IN6_IS_ADDR_UNSPECIFIED(&v6) ||
        IN6_IS_ADDR_MULTICAST(&v6)) return 0;
    static const uint8_t discard[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t bench[6] = {0x20, 1, 0, 2, 0, 0};
    static const uint8_t siit[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0};
    static const uint8_t translation[6] = {0, 0x64, 0xff, 0x9b, 0, 1};
    const uint8_t *b = v6.s6_addr;
    return (b[0] & 0xfeU) != 0xfc &&
           !(b[0] == 0xfe && (b[1] & 0xc0U) >= 0x80) &&
           memcmp(b, discard, sizeof discard) && memcmp(b, bench, sizeof bench) &&
           memcmp(b, siit, sizeof siit) && memcmp(b, translation, sizeof translation);
}

static int64_t now_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int64_t exchange_end(int64_t session_end)
{
    int64_t now = now_ms();
    if (now < 0 || now >= session_end) return -1;
    return now + WAIT_MS < session_end ? now + WAIT_MS : session_end;
}

static int transfer(int fd, uint8_t *in, const uint8_t *out, size_t n, int64_t deadline)
{
    while (n) {
        int64_t now = now_ms();
        if (now < 0 || now >= deadline) return 0;
        struct pollfd pollfd = {fd, in ? POLLIN : POLLOUT, 0};
        int result = poll(&pollfd, 1, (int)(deadline - now));
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0 || !(pollfd.revents & pollfd.events)) return 0;
        ssize_t done = in ? recv(fd, in, n, 0) : send(fd, out, n, 0);
        if (done < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (done <= 0) return 0;
        if (in) in += done;
        else out += done;
        n -= (size_t)done;
    }
    return 1;
}

/* First frame only, no reciprocal HELLO or opportunistic application data.
 * Use only a canonical numeric target; getaddrinfo is only a sockaddr codec. */
int xsl_peer_reachable(const XslNumericPeer *peer, XslNetwork net)
{
    struct addrinfo hints = {0}, *resolved = NULL;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(peer->host, peer->port, &hints, &resolved) != 0) return 0;
    int fd = connect_addresses(resolved, 3000);
    freeaddrinfo(resolved);
    if (fd < 0) return 0;
    int64_t start = now_ms();
    uint8_t prefix[XSL_P2P_FRAME_HEADER_SIZE];
    uint8_t payload[XSL_P2P_HELLO_FIXED_SIZE + XSL_P2P_MAX_ADVERTISED_ADDR];
    XslP2pFrameHeader frame;
    XslP2pHello hello;
    int valid = start >= 0 && transfer(fd, prefix, NULL, sizeof prefix, start + 3000) &&
                xsl_p2p_frame_header_decode(net, prefix, sizeof prefix, &frame) == XSL_P2P_OK &&
                frame.kind == XSL_P2P_MSG_HELLO && frame.payload_len <= sizeof payload &&
                transfer(fd, payload, NULL, frame.payload_len, start + 3000) &&
                xsl_p2p_hello_decode(payload, frame.payload_len, &hello) == XSL_P2P_OK;
    close(fd);
    return valid;
}

static int send_frame(int fd, XslNetwork net, uint8_t kind, const uint8_t *payload, size_t len,
                      int64_t deadline)
{
    uint8_t prefix[XSL_P2P_FRAME_HEADER_SIZE];
    return xsl_p2p_frame_header_encode(net, kind, len, prefix, sizeof prefix) == XSL_P2P_OK &&
           transfer(fd, NULL, prefix, sizeof prefix, deadline) &&
           transfer(fd, NULL, payload, len, deadline);
}

static XslSyncStatus receive_kind(int fd, XslNetwork net, uint8_t expected,
                                  uint8_t *data, size_t capacity, size_t *len, int64_t deadline,
                                  const uint8_t *block_id)
{
    size_t skipped_bytes = 0;
    for (unsigned skipped = 0; skipped <= SKIP_FRAMES_MAX; ++skipped) {
        uint8_t prefix[XSL_P2P_FRAME_HEADER_SIZE];
        XslP2pFrameHeader frame;
        if (!transfer(fd, prefix, NULL, sizeof prefix, deadline)) return XSL_SYNC_IO;
        if (xsl_p2p_frame_header_decode(net, prefix, sizeof prefix, &frame) != XSL_P2P_OK)
            return XSL_SYNC_PROTOCOL;
        if (frame.kind == XSL_P2P_MSG_BLOCK && frame.payload_len > XSL_MAX_BLOCK_BYTES)
            return XSL_SYNC_PROTOCOL;
        if (frame.kind == XSL_P2P_MSG_HEADERS && frame.payload_len > XSL_HEADERS_BYTES)
            return XSL_SYNC_PROTOCOL;
        if (frame.kind == XSL_P2P_MSG_HELLO &&
            frame.payload_len > XSL_P2P_HELLO_FIXED_SIZE + XSL_P2P_MAX_ADVERTISED_ADDR)
            return XSL_SYNC_PROTOCOL;
        if (expected == XSL_P2P_MSG_HELLO &&
            frame.kind != expected && frame.kind != XSL_P2P_MSG_PING && frame.kind != XSL_P2P_MSG_PONG)
            return XSL_SYNC_PROTOCOL;
        if ((frame.kind == XSL_P2P_MSG_PING || frame.kind == XSL_P2P_MSG_PONG) &&
            frame.payload_len != 8) return XSL_SYNC_PROTOCOL;
        if (frame.payload_len > capacity) return XSL_SYNC_PROTOCOL;
        if (!transfer(fd, data, NULL, frame.payload_len, deadline)) return XSL_SYNC_IO;
        int matches = frame.kind == expected;
        if (matches && block_id) {
            XslHeader header;
            XslHash actual;
            if (frame.payload_len < XSL_HEADER_SIZE ||
                xsl_header_decode(data, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK)
                return XSL_SYNC_BLOCK;
            xsl_header_id(&header, actual);
            matches = memcmp(actual, block_id, XSL_HASH_SIZE) == 0;
        }
        if (matches) {
            *len = frame.payload_len;
            return XSL_SYNC_AT_PEER_END;
        }
        if (frame.payload_len > SKIP_BYTES_MAX - skipped_bytes) return XSL_SYNC_PROTOCOL;
        skipped_bytes += frame.payload_len;
        if (frame.kind == XSL_P2P_MSG_PING || frame.kind == XSL_P2P_MSG_PONG) {
            if (frame.kind == XSL_P2P_MSG_PING &&
                !send_frame(fd, net, XSL_P2P_MSG_PONG, data, frame.payload_len, deadline))
                return XSL_SYNC_IO;
        }
        /* This is an outbound sync round, not a relay. Unsolicited messages
         * are bounded and discarded, never treated as replies or dial hints. */
    }
    return XSL_SYNC_PROTOCOL;
}

int xsl_peer_locator(XslStore *store, uint8_t out[XSL_LOCATOR_BYTES], size_t *length)
{
    XslHash hashes[XSL_LOCATOR_MAX];
    size_t count;
    if (!xsl_store_header_locator(store, hashes, XSL_LOCATOR_MAX, &count)) return 0;
    out[0] = (uint8_t)count;
    out[1] = 0;
    memcpy(out + 2, hashes, count * XSL_HASH_SIZE);
    *length = 2 + count * XSL_HASH_SIZE;
    return 1;
}

int xsl_peer_header_reply(const uint8_t *payload, size_t len, const uint8_t *locator, size_t loc_len)
{
    if (len < 2 || loc_len < 2) return 0;
    size_t count = (size_t)payload[0] | ((size_t)payload[1] << 8);
    size_t loc_count = (size_t)locator[0] | ((size_t)locator[1] << 8);
    if (count > XSL_HEADERS_MAX || len != 2 + count * XSL_HEADER_SIZE ||
        loc_count == 0 || loc_count > XSL_LOCATOR_MAX || loc_len != 2 + loc_count * XSL_HASH_SIZE)
        return 0;
    if (count == 0) return 1;
    XslHeader first;
    if (xsl_header_decode(payload + 2, XSL_HEADER_SIZE, &first) != XSL_WIRE_OK) return 0;
    for (size_t i = 0; i < loc_count; ++i)
        if (!memcmp(first.prev_hash, locator + 2 + i * XSL_HASH_SIZE, XSL_HASH_SIZE)) return 1;
    return 0;
}

static XslSyncStatus accept_headers(XslNetwork net, XslStore *store, XslProof *proof,
                                    const uint8_t *buf, size_t len, size_t *batch,
                                    unsigned *accepted_count, int64_t session_end)
{
    if (len < 2) return XSL_SYNC_PROTOCOL;
    size_t count = (size_t)buf[0] | ((size_t)buf[1] << 8);
    if (count > XSL_HEADERS_MAX || len != 2 + count * XSL_HEADER_SIZE) return XSL_SYNC_PROTOCOL;
    XslHash previous;
    time_t wall = time(NULL);
    if (wall < 0) return XSL_SYNC_IO;
    for (size_t i = 0; i < count; ++i) {
        if (exchange_end(session_end) < 0) return XSL_SYNC_MORE;
        XslHeader raw;
        XslHash id;
        XslIndexedHeader accepted;
        if (xsl_header_decode(buf + 2 + i * XSL_HEADER_SIZE, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK)
            return XSL_SYNC_HEADER;
        if (i && memcmp(previous, raw.prev_hash, 32)) return XSL_SYNC_PROTOCOL;
        xsl_header_id(&raw, id);
        memcpy(previous, id, 32);
        if (xsl_store_header(store, id, &accepted)) continue;
        if (xsl_verify_header(proof, net, &raw, (uint64_t)wall, xsl_store_header, store, &accepted)
            != XSL_HEADER_OK) return XSL_SYNC_HEADER;
        XslStoreStatus saved = xsl_store_add_header(store, &accepted, NULL);
        if (saved != XSL_STORE_OK && saved != XSL_STORE_DUPLICATE) return XSL_SYNC_STORE;
        if (saved == XSL_STORE_OK) ++*accepted_count;
    }
    if (batch) *batch = count;
    return XSL_SYNC_AT_PEER_END;
}

XslSyncStatus xsl_peer_accept_headers(XslNetwork net, XslStore *store, XslProof *proof,
                                    const uint8_t *buf, size_t len, unsigned *accepted)
{
    int64_t start = now_ms();
    *accepted = 0;
    if (start < 0) return XSL_SYNC_IO;
    return accept_headers(net, store, proof, buf, len, NULL, accepted, start + SESSION_MS);
}

static XslSyncStatus fetch_headers(int fd, XslNetwork net, XslStore *store, XslProof *proof,
                                   uint8_t *buf, size_t *batch, XslSyncProgress *progress,
                                   int64_t session_end)
{
    uint8_t request[XSL_LOCATOR_BYTES];
    size_t len, request_len;
    if (!xsl_peer_locator(store, request, &request_len)) return XSL_SYNC_STORE;
    int64_t deadline = exchange_end(session_end);
    if (deadline < 0 || !send_frame(fd, net, XSL_P2P_MSG_GET_HEADERS, request, request_len, deadline))
        return XSL_SYNC_IO;
    XslSyncStatus status = receive_kind(fd, net, XSL_P2P_MSG_HEADERS, buf, XSL_P2P_MAX_FRAME_PAYLOAD, &len, deadline, NULL);
    if (status != XSL_SYNC_AT_PEER_END) return status;
    if (!xsl_peer_header_reply(buf, len, request, request_len)) return XSL_SYNC_PROTOCOL;
    return accept_headers(net, store, proof, buf, len, batch, &progress->headers, session_end);
}

static XslSyncStatus fetch_body(int fd, XslNetwork net, XslStore *store, const XslHash id,
                                XslVerifySignature verify, void *ctx, uint8_t *buf,
                                int64_t session_end)
{
    XslIndexedHeader accepted;
    if (!xsl_store_header(store, id, &accepted)) return XSL_SYNC_STORE;
    int64_t deadline = exchange_end(session_end);
    if (deadline < 0 || !send_frame(fd, net, XSL_P2P_MSG_GET_BLOCK, id, 32, deadline))
        return XSL_SYNC_IO;
    size_t len = 0;
    XslSyncStatus status = receive_kind(fd, net, XSL_P2P_MSG_BLOCK, buf, XSL_P2P_MAX_FRAME_PAYLOAD, &len, deadline, id);
    if (status != XSL_SYNC_AT_PEER_END) return status;
    XslStoreStatus saved = xsl_store_submit(store, &accepted, buf, len, verify, ctx, NULL, NULL);
    if (saved == XSL_STORE_OK || saved == XSL_STORE_DUPLICATE) return XSL_SYNC_AT_PEER_END;
    return saved == XSL_STORE_BODY ? XSL_SYNC_BLOCK : XSL_SYNC_STORE;
}

static XslSyncStatus send_hello(int fd, XslNetwork net, XslStore *store, int64_t deadline)
{
    XslIndexedHeader tip;
    if (!xsl_store_tip(store, &tip)) return XSL_SYNC_STORE;
    XslP2pHello local = {0};
    local.height = tip.height;
    memcpy(local.tip, tip.id, 32);
    uint8_t payload[XSL_P2P_HELLO_FIXED_SIZE];
    size_t len;
    if (xsl_p2p_hello_encode(&local, payload, sizeof payload, &len) != XSL_P2P_OK)
        return XSL_SYNC_PROTOCOL;
    return send_frame(fd, net, XSL_P2P_MSG_HELLO, payload, len, deadline) ?
        XSL_SYNC_AT_PEER_END : XSL_SYNC_IO;
}

static XslSyncStatus exchange_hello(int fd, XslNetwork net, XslStore *store,
                                    int64_t deadline, XslSyncProgress *progress)
{
    XslSyncStatus status = send_hello(fd, net, store, deadline);
    if (status != XSL_SYNC_AT_PEER_END) return status;
    uint8_t buf[XSL_P2P_HELLO_FIXED_SIZE + XSL_P2P_MAX_ADVERTISED_ADDR];
    size_t len;
    XslP2pHello remote;
    status = receive_kind(fd, net, XSL_P2P_MSG_HELLO, buf, sizeof buf, &len, deadline, NULL);
    if (status != XSL_SYNC_AT_PEER_END) return status;
    if (xsl_p2p_hello_decode(buf, len, &remote) != XSL_P2P_OK) return XSL_SYNC_PROTOCOL;
    progress->peer_height = remote.height;
    memcpy(progress->peer_tip, remote.tip, XSL_HASH_SIZE);
    return XSL_SYNC_AT_PEER_END;
}

XslSyncStatus xsl_peer_read_tip(int fd, XslNetwork net, XslStore *store, XslSyncProgress *progress)
{
    *progress = (XslSyncProgress){0};
    int64_t start = now_ms();
    return start < 0 ? XSL_SYNC_IO : exchange_hello(fd, net, store, start + WAIT_MS, progress);
}

static int probe_connect(const XslNumericPeer *peer, int64_t *deadline)
{
    enum { PROBE_MS = 3000 };
    int64_t start = now_ms();
    if (start < 0) return -1;
    *deadline = start + PROBE_MS;
    struct addrinfo hints = {0}, *result = NULL;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(peer->host, peer->port, &hints, &result) != 0) return -1;
    int64_t now = now_ms();
    int fd = !result || now < 0 || now >= *deadline ? -1
        : connect_address(result, (int)(*deadline - now));
    freeaddrinfo(result);
    return fd;
}

XslSyncStatus xsl_peer_probe_tip(const XslNumericPeer *peer, XslNetwork net, XslStore *store,
                                XslSyncProgress *progress)
{
    *progress = (XslSyncProgress){0};
    int64_t deadline;
    int fd = probe_connect(peer, &deadline);
    if (fd < 0) return XSL_SYNC_IO;
    XslSyncStatus status = exchange_hello(fd, net, store, deadline, progress);
    close(fd);
    return status;
}

static int tip_descends_from(int fd, XslNetwork net, const XslIndexedHeader *block,
                             const XslSyncProgress *peer, int64_t deadline)
{
    if (peer->peer_height <= block->height) return 0;
    uint64_t distance = peer->peer_height - block->height;
    if (distance > XSL_HEADERS_MAX) return 0;
    /* Use only the mined block. Rust serves its best header chain, not
     * necessarily its active chain, and falls back to genesis on a miss. */
    uint8_t locator[2 + XSL_HASH_SIZE] = {1, 0}, reply[XSL_HEADERS_BYTES];
    size_t len;
    memcpy(locator + 2, block->id, XSL_HASH_SIZE);
    if (!send_frame(fd, net, XSL_P2P_MSG_GET_HEADERS, locator, sizeof locator, deadline) ||
        receive_kind(fd, net, XSL_P2P_MSG_HEADERS, reply, sizeof reply, &len, deadline, NULL)
            != XSL_SYNC_AT_PEER_END ||
        !xsl_peer_header_reply(reply, len, locator, sizeof locator))
        return 0;
    size_t count = (size_t)reply[0] | ((size_t)reply[1] << 8);
    if (distance > count) return 0;
    XslHash previous;
    memcpy(previous, block->id, XSL_HASH_SIZE);
    for (size_t i = 0; i < (size_t)distance; ++i) {
        XslHeader header;
        if (xsl_header_decode(reply + 2 + i * XSL_HEADER_SIZE, XSL_HEADER_SIZE, &header)
                != XSL_WIRE_OK || memcmp(header.prev_hash, previous, XSL_HASH_SIZE))
            return 0;
        xsl_header_id(&header, previous);
    }
    return !memcmp(previous, peer->peer_tip, XSL_HASH_SIZE);
}

XslObservedBlock xsl_peer_probe_block(const XslNumericPeer *peer, XslNetwork net, XslStore *store,
                                     const XslIndexedHeader *block)
{
    int64_t deadline;
    int fd = probe_connect(peer, &deadline);
    if (fd < 0) return XSL_OBSERVED_UNKNOWN;
    XslSyncProgress progress = {0};
    XslObservedBlock result = XSL_OBSERVED_UNKNOWN;
    if (exchange_hello(fd, net, store, deadline, &progress) == XSL_SYNC_AT_PEER_END) {
        if (xsl_peer_matches_tip(block, &progress)) result = XSL_OBSERVED_TIP;
        else if (tip_descends_from(fd, net, block, &progress, deadline))
            result = XSL_OBSERVED_ANCESTOR;
    }
    close(fd);
    return result;
}

int xsl_peer_matches_tip(const XslIndexedHeader *tip, const XslSyncProgress *peer)
{
    return tip->height == peer->peer_height &&
           memcmp(tip->id, peer->peer_tip, XSL_HASH_SIZE) == 0;
}

XslSyncStatus xsl_peer_sync(int fd, XslNetwork net, XslStore *store, XslProof *proof,
                            XslVerifySignature verify, void *verify_ctx, unsigned body_limit,
                            XslSyncProgress *progress)
{
    *progress = (XslSyncProgress){0};
    if (body_limit > XSL_SYNC_MAX_BODIES) return XSL_SYNC_PROTOCOL;
    int64_t start = now_ms();
    if (start < 0) return XSL_SYNC_IO;
    XslSyncStatus status = exchange_hello(fd, net, store, start + WAIT_MS, progress);
    if (status != XSL_SYNC_AT_PEER_END) return status;
    uint8_t *buf = malloc(XSL_P2P_MAX_FRAME_PAYLOAD);
    if (!buf) return XSL_SYNC_IO;
    for (unsigned round = 0; round < REQUESTS_MAX; ++round) {
        size_t batch = 0;
        unsigned old_headers = progress->headers;
        status = fetch_headers(fd, net, store, proof, buf, &batch, progress, start + SESSION_MS);
        if (status != XSL_SYNC_AT_PEER_END) goto done;
        for (;;) {
            XslHash missing[32];
            size_t count;
            if (!xsl_store_missing_bodies(store, missing, 32, &count)) {
                status = XSL_SYNC_STORE;
                goto done;
            }
            if (!count) break;
            for (size_t i = 0; i < count; ++i) {
                if (progress->bodies == body_limit || exchange_end(start + SESSION_MS) < 0) {
                    status = XSL_SYNC_MORE;
                    goto done;
                }
                status = fetch_body(fd, net, store, missing[i], verify, verify_ctx, buf,
                                    start + SESSION_MS);
                if (status != XSL_SYNC_AT_PEER_END) goto done;
                ++progress->bodies;
            }
        }
        if (batch < XSL_HEADERS_MAX) goto done;
        if (old_headers == progress->headers || progress->bodies == body_limit) {
            status = XSL_SYNC_MORE;
            goto done;
        }
    }
    status = XSL_SYNC_MORE;
done:
    free(buf);
    return status;
}

int xsl_peer_announce_block(int fd, XslNetwork net, const uint8_t *data, size_t len)
{
    int64_t start = now_ms();
    return start >= 0 && len > XSL_HEADER_SIZE && len <= XSL_MAX_BLOCK_BYTES &&
           send_frame(fd, net, XSL_P2P_MSG_BLOCK, data, len, start + WAIT_MS);
}

XslSyncStatus xsl_peer_serve(int fd, XslNetwork net, XslStore *store)
{
    enum { FRAMES = 1024, BYTE_BUDGET = 128 * 1024 * 1024 };
    int64_t start = now_ms();
    if (start < 0) return XSL_SYNC_IO;
    XslSyncStatus status = send_hello(fd, net, store, start + WAIT_MS);
    if (status != XSL_SYNC_AT_PEER_END) return status;

    uint8_t *buf = malloc(XSL_MAX_BLOCK_BYTES);
    if (!buf) return XSL_SYNC_IO;
    uint8_t request[2 + XSL_LOCATOR_MAX * 32];
    size_t budget = BYTE_BUDGET;
    int handshaken = 0;
    status = XSL_SYNC_AT_PEER_END;
    for (unsigned i = 0; i < FRAMES; ++i) {
        int64_t deadline = handshaken ? exchange_end(start + SESSION_MS) : start + WAIT_MS;
        if (deadline < 0) break;
        uint8_t prefix[XSL_P2P_FRAME_HEADER_SIZE];
        XslP2pFrameHeader frame;
        if (!transfer(fd, prefix, NULL, sizeof prefix, deadline)) break;
        if (xsl_p2p_frame_header_decode(net, prefix, sizeof prefix, &frame) != XSL_P2P_OK) {
            status = XSL_SYNC_PROTOCOL;
            break;
        }
        if (frame.payload_len > budget) break;
        budget -= frame.payload_len;
        if (frame.payload_len > sizeof request) {
            /* Do not interpret unscheduled inbound data in this serve-only mode. */
            if (frame.payload_len > XSL_MAX_BLOCK_BYTES ||
                !transfer(fd, buf, NULL, frame.payload_len, deadline)) break;
            continue;
        }
        if (!transfer(fd, request, NULL, frame.payload_len, deadline)) break;
        size_t n = frame.payload_len, reply = 0;
        uint8_t kind = 0;
        switch (frame.kind) {
        case XSL_P2P_MSG_HELLO: {
            XslP2pHello remote;
            if (xsl_p2p_hello_decode(request, n, &remote) == XSL_P2P_OK) handshaken = 1;
            break;
        }
        case XSL_P2P_MSG_PING:
            if (n == 8) {
                memcpy(buf, request, n);
                kind = XSL_P2P_MSG_PONG;
                reply = n;
            }
            break;
        case XSL_P2P_MSG_GET_HEADERS:
            if (!handshaken || n < 2) break;
            {
                size_t count = (size_t)request[0] | ((size_t)request[1] << 8), written;
                if (count > XSL_LOCATOR_MAX || n != 2 + count * 32) break;
                if (!xsl_store_headers_after(store, request + 2, count, buf + 2, XSL_HEADERS_MAX, &written)) {
                    status = XSL_SYNC_STORE;
                    goto done;
                }
                buf[0] = (uint8_t)written;
                buf[1] = (uint8_t)(written >> 8);
                reply = 2 + written * XSL_HEADER_SIZE;
                kind = XSL_P2P_MSG_HEADERS;
            }
            break;
        case XSL_P2P_MSG_GET_BLOCK:
            if (!handshaken || n != 32) break;
            {
                int found = xsl_store_block(store, request, buf, XSL_MAX_BLOCK_BYTES, &reply);
                if (found < 0) {
                    status = XSL_SYNC_STORE;
                    goto done;
                }
                if (found) kind = XSL_P2P_MSG_BLOCK;
            }
            break;
        case XSL_P2P_MSG_GET_PEERS:
            if (handshaken && n == 0) {
                buf[0] = buf[1] = 0;
                kind = XSL_P2P_MSG_PEERS;
                reply = 2;
            }
            break;
        default:
            break;
        }
        if (kind) {
            if (reply > budget) break;
            budget -= reply;
            if (!send_frame(fd, net, kind, buf, reply, deadline)) break;
        }
    }
done:
    free(buf);
    return status;
}
